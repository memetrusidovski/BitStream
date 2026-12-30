//! The discrete-event loop: drives every `Node` with a virtual clock through the
//! network model, the discovery oracle and the media source.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use bs_core::swarm::BlockStore;
use bs_core::{
    Channel, Command, Duration, Event, Input, Instant, Lifecycle, Node, NodeConfig, Output, Params,
    Role,
};
use bs_media::{FileSource, Source, SyntheticSource};
use bs_wire::{Frame, FrameType, NodeClass, Reachability};
use bytes::Bytes;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

use crate::invariants::Invariants;
use crate::kpi::Kpis;
use crate::network::{Delivery, Network};
use crate::oracle::Oracle;
use crate::report::EventLog;
use crate::scenario::{Scenario, ScriptedEvent, ViewerGroup};

/// Node index in the simulation.
pub type NodeIdx = usize;

#[derive(Debug)]
enum Kind {
    /// A colluding node forges receipts for its partner.
    Collude(NodeIdx),
    Start(NodeIdx),
    Kill(NodeIdx),
    Deliver {
        to: NodeIdx,
        /// The sender.
        src: NodeIdx,
        /// The sender's address as the receiver observes it.
        from: SocketAddr,
        channel: Channel,
        frame: Frame,
    },
    SessionOpen {
        a: NodeIdx,
        b: NodeIdx,
        /// The address `a` dialed for `b`.
        dialed: SocketAddr,
    },
    SessionOpenFailed {
        a: NodeIdx,
        peer: SocketAddr,
    },
    SessionClosed {
        to: NodeIdx,
        peer: SocketAddr,
    },
    Discovered {
        to: NodeIdx,
        cmd: Command,
    },
    Timer(NodeIdx),
    PublishTick,
    Scripted(usize),
    Snapshot,
    End,
}

struct Ev {
    at: Instant,
    seq: u64,
    kind: Kind,
}
impl PartialEq for Ev {
    fn eq(&self, o: &Self) -> bool {
        self.at == o.at && self.seq == o.seq
    }
}
impl Eq for Ev {}
impl PartialOrd for Ev {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Ev {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (self.at, self.seq).cmp(&(o.at, o.seq))
    }
}

/// Scripted misbehaviour (Ch8 adversarial scenarios).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behaviour {
    /// Follows the protocol.
    Honest,
    /// Never issues PROOF_OF_UPLOAD receipts.
    NoReceipts,
    /// Never answers PULL_REQUESTs (drops its BLOCK_TRANSMISSIONs).
    NoPullService,
    /// Both.
    Freeloader,
    /// Signs receipts for a partner that never sent the bytes (Ch5 §5.3.1).
    Collude,
    /// Signs receipts, forwards no pushed symbol and answers no PULL_REQUEST.
    Leech,
    /// Signs receipts and forwards one block in `TRICKLE_PERIOD`.
    Trickle,
}

/// A `trickle` node forwards one block of each run of this many blocks.
const TRICKLE_PERIOD: u16 = 4;

impl Behaviour {
    fn parse(s: &str) -> Self {
        match s {
            "no_receipts" => Behaviour::NoReceipts,
            "no_pull_service" => Behaviour::NoPullService,
            "freeloader" => Behaviour::Freeloader,
            "collude" => Behaviour::Collude,
            "leech" => Behaviour::Leech,
            "trickle" => Behaviour::Trickle,
            _ => Behaviour::Honest,
        }
    }
    fn drops(self, frame: &Frame) -> bool {
        let ty = frame.frame_type();
        match self {
            Behaviour::Honest => false,
            Behaviour::NoReceipts => ty == FrameType::PROOF_OF_UPLOAD,
            Behaviour::NoPullService => ty == FrameType::BLOCK_TRANSMISSION,
            Behaviour::Freeloader => {
                ty == FrameType::PROOF_OF_UPLOAD || ty == FrameType::BLOCK_TRANSMISSION
            }
            Behaviour::Collude => false,
            Behaviour::Leech => {
                ty == FrameType::RAPTORQ_SYMBOL || ty == FrameType::BLOCK_TRANSMISSION
            }
            Behaviour::Trickle => match frame {
                Frame::RaptorQSymbol(s) => s.block.0 % TRICKLE_PERIOD != 0,
                _ => ty == FrameType::BLOCK_TRANSMISSION,
            },
        }
    }
}

/// Seconds after a colluder starts before it begins to re-join for better slots.
const SHOP_START_S: u64 = 15;
/// Seconds between a colluder's re-joins.
const SHOP_PERIOD_S: u64 = 10;

/// A simulated peer.
pub struct SimNode {
    /// The protocol state machine.
    pub node: Node,
    /// Address.
    pub addr: SocketAddr,
    /// Label from the scenario.
    pub label: String,
    /// Whether alive.
    pub alive: bool,
    /// Scheduled timer, if any.
    timer_at: Option<Instant>,
    /// Whether this node poisons blocks it forwards (adversarial scenarios).
    pub poison: bool,
    /// Scripted misbehaviour from the viewer group.
    pub behaviour: Behaviour,
    /// Start time.
    pub started_at: Option<Instant>,
    /// Whether peers observe a different source port per destination (a symmetric
    /// NAT in front of a node that detects its reachability).
    port_per_peer: bool,
    /// A second address that the nodes of its /24 observe for this node.
    lan_addr: Option<SocketAddr>,
}

/// The simulation.
pub struct Sim {
    /// Scenario.
    pub scenario: Scenario,
    /// Nodes (index 0 is the publisher).
    pub nodes: Vec<SimNode>,
    addr_index: HashMap<SocketAddr, NodeIdx>,
    ip_index: HashMap<IpAddr, NodeIdx>,
    lan_index: HashMap<SocketAddr, NodeIdx>,
    /// Network.
    pub network: Network,
    /// Oracle.
    pub oracle: Oracle,
    queue: BinaryHeap<Reverse<Ev>>,
    seq: u64,
    /// Virtual now.
    pub now: Instant,
    rng: ChaCha8Rng,
    source: Box<dyn Source>,
    source_repeat: Option<(Vec<u8>, bs_media::Ladder)>,
    /// KPIs.
    pub kpis: Kpis,
    /// Invariant checker.
    pub invariants: Invariants,
    /// Event log.
    pub log: EventLog,
    /// Node count that ever started.
    pub started: usize,
    end: Instant,
    scripted_done: Vec<bool>,
    blocks: BlockStore,
}

/// Segments behind the newest one that the shared block store keeps. The value is
/// above the time for which a node keeps a segment.
const STORE_SEGMENTS: u32 = 20;

/// A block store with one copy of each block for the whole swarm.
///
/// PERFORMANCE: Each viewer keeps about 11 s of the stream. With one copy per viewer
///              the blocks take most of the memory of a large run.
fn shared_blocks() -> BlockStore {
    let held: Mutex<BTreeMap<(u32, u16), Bytes>> = Mutex::default();
    BlockStore(Arc::new(move |segment, block, bytes| {
        let mut held = held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(b) = held.get(&(segment, block)) {
            // A node can hold other bytes for the same index after a publisher restart.
            return if *b == bytes { b.clone() } else { bytes };
        }
        held.insert((segment, block), bytes.clone());
        let newest = held.last_key_value().map_or(0, |((s, _), _)| *s);
        while held
            .first_key_value()
            .is_some_and(|((s, _), _)| s + STORE_SEGMENTS < newest)
        {
            held.pop_first();
        }
        bytes
    }))
}

/// One /24 per node: prefix-keyed rules (eviction and optimistic cooldowns, Ch5
/// §5.1.3 and §5.2.1; the prefix cap of Ch2 §2.2.2) treat nodes behind one /24 as
/// one household, which is not what a swarm of independent viewers looks like.
fn addr_for(i: usize) -> SocketAddr {
    let i = i as u32 + 1;
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(
            10,
            ((i >> 8) & 0xFF) as u8,
            (i & 0xFF) as u8,
            1,
        )),
        4000 + (i % 1000) as u16,
    )
}

/// The address of viewer `i` in the shared /24 `subnet`. The port tells apart the
/// viewers beyond the 250 hosts of the prefix.
fn subnet_addr_for(subnet: u8, i: usize) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 200, subnet, (i % 250) as u8 + 1)),
        10_000 + (i % 50_000) as u16,
    )
}

/// The translated address of node `i` behind the one NAT of LAN `subnet`.
fn shared_nat_addr_for(subnet: u8, i: usize) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 201, subnet, 1)),
        20_000 + (i % 40_000) as u16,
    )
}

/// The address a detecting viewer behind a NAT starts with.
fn private_addr_for(i: usize) -> SocketAddr {
    let i = i as u32 + 1;
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(
            192,
            168,
            ((i >> 8) & 0xFF) as u8,
            (i & 0xFF) as u8,
        )),
        5000,
    )
}

/// First source port a symmetric NAT maps; the port for a destination adds the
/// destination's node index.
const MAPPED_PORT_BASE: u16 = 20_000;

impl Sim {
    /// Build from a scenario. `base` resolves relative file paths.
    pub fn new(scenario: Scenario, base: &std::path::Path, log: EventLog) -> anyhow::Result<Self> {
        let mut rng = ChaCha8Rng::seed_from_u64(scenario.seed);
        let ladder = scenario.ladder();
        type Repeat = Option<(Vec<u8>, bs_media::Ladder)>;
        let (source, repeat): (Box<dyn Source>, Repeat) = match &scenario.source {
            crate::scenario::SourceSpec::Synthetic { seed } => (
                Box::new(SyntheticSource::new(
                    ladder.clone(),
                    seed.unwrap_or(scenario.seed),
                    None,
                )),
                None,
            ),
            crate::scenario::SourceSpec::File { path, repeat } => {
                let p = if std::path::Path::new(path).is_absolute() {
                    std::path::PathBuf::from(path)
                } else {
                    base.join(path)
                };
                let data = std::fs::read(&p)
                    .map_err(|e| anyhow::anyhow!("reading source file {}: {e}", p.display()))?;
                let rep = if *repeat {
                    Some((data.clone(), ladder.clone()))
                } else {
                    None
                };
                (
                    Box::new(FileSource::new(ladder.clone(), Bytes::from(data))),
                    rep,
                )
            }
        };
        let end = Instant::ZERO + Duration::from_secs_f64(scenario.duration_s);
        let mut sim = Self {
            network: Network::new(scenario.network.clone(), scenario.seed),
            oracle: Oracle::default(),
            queue: BinaryHeap::new(),
            seq: 0,
            now: Instant::ZERO,
            rng: ChaCha8Rng::seed_from_u64(scenario.seed ^ 0xABCD),
            source,
            source_repeat: repeat,
            kpis: Kpis::new(&scenario),
            invariants: Invariants::new(scenario.params.d_max),
            log,
            started: 0,
            end,
            scripted_done: vec![false; scenario.events.len()],
            blocks: shared_blocks(),
            nodes: Vec::new(),
            addr_index: HashMap::new(),
            ip_index: HashMap::new(),
            lan_index: HashMap::new(),
            scenario,
        };
        // Publisher.
        let pub_addr = match sim.scenario.publisher.subnet {
            Some(s) => subnet_addr_for(s, 0),
            None => addr_for(0),
        };
        let params = sim.scenario.params.clone();
        let pub_reach = match sim.scenario.publisher.nat.to_ascii_lowercase().as_str() {
            "cone" => Reachability::Cone,
            "symmetric" => Reachability::Symmetric,
            _ => Reachability::Public,
        };
        let publisher = Node::new(NodeConfig {
            role: Role::Publisher {
                ladder: ladder.clone(),
                forest_size: sim.scenario.forest_size,
            },
            node_class: NodeClass::Relay,
            upload_kbps: sim.scenario.publisher.upload_kbps,
            addr: pub_addr,
            stream_id: bs_wire::StreamId::ZERO,
            // RULE: A source behind a NAT cannot seed the DHT (Ch6 §6.3.3). Everyone,
            //       the source included, bootstraps from the first viewer. That viewer
            //       must be public and start first.
            bootstrap: if pub_reach == Reachability::Public {
                Vec::new()
            } else {
                vec![addr_for(1)]
            },
            discovery: sim.scenario.discovery,
            params: params.clone(),
            seed: sim.scenario.seed,
            reachability: Some(pub_reach),
        });
        let stream_id = publisher.stream_id();
        sim.network.set_mapping_ttl(params.nat_mapping_ttl);
        sim.network.add(
            pub_addr,
            sim.scenario.publisher.region,
            sim.scenario.publisher.upload_kbps,
            pub_reach,
        );
        sim.push_node(publisher, pub_addr, "publisher".into());
        let start = Instant::ZERO + Duration::from_secs_f64(sim.scenario.publisher.start_s);
        sim.schedule(start, Kind::Start(0));
        sim.schedule(start, Kind::PublishTick);
        // Viewers.
        let groups = sim.scenario.viewers.clone();
        for g in &groups {
            sim.add_group(g, &params, stream_id, &mut rng, 0.0);
        }
        for (i, e) in sim.scenario.events.clone().iter().enumerate() {
            let at = match e {
                ScriptedEvent::KillFraction { at_s, .. }
                | ScriptedEvent::KillCount { at_s, .. }
                | ScriptedEvent::JoinBurst { at_s, .. }
                | ScriptedEvent::SetLoss { at_s, .. }
                | ScriptedEvent::SetRtt { at_s, .. }
                | ScriptedEvent::Poison { at_s, .. } => *at_s,
            };
            sim.schedule(
                Instant::ZERO + Duration::from_secs_f64(at),
                Kind::Scripted(i),
            );
        }
        sim.schedule(Instant::ZERO + Duration::from_secs(1), Kind::Snapshot);
        sim.schedule(end, Kind::End);
        Ok(sim)
    }

    /// The DHT seed: the publisher, or the first viewer when the publisher is behind a NAT.
    fn bootstrap_addr(&self) -> SocketAddr {
        if self.scenario.publisher.nat.eq_ignore_ascii_case("public") {
            self.nodes[0].addr
        } else {
            addr_for(1)
        }
    }

    fn push_node(&mut self, mut node: Node, addr: SocketAddr, label: String) -> NodeIdx {
        let idx = self.nodes.len();
        node.set_block_store(self.blocks.clone());
        self.addr_index.insert(addr, idx);
        self.ip_index.insert(addr.ip(), idx);
        self.nodes.push(SimNode {
            node,
            addr,
            label,
            alive: true,
            timer_at: None,
            poison: false,
            behaviour: Behaviour::Honest,
            started_at: None,
            port_per_peer: false,
            lan_addr: None,
        });
        idx
    }

    /// Whether node `j` sits in the /24 of the second address of node `i`.
    fn on_lan_of(&self, i: NodeIdx, j: NodeIdx) -> bool {
        let Some(lan) = self.nodes[i].lan_addr else {
            return false;
        };
        let other = self.nodes[j].lan_addr.unwrap_or(self.nodes[j].addr);
        match (lan.ip(), other.ip()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..3] == b.octets()[..3],
            _ => false,
        }
    }

    /// The address node `j` observes for node `i`.
    fn observed(&self, i: NodeIdx, j: NodeIdx) -> SocketAddr {
        if self.on_lan_of(i, j) {
            if let Some(lan) = self.nodes[i].lan_addr {
                return lan;
            }
        }
        let a = self.nodes[i].addr;
        if self.nodes[i].port_per_peer {
            SocketAddr::new(a.ip(), MAPPED_PORT_BASE + j as u16)
        } else {
            a
        }
    }

    /// The node that a packet from node `i` to `to` reaches, if the address routes.
    ///
    /// A symmetric NAT maps one port per destination. Only that destination reaches
    /// the node through that port, and the public address of the NAT itself routes
    /// nowhere.
    fn route(&mut self, i: NodeIdx, to: SocketAddr) -> Option<NodeIdx> {
        if let Some(&j) = self.lan_index.get(&to) {
            if self.on_lan_of(j, i) {
                return Some(j);
            }
            self.network.nat_drops += 1;
            return None;
        }
        if let Some(&j) = self.addr_index.get(&to) {
            // The translated address of a node does not route from its own LAN:
            // the translator does not hairpin.
            if self.on_lan_of(j, i) {
                self.network.nat_drops += 1;
                return None;
            }
            if !self.nodes[j].port_per_peer {
                return Some(j);
            }
        }
        let j = *self.ip_index.get(&to.ip())?;
        if self.nodes[j].port_per_peer && to == self.observed(j, i) {
            return Some(j);
        }
        self.network.nat_drops += 1;
        None
    }

    fn add_group(
        &mut self,
        g: &ViewerGroup,
        params: &Params,
        stream_id: bs_wire::StreamId,
        rng: &mut ChaCha8Rng,
        offset_s: f64,
    ) {
        for _ in 0..g.count {
            let idx = self.nodes.len();
            let addr = match (g.subnet, g.lan_subnet) {
                (_, Some(l)) if g.shared_nat => shared_nat_addr_for(l, idx),
                (Some(s), _) => subnet_addr_for(s, idx),
                (None, _) => addr_for(idx),
            };
            let upload = rng
                .random_range(g.upload_kbps.min..=g.upload_kbps.max)
                .round() as u32;
            let region = g
                .region
                .unwrap_or_else(|| rng.random_range(0..self.network.regions()));
            let class = if g.class.eq_ignore_ascii_case("leaf") {
                NodeClass::Leaf
            } else {
                NodeClass::Relay
            };
            let reach = match g.nat.to_ascii_lowercase().as_str() {
                "cone" => Reachability::Cone,
                "symmetric" => Reachability::Symmetric,
                _ => Reachability::Public,
            };
            // A detecting viewer behind a NAT knows its private address only. The
            // simulator routes by `addr`, which is what its peers observe.
            let lan_addr = g.lan_subnet.map(|s| subnet_addr_for(s, idx));
            let own_addr = if let Some(lan) = lan_addr {
                lan
            } else if g.detect && reach != Reachability::Public {
                private_addr_for(idx)
            } else {
                addr
            };
            let node = Node::new(NodeConfig {
                role: Role::Viewer {
                    top_layer: g.top_layer,
                },
                node_class: class,
                upload_kbps: upload,
                addr: own_addr,
                stream_id,
                bootstrap: if self.bootstrap_addr() == addr {
                    Vec::new()
                } else {
                    vec![self.bootstrap_addr()]
                },
                discovery: self.scenario.discovery,
                reachability: if g.detect || lan_addr.is_some() {
                    None
                } else {
                    Some(reach)
                },
                params: params.clone(),
                seed: self
                    .scenario
                    .seed
                    .wrapping_mul(1_000_003)
                    .wrapping_add(idx as u64),
            });
            self.network.add(addr, region, upload, reach);
            if let Some(d) = g.download_kbps {
                self.network.set_download(&addr, d as u32);
            }
            let i = self.push_node(node, addr, g.label.clone());
            self.nodes[i].behaviour = Behaviour::parse(&g.behaviour);
            self.nodes[i].port_per_peer = g.detect && reach == Reachability::Symmetric;
            if let Some(lan) = lan_addr {
                self.nodes[i].lan_addr = Some(lan);
                self.lan_index.insert(lan, i);
                self.ip_index.entry(lan.ip()).or_insert(i);
            }
            let join = offset_s + rng.random_range(g.join_s.min..=g.join_s.max);
            if self.nodes[i].behaviour == Behaviour::Collude {
                // Colluders pair up within the group: each forges receipts for the next
                // member, every segment, once both are up.
                self.schedule(
                    Instant::ZERO + Duration::from_secs_f64(join + 5.0),
                    Kind::Collude(i),
                );
            }
            self.schedule(
                Instant::ZERO + Duration::from_secs_f64(join),
                Kind::Start(i),
            );
            if let Some(l) = g.leave_s {
                let leave = offset_s + rng.random_range(l.min..=l.max);
                self.schedule(
                    Instant::ZERO + Duration::from_secs_f64(leave.max(join + 0.1)),
                    Kind::Kill(i),
                );
            }
        }
    }

    fn schedule(&mut self, at: Instant, kind: Kind) {
        self.seq += 1;
        self.queue.push(Reverse(Ev {
            at,
            seq: self.seq,
            kind,
        }));
    }

    /// Run to completion. Returns `false` if an invariant halted the run.
    pub fn run(&mut self) -> bool {
        while let Some(Reverse(ev)) = self.queue.pop() {
            self.now = ev.at;
            match ev.kind {
                Kind::End => break,
                Kind::Start(i) => self.start_node(i),
                Kind::Kill(i) => self.kill_node(i, "scripted leave"),
                Kind::Collude(i) => self.collude_tick(i),
                Kind::Deliver {
                    to,
                    src,
                    from,
                    channel,
                    frame,
                } => {
                    // A connection closed while data was in flight discards it (QUIC).
                    let to_addr = self.nodes[to].addr;
                    let src_addr = self.nodes[src].addr;
                    if !matches!(channel, Channel::Udp)
                        && !self.network.has_session(src_addr, to_addr)
                    {
                        self.kpis.no_session_drops += 1;
                        *self
                            .kpis
                            .no_session_by_type
                            .entry(format!("{}(rx)", frame.frame_type().name()))
                            .or_default() += 1;
                        continue;
                    }
                    if self.nodes[to].alive {
                        self.feed(
                            to,
                            Input::Frame {
                                from,
                                channel,
                                frame,
                            },
                        );
                    }
                }
                Kind::SessionOpen { a, b, dialed } => {
                    if self.nodes[a].alive && self.nodes[b].alive {
                        let (aa, ab) = (self.nodes[a].addr, self.nodes[b].addr);
                        self.network.open_session(aa, ab);
                        self.network.note_outbound(self.now, ab, aa);
                        let ida = self.nodes[a].node.node_id();
                        let idb = self.nodes[b].node.node_id();
                        let key = session_key(self.scenario.seed, aa, ab);
                        let a_seen = self.observed(a, b);
                        self.feed(
                            b,
                            Input::SessionOpened {
                                peer: a_seen,
                                node_id: ida,
                                session_key: key,
                            },
                        );
                        self.feed(
                            a,
                            Input::SessionOpened {
                                peer: dialed,
                                node_id: idb,
                                session_key: key,
                            },
                        );
                    } else if self.nodes[a].alive {
                        self.feed(a, Input::SessionClosed { peer: dialed });
                    }
                }
                Kind::SessionOpenFailed { a, peer } => {
                    if self.nodes[a].alive {
                        self.feed(a, Input::SessionClosed { peer });
                    }
                }
                Kind::SessionClosed { to, peer } => {
                    if self.nodes[to].alive {
                        self.feed(to, Input::SessionClosed { peer });
                    }
                }
                Kind::Discovered { to, cmd } => {
                    if self.nodes[to].alive {
                        self.feed(to, Input::Cmd(cmd));
                    }
                }
                Kind::Timer(i) => {
                    if self.nodes[i].alive && self.nodes[i].timer_at == Some(ev.at) {
                        self.nodes[i].timer_at = None;
                        self.feed(i, Input::Tick);
                    }
                }
                Kind::PublishTick => self.publish_tick(),
                Kind::Scripted(i) => self.scripted(i),
                Kind::Snapshot => {
                    self.snapshot();
                    let next = self.now + Duration::from_secs(1);
                    if next < self.end {
                        self.schedule(next, Kind::Snapshot);
                    }
                }
            }
            if self.invariants.halted() {
                return false;
            }
        }
        self.snapshot();
        true
    }

    fn start_node(&mut self, i: usize) {
        if !self.nodes[i].alive {
            return;
        }
        self.nodes[i].started_at = Some(self.now);
        self.started += 1;
        self.kpis
            .node_started(i, self.now, self.nodes[i].node.node_class(), i == 0);
        self.feed(i, Input::Cmd(Command::Start));
    }

    fn kill_node(&mut self, i: usize, why: &str) {
        if !self.nodes[i].alive {
            return;
        }
        self.nodes[i].alive = false;
        self.kpis.node_died(i, self.now);
        self.oracle.remove(&self.nodes[i].node.node_id());
        let addr = self.nodes[i].addr;
        let peers = self.network.kill(addr);
        let idle = self.network.idle_timeout();
        for p in peers {
            if let Some(&j) = self.addr_index.get(&p) {
                let peer = self.observed(i, j);
                self.schedule(self.now + idle, Kind::SessionClosed { to: j, peer });
            }
        }
        self.log.note(self.now, i, &format!("killed: {why}"));
    }

    fn publish_tick(&mut self) {
        let period = self.scenario.params.chunk_period;
        if !self.nodes[0].alive {
            return;
        }
        let chunk = match self.source.next_chunk() {
            Some(c) => Some(c),
            None => match &self.source_repeat {
                Some((data, ladder)) => {
                    // Loop the file, continuing segment numbering and timestamps.
                    let emitted = self.kpis.chunks_published;
                    let mut looped = FileSourceOffset {
                        inner: FileSource::new(ladder.clone(), Bytes::from(data.clone())),
                        seg_off: (emitted / 4) as u32,
                        ch_off: (emitted % 4) as u8,
                        ts_off: emitted * period.as_micros(),
                    };
                    let c = looped.next_chunk();
                    self.source = Box::new(looped);
                    c
                }
                None => None,
            },
        };
        match chunk {
            Some(c) => {
                self.kpis.publish_chunk(&c);
                self.feed(0, Input::Cmd(Command::PublishChunk(c)));
                self.schedule(self.now + period, Kind::PublishTick);
            }
            None => {
                self.feed(0, Input::Cmd(Command::EndStream));
                self.log.note(self.now, 0, "source exhausted; STREAM_END");
            }
        }
    }

    fn scripted(&mut self, i: usize) {
        if self.scripted_done[i] {
            return;
        }
        self.scripted_done[i] = true;
        let ev = self.scenario.events[i].clone();
        match ev {
            ScriptedEvent::KillFraction {
                fraction, class, ..
            } => {
                let mut cands = self.alive_viewers(&class);
                let n = ((cands.len() as f64) * fraction).round() as usize;
                rand::seq::SliceRandom::shuffle(&mut cands[..], &mut self.rng);
                for i in cands.into_iter().take(n) {
                    self.kill_node(i, "churn storm");
                }
                self.log
                    .note(self.now, 0, &format!("scripted: killed {n} ({class})"));
            }
            ScriptedEvent::KillCount { count, class, .. } => {
                let mut cands = self.alive_viewers(&class);
                rand::seq::SliceRandom::shuffle(&mut cands[..], &mut self.rng);
                for i in cands.into_iter().take(count) {
                    self.kill_node(i, "scripted kill");
                }
            }
            ScriptedEvent::JoinBurst { group, at_s } => {
                let params = self.scenario.params.clone();
                let sid = self.nodes[0].node.stream_id();
                let mut rng = ChaCha8Rng::seed_from_u64(self.scenario.seed ^ (i as u64 + 77));
                let g = ViewerGroup {
                    join_s: crate::scenario::Range {
                        min: 0.0,
                        max: group.join_s.max - group.join_s.min,
                    },
                    ..group
                };
                self.add_group(&g, &params, sid, &mut rng, at_s);
                self.log
                    .note(self.now, 0, &format!("scripted: join burst of {}", g.count));
            }
            ScriptedEvent::SetLoss { loss, .. } => {
                self.network.loss = loss;
                self.log
                    .note(self.now, 0, &format!("scripted: loss = {loss}"));
            }
            ScriptedEvent::SetRtt { scale, .. } => {
                self.network.rtt_scale = scale;
                self.log
                    .note(self.now, 0, &format!("scripted: RTT x {scale}"));
            }
            ScriptedEvent::Poison { fraction, .. } => {
                let mut cands = self.alive_viewers("relay");
                let n = ((cands.len() as f64) * fraction).round() as usize;
                rand::seq::SliceRandom::shuffle(&mut cands[..], &mut self.rng);
                for i in cands.into_iter().take(n) {
                    self.nodes[i].poison = true;
                }
                self.log.note(
                    self.now,
                    0,
                    &format!("scripted: {n} relays now poison blocks"),
                );
            }
        }
    }

    /// Forge one receipt per tree for the colluder's partner (the next colluder in
    /// the same group), then reschedule one segment later.
    fn collude_tick(&mut self, i: NodeIdx) {
        if !self.nodes[i].alive {
            return;
        }
        let label = self.nodes[i].label.clone();
        let group: Vec<usize> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.label == label && n.behaviour == Behaviour::Collude)
            .map(|(j, _)| j)
            .collect();
        if group.len() >= 2 {
            let pos = group.iter().position(|j| *j == i).unwrap_or(0);
            // Pairs: members 0 and 1, 2 and 3, and so on; each signs for the other.
            let partner = group[(pos ^ 1).min(group.len() - 1)];
            if self.nodes[partner].alive && self.nodes[partner].started_at.is_some() {
                let (addr, id) = (self.nodes[partner].addr, self.nodes[partner].node.node_id());
                let m = self.nodes[i].node.trees().len() as u8;
                for t in 1..=m {
                    self.nodes[i]
                        .node
                        .forge_receipt(addr, id, bs_wire::TreeId(t));
                }
                // A colluder shops its pumped rank. Every SHOP_PERIOD_S it drops one
                // parent, trees in turn, and re-joins with a fresh proof.
                let elapsed = self
                    .now
                    .duration_since(self.nodes[i].started_at.unwrap())
                    .as_millis()
                    / 1000;
                if m > 0 && elapsed >= SHOP_START_S && elapsed % SHOP_PERIOD_S == 0 {
                    let t = ((elapsed / SHOP_PERIOD_S) % m as u64) as u8 + 1;
                    self.nodes[i].node.shop_parent(bs_wire::TreeId(t));
                }
                self.feed(i, Input::Tick);
            }
        }
        self.schedule(self.now + Duration::from_secs(1), Kind::Collude(i));
    }

    fn alive_viewers(&self, class: &str) -> Vec<usize> {
        (1..self.nodes.len())
            .filter(|&i| self.nodes[i].alive)
            .filter(|&i| match class {
                "relay" => self.nodes[i].node.node_class() == NodeClass::Relay,
                "leaf" => self.nodes[i].node.node_class() != NodeClass::Relay,
                _ => true,
            })
            .collect()
    }

    /// Feed one input and drain all outputs.
    fn feed(&mut self, i: NodeIdx, input: Input) {
        let now = self.now;
        self.nodes[i].node.handle(input, now);
        while let Some(out) = self.nodes[i].node.poll_output() {
            self.handle_output(i, out);
        }
        // Reschedule the timer.
        let next = self.nodes[i].node.next_timer();
        if let Some(t) = next {
            // A timer in the past fires at now + 1 µs, never at now: a node whose
            // timer never advances would otherwise pin virtual time forever.
            let t = if t <= now { Instant(now.0 + 1) } else { t };
            if self.nodes[i].timer_at.map(|cur| t < cur).unwrap_or(true) {
                self.nodes[i].timer_at = Some(t);
                self.schedule(t, Kind::Timer(i));
            }
        }
        if self.nodes[i].node.state() == Lifecycle::Terminated && self.nodes[i].alive {
            self.kpis.node_terminated(i, now);
        }
    }

    fn handle_output(&mut self, i: NodeIdx, out: Output) {
        let from = self.nodes[i].addr;
        match out {
            Output::Send {
                to,
                channel,
                frame,
                not_before,
            } => {
                let Some(j) = self.route(i, to) else {
                    return;
                };
                let to = self.nodes[j].addr;
                let at = not_before.unwrap_or(self.now).max(self.now);
                // Invariants on what leaves a node.
                self.invariants.on_send(
                    self.now,
                    i,
                    &self.nodes[i].node,
                    &frame,
                    channel,
                    to,
                    &mut self.log,
                );
                if self.nodes[i].behaviour.drops(&frame) {
                    self.kpis.freeload_drops += 1;
                    return;
                }
                let mut frame = frame;
                if self.nodes[i].poison {
                    if let Frame::RaptorQSymbol(s) = &mut frame {
                        let mut v = s.payload.to_vec();
                        v[0] ^= 0xFF;
                        s.payload = Bytes::from(v);
                    }
                }
                let ty = frame.frame_type();
                let is_media = matches!(
                    ty,
                    FrameType::RAPTORQ_SYMBOL | FrameType::BLOCK_TRANSMISSION
                );
                let size = frame.payload_len() + 4;
                self.kpis.bytes(ty, size);
                // Session-bound channels need a session.
                if !matches!(channel, Channel::Udp) && !self.network.has_session(from, to) {
                    self.kpis.no_session_drops += 1;
                    *self
                        .kpis
                        .no_session_by_type
                        .entry(ty.name().to_string())
                        .or_default() += 1;
                    if self.kpis.no_session_drops <= 200 {
                        self.log.note(
                            self.now,
                            i,
                            &format!("no session for {} to node {j} ({channel:?})", ty.name()),
                        );
                    }
                    return;
                }
                match self
                    .network
                    .send(&mut self.rng, at, from, to, channel, size, is_media)
                {
                    Delivery::At(t) => {
                        let from = self.observed(i, j);
                        self.schedule(
                            t,
                            Kind::Deliver {
                                to: j,
                                src: i,
                                from,
                                channel,
                                frame,
                            },
                        )
                    }
                    Delivery::Dropped => {}
                }
            }
            Output::OpenSession(dialed) => {
                let Some(j) = self.route(i, dialed) else {
                    // A port that a NAT does not map for us: the handshake times out.
                    if self.ip_index.contains_key(&dialed.ip()) {
                        let d = self.network.idle_timeout();
                        self.schedule(self.now + d, Kind::SessionOpenFailed { a: i, peer: dialed });
                    }
                    return;
                };
                let peer = self.nodes[j].addr;
                // The handshake is outbound from `from`: it passes the peer's NAT only
                // through an open mapping, and it opens our own toward the peer.
                let reachable = self.network.can_reach(self.now, from, peer);
                self.network.note_outbound(self.now, from, peer);
                if self.network.alive(&peer) && reachable {
                    let d = self.network.session_open_delay(&from, &peer);
                    self.schedule(self.now + d, Kind::SessionOpen { a: i, b: j, dialed });
                } else {
                    let peer = dialed;
                    let d = self.network.idle_timeout();
                    self.schedule(self.now + d, Kind::SessionOpenFailed { a: i, peer });
                }
            }
            Output::CloseSession(peer) => {
                let pj = self.route(i, peer);
                self.log
                    .note(self.now, i, &format!("close session to node {:?}", pj));
                if let Some(j) = pj {
                    let peer = self.nodes[j].addr;
                    if self.network.close_session(from, peer) {
                        let d = self.network.one_way_latency(&from, &peer);
                        let seen = self.observed(i, j);
                        self.schedule(self.now + d, Kind::SessionClosed { to: j, peer: seen });
                    }
                }
            }
            Output::Discover { wanted_trees, .. } => {
                let who = self.nodes[i].node.node_id();
                let records = self.oracle.get_peers(&mut self.rng, &who, wanted_trees);
                let sr = self.oracle.stream_record.clone();
                let d = self.network.discovery_rtt();
                self.schedule(
                    self.now + d,
                    Kind::Discovered {
                        to: i,
                        cmd: Command::Discovered {
                            records,
                            stream_record: sr,
                        },
                    },
                );
            }
            Output::Register(rec) => self.oracle.register(rec),
            Output::Descriptor(d) => self.log.note(
                self.now,
                i,
                &format!("stream descriptor v{} received", d.version),
            ),
            Output::StoreRecord(sr) => self.oracle.store(sr),
            Output::Deliver {
                chunk,
                layers_complete,
                layers_subscribed,
            } => {
                self.kpis.delivered(
                    i,
                    self.now,
                    &chunk,
                    layers_complete,
                    layers_subscribed,
                    &mut self.invariants,
                    &mut self.log,
                );
            }
            Output::Event(e) => {
                if let Event::ParentLost {
                    tree,
                    parent,
                    reason,
                } = &e
                {
                    if reason == "silent parent" {
                        let cause = self.silent_cause(i, *tree, parent);
                        *self.kpis.silent_causes.entry(cause.into()).or_default() += 1;
                    }
                }
                self.kpis.event(i, self.now, &e);
                self.invariants.on_event(self.now, i, &e, &mut self.log);
                if self.scenario.log_all_events
                    || !matches!(e, Event::BlockVerified { .. } | Event::Heartbeat { .. })
                {
                    self.log
                        .event(self.now, i, &self.nodes[i].node.node_id(), &e);
                }
            }
        }
    }

    /// The state of a parent that its child `i` dropped as silent in `tree`.
    fn silent_cause(&self, i: usize, tree: u8, parent: &bs_wire::NodeId) -> &'static str {
        let idx = (tree as usize).saturating_sub(1);
        let Some(p) = self.nodes.iter().find(|n| n.node.node_id() == *parent) else {
            return "unknown";
        };
        if p.behaviour == Behaviour::Leech {
            return "leech";
        }
        if !p.alive {
            return "parent_dead";
        }
        let Some(t) = p.node.trees().get(idx) else {
            return "unknown";
        };
        let me = self.nodes[i].node.node_id();
        match (&t.parent, t.children.values().find(|c| c.node_id == me)) {
            (None, _) if !p.node.is_source() => "parent_unparented",
            (Some(pp), _) if pp.pending => "parent_pending",
            (Some(_), _) if t.last_block_at.is_none() => "parent_unfed",
            (_, None) => "not_a_child",
            (_, Some(c)) if c.pending => "child_pending",
            _ => "parent_fed",
        }
    }

    fn snapshot(&mut self) {
        let alive: Vec<&SimNode> = self.nodes.iter().filter(|n| n.alive).collect();
        self.kpis.snapshot(self.now, &alive);
        self.invariants
            .snapshot(self.now, &self.nodes, &self.addr_index, &mut self.log);
    }
}

/// A file source whose numbering continues after a loop.
struct FileSourceOffset {
    inner: FileSource,
    seg_off: u32,
    ch_off: u8,
    ts_off: u64,
}
impl Source for FileSourceOffset {
    fn ladder(&self) -> &bs_media::Ladder {
        self.inner.ladder()
    }
    fn next_chunk(&mut self) -> Option<bs_media::LayeredChunk> {
        let mut c = self.inner.next_chunk()?;
        let idx = c.chunk_index + self.ch_off;
        c.segment = bs_wire::SegmentSeq(c.segment.0 + self.seg_off + (idx / 4) as u32);
        c.chunk_index = idx % 4;
        c.timestamp_us += self.ts_off;
        Some(c)
    }
    fn layer_hashes(&self) -> Vec<bs_wire::Hash> {
        self.inner.layer_hashes()
    }
}

/// Both ends of a simulated session derive the same transient key (stands in for the
/// TLS exporter secret of the real runtime).
fn session_key(seed: u64, a: SocketAddr, b: SocketAddr) -> [u8; 32] {
    let (x, y) = if a < b { (a, b) } else { (b, a) };
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.update(x.to_string().as_bytes());
    h.update(y.to_string().as_bytes());
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHURN: &str = r#"
seed = 3
duration_s = 11.0
forest_size = 3
[params]
dynamic_forest = true
[publisher]
upload_kbps = 20000
[[viewers]]
label = "first"
count = 12
class = "relay"
upload_kbps = { min = 10000.0, max = 20000.0 }
join_s = { min = 1.0, max = 3.0 }
[[events]]
kind = "kill_fraction"
at_s = 7.0
fraction = 0.4
[network]
regions = 2
"#;

    fn run_events(tag: &str) -> Vec<u8> {
        let path =
            std::env::temp_dir().join(format!("bs-sim-det-{}-{tag}.jsonl", std::process::id()));
        let sc: Scenario = toml::from_str(CHURN).expect("scenario parses");
        let log = EventLog::new(Some(&path)).expect("event log opens");
        let mut sim = Sim::new(sc, std::path::Path::new("."), log).expect("sim builds");
        sim.invariants.halt_on_hard = false;
        sim.run();
        sim.log.flush();
        let bytes = std::fs::read(&path).expect("event log reads");
        let _ = std::fs::remove_file(&path);
        bytes
    }

    // RULE: One seed gives one event log. Each run builds hash maps with new hash keys.
    //       An order taken from a hash map makes the two logs differ.
    #[test]
    fn same_seed_gives_the_same_event_log() {
        let other = std::thread::spawn(|| run_events("b"));
        let a = run_events("a");
        let b = other.join().expect("second run finishes");
        assert!(!a.is_empty());
        assert!(a == b, "two runs of one seed wrote different event logs");
    }
}
