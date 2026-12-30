//! The peer orchestrator: dispatches inputs to the forest, join, swarm and
//! publisher components and emits outputs. Section references are to the
//! protocol specification.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use bs_crypto::pow::Difficulty;
use bs_crypto::{rendezvous, Identity, Signer};
use bs_media::fec::FecEncoder;
use bs_media::{Ladder, LayeredChunk, SlicingMatrix};
use bs_wire::frames::*;
use bs_wire::Encode;
use bs_wire::{
    DisconnectReason, Frame, FrameType, NodeClass, NodeId, PeerFlags, PeerRecord, PublicKeyBytes,
    Reachability, SegmentSeq, StreamId, TreeId, TreeSet, ValidationBlock, WireAddr,
};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

use crate::forest::{ChildLink, ParentLink, ToldDepth, TreeState};
use crate::io::{Channel, Command, Event, Input, Output, PeerAddr};
use crate::join::{Candidate, JoinState, JoinStats, ProbeResult};
use crate::params::Params;
use crate::publisher::Publisher;
use crate::swarm::{ManifestVerdict, SwarmBuffer, VerifiedBlock};
use crate::time::{Duration, Instant};
use crate::Lifecycle;

mod audit;
mod balance;
mod cookie;
mod dht;
mod downlink;
mod incentive;
mod membership;
mod nat;
mod pull;
mod rank;
mod resize;
mod share;

use audit::AuditState;
use dht::DhtState;
pub use dht::DiscoveryMode;
use downlink::DownlinkState;
use incentive::IncentiveState;
pub use membership::MembershipState;
pub use pull::PullState;
use rank::RankState;
use share::ShareState;

/// What this node is.
#[derive(Debug, Clone)]
pub enum Role {
    /// The broadcaster: root of every tree.
    Publisher {
        /// Layer ladder.
        ladder: Ladder,
        /// Forest size M.
        forest_size: u8,
    },
    /// A viewer (relay or leaf class) subscribing to layers `0..=top_layer`.
    Viewer {
        /// Highest layer wanted.
        top_layer: u8,
    },
}

/// Static configuration.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Role.
    pub role: Role,
    /// Self-declared class (publisher is always RELAY).
    pub node_class: NodeClass,
    /// Upload capacity, kbps.
    pub upload_kbps: u32,
    /// Our external address (as peers will observe it).
    pub addr: PeerAddr,
    /// Stream to join (viewers). Publishers derive it from their key.
    pub stream_id: StreamId,
    /// Parameters.
    pub params: Params,
    /// RNG seed.
    pub seed: u64,
    /// Bootstrap contacts for the DHT (Ch2 §2.1.3); empty for the first node.
    pub bootstrap: Vec<PeerAddr>,
    /// How peers are discovered.
    pub discovery: DiscoveryMode,
    /// NAT reachability if known; `None` is decided from two PONG reflections.
    pub reachability: Option<Reachability>,
}

#[derive(Debug)]
struct Session {
    node_id: Option<NodeId>,
    open: bool,
    last_rx: Instant,
    ping_sent_at: Option<Instant>,
    session_key: Option<[u8; 32]>,
    /// Round trip the transport last reported for the session.
    rtt: Option<Duration>,
}

/// A round trip longer than this value is not a sample: the answer was to an
/// older request, or the peer was stalled.
const RTT_SAMPLE_MAX: Duration = Duration::from_secs(2);
/// Round-trip samples the deadline estimate looks at.
const RTT_WINDOW: usize = 16;
/// Distinct prefixes counted toward `P_obs` of the prefix cap (Ch2 §2.2.2).
const OBSERVED_PREFIXES_MAX: usize = crate::dht::PREFIX_DIVERSITY_MAX;
/// How long after the last PING to a peer a PONG from that peer is an answer.
const PONG_WINDOW: Duration = Duration::from_secs(5);
/// Unanswered PINGs counted for one peer.
const PINGS_OPEN_MAX: u8 = 16;
/// How long after a seat request the peer asked can still fill manifest slots.
const SEAT_ASKED_TTL: Duration = Duration::from_secs(30);
/// Seat requests remembered at once.
const SEAT_ASKED_MAX: usize = 64;
/// Unanswered PING or PROBE send times kept at once.
const PING_SENT_MAX: usize = 512;

/// Whether a frame type is valid on plain UDP, with no session (App D §D.2).
fn pre_session(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::Ping(_)
            | Frame::Pong(_)
            | Frame::Probe(_)
            | Frame::ProbeResponse(_)
            | Frame::Join(_)
            | Frame::PunchRequest(_)
            | Frame::RegisterPeer(_)
            | Frame::GetPeers(_)
            | Frame::FindNode(_)
            | Frame::FindValue(_)
            | Frame::StoreRecord(_)
            | Frame::StoreRecordAck(_)
    )
}

/// A peer.
pub struct Node {
    cfg: NodeConfig,
    identity: Identity,
    params: Params,
    #[allow(dead_code)]
    rng: ChaCha8Rng,
    state: Lifecycle,
    publisher: Option<Publisher>,
    publisher_key: Option<PublicKeyBytes>,
    matrix: Option<SlicingMatrix>,
    swarm_size: u32,
    relay_count: u32,
    trees: Vec<TreeState>,
    join_stats: Vec<JoinStats>,
    top_layer: u8,
    shed_retry_at: Option<Instant>,
    /// Sheds since the node last held every layer it wants.
    shed_count: u32,
    downlink: DownlinkState,
    swarm: SwarmBuffer,
    sessions: BTreeMap<PeerAddr, Session>,
    passive: BTreeMap<NodeId, PeerRecord>,
    /// Peers that delivered blocks failing verification; never chosen again this run.
    bad_peers: HashSet<NodeId>,
    /// Parents that attached in a tree and delivered no block, by tree and NodeID.
    /// The value is the end of the memory, and whether this node does not ask the
    /// parent for that tree until then. A parent that reported no feed is only
    /// remembered the first time.
    silent_parents: BTreeMap<(u8, NodeId), (Instant, bool)>,
    share: ShareState,
    /// `P_obs` of the diversity-relative prefix cap (Ch2 §2.2.2): the distinct /24 or
    /// /48 prefixes of session peers and of the sources of verified plain frames.
    observed_prefixes: BTreeSet<[u8; 8]>,
    source_record: Option<PeerRecord>,
    discovery_inflight: bool,
    out: VecDeque<Output>,
    dyn_nonce: u64,
    /// Validation blocks that failed verification (proof of work, binding, signature).
    vb_rejected: u64,
    next_liveness: Instant,
    /// Next greedy upward-migration evaluation (Ch1 §1.2.3).
    next_migrate: Instant,
    /// Balance grant: a second tree taken when it is short of relays (ISSUE-089).
    balance: balance::BalanceState,
    started_at: Option<Instant>,
    first_ok_chunk: bool,
    /// Chunks played since the first complete chunk, until playback starts.
    held_chunks: u8,
    manifests_forwarded: HashSet<(u32, u8, PeerAddr)>,
    /// Session peers this node sent a MANIFEST_REQUEST to.
    manifest_asked: BTreeSet<PeerAddr>,
    /// When this node last asked a peer for a seat in a tree.
    seat_asked: BTreeMap<PeerAddr, Instant>,
    /// STREAM_END received: terminate once the playout buffer is drained.
    ending: bool,
    /// The verified STREAM_DESCRIPTOR in force (publisher: its own signed copy).
    descriptor: Option<StreamDescriptor>,
    /// Children already sent the current descriptor version.
    descriptor_sent: HashSet<(u32, PeerAddr)>,
    /// A `MANIFEST_UPDATE` accepted and not yet in force (Ch1 §1.2.4 §4.5).
    pending_update: Option<resize::PendingUpdate>,
    /// The source's forest control (resize ladder, folds).
    forest: resize::ForestControl,
    /// Last starvation re-query per tree (GET_PEERS with the starved bit).
    starved_query_at: Vec<Option<Instant>>,
    /// The last `RTT_WINDOW` round trips measured to any peer.
    rtt_window: VecDeque<Duration>,
    /// When the last unanswered PING to a peer went out.
    ping_sent: BTreeMap<PeerAddr, Instant>,
    /// PINGs sent to a peer that no PONG answered yet, and when the last one went out.
    pings_open: BTreeMap<PeerAddr, (u8, Instant)>,
    /// When the last unanswered PROBE to a peer went out.
    probe_sent: BTreeMap<PeerAddr, Instant>,
    /// Whether a probe answer named a live edge.
    heard_live: bool,
    /// When this node first knew that the stream runs.
    live_known_at: Option<Instant>,
    /// Our reachability, configured or decided from reflections (Ch6 §6.1).
    reach: Reachability,
    /// NAT traversal and bridge state (Ch6).
    nat: nat::NatState,
    /// PULL zone state (Ch4 §4.3).
    pull: PullState,
    /// HyParView membership (Ch3 §3.1–3.2).
    membership: MembershipState,
    /// Per tree, the (segment, chunk) of the first BLOCK_PROOF its parent pushed to us.
    /// A chunk is steady-state only once every wanted tree has pushed a *later* chunk;
    /// everything before is join-time backfill and best effort.
    first_push_chunk: BTreeMap<u8, (SegmentSeq, u8)>,
    /// DHT state (Ch2).
    dht: DhtState,
    /// Registration sampling exponent last seen in a verified Stream Record.
    known_sample_log2: u8,
    /// Incentives (Ch5): receipts, deadlines, parity, Tit-for-Tat.
    incentive: IncentiveState,
    /// Ranks proved to us (Ch5 §5.2.2).
    rank: RankState,
    /// Reputation auditing (Ch5 §5.3).
    audit: AuditState,
    now: Instant,
    /// Address cookies for plain-UDP requests.
    cookies: cookie::CookieState,
    /// Unix time of `Instant::ZERO`, microseconds.
    wall_offset_us: u64,
    /// Highest live edge a verified Stream Record named.
    record_edge: SegmentSeq,
}

/// Time with no pushed block after which a parent is lost for a tree (App B).
const STALL_WINDOW: Duration = Duration::from_secs(2);

impl Node {
    /// Create a node whose keypair derives from `cfg.seed` and the port. Solves the
    /// static puzzle at `params.c1`.
    ///
    /// SECURITY: The derived key has 64 bits of entropy and is the same for every
    ///           node with the same seed and port. Use it in tests and simulations
    ///           only. A real node calls `with_identity` with a random seed.
    pub fn new(cfg: NodeConfig) -> Self {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&cfg.seed.to_le_bytes());
        seed[8..16].copy_from_slice(&cfg.addr.port().to_le_bytes()[..].repeat(4)[..8]);
        Self::with_identity(cfg, seed)
    }

    /// Create a node whose keypair derives from `identity_seed`. Solves the static
    /// puzzle at `params.c1`.
    pub fn with_identity(cfg: NodeConfig, identity_seed: [u8; 32]) -> Self {
        let difficulty = Difficulty {
            c1: cfg.params.c1,
            c2_min: cfg.params.c2_min,
        };
        let identity = Identity::from_seed(identity_seed, difficulty);
        // SECURITY: The cookie key must stay secret. The identity seed is secret.
        let cookies = cookie::CookieState::new(
            bs_crypto::blake3_hash(&[b"bitstream cookie key".as_slice(), &identity_seed].concat())
                .0,
        );
        let params = cfg.params.clone();
        let swarm = SwarmBuffer::new(&params);
        let node_class = match cfg.role {
            Role::Publisher { .. } => NodeClass::Relay,
            Role::Viewer { .. } => cfg.node_class,
        };
        let mut cfg = cfg;
        cfg.node_class = node_class;
        let top_layer = match cfg.role {
            Role::Viewer { top_layer } => top_layer,
            Role::Publisher { ref ladder, .. } => ladder.len().saturating_sub(1) as u8,
        };
        let dht = DhtState::new(
            identity.node_id(),
            cfg.discovery,
            cfg.bootstrap.clone(),
            params.dht_k,
        );
        Self {
            rng: ChaCha8Rng::seed_from_u64(cfg.seed),
            identity,
            params,
            state: Lifecycle::Bootstrap,
            publisher: None,
            publisher_key: None,
            matrix: None,
            swarm_size: 0,
            relay_count: 0,
            trees: Vec::new(),
            join_stats: Vec::new(),
            top_layer,
            shed_retry_at: None,
            shed_count: 0,
            downlink: DownlinkState::default(),
            swarm,
            sessions: BTreeMap::new(),
            passive: BTreeMap::new(),
            bad_peers: HashSet::new(),
            silent_parents: BTreeMap::new(),
            share: ShareState::default(),
            observed_prefixes: BTreeSet::new(),
            source_record: None,
            discovery_inflight: false,
            out: VecDeque::new(),
            dyn_nonce: 0,
            vb_rejected: 0,
            next_liveness: Instant::ZERO,
            next_migrate: Instant::ZERO,
            balance: balance::BalanceState::default(),
            started_at: None,
            first_ok_chunk: false,
            held_chunks: 0,
            manifests_forwarded: HashSet::new(),
            manifest_asked: BTreeSet::new(),
            seat_asked: BTreeMap::new(),
            ending: false,
            descriptor: None,
            descriptor_sent: HashSet::new(),
            pending_update: None,
            forest: resize::ForestControl::default(),
            starved_query_at: Vec::new(),
            rtt_window: VecDeque::new(),
            ping_sent: BTreeMap::new(),
            pings_open: BTreeMap::new(),
            probe_sent: BTreeMap::new(),
            heard_live: false,
            live_known_at: None,
            // RULE: Unknown reachability is treated as CONE until the reflections
            //       decide it: punches are then asked for, never relied on.
            reach: cfg.reachability.unwrap_or(Reachability::Cone),
            nat: nat::NatState::default(),
            pull: PullState::default(),
            membership: MembershipState::default(),
            first_push_chunk: BTreeMap::new(),
            dht,
            known_sample_log2: 0,
            incentive: IncentiveState::default(),
            rank: RankState::default(),
            audit: AuditState::default(),
            now: Instant::ZERO,
            cookies,
            wall_offset_us: 0,
            record_edge: SegmentSeq::NONE,
            cfg,
        }
    }

    /// Set the Unix time of `Instant::ZERO`.
    ///
    /// RULE: A driver whose clock is no shared clock must call this method before
    ///       the first input. Peers compare the timestamps of each other.
    ///
    /// Args:
    ///     unix_us: Unix time at `Instant::ZERO`, microseconds.
    pub fn set_wall_offset(&mut self, unix_us: u64) {
        self.wall_offset_us = unix_us;
    }

    /// Unix time now, microseconds. Every timestamp on the wire carries this clock.
    pub(crate) fn wall_us(&self) -> u64 {
        self.now.as_micros().saturating_add(self.wall_offset_us)
    }

    // ------------------------------------------------------------------ accessors

    /// NodeID.
    pub fn node_id(&self) -> NodeId {
        self.identity.node_id()
    }
    /// Address.
    pub fn addr(&self) -> PeerAddr {
        self.cfg.addr
    }
    /// Lifecycle state.
    pub fn state(&self) -> Lifecycle {
        self.state
    }
    /// Stream id.
    pub fn stream_id(&self) -> StreamId {
        match self.cfg.role {
            Role::Publisher { .. } => bs_crypto::stream_id(&self.identity.public_key()),
            Role::Viewer { .. } => self.cfg.stream_id,
        }
    }
    /// Publisher public key (publishers know their own).
    pub fn publisher_key(&self) -> Option<PublicKeyBytes> {
        self.publisher_key
    }
    /// Whether this is the source.
    pub fn is_source(&self) -> bool {
        self.publisher.is_some()
    }
    /// Whether the stream has not started, as far as this node knows.
    ///
    /// A node that joins a live stream holds no segment either, but each probe answer
    /// then names a live edge.
    fn prestream(&self) -> bool {
        !self.swarm.live_edge.is_some() && !self.heard_live
    }
    /// Per-tree state (read-only, for drivers and invariant checkers).
    pub fn trees(&self) -> &[TreeState] {
        &self.trees
    }
    /// The swarm buffer.
    pub fn swarm(&self) -> &SwarmBuffer {
        &self.swarm
    }
    /// Keep verified blocks in a store that many nodes of one process share.
    pub fn set_block_store(&mut self, store: crate::swarm::BlockStore) {
        self.swarm.set_store(store);
    }
    /// Highest subscribed layer.
    /// The top layer the viewer was configured to want, before any shed.
    pub fn configured_top_layer(&self) -> u8 {
        match self.cfg.role {
            Role::Viewer { top_layer } => top_layer,
            Role::Publisher { ref ladder, .. } => ladder.len().saturating_sub(1) as u8,
        }
    }

    /// The top layer currently wanted (falls when a layer is shed).
    pub fn top_layer(&self) -> u8 {
        self.top_layer
    }
    /// Matrix in force.
    pub fn matrix(&self) -> Option<&SlicingMatrix> {
        self.matrix.as_ref()
    }
    /// HyParView Active Set size.
    pub fn active_set_len(&self) -> usize {
        self.membership.active.len()
    }
    /// Passive Set size.
    pub fn passive_len(&self) -> usize {
        self.passive.len()
    }
    /// Address prefixes observed so far.
    #[doc(hidden)]
    pub fn observed_prefix_count(&self) -> usize {
        self.observed_prefixes.len()
    }
    /// Active Set target `c_a_eff`.
    pub fn active_set_target(&self) -> usize {
        self.active_target()
    }
    /// Membership counters: (exchanges accepted, exchanges rejected, shuffles, forward joins).
    pub fn membership_stats(&self) -> (u64, u64, u64, u64) {
        let m = &self.membership;
        (
            m.exchanges,
            m.exchanges_rejected,
            m.shuffles,
            m.forward_joins,
        )
    }
    /// Node class.
    pub fn node_class(&self) -> NodeClass {
        self.effective_class()
    }
    /// Our Peer Record as we would register it.
    pub fn peer_record(&self) -> PeerRecord {
        let mut assigned = TreeSet::EMPTY;
        for t in &self.trees {
            if t.assigned {
                assigned.insert(t.id);
            }
        }
        PeerRecord {
            node_id: self.node_id(),
            node_class: self.effective_class(),
            assigned_trees: assigned,
            flags: self.peer_flags(),
            addr: WireAddr(self.cfg.addr),
        }
    }

    /// Drain the next output.
    pub fn poll_output(&mut self) -> Option<Output> {
        // RULE: The node logic names a peer behind our NAT by its public address.
        //       The transport reaches it at its local address (Ch6 §6.2.3).
        let o = loop {
            let o = self.out.pop_front()?;
            if let Some(o) = self.local_hold(o) {
                break o;
            }
        };
        Some(match o {
            Output::Send {
                to,
                channel,
                frame,
                not_before,
            } => Output::Send {
                to: self.local_route(to),
                channel,
                frame,
                not_before,
            },
            Output::OpenSession(a) => Output::OpenSession(self.local_route(a)),
            Output::CloseSession(a) => Output::CloseSession(self.local_route(a)),
            o => o,
        })
    }

    /// When the driver must next call `handle(Input::Tick)`.
    pub fn next_timer(&self) -> Option<Instant> {
        if self.state == Lifecycle::Terminated {
            return None;
        }
        let mut t = Some(self.next_liveness);
        let mut m = |x: Option<Instant>| {
            if let Some(x) = x {
                t = Some(t.map_or(x, |cur| cur.min(x)));
            }
        };
        m(self.swarm.next_deadline());
        m(self.shed_retry_at);
        m(self.pull_next_timer());
        m(self.membership_next_timer());
        m(self.dht_next_timer());
        m(self.nat_next_timer());
        m(self.incentive_next_timer());
        m(Some(self.next_migrate));
        m(Some(self.balance.next_round));
        for tree in &self.trees {
            match &tree.join {
                JoinState::Probing { deadline, .. } => m(Some(*deadline)),
                JoinState::Requesting { deadline, .. } => m(Some(*deadline)),
                JoinState::Backoff { until } => m(Some(*until)),
                _ => {}
            }
        }
        t
    }

    // ------------------------------------------------------------------ input

    /// Feed one input at time `now`.
    pub fn handle(&mut self, input: Input, now: Instant) {
        let idle = now.duration_since(self.now);
        self.now = now;
        // RULE: A node that did not run for longer than τ_ping cannot judge silence.
        //       The packets of the gap wait unread, so each parent and each child
        //       gets a new window.
        if idle > self.params.tau_ping {
            for t in &mut self.trees {
                if let Some(p) = t.parent.as_mut() {
                    p.last_rx = now;
                }
                for c in t.children.values_mut() {
                    c.note_rx(now);
                }
            }
        }
        if self.state == Lifecycle::Terminated {
            return;
        }
        let input = match input {
            Input::Frame {
                from,
                channel,
                frame,
            } => Input::Frame {
                from: self.local_inbound(from, &frame),
                channel,
                frame,
            },
            Input::SessionOpened {
                peer,
                node_id,
                session_key,
            } => Input::SessionOpened {
                peer: self.local_canonical(peer),
                node_id,
                session_key,
            },
            Input::SessionClosed { peer } => Input::SessionClosed {
                peer: self.local_canonical(peer),
            },
            Input::RttSample { peer, rtt } => Input::RttSample {
                peer: self.local_canonical(peer),
                rtt,
            },
            i => i,
        };
        match input {
            Input::Cmd(cmd) => self.handle_cmd(cmd),
            Input::SessionOpened {
                peer,
                node_id,
                session_key,
            } => self.on_session_opened(peer, node_id, session_key),
            Input::SessionClosed { peer } => self.on_session_closed(peer, "session closed"),
            Input::RttSample { peer, rtt } => {
                if rtt > Duration::ZERO && rtt < RTT_SAMPLE_MAX {
                    if let Some(s) = self.sessions.get_mut(&peer) {
                        s.rtt = Some(rtt);
                    }
                    self.note_rtt(rtt);
                    self.parent_rtt_sample(peer, rtt);
                    self.child_rtt_sample(peer, rtt);
                    // RULE: The transport reports a smoothed round trip. Its samples
                    //       barely differ, so the variance they yield falls toward
                    //       zero and τ_evict falls with it. Keep the variance at
                    //       half the round trip, the value a new link starts with.
                    for t in &mut self.trees {
                        if let Some(p) = t.parent.as_mut() {
                            if p.addr == peer {
                                p.rttvar = p.rttvar.max(p.srtt.div_by(2));
                            }
                        }
                    }
                }
            }
            Input::Frame {
                from,
                channel,
                frame,
            } => self.on_frame(from, channel, frame),
            Input::Tick => {}
        }
        self.run_timers();
    }

    fn emit(&mut self, e: Event) {
        self.out.push_back(Output::Event(e));
    }

    fn set_state(&mut self, to: Lifecycle) {
        if self.state != to {
            let from = self.state;
            self.state = to;
            self.emit(Event::State { from, to });
        }
    }

    fn handle_cmd(&mut self, cmd: Command) {
        match cmd {
            Command::Start => self.start(),
            Command::Discovered {
                records,
                stream_record,
            } => self.on_discovered(records, stream_record),
            Command::PublishChunk(chunk) => self.publish_chunk(chunk),
            Command::EndStream => self.end_stream(),
            Command::SetDescriptor(d) => self.set_descriptor(d),
            Command::Quit => self.quit(),
        }
    }

    fn start(&mut self) {
        self.started_at = Some(self.now);
        self.next_liveness = self.now;
        self.pull.next_gossip = self.now + self.params.tau_gossip;
        self.membership.next_gossip = self.now + self.params.tau_gossip;
        self.membership.next_shuffle = self.now + self.params.tau_gossip * 3;
        self.pull.next_sched = self.now + self.params.tau_sched;
        self.pull.budget_at = self.now;
        self.incentive_start();
        let d = Difficulty {
            c1: self.params.c1,
            c2_min: self.params.c2_min,
        };
        let c2 = d.dynamic_required(self.swarm_size.max(2), self.cfg.node_class, false);
        self.dyn_nonce = self.identity.solve_dynamic(self.cfg.addr.ip(), c2);
        self.nat_bind(self.cfg.addr.ip(), self.dyn_nonce);
        match self.cfg.role.clone() {
            Role::Publisher {
                ladder,
                forest_size,
            } => {
                let p = Publisher::new(self.identity.clone(), ladder, forest_size)
                    .expect("valid ladder");
                self.publisher_key = Some(self.identity.public_key());
                self.matrix = Some(p.matrix.clone());
                self.publisher = Some(p);
                // The initial matrix is the first change: the dwell runs from here.
                self.forest.last_change = Some(self.now);
                self.setup_trees();
                for t in &mut self.trees {
                    t.assigned = true;
                    t.subscribed = true;
                    t.depth = 0;
                }
                self.recompute_slots();
                self.dht_start();
                self.register_self();
                self.store_record();
                self.set_state(Lifecycle::Active);
            }
            Role::Viewer { .. } => {
                self.set_state(Lifecycle::Discovery);
                self.dht_start();
                self.request_discovery(TreeSet::EMPTY);
            }
        }
    }

    fn store_record(&mut self) {
        if self.dht.mode == DiscoveryMode::Dht {
            self.dht_store_record();
            return;
        }
        let (n, r, unix_s) = (
            self.swarm_size,
            self.relay_count,
            self.wall_us() / 1_000_000,
        );
        if let Some(p) = self.publisher.as_mut() {
            let rec = p.stream_record(n, r, unix_s);
            self.out.push_back(Output::StoreRecord(rec));
        }
    }

    fn setup_trees(&mut self) {
        let m = self.matrix.as_ref().map(|x| x.m()).unwrap_or(0);
        self.trees = (1..=m).map(|i| TreeState::new(TreeId(i))).collect();
        self.join_stats = (0..m).map(|_| JoinStats::default()).collect();
    }

    /// K_v(m) per assigned tree from upload, tree bitrate and parity (Ch1 §1.2.1 §1.3).
    fn recompute_slots(&mut self) {
        let Some(matrix) = self.matrix.clone() else {
            return;
        };
        let pending = self.pending_update.as_ref().map(|p| p.matrix.clone());
        let assigned_count = self.trees.iter().filter(|t| t.assigned).count() as u32;
        // Ē_v: the mean parity actually sent to children (Ch1 §1.2.1; Ch4 §4.2.2 rule 5).
        let parity = self.mean_child_parity();
        let bridge_load = self.bridge_load_kbps();
        let upload = self.cfg.upload_kbps.saturating_sub(bridge_load);
        let bridge_counts: Vec<u16> = self.trees.iter().map(|t| self.bridge_count(t.id)).collect();
        let mut assigned = Vec::with_capacity(assigned_count as usize);
        let mut rates = Vec::with_capacity(assigned_count as usize);
        for (i, t) in self.trees.iter_mut().enumerate() {
            if !t.assigned {
                t.k_v = bridge_counts[i];
                continue;
            }
            let declared = matrix
                .tree(t.id)
                .map(|i| i.bitrate_kbps)
                .or_else(|| {
                    pending
                        .as_ref()
                        .and_then(|p| p.tree(t.id))
                        .map(|i| i.bitrate_kbps)
                })
                .unwrap_or(0);
            assigned.push(i);
            rates.push(t.slot_rate(declared));
        }
        let own = self.params.slots_per_tree(upload, &rates, parity);
        for (i, k) in assigned.into_iter().zip(own) {
            // Bridge slots are paid from the bridge budget, on top of the tree's own.
            self.trees[i].k_v = k + bridge_counts[i];
        }
        self.balance_split_slots(&matrix, upload, parity, &bridge_counts);
        // A K_v(m) that fell (parity rose, or the mean moved with the child set) is
        // honoured by draining, never by dropping (Ch1 §1.2.1 §1.3).
        let ids: Vec<TreeId> = self
            .trees
            .iter()
            .filter(|t| t.assigned)
            .map(|t| t.id)
            .collect();
        for id in ids {
            self.shed_capacity(id);
        }
    }

    /// Re-query the guardians with the starved bit for `tree`, at most every 5 s.
    fn starved_requery(&mut self, tree: TreeId) {
        let idx = tree.index();
        while self.starved_query_at.len() <= idx {
            self.starved_query_at.push(None);
        }
        let recent = self.starved_query_at[idx]
            .map(|t| self.now.duration_since(t) < Duration::from_secs(5))
            .unwrap_or(false);
        if recent || self.discovery_inflight {
            return;
        }
        self.starved_query_at[idx] = Some(self.now);
        self.request_discovery(TreeSet::single(tree));
    }

    fn request_discovery(&mut self, wanted: TreeSet) {
        if self.discovery_inflight {
            return;
        }
        self.discovery_inflight = true;
        let mut starved = TreeSet::EMPTY;
        for (i, t) in self.trees.iter().enumerate() {
            if t.wants_parent() && t.parent.is_none() && self.join_stats[i].failed_rounds > 0 {
                starved.insert(t.id);
            }
        }
        if self.dht.mode == DiscoveryMode::Dht {
            self.dht_discover(wanted, starved);
            return;
        }
        self.out.push_back(Output::Discover {
            wanted_trees: wanted,
            starved_trees: starved,
        });
    }

    fn on_discovered(
        &mut self,
        records: Vec<PeerRecord>,
        stream_record: Option<bs_wire::StreamRecord>,
    ) {
        self.discovery_inflight = false;
        for r in &records {
            self.passive_insert(*r);
        }
        self.on_relay_records(&records);
        if let Some(sr) = stream_record {
            if self.publisher.is_none() {
                let ok = bs_crypto::Verifier::verify(
                    &sr.publisher_pubkey,
                    &sr.signable_bytes(),
                    &sr.signature,
                )
                .is_ok()
                    && bs_crypto::stream_id(&sr.publisher_pubkey) == self.cfg.stream_id;
                if !ok {
                    self.emit(Event::Note {
                        text: "stream record rejected (signature/stream id)".into(),
                    });
                } else {
                    self.publisher_key = Some(sr.publisher_pubkey);
                    self.record_edge = self.record_edge.max(sr.live_edge_segment);
                    self.swarm_size = sr.swarm_size;
                    self.relay_count = sr.relay_count;
                    self.known_sample_log2 = sr.register_sample_log2;
                    let layer_count = sr.trees.iter().map(|t| t.layer + 1).max().unwrap_or(1);
                    let m = SlicingMatrix::from_entries(
                        sr.manifest_version.min(255) as u8,
                        &sr.trees,
                        layer_count,
                    );
                    // RULE: The record does not name the matrix version. Version 0 means
                    //       unknown; the first accepted manifest supplies it.
                    let m = SlicingMatrix { version: 0, ..m };
                    if self.matrix.is_none() {
                        // A viewer can ask for more layers than exist to mean "all".
                        self.top_layer = self.top_layer.min(layer_count.saturating_sub(1));
                        self.matrix = Some(m);
                        self.setup_trees();
                        self.configure_tree_roles();
                        self.recompute_slots();
                        self.register_self();
                        self.pending_from_record(&sr);
                    }
                }
            }
        }
        if self.state == Lifecycle::Discovery && self.matrix.is_some() {
            // JOINING (Ch1 §1.3.1): HyParView handshakes first; CONNECTING once the
            // Active Set reaches θ_join or after a bounded wait (membership_timers).
            self.set_state(Lifecycle::Joining);
            self.begin_joining();
        }
        if self.state == Lifecycle::Joining {
            return;
        }
        // Advance every tree waiting on discovery, and start joins for detached trees.
        let ids: Vec<TreeId> = self.trees.iter().map(|t| t.id).collect();
        for id in ids {
            let t = &self.trees[id.index()];
            if !t.wants_parent() || t.parent.is_some() {
                continue;
            }
            match t.join {
                JoinState::Discovering { .. } | JoinState::Idle => self.begin_probing(id),
                _ => {}
            }
        }
    }

    /// Decide assigned (relay duty) and subscribed (rendered) trees (Ch1 §1.2.5, §1.3.1).
    fn configure_tree_roles(&mut self) {
        let Some(matrix) = self.matrix.as_ref() else {
            return;
        };
        let m = matrix.m();
        let subscribed =
            matrix.trees_for_layer_prefix(self.top_layer.min(matrix.layer_count.saturating_sub(1)));
        let assigned = if self.is_ingress() {
            TreeSet::first_n(m)
        } else if self.effective_class() == NodeClass::Relay && !self.is_source() {
            let rank = rendezvous::rendezvous_rank(&self.node_id(), m);
            let mut set = TreeSet::single(rank[0]);
            // RULE: A balance grant covers the second-ranked tree only, and only while
            //       the node receives that tree.
            match self.balance.granted {
                // A relay that cannot hold both trees relays the granted tree alone.
                Some(g) if rank.get(1) == Some(&g) && subscribed.contains(g) => {
                    if self.balance.swapped {
                        set = TreeSet::single(g);
                    } else {
                        set.insert(g);
                    }
                }
                _ => {
                    self.balance.granted = None;
                    self.balance.swapped = false;
                }
            }
            set
        } else {
            TreeSet::EMPTY
        };
        // RULE: A node that shed a layer for its own link relays no tree above the
        //       layers the link carries. The node cannot feed what the link drops.
        let assigned = match self.downlink.cap {
            Some(cap) if !self.is_ingress() => {
                assigned.intersection(matrix.trees_for_layer_prefix(cap))
            }
            _ => assigned,
        };
        // RULE: In a resize window the trees of the announced layout keep their roles
        //       (Ch1 §1.2.4 §4.5). The current matrix does not name a new tree. A
        //       relay that already has children there would stop being their relay.
        let (mut keep_assigned, mut keep_subscribed) = (TreeSet::EMPTY, TreeSet::EMPTY);
        if let Some(p) = self.pending_update.as_ref() {
            let top = self.top_layer.min(p.matrix.layer_count.saturating_sub(1));
            keep_subscribed = p.matrix.trees_for_layer_prefix(top);
            let capped = self
                .downlink
                .cap
                .map(|cap| p.matrix.trees_for_layer_prefix(cap));
            let relay = self.effective_class() == NodeClass::Relay
                && !self.is_source()
                && !self.is_ingress();
            if relay {
                let next = rendezvous::assigned_tree(&self.node_id(), p.matrix.m());
                if capped.is_none_or(|c| c.contains(next)) {
                    keep_assigned = TreeSet::single(next);
                }
            }
        }
        for t in &mut self.trees {
            t.subscribed =
                subscribed.contains(t.id) || (t.subscribed && keep_subscribed.contains(t.id));
            t.assigned = assigned.contains(t.id) || (t.assigned && keep_assigned.contains(t.id));
        }
    }

    // ------------------------------------------------------------------ join (Ch1 §1.2.2 §2.2)

    /// Record a prefix this node observed.
    ///
    /// SECURITY: Call for the address of a session peer or the source of a validated
    ///           plain frame only. A prefix that an unsigned record names is a claim.
    pub(crate) fn note_prefix(&mut self, ip: std::net::IpAddr) {
        // RULE: The prefix cap reads no count above `OBSERVED_PREFIXES_MAX`.
        if self.observed_prefixes.len() < OBSERVED_PREFIXES_MAX {
            self.observed_prefixes.insert(crate::dht::prefix_key(ip));
        }
    }

    /// The slots of a set of size `k` that one prefix can hold here (Ch2 §2.2.2).
    pub(crate) fn prefix_cap(&self, k: usize) -> usize {
        crate::dht::prefix_cap(k, self.observed_prefixes.len())
    }

    fn candidates_for(&self, tree: TreeId) -> Vec<PeerRecord> {
        let my_parents: HashSet<NodeId> = self
            .trees
            .iter()
            .filter_map(|t| t.parent.as_ref().map(|p| p.node_id))
            .collect();
        // SECURITY: At most prefix_cap(M) parents from one /24 or /48 (Ch2 §2.2.2).
        let m = self.trees.len().max(1);
        let parent_cap = self.prefix_cap(m);
        let parent_prefixes: Vec<[u8; 8]> = self
            .trees
            .iter()
            .filter_map(|t| {
                t.parent
                    .as_ref()
                    .map(|p| crate::dht::prefix_key(p.addr.ip()))
            })
            .collect();
        // RULE: A private prefix has no cap. The cap divides the slots by the prefixes
        //       seen. A LAN swarm with a publisher on a second subnet sees two.
        //       The publisher would then have to be a parent of every viewer.
        let prefix_full = |r: &PeerRecord| {
            let k = crate::dht::prefix_key(r.addr.0.ip());
            !r.flags.source
                && incentive::prefix_counts(r.addr.0.ip())
                && parent_cap < m
                && parent_prefixes.iter().filter(|x| **x == k).count() >= parent_cap
        };
        let my_children: HashSet<NodeId> = self.trees[tree.index()]
            .children
            .values()
            .map(|c| c.node_id)
            .collect();
        // RULE: A viewer with no seat in a base-layer tree also probes the relays
        //       ranked second for the tree. The probes tell those relays to cover the
        //       tree. A higher layer does not ask. A relay that answers gives up slots
        //       in its own tree, and the swarm then plays fewer layers in total.
        let base = self
            .matrix
            .as_ref()
            .and_then(|x| x.tree(tree))
            .is_some_and(|i| i.layer == 0);
        let seatless = base
            && self.trees[tree.index()].parent.is_none()
            && self
                .join_stats
                .get(tree.index())
                .is_some_and(|j| j.seatless_since.is_some());
        let this_parent = self.trees[tree.index()].parent.as_ref().map(|p| p.node_id);
        let mut v: Vec<PeerRecord> = self
            .passive
            .values()
            .chain(self.membership.active.values().map(|a| &a.record))
            .filter(|r| {
                r.relays(tree)
                    || (seatless
                        && r.node_class == NodeClass::Relay
                        && !r.flags.source
                        && rendezvous::rendezvous_rank(&r.node_id, m as u8)[1] == tree)
            })
            .filter(|r| r.flags.reachability != bs_wire::Reachability::Symmetric)
            .filter(|r| r.node_id != self.node_id())
            .filter(|r| !self.bad_peers.contains(&r.node_id))
            .filter(|r| !self.audit_banned(&r.node_id))
            .filter(|r| !my_parents.contains(&r.node_id) || r.flags.source)
            // RULE: Never ask the parent of this tree for a seat in the same tree. The
            //       source is a candidate above only as the parent of other trees.
            .filter(|r| this_parent != Some(r.node_id))
            .filter(|r| !my_children.contains(&r.node_id))
            .filter(|r| self.trees[tree.index()].avoid_parent != Some(r.node_id))
            .filter(|r| !prefix_full(r))
            .copied()
            .collect();
        // RULE: Do not ask a silent parent of this tree again until its cooldown
        //       ends (Ch3 §3.3.1).
        // WHY: A node that knows no other relay of the tree still asks. The rule then
        //      costs one stall window per attempt, and the node keeps a way into the
        //      tree. The source does not count: its slots are full in most swarms.
        let now = self.now;
        let silent = |r: &PeerRecord| {
            self.silent_parents
                .get(&(tree.0, r.node_id))
                .is_some_and(|(until, shunned)| *shunned && *until > now)
        };
        if v.iter().any(|r| !silent(r) && !r.flags.source) {
            v.retain(|r| !silent(r));
        }
        if v.is_empty() {
            if let Some(s) = self.source_record {
                // A source behind a NAT is reached through its ingress relays only.
                let reachable = s.flags.reachability != bs_wire::Reachability::Symmetric;
                if reachable
                    && (!my_parents.contains(&s.node_id)
                        || self.trees[tree.index()].parent.is_none())
                {
                    v.push(s);
                }
            }
        }
        v.sort_by_key(|r| r.node_id);
        v.dedup_by_key(|r| r.node_id);
        v
    }

    /// Record one round trip to any peer.
    fn note_rtt(&mut self, sample: Duration) {
        if self.rtt_window.len() == RTT_WINDOW {
            self.rtt_window.pop_front();
        }
        self.rtt_window.push_back(sample);
    }

    /// The lower quartile of the recent round trips, or zero with no sample.
    ///
    /// WHY: The lower quartile follows path distance. Higher percentiles follow
    ///      answers that waited in a queue at an overloaded peer.
    fn rtt_floor(&self) -> Duration {
        let mut v: Vec<Duration> = self.rtt_window.iter().copied().collect();
        if v.is_empty() {
            return Duration::ZERO;
        }
        v.sort();
        v[v.len() / 4]
    }

    /// The longest a probe round waits when no usable candidate answered.
    ///
    /// 1.5 times the lower quartile of the recent round trips, and never less than
    /// `probe_timeout`.
    fn probe_wait_max(&self) -> Duration {
        // WHY: A candidate beyond `probe_timeout` can never answer in time. On a
        //      long path every candidate is beyond it and no round ever succeeds.
        let floor = self.rtt_floor();
        let scaled = Duration(floor.0 + floor.0 / 2);
        scaled.max(self.params.probe_timeout)
    }

    /// Whether a probe answer names a parent the round can ask.
    fn usable_answer(&self, tree: TreeId, r: &ProbeResult) -> bool {
        r.tree_state == bs_wire::TreeState::Serving
            && r.hop < self.params.d_max
            && (r.k_avail > 0 || self.trees[tree.index()].assigned)
    }

    /// How long a NEIGHBOR request to a candidate at `rtt_ms` can take.
    ///
    /// Covers the session handshake (1.5 round trips), the NEIGHBOR round trip and
    /// one round trip of slack. Never shorter than three probe timeouts.
    fn request_deadline(&self, rtt_ms: f64) -> Duration {
        let scaled = Duration::from_secs_f64(rtt_ms.max(0.0) * 3.5 / 1000.0);
        scaled.max(self.params.probe_timeout * 3)
    }

    fn begin_probing(&mut self, tree: TreeId) {
        if self.is_source() {
            return;
        }
        let cands = self.candidates_for(tree);
        if cands.len() < 2 && !self.discovery_inflight {
            // Thin pool: ask discovery for this tree, keep going with what we have.
            self.request_discovery(TreeSet::single(tree));
            if cands.is_empty() {
                self.trees[tree.index()].join = JoinState::Discovering { since: self.now };
                return;
            }
        }
        let deadline = self.now + self.params.probe_timeout;
        let hard = self.now + self.probe_wait_max();
        let mut candidates = Vec::with_capacity(cands.len());
        for r in cands {
            self.punch_if_needed(&r);
            self.send_probe(tree, r.addr.0);
            candidates.push(Candidate {
                record: r,
                probed_at: self.now,
                response: None,
            });
        }
        self.join_stats[tree.index()].rounds += 1;
        self.join_stats[tree.index()].saw_warming = false;
        self.trees[tree.index()].join = JoinState::Probing {
            candidates,
            deadline,
            hard,
            extended: false,
        };
    }

    fn send_probe(&mut self, tree: TreeId, to: PeerAddr) {
        let sid = self.stream_id();
        let mut body = Vec::with_capacity(33);
        body.extend_from_slice(sid.as_bytes());
        body.push(tree.0);
        let vb = self.validation_block(to, FrameType::PROBE, &body);
        let now = self.now;
        if self.probe_sent.len() >= PING_SENT_MAX {
            self.probe_sent
                .retain(|_, t| now.duration_since(*t) < RTT_SAMPLE_MAX);
        }
        if self.probe_sent.len() < PING_SENT_MAX {
            self.probe_sent.insert(to, now);
        }
        self.send(
            to,
            Channel::Udp,
            Frame::Probe(Probe {
                validation: vb,
                stream_id: sid,
                tree_id: tree,
            }),
            None,
        );
    }

    fn on_probe_response(&mut self, from: PeerAddr, pr: ProbeResponse) {
        // Which tree? Match the responder against probing candidates; the response
        // names no tree, so a responder probed for two trees at once is ambiguous —
        // we probe one tree at a time per candidate (candidates_for excludes current
        // parents), and fall back to the first match.
        // SECURITY: The frame is unsigned. Only the address that was probed can answer
        //           for a candidate, and no answer moves the address of a candidate.
        let mut matched: Option<TreeId> = None;
        for t in &self.trees {
            if let JoinState::Probing { candidates, .. } = &t.join {
                if candidates.iter().any(|c| {
                    c.record.node_id == pr.sender && c.record.addr.0 == from && c.response.is_none()
                }) {
                    matched = Some(t.id);
                    break;
                }
            }
        }
        let sent = self.probe_sent.remove(&from);
        if matched.is_none() && sent.is_none() {
            return;
        }
        if pr.live_edge.is_some() {
            self.heard_live = true;
        }
        let Some(tree) = matched else {
            // WHY: An answer after its round ended still measures the path. Without
            //      the sample a node on long paths never learns to wait longer.
            if let Some(t0) = sent {
                let rtt = self.now.duration_since(t0);
                if rtt < RTT_SAMPLE_MAX {
                    self.note_rtt(rtt);
                }
            }
            return;
        };
        let params = self.params.clone();
        let now = self.now;
        let mut all_answered = false;
        let mut sample = None;
        if let JoinState::Probing { candidates, .. } = &mut self.trees[tree.index()].join {
            if let Some(c) = candidates.iter_mut().find(|c| {
                c.record.node_id == pr.sender && c.record.addr.0 == from && c.response.is_none()
            }) {
                let rtt = now.duration_since(c.probed_at);
                let rtt_ms = rtt.as_millis_f64();
                sample = Some(rtt);
                let score = params.score(pr.k_avail, pr.reliability_f32(), rtt_ms, pr.hop_count);
                c.response = Some(ProbeResult {
                    k_avail: pr.k_avail,
                    relays_tree: pr.flags.source || pr.assigned_trees.contains(tree),
                    reliability: pr.reliability_f32(),
                    hop: pr.hop_count,
                    tree_state: pr.tree_state,
                    rtt_ms,
                    score,
                });
                // Refresh the pool with what the responder says about itself.
                self.passive.entry(pr.sender).and_modify(|r| {
                    r.assigned_trees = pr.assigned_trees;
                    r.node_class = pr.node_class;
                });
            }
            all_answered = candidates.iter().all(|c| c.response.is_some());
        }
        if let Some(rtt) = sample {
            self.note_rtt(rtt);
        }
        // RULE: Past the first deadline the round waits for one usable answer only.
        let late_usable = matches!(
            &self.trees[tree.index()].join,
            JoinState::Probing { extended: true, .. }
        ) && self.probe_round_usable(tree);
        if all_answered || late_usable {
            self.finish_probing(tree);
        }
    }

    /// Whether a candidate of the tree's probe round gave a usable answer.
    fn probe_round_usable(&self, tree: TreeId) -> bool {
        match &self.trees[tree.index()].join {
            JoinState::Probing { candidates, .. } => candidates
                .iter()
                .filter_map(|c| c.response.as_ref())
                .any(|r| self.usable_answer(tree, r)),
            _ => false,
        }
    }

    fn finish_probing(&mut self, tree: TreeId) {
        let JoinState::Probing { candidates, .. } =
            std::mem::replace(&mut self.trees[tree.index()].join, JoinState::Idle)
        else {
            return;
        };
        let d_max = self.params.d_max;
        let we_relay_this_tree = self.trees[tree.index()].assigned;
        let has_children = !self.trees[tree.index()].children.is_empty();
        let has_parent = self.trees[tree.index()].parent.is_some();
        let migrating = self.trees[tree.index()].migrating;
        let own_depth = self.trees[tree.index()].guard_depth(self.now);
        let mut scored: Vec<(PeerRecord, f64, u8, f64)> = Vec::new();
        let mut saturated: Vec<(PeerRecord, f64, u8, f64)> = Vec::new();
        let mut saw_warming = false;
        let mut saturated_seen = 0usize;
        let n = candidates.len();
        let answered = candidates.iter().filter(|c| c.response.is_some()).count();
        self.join_stats[tree.index()].last_probed = n;
        self.join_stats[tree.index()].last_answered = answered;
        for c in candidates {
            let Some(r) = c.response else { continue };
            // A relay ranked second for the tree was probed to show the demand only.
            if !r.relays_tree {
                continue;
            }
            match r.tree_state {
                bs_wire::TreeState::Warming => saw_warming = true,
                bs_wire::TreeState::Unparented => saturated_seen += 1,
                bs_wire::TreeState::Serving => {
                    if r.hop >= d_max {
                        saturated_seen += 1;
                        continue;
                    }
                    // Cycle guard: while we still hold children in this tree, a candidate
                    // deeper than our own depth may be our descendant. An equal-depth
                    // candidate (a sibling) is safe only when we have no parent at all: two
                    // attached relays re-selecting at the same depth can each pick a node
                    // in the other's subtree and close a cycle.
                    if has_children
                        && own_depth != u8::MAX
                        && (r.hop > own_depth || (r.hop == own_depth && has_parent))
                    {
                        continue;
                    }
                    // RULE: A migration only moves up. A candidate that does not place us
                    //       strictly shallower is not worth a handover (Ch1 §1.2.3).
                    if migrating && r.hop.saturating_add(1) >= own_depth {
                        continue;
                    }
                    if r.k_avail == 0 {
                        saturated_seen += 1;
                    }
                    if r.k_avail > 0 {
                        scored.push((c.record, r.score, r.hop, r.rtt_ms));
                    } else if we_relay_this_tree {
                        // ISSUE-061: a relay of this tree may displace a pure subscriber,
                        // so it asks saturated parents too, after every free one.
                        saturated.push((c.record, r.score, r.hop, r.rtt_ms));
                    }
                }
            }
        }
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        saturated.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored.extend(saturated);
        self.join_stats[tree.index()].saw_warming = saw_warming;
        if scored.is_empty() {
            let _ = n;
            if migrating {
                // Nothing shallower was willing: stay put, no shed accounting.
                self.trees[tree.index()].migrating = false;
                self.trees[tree.index()].join = JoinState::Idle;
                return;
            }
            // RULE: A WARMING candidate has slots within a moment: the shortage is a
            //       growth transient, and the count of seatless time starts again.
            if saw_warming {
                self.join_stats[tree.index()].seatless_since = None;
            } else if saturated_seen > 0 {
                self.join_stats[tree.index()]
                    .seatless_since
                    .get_or_insert(self.now);
            }
            self.join_round_failed(tree, saturated_seen);
            return;
        }
        self.request_next(tree, scored, 0);
    }

    fn request_next(
        &mut self,
        tree: TreeId,
        mut queue: Vec<(PeerRecord, f64, u8, f64)>,
        saturated: usize,
    ) {
        if queue.is_empty() {
            self.join_round_failed(tree, saturated);
            return;
        }
        let (rec, _score, hop, rtt_ms) = queue.remove(0);
        let addr = rec.addr.0;
        let open = self.sessions.get(&addr).map(|s| s.open).unwrap_or(false);
        // SECURITY: An open session proved a NodeID. A record that names another
        //           NodeID at that address is not asked to be a parent.
        let proved = self.sessions.get(&addr).and_then(|s| s.node_id);
        if open && proved.is_some_and(|id| id != rec.node_id) {
            self.reject_impostor(addr);
            self.request_next(tree, queue, saturated);
            return;
        }
        // INVARIANT: The trees are edge-disjoint. One relay is our parent in one tree
        //            at most, the source excepted. A relay that serves two trees is
        //            a candidate in both, and two joins can run at once.
        let taken = !rec.flags.source
            && self.trees.iter().any(|t| {
                t.id != tree
                    && (t.parent.as_ref().map(|p| p.node_id) == Some(rec.node_id)
                        || matches!(
                            &t.join,
                            JoinState::Requesting { current_id, .. } if *current_id == rec.node_id
                        ))
            });
        if taken {
            self.request_next(tree, queue, saturated);
            return;
        }
        if !open {
            self.open_session(addr);
        }
        self.trees[tree.index()].join = JoinState::Requesting {
            queue,
            current: addr,
            current_id: rec.node_id,
            current_hop: hop,
            current_rtt_ms: rtt_ms,
            awaiting_session: !open,
            deadline: self.now + self.request_deadline(rtt_ms),
            saturated,
        };
        if open {
            self.send_neighbor(tree, addr);
        }
    }

    fn send_neighbor(&mut self, tree: TreeId, addr: PeerAddr) {
        // WHY: The proof goes first so the parent decides admission in one step. The
        //      spec sends the proof after the NEIGHBOR (ISSUE-067).
        self.send_rank_proof_for(tree, addr);
        let repairing = self.trees[tree.index()].repairing;
        let f = Neighbor {
            sender: self.node_id(),
            priority: if repairing {
                Priority::High
            } else {
                Priority::Low
            },
            tree_id: tree,
            node_class: self.effective_class(),
            assigned_trees: self.peer_record().assigned_trees,
        };
        self.send(addr, Channel::Control, Frame::Neighbor(f), None);
        let now = self.now;
        self.seat_asked
            .retain(|_, t| now.duration_since(*t) < SEAT_ASKED_TTL);
        if self.seat_asked.len() < SEAT_ASKED_MAX {
            self.seat_asked.insert(addr, now);
        }
    }

    /// `saturated` counts candidates that *refused* (saturated / depth) or advertised
    /// no slots; a round of pure timeouts is a discovery failure, not a shed signal
    /// (App D §D.4.3b), and does not advance the shed counter.
    fn join_round_failed(&mut self, tree: TreeId, saturated: usize) {
        let idx = tree.index();
        if self.trees[idx].migrating {
            // A refused migration is not a capacity signal for our current slot.
            self.trees[idx].migrating = false;
            self.trees[idx].join = JoinState::Idle;
            return;
        }
        let candidates = saturated;
        // A WARMING candidate exempts the round (Ch1 §1.2.2 table) because capacity
        // is imminent, but only for a bounded run of rounds: under sustained churn at
        // capacity there is always someone warming, and an unbounded exemption keeps
        // the joiner probing forever instead of shedding (ISSUE-063).
        let saw_warming = self.join_stats[idx].saw_warming;
        let exempt =
            saw_warming && self.join_stats[idx].warming_rounds < self.params.warming_exempt_rounds;
        if saw_warming {
            self.join_stats[idx].warming_rounds += 1;
        } else {
            self.join_stats[idx].warming_rounds = 0;
        }
        // RULE: Before the stream starts the forest still forms, and no layer plays.
        //       A full round is then no reason to shed a layer.
        let counts = !exempt && !self.prestream() && !self.in_resize_grace(tree);
        if counts && (saturated > 0 || saw_warming) {
            self.join_stats[idx].failed_rounds += 1;
        }
        let js = &mut self.join_stats[idx];
        if js.last_probed > 0 && js.last_answered == 0 {
            js.silent_rounds += 1;
        } else if js.last_answered > 0 {
            js.silent_rounds = 0;
        }
        // RULE: A bridge is for a NAT-blocked peer whose probed parents never answer
        //       (Ch6 §6.3.1). Full or unknown parents are not a reason.
        if self.reach != Reachability::Public
            && self.join_stats[idx].silent_rounds >= self.params.bridge_after_failed_rounds
        {
            self.request_bridge(tree);
        }
        // WHY: The re-query marks the tree starved at the guardians. The source reads
        //      that count as the fold trigger (Ch1 §1.1.5 §5.6).
        // A WARMING candidate is capacity about to open, not starvation.
        if saturated > 0 && !saw_warming {
            self.starved_requery(tree);
        }
        let failed = self.join_stats[idx].failed_rounds;
        self.emit(Event::JoinRoundFailed {
            tree: tree.0,
            failed_rounds: failed,
            candidates,
        });
        // Shed rule (Ch1 §1.1.5 §5.3): after N consecutive failed rounds on a
        // non-base, non-assigned tree, drop that layer and everything above.
        let layer = self
            .matrix
            .as_ref()
            .and_then(|m| m.tree(tree))
            .map(|t| t.layer)
            .unwrap_or(0);
        let subscribed = self.trees[idx].subscribed;
        if failed >= self.params.shed_after_failed_rounds && layer > 0 && subscribed {
            // Shed the layer (subscription); an assigned tree keeps retrying below.
            self.shed_to(layer - 1);
            if !self.trees[idx].wants_parent() {
                return;
            }
        }
        // Bounded exponential backoff, capped at 4x; a repair or a round that saw a
        // warming candidate retries at the base cadence, since capacity is imminent
        // and the drain window is only five segments.
        let repairing = self.trees[idx].repairing
            || self.trees[idx].parent.is_none() && self.trees[idx].lost_at.is_some();
        let steps = if repairing || exempt {
            0
        } else if self.prestream() {
            2
        } else {
            failed.min(2)
        };
        let backoff = self.params.join_backoff * (1u64 << steps);
        self.trees[idx].join = JoinState::Backoff {
            until: self.now + backoff,
        };
        // Fresh sample next round (every GET_PEERS draws a new sample).
        self.request_discovery(TreeSet::single(tree));
    }

    fn shed_to(&mut self, top: u8) {
        self.top_layer = top;
        self.emit(Event::LayerShed { top_layer: top });
        let Some(matrix) = self.matrix.as_ref() else {
            return;
        };
        let subscribed = matrix.trees_for_layer_prefix(top);
        let ids: Vec<TreeId> = self.trees.iter().map(|t| t.id).collect();
        for id in ids {
            let t = &mut self.trees[id.index()];
            t.subscribed = subscribed.contains(id);
            if !t.wants_parent() {
                t.join = JoinState::Idle;
                // Leaving the tree is not a repair: clear the repair bookkeeping so a
                // later re-subscription is not counted as a 10 s "repair".
                t.repairing = false;
                t.lost_at = None;
                self.join_stats[id.index()].failed_rounds = 0;
                self.join_stats[id.index()].warming_rounds = 0;
                if let Some(p) = t.detach_parent(self.now) {
                    t.lost_at = None;
                    let old = t.old_parent.take();
                    let f = Disconnect {
                        sender: self.identity.node_id(),
                        reason: DisconnectReason::Quit,
                        tree_id: id,
                    };
                    self.send(p.addr, Channel::Tree(id), Frame::Disconnect(f), None);
                    self.maybe_close_session(p.addr);
                    if let Some(op) = old {
                        let f = Disconnect {
                            sender: self.identity.node_id(),
                            reason: DisconnectReason::Quit,
                            tree_id: id,
                        };
                        self.send(op.addr, Channel::Tree(id), Frame::Disconnect(f), None);
                        self.maybe_close_session(op.addr);
                    }
                }
            }
        }
        // RULE: Each failed return doubles the wait, up to four times the hysteresis.
        //       A swarm with no capacity for the layer is not probed every round.
        let wait = self.params.shed_hysteresis * (1u64 << self.shed_count.min(2));
        self.shed_count += 1;
        self.shed_retry_at = Some(self.now + wait);
        self.check_active();
    }

    fn unshed_attempt(&mut self) {
        let Some(matrix) = self.matrix.as_ref() else {
            return;
        };
        let max_layer = matrix.layer_count.saturating_sub(1);
        let wanted = match &self.cfg.role {
            Role::Viewer { top_layer } => (*top_layer).min(max_layer),
            _ => max_layer,
        };
        if self.top_layer >= wanted {
            self.shed_retry_at = None;
            self.shed_count = 0;
            self.downlink_recovered();
            return;
        }
        if !self.downlink_allows_return() {
            self.shed_retry_at = Some(self.now + self.params.shed_hysteresis);
            return;
        }
        self.top_layer += 1;
        let subscribed = matrix.trees_for_layer_prefix(self.top_layer);
        let ids: Vec<TreeId> = self.trees.iter().map(|t| t.id).collect();
        for id in ids {
            let t = &mut self.trees[id.index()];
            t.subscribed = subscribed.contains(id);
            if t.wants_parent() && t.parent.is_none() && !t.join.is_active() {
                self.begin_probing(id);
            }
        }
        // RULE: One layer returns per attempt. A node that shed two layers must try
        //       again for the second, or it stays one layer short for good. The next
        //       attempt also clears the shed count once every layer is back.
        self.shed_retry_at = Some(self.now + self.params.shed_hysteresis);
    }

    fn on_accepted(&mut self, from: PeerAddr, a: Accepted) {
        if a.tree_id == TreeId::NONE {
            self.on_membership_accepted(from, &a);
            return;
        }
        let idx = a.tree_id.index();
        if idx >= self.trees.len() {
            return;
        }
        if self.trees[idx]
            .parent
            .as_ref()
            .is_some_and(|p| p.addr == from)
        {
            self.on_parent_feed_notice(a.tree_id, a.pending);
            return;
        }
        let JoinState::Requesting {
            current,
            current_id,
            current_rtt_ms,
            ..
        } = self.trees[idx].join.clone()
        else {
            return;
        };
        if current != from {
            return;
        }
        // RULE: An acceptor with no depth is no parent. The frame is a no-feed notice
        //       (Ch3 §3.3.1). Its sender is a parent that this node left and asks again.
        //       The answer to the join is still on its way.
        if a.hop_depth == u8::MAX {
            return;
        }
        // RULE: While we hold children here, a parent deeper than we were can be our
        //       own descendant (Ch1 §1.2.2 cycle guard). The probe filter applies the
        //       rule to candidates; a bridge relay was never probed, so ACCEPTED is
        //       checked too.
        // RULE: A node with a parent compares with its current depth. The depth of an
        //       earlier detach is stale during a warm repair or a migration.
        // RULE: The depth that the children hold counts if it is smaller. A node that
        //       moved deeper and forwarded no block has a subtree with the old depth.
        let was_depth = self.trees[idx].guard_depth(self.now);
        let descendant_risk = !self.trees[idx].children.is_empty()
            && was_depth != u8::MAX
            && a.hop_depth > was_depth
            && !self.is_ingress();
        // RULE: Never attach under our own child in this tree. Two unparented relays
        //       that pick each other in the same round would otherwise close a cycle.
        if self.trees[idx].children.contains_key(&from) || descendant_risk {
            self.trees[idx].join = JoinState::Idle;
            let f = Disconnect {
                sender: self.node_id(),
                reason: DisconnectReason::Choke,
                tree_id: a.tree_id,
            };
            self.send(from, Channel::Control, Frame::Disconnect(f), None);
            return;
        }
        let repair = self.trees[idx].repairing;
        let srtt = Duration::from_secs_f64((current_rtt_ms.max(1.0)) / 1000.0);
        let old_parent = self.trees[idx].parent.take();
        self.trees[idx].parent = Some(ParentLink {
            addr: from,
            node_id: current_id,
            parent_depth: a.hop_depth,
            last_rx: self.now,
            pinged: false,
            srtt,
            rttvar: srtt.div_by(2),
            attached_at: self.now,
            first_block_at: None,
            block_verified: false,
            pending: a.pending,
            rejected_blocks: 0,
            attached_as_repair: repair,
            rank_shown: false,
        });
        self.trees[idx].depth = a.hop_depth.saturating_add(1);
        // A new parent starts with a clean data-stall clock.
        self.trees[idx].last_block_at = None;
        self.trees[idx].join = JoinState::Idle;
        self.trees[idx].migrating = false;
        self.join_stats[idx].failed_rounds = 0;
        self.join_stats[idx].warming_rounds = 0;
        self.join_stats[idx].seatless_since = None;
        // A warm repair (drain) leaves an old parent: keep taking its blocks until
        // the new parent delivers, then release it (spec step 3).
        if let Some(op) = old_parent {
            if op.addr != from {
                self.trees[idx].old_parent = Some(op);
            }
        }
        self.trees[idx].avoid_parent = None;
        if a.pending {
            self.tell_children_no_feed(a.tree_id);
        }
        let attached_tree = self.trees[idx].id;
        self.nat_attached(attached_tree);
        self.emit(Event::ParentAttached {
            tree: a.tree_id.0,
            parent: current_id,
            depth: self.trees[idx].depth,
            repair,
        });
        if !self.is_source() {
            if self.descriptor.is_none() {
                let req = ManifestRequest {
                    segment: SegmentSeq::NONE,
                    selector: ManifestSelector::Descriptor,
                };
                self.send(from, Channel::Control, Frame::ManifestRequest(req), None);
            }
            // Late-join backfill (Ch4 §4.3.1): pull the retained segments before the edge.
            if !repair && self.trees.iter().filter(|t| t.parent.is_some()).count() == 1 {
                self.backfill_from(from);
            }
        }
        if repair && self.trees[idx].lost_at.is_none() {
            self.trees[idx].repairing = false;
        }
        self.check_active();
        self.reregister_if_needed();
    }

    fn on_rejected(&mut self, from: PeerAddr, d: &Disconnect) {
        let tree = d.tree_id;
        if !tree.is_tree() {
            // Membership refusal: forget the contact for now.
            self.membership.join_contacts.remove(&from);
            self.maybe_close_session(from);
            return;
        }
        let idx = tree.index();
        if idx >= self.trees.len() {
            return;
        }
        let JoinState::Requesting {
            queue,
            current,
            current_id,
            saturated,
            ..
        } = self.trees[idx].join.clone()
        else {
            return;
        };
        if current != from {
            return;
        }
        let mut saturated = saturated;
        match d.reason {
            DisconnectReason::RejectedNotAssigned => {
                if let Some(r) = self.passive.get_mut(&current_id) {
                    r.assigned_trees.remove(tree);
                }
            }
            DisconnectReason::RejectedSaturated | DisconnectReason::RejectedDepth => saturated += 1,
            _ => {}
        }
        self.maybe_close_session(from);
        self.request_next(tree, queue, saturated);
    }

    fn check_active(&mut self) {
        if self.is_source() {
            return;
        }
        let all_subscribed = self
            .trees
            .iter()
            .filter(|t| t.subscribed)
            .all(|t| t.parent.is_some());
        let any_parent = self.trees.iter().any(|t| t.parent.is_some());
        match self.state {
            Lifecycle::Connecting if all_subscribed && any_parent => {
                self.set_state(Lifecycle::Active)
            }
            Lifecycle::Active if !any_parent => {
                self.set_state(Lifecycle::Discovery);
                self.request_discovery(TreeSet::EMPTY);
                if self.matrix.is_some() {
                    self.set_state(Lifecycle::Connecting);
                }
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------ admission (parent side)

    fn on_neighbor(&mut self, from: PeerAddr, n: Neighbor) {
        // Admission needs a live session: a NEIGHBOR that raced our own close (an
        // Active Set eviction) would otherwise be admitted into a dead connection.
        // SECURITY: The session proved one NodeID. A NEIGHBOR that names another
        //           NodeID claims the rank, the bans and the tree role of that node.
        match self.sessions.get(&from) {
            Some(s) if s.open && s.node_id == Some(n.sender) => {}
            _ => return,
        }
        if n.tree_id == TreeId::NONE {
            // HyParView membership promotion (Ch3 §3.1.2): HIGH priority is always
            // admitted (evicting a random tree-less member if full); LOW only if there
            // is room. Refusals carry TreeID 0 (App D §D.4.3b).
            let record = PeerRecord {
                node_id: n.sender,
                node_class: n.node_class,
                assigned_trees: n.assigned_trees,
                flags: PeerFlags::PUBLIC,
                addr: WireAddr(from),
            };
            if self.active_add(from, record, n.priority == Priority::High) {
                let f = Accepted {
                    sender: self.node_id(),
                    accepted_type: AcceptedType::Neighbor,
                    tree_id: TreeId::NONE,
                    hop_depth: 0,
                    pending: false,
                };
                self.send(from, Channel::Control, Frame::Accepted(f), None);
            } else {
                let f = Disconnect {
                    sender: self.node_id(),
                    reason: DisconnectReason::RejectedSaturated,
                    tree_id: TreeId::NONE,
                };
                self.send(from, Channel::Control, Frame::Disconnect(f), None);
                self.maybe_close_session(from);
            }
            return;
        }
        let idx = n.tree_id.index();
        let reject = |reason: DisconnectReason| Disconnect {
            sender: NodeId::ZERO,
            reason,
            tree_id: n.tree_id,
        };
        // A current child asking again has left from its own point of view (it detached
        // and re-selected us): its old link goes and the request is judged like any
        // other, so a re-join never cancels a drain, never exceeds K_v, and is refused
        // with REJECTED_DEPTH while we are unparented.
        if self
            .trees
            .get(idx)
            .map(|t| t.children.contains_key(&from))
            .unwrap_or(false)
        {
            // RULE: A child under a drain keeps the old link until the deadline. The
            //       child still counts the node as its parent, and a silent cut
            //       stalls the whole subtree of the child.
            let draining = self.trees[idx]
                .children
                .get(&from)
                .is_some_and(|c| c.draining_until.is_some());
            if draining {
                let mut f = reject(DisconnectReason::RejectedSaturated);
                f.sender = self.node_id();
                self.send(from, Channel::Control, Frame::Disconnect(f), None);
                return;
            }
            // The session stays open: the admission below reuses it.
            self.detach_child_link(n.tree_id, from, "rejoin");
        }
        // RULE: Never admit our own parent in this tree. The join would make the parent
        //       its own descendant. `on_accepted` holds the mirror guard.
        let is_parent = self
            .trees
            .get(idx)
            .map(|t| {
                t.parent
                    .as_ref()
                    .map(|p| p.node_id == n.sender)
                    .unwrap_or(false)
                    || t.old_parent
                        .as_ref()
                        .map(|p| p.node_id == n.sender)
                        .unwrap_or(false)
            })
            .unwrap_or(false);
        if is_parent {
            let mut f = reject(DisconnectReason::RejectedSaturated);
            f.sender = self.node_id();
            self.send(from, Channel::Control, Frame::Disconnect(f), None);
            return;
        }
        if self.admission_banned(from, n.sender) || self.audit_banned(&n.sender) {
            // Evicted for unreceipted segments: no slot here until the cooldown ends.
            let mut f = reject(DisconnectReason::RejectedSaturated);
            f.sender = self.node_id();
            self.send(from, Channel::Control, Frame::Disconnect(f), None);
            self.emit(Event::ChildRejected {
                tree: n.tree_id.0,
                child: n.sender,
                reason: "EvictionCooldown".into(),
            });
            return;
        }
        // SECURITY: At most prefix_cap(K_v) children per tree from one /24 or /48
        //           (Ch2 §2.2.2, App C).
        if idx < self.trees.len() {
            let t = &self.trees[idx];
            let k_v = t.k_v.max(1) as usize;
            let cap = self.prefix_cap(k_v);
            let k = crate::dht::prefix_key(from.ip());
            let same = t
                .children
                .values()
                .filter(|c| c.addr != from && crate::dht::prefix_key(c.addr.ip()) == k)
                .count();
            // A cap equal to the slot count constrains nothing: the full-tree rules
            // (displacement, preemption) decide then.
            // RULE: A private prefix has no cap, as in `candidates_for`. The cap would
            //       leave half the slots of every relay of a LAN swarm empty.
            if incentive::prefix_counts(from.ip()) && cap < k_v && same >= cap {
                let mut f = reject(DisconnectReason::RejectedSaturated);
                f.sender = self.node_id();
                self.send(from, Channel::Control, Frame::Disconnect(f), None);
                self.emit(Event::ChildRejected {
                    tree: n.tree_id.0,
                    child: n.sender,
                    reason: "PrefixCap".into(),
                });
                return;
            }
        }
        let bridge = self.is_bridge_child(from, n.tree_id);
        let verdict: Result<u8, DisconnectReason> = if idx >= self.trees.len() {
            Err(DisconnectReason::RejectedNotAssigned)
        } else if bridge {
            // A bridge slot promised by RELAY_BIND: out-degree one in a tree we are
            // not assigned to (Ch6 §6.3.1).
            if self.trees[idx].depth_allows_children(self.params.d_max) {
                Ok(self.trees[idx].depth)
            } else {
                Err(DisconnectReason::RejectedDepth)
            }
        } else if !self.trees[idx].assigned || self.trees[idx].reassigning {
            // A relay that leaves this tree at the next switch admits nobody new here.
            Err(DisconnectReason::RejectedNotAssigned)
        } else {
            let t = &self.trees[idx];
            if !t.depth_allows_children(self.params.d_max) {
                Err(DisconnectReason::RejectedDepth)
            } else if t.k_avail(self.is_source(), self.prestream()) == 0
                && !t.children.contains_key(&from)
            {
                // ISSUE-061: a relay *assigned* to this tree displaces a pure subscriber
                // (a child that does not relay the tree) through the drain path, so the
                // tree can grow interior nodes. Verified against the rendezvous rule, not
                // the self-declared bit alone. One displacement in progress per tree.
                let m = self.matrix.as_ref().map(|x| x.m()).unwrap_or(0);
                // A balance grant makes the second-ranked tree a relay duty too.
                let requester_relays_m = n.node_class == NodeClass::Relay
                    && n.assigned_trees.contains(n.tree_id)
                    && rendezvous::rendezvous_rank(&n.sender, m)
                        .iter()
                        .take(2)
                        .any(|t| *t == n.tree_id);
                let draining = t.children.values().any(|c| c.draining_until.is_some())
                    || t.released_at
                        .is_some_and(|at| self.now.duration_since(at) < self.params.tau_drain());
                // Only a serving parent can displace: an unparented relay has nothing
                // to push and an undefined depth.
                let serving =
                    self.is_source() || (t.parent.is_some() && (t.warm() || self.prestream()));
                let b_m = self
                    .tree_info(n.tree_id)
                    .map_or(0.0, |t| t.bitrate_kbps as f64);
                let omega = (1.0
                    + self.params.default_parity as f64 / bs_wire::consts::K_BLOCK as f64)
                    * (1.0 + self.params.f_frame);
                let sequential =
                    (self.cfg.upload_kbps as f64) < 10.0 * b_m * omega && !self.prestream();
                // RULE: A joiner in repair never waits behind a child that drains
                //       (Ch1 §1.2.2). The joiner has no parent, and a pending slot gives
                //       no data for up to tau_drain segments.
                let orphan_waits = n.priority == Priority::High && sequential;
                // SECURITY: The declared bit of a child is old after a resize or a
                //           balance grant. The rendezvous rule on the NodeID decides
                //           which child can hold no child of its own in this tree.
                let cannot_relay = |c: &ChildLink| {
                    c.node_class != NodeClass::Relay
                        || !rendezvous::rendezvous_rank(&c.node_id, m)
                            .iter()
                            .take(2)
                            .any(|t| *t == n.tree_id)
                };
                let pick = |strict: bool| {
                    t.children
                        .values()
                        .filter(|c| {
                            !c.assigned_trees.contains(n.tree_id)
                                || c.node_class != NodeClass::Relay
                        })
                        .filter(|c| !strict || cannot_relay(c))
                        .filter(|c| c.draining_until.is_none())
                        .max_by_key(|c| c.admitted_at)
                        .map(|c| c.addr)
                };
                let displaces = requester_relays_m && !draining && serving;
                // RULE: In a base-layer tree a relay in repair takes the slot of a
                //       displaced subscriber at once. That child must be one that
                //       cannot relay the tree. The relay feeds a subtree, and each
                //       node of that subtree plays nothing while the relay waits.
                // WHY: In an enhancement tree the wait costs a layer, not playback.
                let base_tree = self.tree_info(n.tree_id).is_some_and(|t| t.layer == 0);
                // RULE: No release with no drain while the forest changes its layout.
                //       Every relay that moves is then in repair. The drain keeps
                //       the children of the old layout served.
                let resizing = self.pending_update.is_some() || self.in_resize_grace(n.tree_id);
                let release = if displaces && orphan_waits && base_tree && !resizing {
                    pick(true)
                } else {
                    None
                };
                let victim = if displaces {
                    release.or_else(|| pick(false))
                } else {
                    None
                };
                let mut reason = DisconnectReason::Displaced;
                let mut victim = victim;
                if victim.is_none() && !draining && serving {
                    // RULE: Rank Admission Rule case 2 (Ch1 §1.2.2). In an enhancement tree a
                    //       joiner preempts the weakest child if the proved rank beats the
                    //       child's rank by the margin. Base-layer slots are never preempted.
                    let enhancement = self
                        .tree_info(n.tree_id)
                        .map(|t| t.layer > 0)
                        .unwrap_or(false);
                    let r_new = self.peer_rank(from);
                    // RULE: Rank preemption refuses the joiner in repair. The victim
                    //       can relay the tree, and a cut would orphan its children.
                    if enhancement && r_new > 0.0 && !orphan_waits {
                        if let Some((addr, id, r_min)) =
                            self.weakest_child(n.tree_id, requester_relays_m)
                        {
                            if r_new > self.params.rank_preempt_margin * r_min {
                                victim = Some(addr);
                                reason = DisconnectReason::Preempted;
                                self.emit(Event::RankPreempted {
                                    tree: n.tree_id.0,
                                    child: id,
                                    r_new,
                                    r_min,
                                });
                            }
                        }
                    }
                }
                match victim {
                    // SECURITY: `released_at` counts as a drain in progress, so one
                    //           tree loses one subscriber per tau_drain at most.
                    Some(v) if release == Some(v) => {
                        let f = Disconnect {
                            sender: self.node_id(),
                            reason,
                            tree_id: n.tree_id,
                        };
                        self.send(v, Channel::Tree(n.tree_id), Frame::Disconnect(f), None);
                        self.remove_child_from_tree(n.tree_id, v, "displaced for repair");
                        self.trees[idx].released_at = Some(self.now);
                        Ok(self.trees[idx].depth)
                    }
                    Some(v) => {
                        let deadline =
                            SegmentSeq(self.swarm.live_edge.0 + self.params.tau_drain_segments);
                        let d = DrainNotice {
                            tree_id: n.tree_id,
                            reason,
                            scope: DrainScope::ThisChild,
                            deadline,
                        };
                        self.send(v, Channel::Tree(n.tree_id), Frame::DrainNotice(d), None);
                        if let Some(c) = self.trees[idx].children.get_mut(&v) {
                            c.draining_until = Some(deadline);
                        }
                        Ok(self.trees[idx].depth)
                    }
                    None => Err(DisconnectReason::RejectedSaturated),
                }
            } else {
                Ok(t.depth)
            }
        };
        match verdict {
            Ok(depth) => {
                // Handover budget (Ch1 §1.2.2): serving K_v + 1 during a drain is charged to
                // the PULL reserve, which can hold one extra child only if the uplink is at
                // least 10 · B_m · Ω. Below that the handover is sequential: ACCEPTED.PENDING,
                // and pushing starts when the drained child releases its slot.
                let displacing = self.trees[idx]
                    .children
                    .values()
                    .any(|c| c.draining_until.is_some())
                    && self.trees[idx].children.len() as u16 >= self.trees[idx].k_v;
                let b_m = self
                    .matrix
                    .as_ref()
                    .and_then(|m| m.tree(n.tree_id))
                    .map(|t| t.bitrate_kbps as f64)
                    .unwrap_or(0.0);
                let omega = (1.0
                    + self.params.default_parity as f64 / bs_wire::consts::K_BLOCK as f64)
                    * (1.0 + self.params.f_frame);
                // RULE: Before the stream starts the extra child costs no upload. A
                //       pending relay would have no seat to offer the drained child,
                //       and both would wait for the other until the drain deadline.
                let pending = displacing
                    && (self.cfg.upload_kbps as f64) < 10.0 * b_m * omega
                    && !self.prestream();
                let rank_new = self.peer_rank(from);
                let srtt = self.child_rtt_guess(from);
                let t = &mut self.trees[idx];
                t.children.insert(
                    from,
                    ChildLink {
                        addr: from,
                        node_id: n.sender,
                        node_class: n.node_class,
                        assigned_trees: n.assigned_trees,
                        last_tx: self.now,
                        last_rx: self.now,
                        admitted_at: self.now,
                        parity: self.params.default_parity,
                        draining_until: None,
                        pending,
                        rank: rank_new,
                        srtt,
                        rttvar: srtt.div_by(2),
                        rtt_measured: false,
                        pings: 0,
                        first_ping_at: self.now,
                        last_ping_at: self.now,
                        told: ToldDepth::new(depth),
                    },
                );
                let (children, k_v) = (t.children.len(), t.k_v);
                // RULE: PENDING also tells the joiner that this node has no feed
                //       of the tree yet. The joiner then waits three stall windows
                //       for its first block, not one (Ch3 §3.3.1).
                let f = Accepted {
                    sender: self.node_id(),
                    accepted_type: AcceptedType::Neighbor,
                    tree_id: n.tree_id,
                    hop_depth: depth,
                    pending: pending || self.has_no_feed(n.tree_id),
                };
                self.send(from, Channel::Control, Frame::Accepted(f), None);
                if !pending {
                    self.send_recent_manifests(from);
                }
                self.emit(Event::ChildAdmitted {
                    tree: n.tree_id.0,
                    child: n.sender,
                    children,
                    k_v,
                });
                // The bridge budget paid for this slot. An own child above the
                // remaining K_v drains (Ch1 §1.2.1 §1.3).
                if bridge {
                    self.shed_capacity(n.tree_id);
                }
                self.reregister_if_needed();
            }
            Err(reason) => {
                let mut f = reject(reason);
                f.sender = self.node_id();
                self.send(from, Channel::Control, Frame::Disconnect(f), None);
                self.emit(Event::ChildRejected {
                    tree: n.tree_id.0,
                    child: n.sender,
                    reason: format!("{reason:?}"),
                });
            }
        }
    }

    /// Hand a child the manifests of the segments still in flight so the blocks we
    /// push next verify at once (late joiners backfill the rest with
    /// MANIFEST_REQUEST in M3).
    fn send_recent_manifests(&mut self, to: PeerAddr) {
        self.send_descriptor_to(to);
        let from_seg = SegmentSeq(self.swarm.live_edge.0.saturating_sub(1).max(1));
        for m in self.swarm.manifests_from(from_seg) {
            if self
                .manifests_forwarded
                .insert((m.body.segment.0, m.body.chunk_index, to))
            {
                self.send(to, Channel::Control, Frame::Manifest(m), None);
            }
        }
    }

    /// Greedy upward migration (Ch1 §1.2.3): every τ_migrate, an attached relay deeper
    /// than one hop probes once for a strictly shallower parent and hands over warm.
    fn migration_round(&mut self) {
        if self.now < self.next_migrate {
            return;
        }
        self.next_migrate = self.now + self.params.tau_migrate;
        if self.is_source() || self.matrix.is_none() || self.state != Lifecycle::Active {
            return;
        }
        let ids: Vec<TreeId> = self
            .trees
            .iter()
            .filter(|t| {
                t.parent.as_ref().map(|p| !p.pending).unwrap_or(false)
                    && t.old_parent.is_none()
                    && !t.repairing
                    && t.depth != u8::MAX
                    && t.depth >= 2
                    && matches!(t.join, JoinState::Idle)
            })
            .map(|t| t.id)
            .collect();
        for id in ids {
            if self.candidates_for(id).is_empty() {
                continue;
            }
            self.trees[id.index()].migrating = true;
            self.begin_probing(id);
        }
    }

    /// Release every child of `tree` through the drain path (scope: each child).
    fn drain_children(&mut self, tree: TreeId, reason: DisconnectReason) {
        let idx = tree.index();
        let deadline = SegmentSeq(self.swarm.live_edge.0 + self.params.tau_drain_segments);
        let addrs: Vec<PeerAddr> = self.trees[idx]
            .children
            .values()
            .filter(|c| c.draining_until.is_none())
            .map(|c| c.addr)
            .collect();
        for a in addrs {
            let d = DrainNotice {
                tree_id: tree,
                reason,
                scope: DrainScope::ThisChild,
                deadline,
            };
            self.send(a, Channel::Tree(tree), Frame::DrainNotice(d), None);
            if let Some(c) = self.trees[idx].children.get_mut(&a) {
                c.draining_until = Some(deadline);
            }
        }
    }

    /// A drained child left tree `tree`: start serving one pending child, if any.
    fn release_pending(&mut self, tree: TreeId) {
        let idx = tree.index();
        let next = self.trees[idx]
            .children
            .values_mut()
            .find(|c| c.pending)
            .map(|c| {
                c.pending = false;
                c.addr
            });
        if let Some(addr) = next {
            self.send_recent_manifests(addr);
            // A pending joiner keeps any old parent until our first block; the
            // ACCEPTED it holds already carries our depth.
        }
    }

    /// Push the descriptor in force to one peer, once per version (App D §D.4.20).
    fn send_descriptor_to(&mut self, to: PeerAddr) {
        let Some(d) = self.descriptor.clone() else {
            return;
        };
        if self.descriptor_sent.insert((d.version, to)) {
            self.send(to, Channel::Control, Frame::StreamDescriptor(d), None);
        }
    }

    /// Publisher: install a new descriptor and push it down every tree.
    fn set_descriptor(&mut self, d: StreamDescriptor) {
        let Some(p) = self.publisher.as_mut() else {
            return;
        };
        let signed = p.set_descriptor(d);
        self.descriptor = Some(signed);
        let children: BTreeSet<PeerAddr> = self
            .trees
            .iter()
            .flat_map(|t| t.children.values().filter(|c| !c.pending).map(|c| c.addr))
            .collect();
        for c in children {
            self.send_descriptor_to(c);
        }
        self.store_record();
    }

    /// A descriptor arrived: verify against the pinned publisher key, keep the
    /// newest version, forward to children, and hand it to the application once.
    fn on_descriptor(&mut self, _from: PeerAddr, d: StreamDescriptor) {
        let Some(pk) = self.publisher_key else { return };
        if d.stream_id != self.stream_id()
            || bs_crypto::Verifier::verify(&pk, &d.signable_bytes(), &d.signature).is_err()
        {
            self.emit(Event::Note {
                text: "stream descriptor rejected (signature/stream id)".into(),
            });
            return;
        }
        if self
            .descriptor
            .as_ref()
            .map(|c| c.version >= d.version)
            .unwrap_or(false)
        {
            return;
        }
        self.descriptor = Some(d.clone());
        let children: BTreeSet<PeerAddr> = self
            .trees
            .iter()
            .flat_map(|t| t.children.values().filter(|c| !c.pending).map(|c| c.addr))
            .collect();
        for c in children {
            self.send_descriptor_to(c);
        }
        self.out.push_back(Output::Descriptor(d));
    }

    /// Serve manifests or the descriptor from the retained window (App D §D.4.16).
    fn on_manifest_request(&mut self, from: PeerAddr, r: ManifestRequest) {
        match r.selector {
            ManifestSelector::Descriptor => {
                if let Some(d) = self.descriptor.clone() {
                    self.send(from, Channel::Control, Frame::StreamDescriptor(d), None);
                }
            }
            ManifestSelector::Chunk(c) => {
                if let Some(m) = self
                    .swarm
                    .manifests_from(r.segment)
                    .into_iter()
                    .find(|m| m.body.segment == r.segment && m.body.chunk_index == c)
                {
                    self.send(from, Channel::Control, Frame::Manifest(m), None);
                }
            }
            ManifestSelector::AllChunks => {
                for m in self
                    .swarm
                    .manifests_from(r.segment)
                    .into_iter()
                    .filter(|m| m.body.segment == r.segment)
                {
                    self.send(from, Channel::Control, Frame::Manifest(m), None);
                }
            }
            ManifestSelector::PendingUpdate => self.send_pending_update(from),
        }
    }

    /// Whether (segment, chunk) lies strictly after the first chunk pushed to us in
    /// every tree we hold a parent for (the boundary of Ch4 §4.3.1 "PUSH delivery
    /// from X+1 onward"). The source is always steady.
    fn is_steady_chunk(&self, seg: SegmentSeq, chunk: u8) -> bool {
        if self.is_source() {
            return true;
        }
        let mut any = false;
        for t in &self.trees {
            if !t.wants_parent() {
                continue;
            }
            match self.first_push_chunk.get(&t.id.0) {
                None => return false,
                Some(f) => {
                    any = true;
                    if (seg, chunk) <= *f {
                        return false;
                    }
                }
            }
        }
        any
    }

    /// Remove `addr` as a child of one tree only.
    pub(super) fn remove_child_from_tree(&mut self, tree: TreeId, addr: PeerAddr, reason: &str) {
        self.detach_child_link(tree, addr, reason);
        self.maybe_close_session(addr);
    }

    /// Drop the child link in `tree` and keep the session.
    fn detach_child_link(&mut self, tree: TreeId, addr: PeerAddr, reason: &str) {
        let idx = tree.index();
        self.nat_child_removed(addr, tree);
        self.forget_child_receipts_in(tree, addr);
        if let Some(c) = self.trees[idx].children.remove(&addr) {
            self.emit(Event::ChildRemoved {
                tree: tree.0,
                child: c.node_id,
                reason: reason.into(),
            });
            if c.draining_until.is_some() {
                self.release_pending(tree);
            }
        }
        self.reregister_if_needed();
    }

    fn remove_child(&mut self, addr: PeerAddr, reason: &str) {
        self.forget_child_receipts(addr);
        for t in 0..self.trees.len() {
            if let Some(c) = self.trees[t].children.remove(&addr) {
                let tree = self.trees[t].id;
                self.nat_child_removed(addr, tree);
                self.emit(Event::ChildRemoved {
                    tree: tree.0,
                    child: c.node_id,
                    reason: reason.into(),
                });
                if c.draining_until.is_some() {
                    self.release_pending(tree);
                }
            }
        }
        self.reregister_if_needed();
    }

    fn reregister_if_needed(&mut self) {
        // Registration carries class and assigned trees only; K_avail is probed.
        // Re-register when we first become able to serve (warm-up ended) so the
        // oracle/DHT can return us.
        self.register_self();
    }

    // ------------------------------------------------------------------ sessions

    fn open_session(&mut self, addr: PeerAddr) {
        let s = self.sessions.entry(addr).or_insert(Session {
            node_id: None,
            open: false,
            last_rx: self.now,
            ping_sent_at: None,
            session_key: None,
            rtt: None,
        });
        if !s.open {
            self.out.push_back(Output::OpenSession(addr));
        }
    }

    fn on_session_opened(&mut self, peer: PeerAddr, node_id: NodeId, session_key: [u8; 32]) {
        let s = self.sessions.entry(peer).or_insert(Session {
            node_id: None,
            open: false,
            last_rx: self.now,
            ping_sent_at: None,
            session_key: None,
            rtt: None,
        });
        s.open = true;
        s.node_id = Some(node_id);
        s.last_rx = self.now;
        s.session_key = Some(session_key);
        // One PING per new session: the PONG's validation block binds the peer's key to
        // its NodeID, which receipt verification needs (Ch5 §5.2.1).
        if !self.incentive.known_keys.contains_key(&node_id) {
            self.send_ping(peer);
        }
        let ids: Vec<TreeId> = self.trees.iter().map(|t| t.id).collect();
        let mut impostor: Vec<TreeId> = Vec::new();
        for id in ids {
            let floor = self.params.probe_timeout;
            if let JoinState::Requesting {
                current,
                current_id,
                awaiting_session,
                current_rtt_ms,
                deadline,
                ..
            } = &mut self.trees[id.index()].join
            {
                if *current == peer && *awaiting_session {
                    // SECURITY: The session proves a NodeID. A record can name one
                    //           node at the address of another node. That other
                    //           node must not become our parent under a false name.
                    if *current_id != node_id {
                        impostor.push(id);
                        continue;
                    }
                    *awaiting_session = false;
                    // RULE: The NEIGHBOR answer gets two round trips from the moment
                    //       the session opens, however long the handshake took.
                    let answer = Duration::from_secs_f64(current_rtt_ms.max(0.0) * 2.0 / 1000.0);
                    *deadline = (*deadline).max(self.now + answer.max(floor));
                    self.send_neighbor(id, peer);
                }
            }
        }
        for id in impostor {
            self.reject_impostor(peer);
            if let JoinState::Requesting {
                queue, saturated, ..
            } = std::mem::replace(&mut self.trees[id.index()].join, JoinState::Idle)
            {
                self.request_next(id, queue, saturated);
            }
        }
        self.membership_session_opened(peer);
        if self.membership.pending_neighbor.remove(&peer) {
            self.membership_send_neighbor(peer);
        }
        self.nat_session_opened(peer);
    }

    /// Round trip the transport last reported for the session with `peer`.
    pub(super) fn session_rtt(&self, peer: PeerAddr) -> Option<Duration> {
        self.sessions.get(&peer).and_then(|s| s.rtt)
    }

    /// Count and report a session whose NodeID differs from the record dialed.
    fn reject_impostor(&mut self, peer: PeerAddr) {
        self.vb_rejected += 1;
        self.emit(Event::ValidationRejected {
            from: peer,
            error: "the session's NodeID is not the one the record named".into(),
        });
    }

    fn on_session_closed(&mut self, peer: PeerAddr, reason: &str) {
        self.sessions.remove(&peer);
        self.active_remove(peer, reason);
        self.membership.join_contacts.remove(&peer);
        self.membership.pending_neighbor.remove(&peer);
        self.remove_child(peer, reason);
        let ids: Vec<TreeId> = self.trees.iter().map(|t| t.id).collect();
        for id in ids {
            let idx = id.index();
            if self.trees[idx].parent.as_ref().map(|p| p.addr) == Some(peer) {
                self.lose_parent(id, reason);
            }
            if self.trees[idx].old_parent.as_ref().map(|p| p.addr) == Some(peer) {
                self.trees[idx].old_parent = None;
            }
            if let JoinState::Requesting {
                current,
                queue,
                saturated,
                ..
            } = self.trees[idx].join.clone()
            {
                if current == peer {
                    self.request_next(id, queue, saturated);
                }
            }
        }
        self.check_active();
    }

    fn maybe_close_session(&mut self, addr: PeerAddr) {
        let used = self.membership.active.contains_key(&addr)
            || self.trees.iter().any(|t| {
                t.parent.as_ref().map(|p| p.addr) == Some(addr)
                    || t.old_parent.as_ref().map(|p| p.addr) == Some(addr)
                    || t.children.contains_key(&addr)
                    || matches!(&t.join, JoinState::Requesting { current, .. } if *current == addr)
            });
        if !used && self.sessions.remove(&addr).is_some() {
            self.out.push_back(Output::CloseSession(addr));
        }
    }

    fn lose_parent(&mut self, tree: TreeId, reason: &str) {
        let idx = tree.index();
        let never_fed = self.trees[idx].last_block_at.is_none();
        let Some(p) = self.trees[idx].detach_parent(self.now) else {
            return;
        };
        // SECURITY: A parent that signs receipts and forwards nothing passes every
        //           check on the parent side. Only its child sees the fault. The
        //           memory is local: no peer can add an entry.
        // RULE: A parent with no block in one stall window is silent. The rule also
        //       holds if the parent ends the link first. A leech evicts the child
        //       that has nothing to sign for, and must not gain a new chance.
        let now = self.now;
        let ended_by_parent =
            matches!(reason, "disconnect:Eviction" | "timeout" | "session closed")
                && now.duration_since(p.attached_at) > STALL_WINDOW;
        if never_fed && !self.prestream() && (reason == "silent parent" || ended_by_parent) {
            self.silent_parents.retain(|_, (until, _)| *until > now);
            // RULE: A parent that reported no feed is excused once per cooldown. A
            //       relay in a long repair is no leech. A leech that reports no
            //       feed each time is not asked after its second seat.
            let key = (tree.0, p.node_id);
            let shunned = !p.pending || self.silent_parents.contains_key(&key);
            let until = now + self.params.silent_parent_cooldown;
            self.silent_parents.insert(key, (until, shunned));
        }
        // RULE: A thin parent goes into the same memory at once (Ch3 §3.3.1). A
        //       parent that ends the link after a thin segment goes in with one
        //       excuse: its own feed can be the cause.
        // SECURITY: Without the second case, a leech evicts each child before the
        //           last thin segment and takes the child back with a new count.
        let thin_segments = self.share.thin_segments(tree);
        if reason == "thin parent" || (ended_by_parent && thin_segments > 0) {
            self.silent_parents.retain(|_, (until, _)| *until > now);
            let key = (tree.0, p.node_id);
            let shunned = reason == "thin parent" || self.silent_parents.contains_key(&key);
            let until = now + self.params.silent_parent_cooldown;
            self.silent_parents.insert(key, (until, shunned));
        }
        self.share.forget(tree);
        self.nat_parent_lost(tree, p.addr);
        self.maybe_close_session(p.addr);
        // RULE: A parent that leaves after STREAM_END is no loss. The publisher
        //       exits then, and the stream needs no repair.
        if self.ending {
            return;
        }
        self.emit(Event::ParentLost {
            tree: tree.0,
            parent: p.node_id,
            reason: reason.into(),
        });
        self.trees[idx].repairing = true;
        self.tell_children_no_feed(tree);
        if self.trees[idx].wants_parent() {
            self.begin_probing(tree);
        }
        // Children of a tree whose parent we lost keep being served from whatever
        // we still hold; depth is unknown until re-attached, so we stop admitting.
    }

    /// Whether this node holds a seat in `tree` and no block came through the seat.
    fn has_no_feed(&self, tree: TreeId) -> bool {
        if self.is_source() || self.prestream() {
            return false;
        }
        let t = &self.trees[tree.index()];
        match t.parent.as_ref() {
            Some(p) => p.pending || t.last_block_at.is_none(),
            None => true,
        }
    }

    /// Tell the children of `tree` that this node has no feed of the tree now.
    ///
    /// WHY: A child that got no block yet gives a new parent one stall window. A
    ///      parent that lost its own feed, or waits for a pending seat, is no leech.
    ///      The child must know, or the child drops the parent and does not ask again.
    /// RULE: The notice is an ACCEPTED for the tree with PENDING set. The frame
    ///       format does not change, and a node that does not know the notice
    ///       ignores an ACCEPTED it did not ask for.
    fn tell_children_no_feed(&mut self, tree: TreeId) {
        if self.is_source() || self.ending || self.prestream() {
            return;
        }
        let t = &self.trees[tree.index()];
        let hop_depth = t.depth;
        let children: Vec<PeerAddr> = t.children.keys().copied().collect();
        for c in children {
            let f = Accepted {
                sender: self.node_id(),
                accepted_type: AcceptedType::Neighbor,
                tree_id: tree,
                hop_depth,
                pending: true,
            };
            self.send(c, Channel::Control, Frame::Accepted(f), None);
        }
    }

    /// The parent of `tree` repeats its ACCEPTED: with PENDING it has no feed now.
    ///
    /// SECURITY: The notice only moves the wait for the first block from one stall
    ///           window to three, counted from the attach. A parent that sends the
    ///           notice and never delivers is dropped then, and not asked again.
    fn on_parent_feed_notice(&mut self, tree: TreeId, pending: bool) {
        let t = &mut self.trees[tree.index()];
        // RULE: A child that already got a block keeps the plain stall rule.
        if !pending || t.last_block_at.is_some() {
            return;
        }
        let Some(p) = t.parent.as_mut() else { return };
        if p.pending {
            return;
        }
        p.pending = true;
        self.tell_children_no_feed(tree);
    }

    // ------------------------------------------------------------------ frames

    /// Refresh the parent links at `from` after a sign of life from that address.
    ///
    /// `id` limits the refresh to links of that NodeID. A session frame passes
    /// `None`: the session already proved the peer.
    fn note_alive(&mut self, from: PeerAddr, id: Option<NodeId>) {
        let now = self.now;
        // RULE: A sign of life from a NodeID counts for each child link of that
        //       NodeID, at any address. One peer can show two addresses.
        // SECURITY: The NodeID comes from a signed frame or from the session.
        let proved = id.or_else(|| self.sessions.get(&from).and_then(|s| s.node_id));
        for t in &mut self.trees {
            if let Some(i) = proved {
                for c in t.children.values_mut() {
                    if c.node_id == i && c.addr != from {
                        c.note_rx(now);
                    }
                }
            }
            if let Some(p) = t.parent.as_mut() {
                if p.addr == from && id.is_none_or(|i| i == p.node_id) {
                    p.last_rx = now;
                    p.pinged = false;
                }
            }
            if let Some(p) = t.old_parent.as_mut() {
                if p.addr == from && id.is_none_or(|i| i == p.node_id) {
                    p.last_rx = now;
                }
            }
            if let Some(c) = t.children.get_mut(&from) {
                if id.is_none_or(|i| i == c.node_id) {
                    c.note_rx(now);
                }
            }
        }
    }

    /// Round trip to assume for a new child before a PONG measures the path.
    ///
    /// WHY: The estimate sets the eviction timeout of the child. The node takes the
    ///      longest recent round trip to any peer, so a far child keeps its slot.
    pub(super) fn child_rtt_guess(&self, addr: PeerAddr) -> Duration {
        self.session_rtt(addr)
            .or_else(|| self.rtt_window.iter().copied().max())
            .unwrap_or(self.params.tau_evict_floor)
    }

    /// Fold one round trip into the estimator of every child link to `from`.
    fn child_rtt_sample(&mut self, from: PeerAddr, sample: Duration) {
        for t in &mut self.trees {
            if let Some(c) = t.children.get_mut(&from) {
                c.rtt_sample(sample);
            }
        }
    }

    /// Whether `from` is the parent or the old parent in any tree.
    fn is_any_parent(&self, from: PeerAddr) -> bool {
        self.trees.iter().any(|t| {
            t.parent.as_ref().is_some_and(|p| p.addr == from)
                || t.old_parent.as_ref().is_some_and(|p| p.addr == from)
        })
    }

    fn on_frame(&mut self, from: PeerAddr, channel: Channel, frame: Frame) {
        let frame = if channel == Channel::Udp {
            let Some(frame) = self.cookie_intake(from, frame) else {
                return;
            };
            // SECURITY: Plain UDP proves no source address. Only the frame types that
            //           carry their own proof or answer a request pass (App D §D.2).
            if !pre_session(&frame) {
                return;
            }
            frame
        } else {
            // SECURITY: A session channel means nothing without the session. The
            //           driver can deliver a frame after this node closed the session.
            match self.sessions.get_mut(&from) {
                Some(s) if s.open => s.last_rx = self.now,
                _ => return,
            }
            // Any session packet from a parent counts as liveness (Ch3 §3.3.2).
            self.note_alive(from, None);
            frame
        };
        match frame {
            Frame::Ping(p) => self.on_ping(from, p),
            Frame::Pong(p) => self.on_pong(from, p),
            Frame::Probe(p) => self.on_probe(from, p),
            Frame::ProbeResponse(pr) => self.on_probe_response(from, pr),
            Frame::Neighbor(n) => self.on_neighbor(from, n),
            Frame::Accepted(a) => self.on_accepted(from, a),
            Frame::Disconnect(d) => {
                if d.reason.is_rejection() {
                    self.on_rejected(from, &d);
                } else {
                    // App D §D.4.3b: TreeID 0 ends the whole connection, m > 0 only tree m.
                    let scope = if d.tree_id.is_tree() {
                        Some(d.tree_id)
                    } else {
                        None
                    };
                    self.on_disconnect(from, d, scope);
                }
            }
            Frame::DrainNotice(d) => self.on_drain(from, d),
            Frame::Manifest(m) => self.on_manifest(from, m),
            Frame::BlockProof(bp) => self.on_block_proof(from, channel, bp),
            Frame::RaptorQSymbol(s) => self.on_symbol(from, s),
            Frame::StreamEnd(e) => self.on_stream_end(from, e),
            Frame::StreamDescriptor(d) => self.on_descriptor(from, d),
            Frame::ManifestRequest(r) => self.on_manifest_request(from, r),
            Frame::BufferStateBitfield(bf) => self.on_bitfield(from, bf),
            Frame::Join(j) => self.on_join(from, j),
            Frame::ForwardJoin(fj) => self.on_forward_join(from, fj),
            Frame::Shuffle(sh) => self.on_shuffle(from, sh),
            Frame::GossipExchange(g) => self.on_gossip_exchange(from, g),
            Frame::PullRequest(r) => self.on_pull_request(from, r),
            Frame::BlockTransmission(bt) => self.on_block_transmission(from, bt),
            Frame::ChokeState(s) => self.on_choke_state(from, s),
            Frame::ProofOfUpload(p) => self.on_receipt(from, p),
            Frame::RankProof(p) => self.on_rank_proof(from, p),
            Frame::AuditGossip(g) => self.on_audit_gossip(from, g),
            Frame::PunchRequest(f) => self.on_punch(from, f),
            Frame::RelayProposal(p) => self.on_relay_proposal(from, p),
            Frame::RelayBind(b) => self.on_relay_bind(from, b),
            Frame::ManifestUpdate(u) => self.on_manifest_update(from, u),
            Frame::RegisterPeer(_)
            | Frame::GetPeers(_)
            | Frame::FindNode(_)
            | Frame::FindValue(_)
            | Frame::StoreRecord(_)
            | Frame::StoreRecordAck(_) => {
                // DHT frames (Ch2): routed to the DHT module.
                self.on_dht_frame(from, frame);
            }
            // Plain UDP only; `cookie_intake` took both there.
            Frame::Cookie(_) | Frame::CookieEcho(_) => {}
            Frame::Raw { .. } => {}
        }
    }

    /// Build the validation block of a plain frame for the peer at `to`.
    fn validation_block(&self, to: PeerAddr, ty: FrameType, body: &[u8]) -> ValidationBlock {
        self.identity
            .validation_block(ty, self.dyn_nonce_for(to), self.wall_us(), body)
    }

    fn verify_vb(
        &mut self,
        vb: &ValidationBlock,
        ty: FrameType,
        body: &[u8],
        from: PeerAddr,
        class: NodeClass,
    ) -> bool {
        let d = Difficulty {
            c1: self.params.c1,
            c2_min: self.params.c2_min,
        };
        let c2 = d.dynamic_accepted(self.swarm_size.max(2), class, false);
        match Identity::verify_validation_block(vb, ty, body, from.ip(), d, c2) {
            Ok(()) => {
                // Every verified block binds a NodeID to its key: receipts signed by this
                // peer can be checked later (Ch5 §5.2.1).
                self.learn_key(vb);
                self.note_prefix(from.ip());
                true
            }
            Err(e) => {
                self.vb_rejected += 1;
                self.emit(Event::ValidationRejected {
                    from,
                    error: e.to_string(),
                });
                false
            }
        }
    }

    /// Validation blocks rejected so far.
    pub fn vb_rejected(&self) -> u64 {
        self.vb_rejected
    }

    /// Local paths confirmed so far (Ch6 §6.2.3).
    pub fn local_paths_bound(&self) -> u64 {
        self.nat.local_paths_bound
    }

    fn on_ping(&mut self, from: PeerAddr, p: Ping) {
        let d = Difficulty {
            c1: self.params.c1,
            c2_min: self.params.c2_min,
        };
        let body = p.stream_id.as_bytes();
        if let Err(e) =
            Identity::verify_validation_block_unbound(&p.validation, FrameType::PING, body, d)
        {
            self.vb_rejected += 1;
            self.emit(Event::ValidationRejected {
                from,
                error: e.to_string(),
            });
            return;
        }
        // RULE: A signed PING is the heartbeat of the parent that signed it (Ch3 §3.3.2).
        self.note_alive(from, Some(p.validation.node_id));
        // WHY: A peer behind a NAT binds its first PING to the address it knows, not
        //      the one we observe. The PONG reflects the observed address so the peer
        //      can rebind (Ch2 §2.1.3). Its key is learned only from a bound block.
        let c2 = d.dynamic_accepted(self.swarm_size.max(2), NodeClass::Leaf, false);
        let bound = bs_crypto::pow::verify_dynamic(
            &p.validation.node_id,
            from.ip(),
            p.validation.dynamic_nonce,
            c2,
        )
        .is_ok();
        if bound {
            self.learn_key(&p.validation);
            self.note_prefix(from.ip());
        }
        let reflected = WireAddr(from);
        let vb = self.validation_block(from, FrameType::PONG, &reflected.to_vec());
        self.send(
            from,
            Channel::Udp,
            Frame::Pong(Pong {
                validation: vb,
                reflected,
            }),
            None,
        );
        // WHY: The requests that follow a PING need a cookie. A cookie sent with
        //      the PONG saves the round trip, and both frames stay below the PING.
        self.send_cookie(from);
        if bound {
            self.reprobe_after_punch(from);
        }
    }

    fn on_pong(&mut self, from: PeerAddr, p: Pong) {
        // SECURITY: A PONG counts only as the answer to a PING this node sent to that
        //           address. A PONG to no PING can reflect any address.
        let now = self.now;
        let solicited = self
            .pings_open
            .get(&from)
            .is_some_and(|(_, t)| now.duration_since(*t) < PONG_WINDOW)
            || self.dht_ping_pending(from)
            || self
                .sessions
                .get(&from)
                .is_some_and(|s| s.ping_sent_at.is_some());
        if !solicited {
            return;
        }
        // A verified PONG binds the responder's key to its NodeID (receipt verification).
        let body = p.reflected.to_vec();
        let verified = self.verify_vb(&p.validation, FrameType::PONG, &body, from, NodeClass::Leaf);
        // WHY: Liveness needs the signature, not the address binding. A parent that
        //      this node observes at an address the parent did not solve for is alive.
        let d = Difficulty {
            c1: self.params.c1,
            c2_min: self.params.c2_min,
        };
        if verified
            || Identity::verify_validation_block_unbound(&p.validation, FrameType::PONG, &body, d)
                .is_ok()
        {
            self.note_alive(from, Some(p.validation.node_id));
            // RULE: One signed PONG answers one PING.
            if let Some((open, _)) = self.pings_open.get_mut(&from) {
                *open -= 1;
                if *open == 0 {
                    self.pings_open.remove(&from);
                }
            }
        }
        if verified {
            if let Some(t0) = self.ping_sent.remove(&from) {
                let rtt = self.now.duration_since(t0);
                if rtt < RTT_SAMPLE_MAX {
                    self.note_rtt(rtt);
                    // WHY: `ping_sent` holds the oldest PING with no answer. With
                    //      several PINGs in flight the sample is never too short.
                    self.child_rtt_sample(from, rtt);
                }
            }
            self.note_observed(from, p.reflected);
            self.on_reflection(from, p.reflected);
            self.maybe_rebind(p.reflected);
        }
        // RULE: Rebind before the DHT hook. The self-lookup it starts must carry a
        //       block bound to the reflected address.
        self.dht_on_pong(from, &p, verified);
        let sample = self
            .sessions
            .get_mut(&from)
            .and_then(|s| s.ping_sent_at.take())
            .map(|t0| self.now.duration_since(t0));
        if let Some(sample) = sample {
            self.parent_rtt_sample(from, sample);
        }
    }

    /// Fold one round trip into the estimator of every tree whose parent is `from`.
    ///
    /// WHY: The estimator starts from the one PROBE answer. τ_evict follows it, so a
    ///      path that grows longer after the join evicts a healthy parent.
    fn parent_rtt_sample(&mut self, from: PeerAddr, sample: Duration) {
        for t in &mut self.trees {
            if let Some(p) = t.parent.as_mut() {
                if p.addr == from {
                    // RFC 6298 style smoothing.
                    let diff = if sample > p.srtt {
                        sample - p.srtt
                    } else {
                        p.srtt - sample
                    };
                    p.rttvar = Duration((p.rttvar.0 * 3 + diff.0) / 4);
                    p.srtt = Duration((p.srtt.0 * 7 + sample.0) / 8);
                }
            }
        }
    }

    fn on_probe(&mut self, from: PeerAddr, p: Probe) {
        let mut body = Vec::with_capacity(33);
        body.extend_from_slice(p.stream_id.as_bytes());
        body.push(p.tree_id.0);
        if !self.verify_vb(
            &p.validation,
            FrameType::PROBE,
            &body,
            from,
            NodeClass::Leaf,
        ) {
            return;
        }
        if p.stream_id != self.stream_id() {
            return;
        }
        let idx = p.tree_id.index();
        if idx < self.trees.len() {
            self.note_seat_demand(p.tree_id);
        }
        let (k_avail, hop, state, live_edge) = match self.trees.get(idx) {
            Some(t) => (
                t.k_avail(self.is_source(), self.prestream()),
                t.advertised_depth(),
                t.probe_state(self.is_source(), self.prestream()),
                t.live_edge,
            ),
            None => (0, u8::MAX, bs_wire::TreeState::Unparented, SegmentSeq::NONE),
        };
        let rec = self.peer_record();
        let f = ProbeResponse {
            sender: self.node_id(),
            k_avail,
            reliability: ProbeResponse::reliability_from_f32(1.0),
            hop_count: hop,
            node_class: self.effective_class(),
            flags: rec.flags,
            tree_state: state,
            assigned_trees: rec.assigned_trees,
            live_edge,
        };
        self.send(from, Channel::Udp, Frame::ProbeResponse(f), None);
        // WHY: A JOIN follows the answer to a PROBE. See `on_ping`.
        self.send_cookie(from);
    }

    fn on_disconnect(&mut self, from: PeerAddr, d: Disconnect, scope: Option<TreeId>) {
        // From a parent: we were released or evicted. From a child: it left.
        let reason = format!("disconnect:{:?}", d.reason);
        let ids: Vec<TreeId> = self.trees.iter().map(|t| t.id).collect();
        for id in ids {
            if scope.is_some_and(|s| s != id) {
                continue;
            }
            if self.trees[id.index()].parent.as_ref().map(|p| p.addr) == Some(from) {
                self.lose_parent(id, &reason);
            }
            if self.trees[id.index()].old_parent.as_ref().map(|p| p.addr) == Some(from) {
                self.trees[id.index()].old_parent = None;
            }
            if let Some(c) = self.trees[id.index()].children.remove(&from) {
                // RULE: A child that left by its own DISCONNECT starts a new receipt
                //       count on its return, as after any other removal.
                self.forget_child_receipts_in(id, from);
                self.emit(Event::ChildRemoved {
                    tree: id.0,
                    child: c.node_id,
                    reason: reason.clone(),
                });
                if c.draining_until.is_some() {
                    self.release_pending(id);
                }
            }
        }
        self.maybe_close_session(from);
        self.check_active();
    }

    fn on_drain(&mut self, from: PeerAddr, d: DrainNotice) {
        // Warm repair: keep the parent, look for a new one now (Ch1 §1.2.2 The Drain Path).
        let idx = d.tree_id.index();
        if idx >= self.trees.len() {
            return;
        }
        if self.trees[idx].parent.as_ref().map(|p| p.addr) != Some(from) {
            return;
        }
        if !self.trees[idx].join.is_active() {
            self.trees[idx].repairing = true;
            self.begin_probing(d.tree_id);
        }
    }

    fn on_stream_end(&mut self, from: PeerAddr, e: StreamEnd) {
        // SECURITY: STREAM_END travels down the trees only. Any other peer can hold a
        //           copy from an earlier run of the stream.
        if !self.is_any_parent(from) {
            return;
        }
        let Some(pk) = self.publisher_key else { return };
        if bs_crypto::Verifier::verify(&pk, &e.signable_bytes(), &e.signature).is_err() {
            return;
        }
        // SECURITY: A STREAM_END that ends before the live edge is the end of an
        //           earlier run. Segment numbers do not restart between runs.
        if e.final_segment < self.swarm.live_edge.max(self.record_edge) {
            return;
        }
        let children: Vec<PeerAddr> = self
            .trees
            .iter()
            .flat_map(|t| t.children.keys().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for c in children {
            self.send(c, Channel::Control, Frame::StreamEnd(e.clone()), None);
        }
        // The overlay role ends now; playback finishes what is buffered. Ch1 §1.3.1 says
        // TERMINATED "immediately", read here as "stop relaying": a viewer that discards
        // 3 s of verified video would lose the end of every stream.
        self.ending = true;
        if self.swarm.next_deadline().is_none() {
            self.set_state(Lifecycle::Terminated);
        }
    }

    fn on_manifest(&mut self, from: PeerAddr, m: Manifest) {
        // SECURITY: A manifest takes the slot of its chunk. Three peers can fill a slot:
        //           a parent, a peer sent a MANIFEST_REQUEST, a peer asked for a seat.
        // WHY: A peer can grant a seat after this node took another parent. The peer
        //      pushes until its receipt deadline, and its manifests open the chunks
        //      to the PULL zone.
        let now = self.now;
        let seat_asked = self
            .seat_asked
            .get(&from)
            .is_some_and(|t| now.duration_since(*t) < SEAT_ASKED_TTL);
        if !self.is_any_parent(from) && !self.manifest_asked.contains(&from) && !seat_asked {
            return;
        }
        self.maybe_switch_for(&m.body);
        if let Some(x) = self.matrix.as_mut() {
            if x.version == 0 {
                x.version = m.body.slicing_matrix_version;
            }
        }
        let (Some(pk), Some(matrix)) = (self.publisher_key, self.matrix.clone()) else {
            return;
        };
        let behind_edge = self.swarm.live_edge.is_some() && m.body.segment < self.swarm.live_edge;
        let verdict = self.swarm.accept_manifest(&m, &pk, &matrix, self.now);
        if verdict == ManifestVerdict::Accepted {
            // The sender of a manifest holds, or is about to hold, that chunk's blocks:
            // it is the first place to pull from before its bitfield arrives.
            let _ = behind_edge;
            self.note_implicit_provider(from, &m.body);
        }
        match verdict {
            ManifestVerdict::Accepted => {
                self.emit(Event::ManifestAccepted {
                    segment: m.body.segment.0,
                    chunk: m.body.chunk_index,
                    blocks: m.body.block_count(),
                });
                self.forward_manifest(&m, Some(from));
                // Blocks that were waiting for this manifest may now be verifiable.
                let n = m.body.block_count();
                for j in 0..n {
                    let idx = bs_wire::BlockIndex::new(m.body.chunk_index, j).unwrap();
                    self.try_verify(m.body.segment, idx, None);
                }
            }
            ManifestVerdict::Duplicate => {}
            ManifestVerdict::UnknownMatrix => {
                // Cut under a matrix we have not seen: fetch the pending update.
                self.request_pending_update(from);
                self.emit(Event::ManifestRejected {
                    segment: m.body.segment.0,
                    chunk: m.body.chunk_index,
                    reason: "UnknownMatrix".into(),
                });
            }
            other => self.emit(Event::ManifestRejected {
                segment: m.body.segment.0,
                chunk: m.body.chunk_index,
                reason: format!("{other:?}"),
            }),
        }
    }

    fn forward_manifest(&mut self, m: &Manifest, except: Option<PeerAddr>) {
        let children: BTreeSet<PeerAddr> = self
            .trees
            .iter()
            .flat_map(|t| t.children.values().filter(|c| !c.pending).map(|c| c.addr))
            .collect();
        let key = (m.body.segment.0, m.body.chunk_index);
        for c in children {
            if Some(c) == except {
                continue;
            }
            if self.manifests_forwarded.insert((key.0, key.1, c)) {
                self.send(c, Channel::Control, Frame::Manifest(m.clone()), None);
            }
        }
        if self.manifests_forwarded.len() > 4096 {
            let floor = self.swarm.live_edge.0.saturating_sub(16);
            self.manifests_forwarded.retain(|(s, _, _)| *s >= floor);
        }
    }

    fn on_block_proof(&mut self, from: PeerAddr, channel: Channel, bp: BlockProof) {
        let Channel::Tree(tree) = channel else {
            // Pull path (Ch4 §4.1.2): a repair responder precedes its symbols with the
            // proof on the control stream. No depth or liveness semantics attach.
            // SECURITY: The first proof of a block wins the slot. Only a peer this
            //           node sent a PULL_REQUEST for the block can supply one here.
            if !self.pull_asked(from, bp.segment, bp.block) {
                return;
            }
            let sender = self
                .sessions
                .get(&from)
                .and_then(|s| s.node_id)
                .unwrap_or(NodeId::ZERO);
            if self
                .swarm
                .add_proof(bp.segment, bp.block, bp.siblings, u8::MAX, sender, self.now)
            {
                self.try_verify(bp.segment, bp.block, Some(from));
            }
            return;
        };
        let idx = tree.index();
        if idx >= self.trees.len() {
            return;
        }
        // Only the tree's parent (or the one it is draining from) may push on the tree stream.
        let is_current = self.trees[idx].parent.as_ref().map(|p| p.addr) == Some(from);
        let is_old = self.trees[idx].old_parent.as_ref().map(|p| p.addr) == Some(from);
        if !is_current && !is_old {
            return;
        }
        if is_current {
            self.downlink_proof(from, tree, bp.segment, bp.block.0);
            self.first_push_chunk
                .entry(tree.0)
                .or_insert((bp.segment, bp.block.chunk()));
        }
        let sender = if is_current {
            // Depth propagation (Ch1 §1.2.2): h_self = SenderHopDepth + 1 on every pushed
            // block. A PULL-path proof carries the unknown marker and says nothing about
            // the tree position, so it must not touch the depth.
            let was = self.trees[idx].depth;
            if bp.sender_hop_depth != u8::MAX {
                self.trees[idx].depth = bp.sender_hop_depth.saturating_add(1);
            }
            let now_depth = self.trees[idx].depth;
            let d_max = self.params.d_max;
            if now_depth >= d_max && was < d_max {
                // Depth Propagation rule: at h >= D_max stop accepting and drain the
                // children of this tree (reason DEPTH); they re-select with their scores
                // now penalising this branch. Also re-select our own parent at once.
                self.drain_children(tree, DisconnectReason::Depth);
                if !self.trees[idx].join.is_active() {
                    self.trees[idx].repairing = true;
                    self.begin_probing(tree);
                }
            }
            let t = &mut self.trees[idx];
            let p = t.parent.as_mut().unwrap();
            p.parent_depth = bp.sender_hop_depth;
            let id = p.node_id;
            if p.first_block_at.is_none() {
                // "When the new parent begins delivering" (Ch1 §1.2.2 The Drain Path, step 3):
                // release the old parent and close the repair.
                p.first_block_at = Some(self.now);
                let was_repair = p.attached_as_repair;
                let old = t.old_parent.take();
                let mut done: Option<Duration> = None;
                if t.repairing && was_repair {
                    t.repairing = false;
                    done = t.lost_at.take().map(|l| self.now.duration_since(l));
                }
                if let Some(op) = old {
                    let f = Disconnect {
                        sender: self.identity.node_id(),
                        reason: DisconnectReason::Choke,
                        tree_id: tree,
                    };
                    self.send(op.addr, Channel::Tree(tree), Frame::Disconnect(f), None);
                    self.maybe_close_session(op.addr);
                }
                if let Some(d) = done {
                    self.emit(Event::RepairDone {
                        tree: tree.0,
                        duration_us: d.as_micros(),
                    });
                }
            }
            id
        } else {
            self.trees[idx].old_parent.as_ref().unwrap().node_id
        };
        let ready = self.swarm.add_proof(
            bp.segment,
            bp.block,
            bp.siblings,
            bp.sender_hop_depth,
            sender,
            self.now,
        );
        if ready {
            self.try_verify(bp.segment, bp.block, Some(from));
        }
    }

    fn on_symbol(&mut self, from: PeerAddr, s: RaptorQSymbol) {
        // SECURITY: Symbols count from a parent, or from a peer this node sent a
        //           PULL_REQUEST for the block. A false symbol from any other peer
        //           fails a block that the parent pushed.
        if !self.is_any_parent(from) && !self.pull_asked(from, s.segment, s.block) {
            return;
        }
        let sender = self
            .sessions
            .get(&from)
            .and_then(|x| x.node_id)
            .unwrap_or(NodeId::ZERO);
        self.downlink_symbol(from, &s);
        if self.is_any_parent(from) {
            self.share_symbol(from, &s);
        }
        if self.swarm.is_verified(s.segment, s.block) {
            if self.swarm.take_late_source(s.segment, s.block, s.esi) {
                self.credit_late_source(from);
            }
            self.on_duplicate_symbol(from, &s);
            return;
        }
        let ready = self
            .swarm
            .add_symbol(s.segment, s.block, s.esi, s.payload, sender, self.now);
        if ready {
            self.try_verify(s.segment, s.block, Some(from));
        }
    }

    /// Count a pushed symbol of a block that is already verified (Ch5 §5.2.1).
    fn on_duplicate_symbol(&mut self, from: PeerAddr, s: &RaptorQSymbol) {
        // RULE: Only the push of a tree parent counts. A PULL answer for a block
        //       already held is a wasted request, not a delivery.
        if self.pull_asked(from, s.segment, s.block) {
            return;
        }
        let Some(tree) = self
            .swarm
            .chunk(s.segment, s.block.chunk())
            .and_then(|c| c.tree_of.get(s.block.j() as usize).copied())
        else {
            return;
        };
        let is_parent = self.trees.get(tree.index()).is_some_and(|t| {
            t.parent.as_ref().is_some_and(|p| p.addr == from)
                || t.old_parent.as_ref().is_some_and(|p| p.addr == from)
        });
        if !is_parent {
            return;
        }
        let Some((held, _)) = self.swarm.block_with_proof(s.segment, s.block) else {
            return;
        };
        self.note_duplicate_symbol(from, tree, s, &held);
    }

    fn try_verify(&mut self, seg: SegmentSeq, idx: bs_wire::BlockIndex, from: Option<PeerAddr>) {
        // A block we asked for on the PULL path is pull-delivered even when its repair
        // symbols arrive as datagrams: the receipt must say PULL, not name the provider
        // as a tree parent (Ch5 §5.2.3).
        let via_pull = self.pull.pending.contains_key(&(seg.0, idx.0));
        match self.swarm.try_verify(seg, idx) {
            Ok(Some(vb)) => self.on_verified(vb, from, via_pull),
            Ok(None) => {}
            Err((_e, who)) => {
                let tree = self
                    .swarm
                    .chunk(seg, idx.chunk())
                    .and_then(|c| c.tree_of.get(idx.j() as usize).copied())
                    .unwrap_or(TreeId::NONE);
                self.emit(Event::BlockRejected {
                    tree: tree.0,
                    segment: seg.0,
                    block: idx.0,
                    from: who.unwrap_or(NodeId::ZERO),
                });
                // Ch4 §4.1.2: the delivering parent is flagged. Three failed blocks from
                // one parent and it is evicted from this tree and excluded from future
                // candidate lists (the audit gossip of Ch5 §5.3 arrives in M3).
                if let Some(bad) = who {
                    if tree.is_tree() && tree.index() < self.trees.len() {
                        let idx_t = tree.index();
                        let evict = match self.trees[idx_t].parent.as_mut() {
                            Some(p) if p.node_id == bad => {
                                p.rejected_blocks += 1;
                                p.rejected_blocks >= 3
                            }
                            _ => false,
                        };
                        if evict {
                            self.bad_peers.insert(bad);
                            self.lose_parent(tree, "poisoned blocks");
                        }
                    }
                }
            }
        }
    }

    fn on_verified(&mut self, vb: VerifiedBlock, from: Option<PeerAddr>, via_pull: bool) {
        // WHY: During a resize window a block is pushed on the tree the pending layout
        //      gives it. Receipts and liveness belong to the tree it arrived on. The
        //      parent there would otherwise never see a receipt and evict the child.
        let arrived = from
            .and_then(|f| self.delivery_tree(&vb, f))
            .unwrap_or(vb.tree);
        let credited = VerifiedBlock {
            tree: arrived,
            ..vb.clone()
        };
        if let Some(f) = from {
            if !self.is_source() {
                self.note_delivered(&credited, f, via_pull);
            }
        }
        let idx = arrived.index();
        if !via_pull && idx < self.trees.len() {
            if let (Some(f), Some(p)) = (from, self.trees[idx].parent.as_ref()) {
                if p.addr == f {
                    self.trees[idx].last_block_at = Some(self.now);
                    if let Some(p) = self.trees[idx].parent.as_mut() {
                        p.block_verified = true;
                        // RULE: PENDING ends with the first block. The seat then
                        //       counts as a full parent for PULL and migration.
                        p.pending = false;
                    }
                }
            }
        }
        let idx = vb.tree.index();
        if idx < self.trees.len() && vb.segment > self.trees[idx].last_segment_seen {
            self.trees[idx].last_segment_seen = vb.segment;
        }
        self.note_tree_rate(vb.tree, vb.segment);
        let forwarded = self.forward_block(&vb);
        self.preemit_block(&vb);
        let depth = self.trees.get(idx).map(|t| t.depth).unwrap_or(0);
        self.emit(Event::BlockVerified {
            tree: vb.tree.0,
            segment: vb.segment.0,
            block: vb.index.0,
            depth,
            decoded: vb.decoded,
            forwarded_to: forwarded,
        });
        // Warm-up accounting: a segment counts once every block of this tree in all
        // four chunks is verified (Ch1 §1.2.2 warm-up gating).
        if idx < self.trees.len()
            && vb.segment > self.trees[idx].live_edge
            && self.swarm.segment_complete_for_tree(vb.segment, vb.tree)
        {
            let t = &mut self.trees[idx];
            t.live_edge = vb.segment;
            t.verified_segments += 1;
            if t.verified_segments == 1 && t.assigned {
                self.reregister_if_needed();
            }
        }
    }

    /// Verify-then-forward: BLOCK_PROOF on the tree stream, then symbols as datagrams.
    /// The tree `from` pushed `vb` on.
    ///
    /// That is `vb.tree` when `from` is our parent there, else the pending layout's
    /// tree for the block when `from` is our parent in that tree.
    fn delivery_tree(&self, vb: &VerifiedBlock, from: PeerAddr) -> Option<TreeId> {
        let is_parent = |t: TreeId| {
            self.trees
                .get(t.index())
                .and_then(|x| x.parent.as_ref().map(|p| p.addr == from))
                .unwrap_or(false)
        };
        if is_parent(vb.tree) {
            return Some(vb.tree);
        }
        let p = self.pending_update.as_ref()?;
        let body = self
            .swarm
            .chunk(vb.segment, vb.index.chunk())?
            .manifest
            .clone();
        let t = p.matrix.tree_for_block(&body, vb.index.j())?;
        if t != vb.tree && is_parent(t) {
            Some(t)
        } else {
            None
        }
    }

    /// Count a verified block toward the measured bitrate of its tree.
    ///
    /// The count closes when a block of a later segment arrives. The measured rate is
    /// the mean of the last `RATE_WINDOW` whole segments.
    fn note_tree_rate(&mut self, tree: TreeId, segment: SegmentSeq) {
        let declared = self
            .matrix
            .as_ref()
            .and_then(|m| m.tree(tree))
            .map_or(0, |i| i.bitrate_kbps);
        let Some(t) = self.trees.get_mut(tree.index()) else {
            return;
        };
        if t.measured_under != declared {
            t.measured_under = declared;
            t.measured_kbps = 0;
            t.rate_segment = SegmentSeq::NONE;
            t.rate_blocks = 0;
            t.rate_samples = 0;
            t.rate_applied_kbps = 0;
        }
        if segment == t.rate_segment {
            t.rate_blocks += 1;
            return;
        }
        if segment < t.rate_segment {
            return;
        }
        let blocks = std::mem::replace(&mut t.rate_blocks, 1);
        let first = !t.rate_segment.is_some();
        // A gap in the segments means the count is of a partial segment.
        let whole = t.rate_segment.0 + 1 == segment.0;
        t.rate_segment = segment;
        if first || !whole {
            return;
        }
        let segment_s =
            self.params.chunk_period.as_secs_f64() * bs_wire::consts::CHUNKS_PER_SEGMENT as f64;
        let kbps =
            (blocks as f64 * bs_wire::consts::BLOCK_SIZE as f64 * 8.0 / segment_s / 1000.0) as u32;
        // WHY: An encoder varies its rate from one segment to the next. Slots that
        //      followed each peak fell and rose again, and each fall drained a child.
        const RATE_WINDOW: u32 = 16;
        t.rate_samples = (t.rate_samples + 1).min(RATE_WINDOW);
        let n = t.rate_samples as u64;
        t.measured_kbps = ((t.measured_kbps as u64 * (n - 1) + kbps as u64) / n) as u32;
        // Slots follow a move of 3 % or more. A smaller move is noise.
        let applied = t.rate_applied_kbps;
        if t.assigned && t.measured_kbps.abs_diff(applied) * 100 > applied.max(1) * 3 {
            t.rate_applied_kbps = t.measured_kbps;
            self.recompute_slots();
        }
    }

    fn forward_block(&mut self, vb: &VerifiedBlock) -> usize {
        let idx = vb.tree.index();
        if idx >= self.trees.len() {
            return 0;
        }
        let depth = self.trees[idx].depth;
        let children: Vec<(PeerAddr, u16)> = self.trees[idx]
            .children
            .values()
            .filter(|c| !c.pending)
            .map(|c| (c.addr, c.parity))
            .collect();
        if children.is_empty() {
            return 0;
        }
        let enc = FecEncoder::new(vb.segment, vb.index, vb.bytes.clone());
        let proof = BlockProof {
            segment: vb.segment,
            block: vb.index,
            sender_hop_depth: depth,
            siblings: vb.siblings.clone(),
        };
        let not_before = self.pacing_slot(vb);
        let mut served = 0usize;
        for (addr, parity) in &children {
            // Receipt deadline (Ch5 §5.2.1): segment k's receipt is due before k+2 starts.
            if !self.check_receipt_deadline(vb.tree, *addr, vb.segment.0) {
                continue;
            }
            served += 1;
            self.trees[idx].tell_depth(addr, depth, self.now);
            self.send(
                *addr,
                Channel::Tree(vb.tree),
                Frame::BlockProof(proof.clone()),
                not_before,
            );
            for s in enc.push_symbols(*parity) {
                self.send(
                    *addr,
                    Channel::Datagram,
                    Frame::RaptorQSymbol(s),
                    not_before,
                );
            }
        }
        served
    }

    /// Source pacing (Ch3 §3.3.2): spread a chunk's blocks over ≤ ½ chunk period.
    /// Relays forward immediately.
    fn pacing_slot(&self, vb: &VerifiedBlock) -> Option<Instant> {
        if !self.is_source() {
            return None;
        }
        let n = self
            .swarm
            .chunk(vb.segment, vb.index.chunk())
            .map(|c| c.blocks.len())
            .unwrap_or(1)
            .max(1) as u64;
        let window = self
            .params
            .chunk_period
            .mul_f64(self.params.source_pacing_fraction);
        Some(self.now + Duration(window.0 * vb.index.j() as u64 / n))
    }

    // ------------------------------------------------------------------ publisher

    fn publish_chunk(&mut self, mut chunk: LayeredChunk) {
        let due = self
            .pending_update
            .as_ref()
            .map(|p| chunk.segment >= p.effective)
            .unwrap_or(false);
        if due {
            self.forest_switch();
        }
        let Some(matrix) = self.matrix.clone() else {
            return;
        };
        // A folded layer is not encoded (Ch1 §1.1.5 §5.6).
        chunk.layers.truncate(matrix.layer_count as usize);
        let built = match self.publisher.as_mut().map(|p| p.build(&chunk)) {
            Some(Ok(b)) => b,
            _ => return,
        };
        self.swarm.insert_built(&built, &matrix, self.now);
        self.emit(Event::ManifestAccepted {
            segment: chunk.segment.0,
            chunk: chunk.chunk_index,
            blocks: built.block_count(),
        });
        self.forward_manifest(&built.manifest, None);
        for j in 0..built.block_count() {
            let idx = bs_wire::BlockIndex::new(chunk.chunk_index, j).unwrap();
            let tree = matrix
                .tree_for_block(&built.manifest.body, j)
                .unwrap_or(TreeId::BASE);
            let (layer, _) = built.manifest.body.layer_of(j).unwrap_or((0, 0));
            let vb = VerifiedBlock {
                segment: chunk.segment,
                index: idx,
                tree,
                layer,
                bytes: built.blocks[j as usize].clone(),
                siblings: built.tree.proof(j as usize),
                sender_depth: 0,
                decoded: false,
                source_lost: None,
            };
            self.note_tree_rate(vb.tree, vb.segment);
            let n = self.forward_block(&vb);
            self.preemit_block(&vb);
            self.emit(Event::BlockVerified {
                tree: tree.0,
                segment: chunk.segment.0,
                block: idx.0,
                depth: 0,
                decoded: false,
                forwarded_to: n,
            });
        }
        // Track live edge per tree for probes.
        for t in &mut self.trees {
            t.live_edge = chunk.segment;
            t.verified_segments += 1;
        }
        if chunk.chunk_index == 0 {
            self.store_record();
            self.forest_consider();
        }
    }

    fn end_stream(&mut self) {
        let Some(p) = self.publisher.as_ref() else {
            return;
        };
        let mut e = StreamEnd {
            stream_id: p.stream_id(),
            final_segment: p.last_segment,
            timestamp_us: self.wall_us(),
            signature: bs_wire::SignatureBytes::ZERO,
        };
        e.signature = self.identity.sign(&e.signable_bytes());
        let children: BTreeSet<PeerAddr> = self
            .trees
            .iter()
            .flat_map(|t| t.children.keys().copied())
            .collect();
        for c in children {
            self.send(c, Channel::Control, Frame::StreamEnd(e.clone()), None);
        }
        self.set_state(Lifecycle::Terminated);
    }

    fn quit(&mut self) {
        self.flush_all_receipts();
        let peers: BTreeSet<PeerAddr> = self
            .trees
            .iter()
            .flat_map(|t| {
                t.children
                    .keys()
                    .copied()
                    .chain(t.parent.as_ref().map(|p| p.addr))
            })
            .collect();
        for p in peers {
            let f = Disconnect {
                sender: self.node_id(),
                reason: DisconnectReason::Quit,
                tree_id: TreeId::NONE,
            };
            self.send(p, Channel::Control, Frame::Disconnect(f), None);
            self.out.push_back(Output::CloseSession(p));
        }
        self.set_state(Lifecycle::Terminated);
    }

    // ------------------------------------------------------------------ timers

    fn run_timers(&mut self) {
        let now = self.now;
        self.dht_timers();
        self.incentive_timers();
        self.show_rank_to_parents();
        self.migration_round();
        self.balance_round();
        self.forest_timers();
        self.nat_timers();
        self.ingress_timers();
        // A relay that lost its parent and has not re-attached within the drain window
        // releases its children so they repair themselves (an evicted free rider, or
        // one banned everywhere, must not hold its subtree hostage; ISSUE-066 addendum).
        let stall = STALL_WINDOW;
        let stalled: Vec<TreeId> = self
            .trees
            .iter()
            .filter(|t| {
                t.parent.is_none()
                    && !t.children.is_empty()
                    && t.lost_at
                        .map(|l| now.duration_since(l) > stall)
                        .unwrap_or(false)
                    && t.children.values().any(|c| c.draining_until.is_none())
            })
            .map(|t| t.id)
            .collect();
        for id in stalled {
            self.drain_children(id, DisconnectReason::Capacity);
        }
        // Data stall: a parent that is alive (heartbeats) but has pushed nothing for
        // the same window cannot feed this tree; treat the edge as lost and repair.
        // The children then get the stalled-repair drain above if we fail too.
        if !self.ending && !self.is_source() {
            let prestream = self.prestream();
            if !prestream && self.live_known_at.is_none() {
                self.live_known_at = Some(now);
            }
            let live_at = self.live_known_at;
            let stalled_parents: Vec<TreeId> = self
                .trees
                .iter()
                .filter(|t| {
                    t.parent
                        .as_ref()
                        .map(|p| {
                            match t.last_block_at {
                                Some(b) => now.duration_since(b) > stall,
                                // RULE: A node that never saw the stream waits for
                                //       the publisher to start. A parent with no
                                //       data is then no fault, and a rejoin would
                                //       shuffle the seats as the stream begins.
                                None if prestream => now.duration_since(p.attached_at) > stall * 15,
                                // RULE: A new parent has one window to deliver its
                                //       first block. A PENDING parent has three: its
                                //       slot opens when a drained child leaves.
                                // RULE: The windows start when the stream starts
                                //       for a parent attached before then. The first
                                //       segment needs time to come down the tree.
                                None => {
                                    let from =
                                        live_at.map_or(p.attached_at, |l| l.max(p.attached_at));
                                    let windows = if p.pending { 3 } else { 1 };
                                    now.duration_since(from) > stall * windows
                                }
                            }
                        })
                        .unwrap_or(false)
                })
                .map(|t| t.id)
                .collect();
            for id in stalled_parents {
                let t = &self.trees[id.index()];
                let silent = t.last_block_at.is_none() && !prestream;
                if !silent {
                    self.lose_parent(id, "data stall");
                    continue;
                }
                self.lose_parent(id, "silent parent");
            }
            for id in self.thin_parents() {
                self.lose_parent(id, "thin parent");
            }
        }
        // Join deadlines.
        let ids: Vec<TreeId> = self.trees.iter().map(|t| t.id).collect();
        for id in ids {
            let idx = id.index();
            match self.trees[idx].join.clone() {
                JoinState::Probing { deadline, hard, .. } if now >= deadline => {
                    if now >= hard || self.probe_round_usable(id) {
                        self.finish_probing(id);
                    } else if let JoinState::Probing {
                        deadline, extended, ..
                    } = &mut self.trees[idx].join
                    {
                        // No usable answer yet: a far candidate needs more time.
                        *deadline = hard;
                        *extended = true;
                    }
                }
                JoinState::Requesting {
                    deadline,
                    queue,
                    saturated,
                    current,
                    ..
                } if now >= deadline => {
                    self.maybe_close_session(current);
                    self.request_next(id, queue, saturated);
                }
                JoinState::Backoff { until } if now >= until => {
                    let t = &self.trees[idx];
                    if t.wants_parent() && t.needs_parent_search() {
                        self.begin_probing(id);
                    } else {
                        self.trees[idx].join = JoinState::Idle;
                    }
                }
                JoinState::Idle
                    if !self.is_source()
                        && self.trees[idx].wants_parent()
                        && self.trees[idx].needs_parent_search()
                        && self.matrix.is_some()
                        && self.state != Lifecycle::Discovery
                        && self.state != Lifecycle::Joining =>
                {
                    self.begin_probing(id);
                }
                _ => {}
            }
        }
        if let Some(t) = self.shed_retry_at {
            if now >= t {
                self.unshed_attempt();
            }
        }
        // Liveness (Ch3 §3.3): heartbeat on idle, RTT-scaled eviction.
        if now >= self.next_liveness {
            self.next_liveness = now + self.params.tau_ping.div_by(4);
            self.liveness();
            // WHY: Playout stops when no manifest arrives. Orphan blocks must expire
            //      then too.
            self.swarm.gc_orphans(now);
        }
        // HyParView membership (Ch3 §3.1–3.2).
        self.membership_timers();
        // PULL zone: bitfield gossip and the repair scheduler (Ch4 §4.3).
        self.pull_timers();
        // Playout.
        if self
            .swarm
            .next_deadline()
            .map(|d| d <= now)
            .unwrap_or(false)
        {
            let played = self.swarm.play_due(now);
            let subscribed = self.top_layer.saturating_add(1);
            for p in played {
                let ok = p.layers_complete >= 1;
                let (seg, c) = (p.chunk.segment.0, p.chunk.chunk_index);
                self.emit(Event::ChunkPlayed {
                    segment: seg,
                    chunk: c,
                    layers_complete: p.layers_complete,
                    layers_subscribed: subscribed.min(p.layers_total),
                    ok,
                    missing_blocks: p.missing,
                    backfill: p.backfill
                        || !self.is_steady_chunk(p.chunk.segment, p.chunk.chunk_index),
                });
                // WHY: A joiner often holds one early chunk and lacks the chunks made
                //      before its parents attached. Playback that starts on the early
                //      chunk stalls at once (Ch4 §4.3.1).
                let buffered = self.swarm.base_buffered_after(
                    SegmentSeq(seg),
                    c,
                    self.params.start_buffer_chunks,
                );
                // TRADEOFF: A viewer on a poor link never fills the buffer. Playback
                //           with stalls serves that viewer better than no playback.
                //           The hold ends a fixed count of chunks after the first
                //           complete chunk.
                if !self.first_ok_chunk && (ok || self.held_chunks > 0) {
                    self.held_chunks = self.held_chunks.saturating_add(1);
                }
                let waited = self.held_chunks > 2 * self.params.start_buffer_chunks;
                // RULE: A stream that ended fills no buffer. Do not hold its last chunks.
                if ok && !self.first_ok_chunk && (buffered || waited || self.ending) {
                    self.first_ok_chunk = true;
                    self.emit(Event::FirstChunk {
                        segment: seg,
                        chunk: c,
                    });
                }
                self.out.push_back(Output::Deliver {
                    chunk: p.chunk,
                    layers_complete: p.layers_complete,
                    layers_subscribed: subscribed.min(p.layers_total),
                });
                let short = p.layers_complete < subscribed.min(p.layers_total);
                let steady = self.is_steady_chunk(SegmentSeq(seg), c);
                self.downlink_chunk(steady.then_some(short));
            }
            self.swarm.gc(now);
        }
        if self.ending
            && self.swarm.next_deadline().is_none()
            && self.state != Lifecycle::Terminated
        {
            self.set_state(Lifecycle::Terminated);
        }
    }

    fn liveness(&mut self) {
        let now = self.now;
        let tau_ping = self.params.tau_ping;
        // Parents.
        let mut to_ping: Vec<PeerAddr> = Vec::new();
        let mut to_evict: Vec<TreeId> = Vec::new();
        for t in &mut self.trees {
            let Some(p) = t.parent.as_mut() else { continue };
            let silence = now.duration_since(p.last_rx);
            let tau_evict = self.params.tau_evict(p.srtt, p.rttvar);
            if silence > tau_evict {
                to_evict.push(t.id);
            } else if silence > tau_ping && !p.pinged {
                p.pinged = true;
                to_ping.push(p.addr);
            }
        }
        for addr in to_ping {
            self.send_ping(addr);
        }
        for id in to_evict {
            self.lose_parent(id, "timeout");
        }
        // Drains past their deadline (Ch1 §1.2.2 The Drain Path): DISCONNECT(reason).
        let live = self.swarm.live_edge;
        let mut expired: Vec<(PeerAddr, TreeId, NodeId)> = Vec::new();
        for t in &self.trees {
            for c in t.children.values() {
                if let Some(d) = c.draining_until {
                    if live >= d {
                        expired.push((c.addr, t.id, c.node_id));
                    }
                }
            }
        }
        for (addr, tree, id) in expired {
            self.forget_child_receipts_in(tree, addr);
            self.trees[tree.index()].children.remove(&addr);
            self.release_pending(tree);
            // Sent on the tree's stream: scoped to this tree, the session stays up.
            let f = Disconnect {
                sender: self.identity.node_id(),
                reason: DisconnectReason::Displaced,
                tree_id: tree,
            };
            self.send(addr, Channel::Tree(tree), Frame::Disconnect(f), None);
            self.emit(Event::ChildRemoved {
                tree: tree.0,
                child: id,
                reason: "drain deadline".into(),
            });
            self.maybe_close_session(addr);
        }
        // RULE: A child that stays silent and answers no PING loses its slot
        //       (Ch3 §3.3.1). A dead child would hold the slot until the transport
        //       closes the session. The orphans of a crash then find no free slot.
        let mut silent: Vec<(TreeId, PeerAddr)> = Vec::new();
        for t in &self.trees {
            for c in t.children.values() {
                if c.timed_out(now, self.params.tau_evict(c.srtt, c.rttvar), tau_ping) {
                    silent.push((t.id, c.addr));
                }
            }
        }
        for (tree, addr) in silent {
            // A live child learns of the cut at once and repairs.
            let f = Disconnect {
                sender: self.identity.node_id(),
                reason: DisconnectReason::Eviction,
                tree_id: tree,
            };
            self.send(addr, Channel::Tree(tree), Frame::Disconnect(f), None);
            self.remove_child_from_tree(tree, addr, "timeout");
        }
        // Children: heartbeat when idle, and a PING to a child that is silent.
        let mut hb: Vec<(TreeId, PeerAddr, NodeId, bool)> = Vec::new();
        for t in &mut self.trees {
            for c in t.children.values_mut() {
                let idle = now.duration_since(c.last_tx) >= tau_ping;
                let tau_evict = self.params.tau_evict(c.srtt, c.rttvar);
                if idle || c.ping_due(now, tau_evict, tau_ping) {
                    c.last_tx = now;
                    hb.push((t.id, c.addr, c.node_id, idle));
                }
            }
        }
        let mut sent: BTreeSet<PeerAddr> = BTreeSet::new();
        for (tree, addr, id, idle) in hb {
            if sent.insert(addr) {
                self.send_ping(addr);
                // One PING serves every link to the address.
                for t in &mut self.trees {
                    if let Some(c) = t.children.get_mut(&addr) {
                        c.note_ping(now);
                    }
                }
                if idle {
                    self.emit(Event::Heartbeat {
                        tree: tree.0,
                        to: id,
                    });
                }
            }
        }
        self.check_active();
    }

    fn send_ping(&mut self, addr: PeerAddr) {
        let sid = self.stream_id();
        let vb = self.validation_block(addr, FrameType::PING, sid.as_bytes());
        let now = self.now;
        if self.ping_sent.len() >= PING_SENT_MAX {
            self.ping_sent
                .retain(|_, t| now.duration_since(*t) < RTT_SAMPLE_MAX);
        }
        if self.ping_sent.len() < PING_SENT_MAX {
            self.ping_sent.entry(addr).or_insert(now);
        }
        // WHY: A heartbeat goes out every τ_ping. On a path longer than τ_ping several
        //      PINGs to one peer are in flight, and each PONG is an answer.
        if self.pings_open.len() >= PING_SENT_MAX {
            self.pings_open
                .retain(|_, (_, t)| now.duration_since(*t) < PONG_WINDOW);
        }
        if self.pings_open.len() < PING_SENT_MAX || self.pings_open.contains_key(&addr) {
            let e = self.pings_open.entry(addr).or_insert((0, now));
            *e = (e.0.saturating_add(1).min(PINGS_OPEN_MAX), now);
        }
        if let Some(s) = self.sessions.get_mut(&addr) {
            s.ping_sent_at = Some(self.now);
        }
        self.send(
            addr,
            Channel::Udp,
            Frame::Ping(Ping {
                validation: vb,
                stream_id: sid,
            }),
            None,
        );
    }

    fn send(&mut self, to: PeerAddr, channel: Channel, frame: Frame, not_before: Option<Instant>) {
        // Track last_tx toward children for the heartbeat rule.
        for t in &mut self.trees {
            if let Some(c) = t.children.get_mut(&to) {
                c.last_tx = not_before.unwrap_or(self.now).max(c.last_tx);
            }
        }
        let frame = if channel == Channel::Udp {
            self.cookie_outgoing(to, frame)
        } else {
            frame
        };
        self.out.push_back(Output::Send {
            to,
            channel,
            frame,
            not_before,
        });
    }
}
