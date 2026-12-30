//! NAT traversal and emergent relays (Ch6).
//!
//! Reachability from PONG reflections (Ch2 §2.1.3), hole punching through the
//! referrer that named a CONE candidate (App D §D.4.14), the keep-alive a CONE
//! registrant owes its guardians, and the RELAY_PROPOSAL / RELAY_BIND bridge that a
//! peer without a reachable parent asks a RELAY_CAPABLE node for (Ch6 §6.3).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use bs_wire::frames::{
    PunchForward, PunchFrame, PunchRequest, RelayBind, RelayProposal, BIND_REJECTED,
    BIND_SOURCE_INGRESS,
};
use bs_wire::{
    Encode, Frame, FrameType, NodeClass, NodeId, PeerFlags, PeerRecord, Reachability, TreeId,
    TreeSet, WireAddr,
};

use super::Node;
use crate::dht::prefix_key;
use crate::forest::{ChildLink, ParentLink, ToldDepth};
use crate::io::{Channel, Event, Output, PeerAddr};
use crate::join::JoinState;
use crate::time::{Duration, Instant};

/// A bridge this node serves: one NAT-blocked child in one tree.
#[derive(Debug, Clone)]
pub struct Bridge {
    /// The bridged peer.
    pub client: NodeId,
    /// Upload the bridge costs, kbps.
    pub kbps: u32,
    /// When the bind was sent; the slot expires if the child never joins.
    pub bound_at: Instant,
}

/// A bridge this node asked for.
#[derive(Debug, Clone)]
struct BridgeRequest {
    relay: PeerRecord,
    sent: bool,
    since: Instant,
}

/// Shortest time between two PINGs sent for one requester's forwarded punches.
const PUNCH_INTERVAL: Duration = Duration::from_secs(1);
/// Requesters answered inside one `PUNCH_INTERVAL`.
const PUNCH_ANSWERED_MAX: usize = 64;
/// Referrers held before the table is pruned. One frame of records can pass it.
const REFERRERS_MAX: usize = 512;
/// PONG reflections kept to classify the NAT.
const REFLECTIONS_MAX: usize = 32;
/// Responders whose view of the own address is kept.
const OBSERVERS_MAX: usize = 256;
/// Addresses that a reflection can add a dynamic nonce for.
const REFLECTED_BINDS_MAX: usize = 4;

/// Local paths held at one time (Ch6 §6.2.3).
const LOCAL_PATHS_MAX: usize = 64;
/// Life of a local path that no frame of the peer confirmed.
const LOCAL_UNCONFIRMED: Duration = Duration::from_secs(2);
/// Window after a punch with a local address in which the PING of the target binds.
const LOCAL_PUNCH_VALIDITY: Duration = Duration::from_secs(1);

/// An unconfirmed path sends its PING a second time after this long.
const LOCAL_RETRY: Duration = Duration::from_secs(1);
/// Longest wait of a frame for the local path of its peer.
const LOCAL_HOLD: Duration = Duration::from_millis(300);
/// Frames and session requests held for one peer.
const LOCAL_HELD_PER_PEER: usize = 8;
/// Records of peers behind our NAT kept for a punch.
const LOCAL_PEERS_MAX: usize = 256;

/// A binding from the public address of a peer behind our NAT to its local address.
#[derive(Debug, Clone)]
struct LocalPath {
    local: PeerAddr,
    node_id: NodeId,
    /// A frame signed by `node_id` arrived from `local`.
    confirmed: bool,
    since: Instant,
    last_rx: Instant,
    /// The second PING of an unconfirmed path went out.
    retried: bool,
}

/// Whether `ip` is in a range that only routes inside a private network.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || v4.is_link_local() || (o[0] == 100 && (o[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments()[0];
            (s & 0xFE00) == 0xFC00 || (s & 0xFFC0) == 0xFE80
        }
    }
}

/// NAT state on a node.
#[derive(Debug, Default)]
pub struct NatState {
    /// Local paths by the public address of the peer.
    local_paths: BTreeMap<PeerAddr, LocalPath>,
    /// The public address behind each local address of `local_paths`.
    local_in: BTreeMap<PeerAddr, PeerAddr>,
    /// Punches sent with our local address: the public address of the target, and when.
    local_wanted: BTreeMap<NodeId, (PeerAddr, Instant)>,
    /// Peers behind our NAT by public address: the record, and who named it.
    local_peers: BTreeMap<PeerAddr, (PeerRecord, PeerAddr)>,
    /// Outputs that wait for a local path, by public address, and since when.
    local_held: BTreeMap<PeerAddr, (Instant, Vec<Output>)>,
    /// Peers whose punch bound no path in time, and when. Nothing waits for them.
    local_failed: BTreeMap<PeerAddr, Instant>,
    /// Local paths bound so far.
    pub local_paths_bound: u64,
    /// Reflected addresses by responder, until reachability is known.
    reflections: BTreeMap<PeerAddr, WireAddr>,
    /// When a second responder stops being waited for; set by the first reflection,
    /// cleared once reachability is decided.
    reflection_deadline: Option<Instant>,
    /// Who named each record to us (guardian or gossip neighbour).
    referrers: BTreeMap<NodeId, PeerAddr>,
    /// Punches sent, by target, so one candidate is punched once per round.
    punched: BTreeMap<NodeId, Instant>,
    /// Requesters whose forwarded punch we answered with a PING, and when.
    punch_answered: BTreeMap<NodeId, Instant>,
    /// Forwarded punches refused: not from a referrer, or over the rate.
    pub punches_refused: u64,
    /// Next keep-alive PING to the guardians (CONE registrants).
    next_keepalive: Option<Instant>,
    /// The RELAY_CAPABLE bit last registered, so a change re-registers.
    advertised_relay_capable: bool,
    /// Bridges served, by (child address, tree).
    bridges: BTreeMap<(PeerAddr, u8), Bridge>,
    /// Proposals accepted whose tree we still have to join: (client, address, tree).
    pending_bridges: Vec<(NodeId, PeerAddr, TreeId)>,
    /// Bridges asked for, by tree.
    requests: BTreeMap<u8, BridgeRequest>,
    /// Relays that declined or timed out.
    tried_relays: BTreeSet<NodeId>,
    /// Relays we are bridged through, by tree.
    bridged_parent: BTreeMap<u8, PeerAddr>,
    /// The next discovery asks for RELAY_CAPABLE records.
    want_relay: bool,
    /// Source behind a NAT: ingress relays bound (Ch6 §6.3.3).
    ingress: BTreeSet<PeerAddr>,
    /// Source: proposals out, by relay address, with the record and when.
    ingress_requests: BTreeMap<PeerAddr, (PeerRecord, bool, Instant)>,
    /// Source: relays that declined or did not answer.
    ingress_tried: BTreeSet<NodeId>,
    /// Relay: we are an ingress relay for the source at this address.
    ingress_source: Option<PeerAddr>,
    /// The address the identity was bound to before a rebind; reflections are judged
    /// against it so a rebound node still classifies its NAT.
    bound_addr: Option<PeerAddr>,
    /// The own IP that each responder reflected, by the IP of the responder.
    observed_by: BTreeMap<IpAddr, IpAddr>,
    /// The dynamic nonce for each own IP that a peer observes (Ch2 §2.2.1).
    nonces: BTreeMap<IpAddr, u64>,
    /// Entries of `nonces` that a reflection added.
    reflected_binds: usize,
    /// A SOURCE_INGRESS proposal waiting for the proposer's key (one PING round).
    pending_ingress: Option<PeerAddr>,
    /// Source: when the guardians were last asked for relays.
    ingress_query_at: Option<Instant>,
    /// Counters.
    pub punches_sent: u64,
    /// Counters.
    pub punches_forwarded: u64,
    /// Counters.
    pub bridges_bound: u64,
    /// Counters.
    pub bridges_rejected: u64,
}

impl Node {
    // ------------------------------------------------------------------ reachability

    /// The class this node acts as: a SYMMETRIC peer is leaf-class (Ch1 §1.2.5).
    pub fn effective_class(&self) -> NodeClass {
        if self.reach == Reachability::Symmetric {
            NodeClass::Leaf
        } else {
            self.cfg.node_class
        }
    }

    /// Whether this node meets the emergent-relay criteria (Ch6 §6.3.1).
    pub fn relay_capable(&self) -> bool {
        let uptime = self
            .started_at
            .map(|t| self.now.duration_since(t))
            .unwrap_or(Duration::ZERO);
        !self.is_source()
            && self.reach == Reachability::Public
            && self.cfg.node_class == NodeClass::Relay
            && self.cfg.upload_kbps >= self.params.relay_capable_kbps
            && uptime >= self.params.relay_capable_uptime
    }

    /// Flags for our own Peer Record.
    pub(super) fn peer_flags(&self) -> PeerFlags {
        PeerFlags {
            reachability: self.reach,
            relay_capable: self.relay_capable(),
            source: self.is_source(),
            source_ingress: self.is_ingress(),
        }
    }

    /// Whether this node is an ingress relay: hop 0 of every tree for a source
    /// behind a NAT (Ch6 §6.3.3).
    pub fn is_ingress(&self) -> bool {
        self.nat.ingress_source.is_some()
    }

    /// Ingress relays bound by this source.
    pub fn ingress_count(&self) -> usize {
        self.nat.ingress.len()
    }

    // ------------------------------------------------------------------ source behind a NAT

    /// Source: bind ingress relays while fewer than wanted are bound.
    pub(super) fn ingress_timers(&mut self) {
        if !self.is_source() || self.reach == Reachability::Public {
            return;
        }
        let timeout = self.params.bridge_timeout;
        let stale: Vec<PeerAddr> = self
            .nat
            .ingress_requests
            .iter()
            .filter(|(_, (_, _, t))| self.now.duration_since(*t) > timeout)
            .map(|(a, _)| *a)
            .collect();
        for a in stale {
            if let Some((rec, _, _)) = self.nat.ingress_requests.remove(&a) {
                self.nat.ingress_tried.insert(rec.node_id);
            }
        }
        // RULE: An ingress relay is a child in every tree (Ch6 §6.3.3). The source
        //       binds no more of them than its weakest tree holds.
        let slots = self.trees.iter().map(|t| t.k_v as usize).min().unwrap_or(0);
        let wanted = (self.params.ingress_relays as usize).min(slots);
        if self.nat.ingress.len() + self.nat.ingress_requests.len() >= wanted {
            return;
        }
        let me = self.node_id();
        let mut pool: Vec<PeerRecord> = self
            .passive
            .values()
            .copied()
            .chain(self.membership.active.values().map(|a| a.record))
            .chain(self.dht_relay_capable_records())
            .filter(|r| r.flags.relay_capable && r.node_id != me)
            .filter(|r| !self.nat.ingress_tried.contains(&r.node_id))
            .filter(|r| !self.nat.ingress.contains(&r.addr.0))
            .filter(|r| !self.nat.ingress_requests.contains_key(&r.addr.0))
            .collect();
        pool.sort_by_key(|r| r.node_id);
        pool.dedup_by_key(|r| r.node_id);
        if pool.is_empty() {
            // Ask the guardians for RELAY_CAPABLE records, as any blocked peer does.
            let due = self
                .nat
                .ingress_query_at
                .map(|t| self.now.duration_since(t) >= Duration::from_secs(2))
                .unwrap_or(true);
            if due && !self.discovery_inflight {
                self.nat.ingress_query_at = Some(self.now);
                self.nat.want_relay = true;
                self.request_discovery(TreeSet::EMPTY);
            }
            return;
        }
        if let Some(rec) = pool.into_iter().next() {
            let addr = rec.addr.0;
            let open = self.sessions.get(&addr).map(|s| s.open).unwrap_or(false);
            self.nat
                .ingress_requests
                .insert(addr, (rec, false, self.now));
            if open {
                self.send_ingress_proposal(addr);
            } else {
                self.open_session(addr);
            }
        }
    }

    fn send_ingress_proposal(&mut self, addr: PeerAddr) {
        if let Some(r) = self.nat.ingress_requests.get_mut(&addr) {
            r.1 = true;
        }
        let p = RelayProposal {
            target: NodeId::ZERO,
            target_port: 0,
            tree_id: TreeId::NONE,
            bind_flags: BIND_SOURCE_INGRESS,
        };
        self.send(addr, Channel::Control, Frame::RelayProposal(p), None);
    }

    /// Source: an ingress relay answered.
    fn on_ingress_bind(&mut self, from: PeerAddr, b: RelayBind) {
        let Some((rec, _, _)) = self.nat.ingress_requests.remove(&from) else {
            return;
        };
        if b.rejected() {
            self.nat.ingress_tried.insert(rec.node_id);
            return;
        }
        // The relay is a child in every tree: the source pushes all M slices to it.
        let all = TreeSet::first_n(self.trees.len() as u8);
        let srtt = self.child_rtt_guess(from);
        for t in &mut self.trees {
            t.children.insert(
                from,
                ChildLink {
                    addr: from,
                    node_id: rec.node_id,
                    node_class: NodeClass::Relay,
                    assigned_trees: all,
                    last_tx: self.now,
                    last_rx: self.now,
                    admitted_at: self.now,
                    parity: self.params.default_parity,
                    draining_until: None,
                    pending: false,
                    rank: 0.0,
                    srtt,
                    rttvar: srtt.div_by(2),
                    rtt_measured: false,
                    pings: 0,
                    first_ping_at: self.now,
                    last_ping_at: self.now,
                    told: ToldDepth::new(t.depth),
                },
            );
        }
        self.nat.ingress.insert(from);
        self.send_recent_manifests(from);
        self.emit(Event::IngressBound { relay: rec.node_id });
    }

    /// Relay: the source proposes that we become its ingress (Ch6 §6.3.3).
    pub(super) fn on_ingress_proposal(&mut self, from: PeerAddr) {
        let Some(peer) = self.sessions.get(&from).and_then(|s| s.node_id) else {
            return;
        };
        // SECURITY: Only the stream's publisher can bind an ingress relay. The proof is
        //           the proposer's key: StreamID = Blake3(PublisherPubKey) (Ch2 §2.3.1),
        //           never a self-declared record flag (ISSUE-085).
        let key = self.incentive.known_keys.get(&peer).map(|(pk, _)| *pk);
        let is_publisher = match key {
            Some(pk) => bs_crypto::stream_id(&pk) == self.stream_id(),
            None => {
                // The key arrives with the PONG; judge the proposal then.
                if self.nat.pending_ingress.is_none() {
                    self.nat.pending_ingress = Some(from);
                    self.send_ping(from);
                    return;
                }
                false
            }
        };
        self.nat.pending_ingress = None;
        let Some(matrix) = self.matrix.clone() else {
            return;
        };
        let m = matrix.m() as u32;
        let parity = self.mean_child_parity();
        // RULE: An ingress relay holds at least two slots in every tree (Ch6 §6.3.3).
        let enough = matrix.trees.iter().all(|t| {
            self.params
                .slots(self.cfg.upload_kbps, m, t.bitrate_kbps, parity)
                >= 2
        });
        let accept = is_publisher && self.relay_capable() && enough && !self.is_ingress();
        let me = self.node_id();
        if !accept {
            let b = RelayBind {
                client_a: peer,
                client_b: me,
                tree_id: TreeId::NONE,
                bind_flags: BIND_SOURCE_INGRESS | BIND_REJECTED,
            };
            self.send(from, Channel::Control, Frame::RelayBind(b), None);
            return;
        }
        self.nat.ingress_source = Some(from);
        // Hop 0 of every tree: the source is our parent everywhere, and we relay all.
        for t in &mut self.trees {
            t.assigned = true;
            t.join = JoinState::Idle;
            t.repairing = false;
            t.lost_at = None;
            t.old_parent = None;
            t.parent = Some(ParentLink {
                addr: from,
                node_id: peer,
                parent_depth: 0,
                last_rx: self.now,
                pinged: false,
                srtt: Duration::from_millis(50),
                rttvar: Duration::from_millis(25),
                attached_at: self.now,
                first_block_at: None,
                block_verified: false,
                pending: false,
                rejected_blocks: 0,
                attached_as_repair: false,
                rank_shown: false,
            });
            t.depth = 0;
        }
        self.recompute_slots();
        self.dht.registered = None;
        self.register_self();
        self.emit(Event::IngressServing { source: peer });
        let b = RelayBind {
            client_a: peer,
            client_b: me,
            tree_id: TreeId::NONE,
            bind_flags: BIND_SOURCE_INGRESS,
        };
        self.send(from, Channel::Control, Frame::RelayBind(b), None);
        self.check_active();
    }

    /// Bind the identity to the address the swarm observes, once, after the first
    /// verified reflection that differs from the configured address.
    ///
    /// Only a node that detects its reachability (`reachability: None`, a real viewer)
    /// rebinds; the simulator and the publisher state their address.
    pub(super) fn maybe_rebind(&mut self, reflected: WireAddr) {
        if self.cfg.reachability.is_some()
            || self.nat.bound_addr.is_some()
            || reflected.0 == self.cfg.addr
            || reflected.0.ip().is_unspecified()
        {
            return;
        }
        // WHY: The dynamic puzzle binds the NodeID to the observed address (Ch2 §2.2.1).
        //      Peers verify every plain frame against its source address. A node
        //      behind a NAT must solve for the address they see.
        self.nat.bound_addr = Some(self.cfg.addr);
        self.cfg.addr = reflected.0;
        self.dyn_nonce = self.solve_dynamic_for(self.cfg.addr.ip());
        self.nat_bind(self.cfg.addr.ip(), self.dyn_nonce);
        self.dht.registered = None;
        self.register_self();
        self.emit(Event::AddressRebound { addr: reflected.0 });
        if let Some(p) = self.nat.pending_ingress.take() {
            self.on_ingress_proposal(p);
        }
    }

    fn solve_dynamic_for(&self, ip: IpAddr) -> u64 {
        let d = bs_crypto::pow::Difficulty {
            c1: self.params.c1,
            c2_min: self.params.c2_min,
        };
        let c2 = d.dynamic_required(self.swarm_size.max(2), self.cfg.node_class, false);
        self.identity.solve_dynamic(ip, c2)
    }

    /// Keep the dynamic nonce for an own IP that the node binds itself.
    pub(super) fn nat_bind(&mut self, ip: IpAddr, nonce: u64) {
        self.nat.nonces.insert(ip, nonce);
    }

    /// Record the own IP that the responder at `from` observes, and bind the
    /// identity to that IP too.
    ///
    /// WHY: Two peers can observe one node at two addresses: one peer on the LAN
    ///      of the node, one peer past a NAT or a tunnel. One nonce satisfies one
    ///      of the two peers only (Ch2 §2.2.3).
    pub(super) fn note_observed(&mut self, from: PeerAddr, reflected: WireAddr) {
        let ip = reflected.0.ip();
        if ip.is_unspecified() {
            return;
        }
        if !self.nat.nonces.contains_key(&ip) {
            // SECURITY: A responder can reflect any address. The cap bounds the
            //           puzzles and the memory that false reflections cost.
            if self.nat.reflected_binds >= REFLECTED_BINDS_MAX {
                return;
            }
            self.nat.reflected_binds += 1;
            let nonce = self.solve_dynamic_for(ip);
            self.nat.nonces.insert(ip, nonce);
        }
        if self.nat.observed_by.len() < OBSERVERS_MAX
            || self.nat.observed_by.contains_key(&from.ip())
        {
            self.nat.observed_by.insert(from.ip(), ip);
        }
    }

    /// The dynamic nonce for the own address that the peer at `to` observes.
    ///
    /// RULE: The reflection of the peer decides. Without one, a peer in the prefix
    ///       of the first own address observes that address. Every other peer
    ///       observes the address the identity is bound to.
    pub(super) fn dyn_nonce_for(&self, to: PeerAddr) -> u64 {
        let seen = self.nat.observed_by.get(&to.ip()).copied().or_else(|| {
            let first = self.nat.bound_addr?.ip();
            (prefix_key(first) == prefix_key(to.ip())).then_some(first)
        });
        seen.and_then(|ip| self.nat.nonces.get(&ip).copied())
            .unwrap_or(self.dyn_nonce)
    }

    /// A PONG reflected our address: decide reachability after two responders.
    pub(super) fn on_reflection(&mut self, from: PeerAddr, reflected: WireAddr) {
        if self.cfg.reachability.is_some() {
            return;
        }
        if let Some(p) = self.nat.pending_ingress {
            if p == from {
                // The proposer's key is known now; judge the waiting proposal.
                self.on_ingress_proposal(p);
            }
        }
        // RULE: Enough responders decide the class. More PONGs add nothing, and one
        //       entry per peer ever met grows for the life of the node.
        if self.nat.reflections.len() < REFLECTIONS_MAX || self.nat.reflections.contains_key(&from)
        {
            self.nat.reflections.insert(from, reflected);
        }
        if self.nat.reflections.len() < 2 {
            if self.nat.reflection_deadline.is_none() {
                self.nat.reflection_deadline = Some(self.now + self.params.reflection_timeout);
            }
            return;
        }
        self.nat.reflection_deadline = None;
        let mut seen: Vec<WireAddr> = self.nat.reflections.values().copied().collect();
        seen.sort_by_key(|a| (a.0.ip(), a.0.port()));
        seen.dedup();
        // RULE: One mapping equal to our own address is no NAT. One shared mapping is
        //       a cone. A mapping per responder is symmetric (Ch2 §2.1.3).
        let own = self.nat.bound_addr.unwrap_or(self.cfg.addr);
        // WHY: A responder on the LAN of the node reflects the own address beside
        //      the mapping that other responders reflect. That reflection crosses no
        //      NAT and tells nothing about the mapping.
        if seen.iter().any(|a| a.0 != own) {
            seen.retain(|a| a.0 != own);
        }
        let decided = if seen.len() == 1 && seen[0].0 == own {
            Reachability::Public
        } else if seen.len() == 1 {
            Reachability::Cone
        } else {
            Reachability::Symmetric
        };
        self.set_reachability(decided);
    }

    /// One responder reflected our own address and no second one answered in time:
    /// decide PUBLIC. The next distinct responder re-evaluates with both reflections.
    fn reflection_timer(&mut self) {
        let due = self
            .nat
            .reflection_deadline
            .map(|t| self.now >= t)
            .unwrap_or(false);
        if !due {
            return;
        }
        self.nat.reflection_deadline = None;
        // WHY: A swarm of two has no second responder. Without a decision the viewer
        //      stays CONE forever and is never RELAY_CAPABLE. A reflection that
        //      differs from our address stays CONE: one mapping cannot tell a cone
        //      from a symmetric NAT.
        let own = self.nat.bound_addr.unwrap_or(self.cfg.addr);
        if self.nat.reflections.values().all(|r| r.0 == own) {
            self.set_reachability(Reachability::Public);
        }
    }

    /// Apply a decided reachability and re-register if the class changed.
    fn set_reachability(&mut self, decided: Reachability) {
        if decided != self.reach {
            self.reach = decided;
            self.emit(Event::ReachabilityDetected { reach: decided });
            self.configure_tree_roles();
            self.recompute_slots();
            self.dht.registered = None;
            self.register_self();
        }
    }

    // ------------------------------------------------------------------ punching

    /// Remember who named these records.
    pub(super) fn note_referrer(&mut self, records: &[PeerRecord], from: PeerAddr) {
        // SECURITY: Records are unsigned. A full table keeps the referrers of the
        //           records this node holds and drops the others. A flood of
        //           records then evicts no referrer that a punch can need.
        if self.nat.referrers.len() >= REFERRERS_MAX {
            let passive = &self.passive;
            let active = &self.membership.active;
            self.nat.referrers.retain(|id, _| {
                passive.contains_key(id) || active.values().any(|a| a.node_id == *id)
            });
        }
        for r in records {
            self.nat.referrers.insert(r.node_id, from);
        }
        self.note_local_peers(records, from);
    }

    /// Remember the records of peers behind our own NAT, and who named them.
    pub(super) fn note_local_peers(&mut self, records: &[PeerRecord], from: PeerAddr) {
        for r in records {
            if !self.same_nat(r.addr.0) || r.addr.0 == from {
                continue;
            }
            if self.nat.local_peers.len() >= LOCAL_PEERS_MAX
                && !self.nat.local_peers.contains_key(&r.addr.0)
            {
                continue;
            }
            self.nat.local_peers.insert(r.addr.0, (*r, from));
        }
    }

    /// Ask a CONE candidate's referrer to relay a punch request before the PROBE.
    pub(super) fn punch_if_needed(&mut self, candidate: &PeerRecord) {
        // RULE: A candidate behind our own NAT gets our local address, whatever its
        //       reachability (Ch6 §6.2.3).
        let local = (self.same_nat(candidate.addr.0)
            && !self.nat.local_paths.contains_key(&candidate.addr.0))
        .then(|| self.nat.bound_addr.map(WireAddr))
        .flatten();
        if candidate.flags.reachability != Reachability::Cone && local.is_none() {
            return;
        }
        // RULE: A bound local path needs no punch. No NAT sits on the path.
        if self.nat.local_paths.contains_key(&candidate.addr.0) {
            return;
        }
        let open = self
            .sessions
            .get(&candidate.addr.0)
            .map(|s| s.open)
            .unwrap_or(false);
        if open {
            return;
        }
        let recent = self
            .nat
            .punched
            .get(&candidate.node_id)
            .map(|t| self.now.duration_since(*t) < self.params.probe_timeout)
            .unwrap_or(false);
        if recent {
            return;
        }
        let named = self.nat.referrers.get(&candidate.node_id).copied();
        let named = named.or_else(|| self.nat.local_peers.get(&candidate.addr.0).map(|p| p.1));
        let Some(referrer) = named else {
            return;
        };
        self.nat.punched.insert(candidate.node_id, self.now);
        let sid = self.stream_id();
        let mut body = Vec::with_capacity(64);
        body.extend_from_slice(&candidate.node_id.0);
        body.extend_from_slice(sid.as_bytes());
        if let Some(l) = local {
            body.extend_from_slice(&l.to_vec());
            if self.nat.local_wanted.len() >= LOCAL_PATHS_MAX {
                let now = self.now;
                self.nat
                    .local_wanted
                    .retain(|_, (_, t)| now.duration_since(*t) < LOCAL_PUNCH_VALIDITY);
            }
            if self.nat.local_wanted.len() < LOCAL_PATHS_MAX {
                self.nat
                    .local_wanted
                    .insert(candidate.node_id, (candidate.addr.0, self.now));
            }
        }
        let vb = self.validation_block(referrer, FrameType::PUNCH_REQUEST, &body);
        let f = PunchFrame::Request(PunchRequest {
            validation: vb,
            target: candidate.node_id,
            stream_id: sid,
            local,
        });
        self.nat.punches_sent += 1;
        self.emit(Event::PunchSent {
            target: candidate.node_id,
        });
        self.send(referrer, Channel::Udp, Frame::PunchRequest(f), None);
    }

    /// A PUNCH_REQUEST in either form.
    pub(super) fn on_punch(&mut self, from: PeerAddr, f: PunchFrame) {
        match f {
            PunchFrame::Request(r) => {
                let mut body = Vec::with_capacity(64);
                body.extend_from_slice(&r.target.0);
                body.extend_from_slice(r.stream_id.as_bytes());
                if let Some(l) = r.local {
                    body.extend_from_slice(&l.to_vec());
                }
                if !self.verify_vb(
                    &r.validation,
                    FrameType::PUNCH_REQUEST,
                    &body,
                    from,
                    NodeClass::Leaf,
                ) || r.stream_id != self.stream_id()
                {
                    return;
                }
                let Some(target) = self.resolve_addr_full(&r.target) else {
                    return;
                };
                // SECURITY: The forwarded record carries the address we observed, never
                //           one the requester declared (App D §D.4.14).
                let known = self.known_record(&r.validation.node_id);
                let requester = PeerRecord {
                    node_id: r.validation.node_id,
                    node_class: known.map(|k| k.node_class).unwrap_or(NodeClass::Leaf),
                    assigned_trees: known.map(|k| k.assigned_trees).unwrap_or(TreeSet::EMPTY),
                    flags: known.map(|k| k.flags).unwrap_or(PeerFlags::PUBLIC),
                    addr: WireAddr(from),
                };
                // SECURITY: Only a target behind the public IP of the requester can
                //           use the local address. No other target learns it.
                let local = r.local.filter(|_| target.ip() == from.ip());
                let mut fbody = Vec::with_capacity(90);
                fbody.extend_from_slice(&requester.node_id.0);
                fbody.extend_from_slice(r.stream_id.as_bytes());
                if let Some(l) = local {
                    fbody.extend_from_slice(&l.to_vec());
                }
                let vb = self.validation_block(target, FrameType::PUNCH_REQUEST, &fbody);
                let fwd = PunchFrame::Forward(PunchForward {
                    validation: vb,
                    requester,
                    stream_id: r.stream_id,
                    local,
                });
                self.nat.punches_forwarded += 1;
                self.send(target, Channel::Udp, Frame::PunchRequest(fwd), None);
            }
            PunchFrame::Forward(fw) => {
                let mut body = Vec::with_capacity(90);
                body.extend_from_slice(&fw.requester.node_id.0);
                body.extend_from_slice(fw.stream_id.as_bytes());
                if let Some(l) = fw.local {
                    body.extend_from_slice(&l.to_vec());
                }
                if !self.verify_vb(
                    &fw.validation,
                    FrameType::PUNCH_REQUEST,
                    &body,
                    from,
                    NodeClass::Leaf,
                ) || fw.stream_id != self.stream_id()
                {
                    return;
                }
                // SECURITY: A forward makes us send a PING to an address the sender
                //           chose. Only a referrer can have named us to a joiner: a
                //           guardian we registered with, or a peer we hold a session
                //           with. Any other sender aims our PING at a third party.
                let forwarder = fw.validation.node_id;
                let referrer = self.dht.registered_with.contains(&forwarder)
                    || self.sessions.get(&from).is_some_and(|s| s.open);
                if !referrer {
                    self.nat.punches_refused += 1;
                    return;
                }
                // RULE: One PING per requester per `PUNCH_INTERVAL`, and a bounded
                //       number of requesters remembered.
                let now = self.now;
                self.nat
                    .punch_answered
                    .retain(|_, t| now.duration_since(*t) < PUNCH_INTERVAL);
                if self.nat.punch_answered.len() >= PUNCH_ANSWERED_MAX
                    || self.nat.punch_answered.contains_key(&fw.requester.node_id)
                {
                    self.nat.punches_refused += 1;
                    return;
                }
                self.nat.punch_answered.insert(fw.requester.node_id, now);
                if let Some(l) = fw.local {
                    self.local_offer(fw.requester.node_id, fw.requester.addr.0, l.0);
                }
                // The PING opens our mapping toward the requester; its PROBE follows.
                // With a local path the PING goes to the local address.
                self.send_ping(fw.requester.addr.0);
            }
        }
    }

    // ------------------------------------------------------------------ local paths

    /// Whether the peer at `addr` shares our public IP and we hold a local address.
    fn same_nat(&self, addr: PeerAddr) -> bool {
        self.params.local_path
            && self.nat.bound_addr.is_some()
            && addr.ip() == self.cfg.addr.ip()
            && addr != self.cfg.addr
    }

    /// Target side: bind an unconfirmed local path to a requester (Ch6 §6.2.3 rule 3).
    fn local_offer(&mut self, node_id: NodeId, public: PeerAddr, local: PeerAddr) {
        // SECURITY: The referrer chose `local`. Send to a private address only, and
        //           only for a requester that claims our own public IP.
        if !self.same_nat(public) || !is_private(local.ip()) || Some(local) == self.nat.bound_addr {
            return;
        }
        // RULE: A confirmed path stays until it expires. An offer does not move it.
        if self
            .nat
            .local_paths
            .get(&public)
            .is_some_and(|p| p.confirmed)
        {
            return;
        }
        self.local_bind(node_id, public, local, false);
    }

    fn local_bind(&mut self, node_id: NodeId, public: PeerAddr, local: PeerAddr, confirmed: bool) {
        // RULE: One local address serves one public address.
        if self.nat.local_in.get(&local).is_some_and(|p| *p != public) {
            return;
        }
        if let Some(old) = self.nat.local_paths.remove(&public) {
            self.nat.local_in.remove(&old.local);
        }
        if self.nat.local_paths.len() >= LOCAL_PATHS_MAX {
            return;
        }
        self.nat.local_paths.insert(
            public,
            LocalPath {
                local,
                node_id,
                confirmed,
                since: self.now,
                last_rx: self.now,
                retried: false,
            },
        );
        self.nat.local_in.insert(local, public);
        self.local_release(public);
        if confirmed {
            self.local_confirmed(public, local);
        }
    }

    /// Whether an output for `to` waits for a local path (Ch6 §6.2.3 rule 8).
    fn local_must_wait(&self, to: PeerAddr) -> bool {
        if !self.same_nat(to)
            || self.nat.local_paths.contains_key(&to)
            || self.nat.local_failed.contains_key(&to)
        {
            return false;
        }
        match self.nat.local_held.get(&to) {
            Some((_, held)) => held.len() < LOCAL_HELD_PER_PEER,
            None => {
                self.nat.local_peers.contains_key(&to)
                    && self.nat.local_held.len() < LOCAL_PATHS_MAX
            }
        }
    }

    /// Keep `o` back if its peer sits behind our NAT and no local path is bound.
    ///
    /// The first output for a peer starts the punch. Returns the output if the
    /// transport must send it now.
    pub(super) fn local_hold(&mut self, o: Output) -> Option<Output> {
        let to = match &o {
            Output::Send {
                to,
                channel: Channel::Udp,
                ..
            } => *to,
            Output::OpenSession(to) => *to,
            _ => return Some(o),
        };
        if !self.local_must_wait(to) {
            return Some(o);
        }
        let now = self.now;
        self.nat
            .local_held
            .entry(to)
            .or_insert_with(|| (now, Vec::new()))
            .1
            .push(o);
        if let Some((rec, _)) = self.nat.local_peers.get(&to).copied() {
            self.punch_if_needed(&rec);
        }
        None
    }

    /// Send what waited for the peer at `public`.
    fn local_release(&mut self, public: PeerAddr) {
        let Some((_, held)) = self.nat.local_held.remove(&public) else {
            return;
        };
        for o in held.into_iter().rev() {
            self.out.push_front(o);
        }
    }

    fn local_confirmed(&mut self, public: PeerAddr, local: PeerAddr) {
        self.nat.local_paths_bound += 1;
        self.emit(Event::LocalPathBound {
            peer: public,
            local,
        });
        // WHY: A session dialed to the public address before the path existed went
        //      nowhere. Dial again over the path.
        if self.sessions.get(&public).is_some_and(|s| !s.open) {
            self.out.push_back(crate::io::Output::OpenSession(public));
        }
    }

    /// The signer of a PING or PONG, if its signature verifies.
    fn ping_signer(&self, frame: &Frame) -> Option<NodeId> {
        let d = bs_crypto::pow::Difficulty {
            c1: self.params.c1,
            c2_min: self.params.c2_min,
        };
        let (vb, ty, body) = match frame {
            Frame::Ping(p) => (
                &p.validation,
                FrameType::PING,
                p.stream_id.as_bytes().to_vec(),
            ),
            Frame::Pong(p) => (&p.validation, FrameType::PONG, p.reflected.to_vec()),
            Frame::CookieEcho(e) => return self.ping_signer(&e.inner),
            _ => return None,
        };
        bs_crypto::Identity::verify_validation_block_unbound(vb, ty, &body, d)
            .ok()
            .map(|_| vb.node_id)
    }

    /// The address the node logic uses for a frame that arrived from `from`.
    ///
    /// A frame from the local address of a bound path counts as a frame from the
    /// public address of the peer. The PING of a target we punched with our local
    /// address binds the path (Ch6 §6.2.3 rules 4 to 6).
    pub(super) fn local_inbound(&mut self, from: PeerAddr, frame: &Frame) -> PeerAddr {
        if let Some(public) = self.nat.local_in.get(&from).copied() {
            let signer = self
                .nat
                .local_paths
                .get(&public)
                .filter(|p| !p.confirmed)
                .and_then(|_| self.ping_signer(frame));
            let now = self.now;
            let mut newly = false;
            if let Some(p) = self.nat.local_paths.get_mut(&public) {
                p.last_rx = now;
                if !p.confirmed && signer == Some(p.node_id) {
                    p.confirmed = true;
                    newly = true;
                }
            }
            if newly {
                self.local_confirmed(public, from);
            }
            return public;
        }
        if self.nat.local_wanted.is_empty()
            || self.nat.bound_addr.is_none()
            || !is_private(from.ip())
        {
            return from;
        }
        // SECURITY: Only the signed PING of a peer we punched binds a path, and
        //           only inside the punch window.
        let Some(signer) = self.ping_signer(frame) else {
            return from;
        };
        let Some((public, at)) = self.nat.local_wanted.get(&signer).copied() else {
            return from;
        };
        if self.now.duration_since(at) > LOCAL_PUNCH_VALIDITY {
            return from;
        }
        self.nat.local_wanted.remove(&signer);
        self.local_bind(signer, public, from, true);
        match self.nat.local_in.get(&from) {
            Some(p) => *p,
            None => from,
        }
    }

    /// The address the node logic uses for a session event of the peer at `peer`.
    pub(super) fn local_canonical(&self, peer: PeerAddr) -> PeerAddr {
        self.nat.local_in.get(&peer).copied().unwrap_or(peer)
    }

    /// The address the transport must use to reach `to`.
    pub(super) fn local_route(&self, to: PeerAddr) -> PeerAddr {
        self.nat.local_paths.get(&to).map(|p| p.local).unwrap_or(to)
    }

    /// Drop unconfirmed and silent local paths (Ch6 §6.2.3 rules 5 and 7).
    fn local_timers(&mut self) {
        let now = self.now;
        let tau = self.params.tau_local;
        // RULE: A punch that bound no path in time ends the wait. The frames go to
        //       the public address, and nothing waits for that peer for τ_local.
        let late: Vec<PeerAddr> = self
            .nat
            .local_held
            .iter()
            .filter(|(_, (since, _))| now.duration_since(*since) >= LOCAL_HOLD)
            .map(|(a, _)| *a)
            .collect();
        for a in late {
            self.nat.local_failed.insert(a, now);
            self.local_release(a);
        }
        self.nat
            .local_failed
            .retain(|_, t| now.duration_since(*t) < tau);
        if self.nat.local_paths.is_empty() {
            return;
        }
        // WHY: One lost PING or PONG leaves the requester with a path and this
        //      node without one. The requester then sends where nothing answers.
        let again: Vec<PeerAddr> = self
            .nat
            .local_paths
            .iter_mut()
            .filter(|(_, p)| {
                !p.confirmed && !p.retried && now.duration_since(p.since) >= LOCAL_RETRY
            })
            .map(|(a, p)| {
                p.retried = true;
                *a
            })
            .collect();
        for a in again {
            self.send_ping(a);
        }
        let dead: Vec<PeerAddr> = self
            .nat
            .local_paths
            .iter()
            .filter(|(_, p)| {
                if p.confirmed {
                    now.duration_since(p.last_rx) > tau
                } else {
                    now.duration_since(p.since) > LOCAL_UNCONFIRMED
                }
            })
            .map(|(a, _)| *a)
            .collect();
        for a in dead {
            if let Some(p) = self.nat.local_paths.remove(&a) {
                self.nat.local_in.remove(&p.local);
            }
        }
    }

    /// A PING from a candidate under probe: the punch landed, PROBE again.
    pub(super) fn reprobe_after_punch(&mut self, from: PeerAddr) {
        let mut again: Vec<(TreeId, PeerRecord)> = Vec::new();
        for t in &mut self.trees {
            if let JoinState::Probing { candidates, .. } = &mut t.join {
                for c in candidates.iter_mut() {
                    if c.record.addr.0 == from && c.response.is_none() {
                        c.probed_at = self.now;
                        again.push((t.id, c.record));
                    }
                }
            }
        }
        for (tree, rec) in again {
            self.send_probe(tree, rec.addr.0);
        }
    }

    /// The address we hold for `id`: a session, a membership record, the routing
    /// table, or the guardian store.
    fn resolve_addr_full(&self, id: &NodeId) -> Option<PeerAddr> {
        if let Some((addr, _)) = self.sessions.iter().find(|(_, s)| s.node_id == Some(*id)) {
            return Some(*addr);
        }
        self.known_record(id).map(|r| r.addr.0)
    }

    /// A record we hold for `id`, from membership, the routing table or the store.
    fn known_record(&self, id: &NodeId) -> Option<PeerRecord> {
        if let Some(a) = self.membership.active.values().find(|a| a.node_id == *id) {
            return Some(a.record);
        }
        if let Some(r) = self.passive.get(id) {
            return Some(*r);
        }
        if let Some(c) = self.dht.table.get(id) {
            return Some(c.record);
        }
        self.dht_stored_record(id)
    }

    /// CONE registrants keep their guardian mappings alive every τ_nat (App D §D.4.14).
    pub(super) fn nat_timers(&mut self) {
        self.reflection_timer();
        self.local_timers();
        // WHY: The uptime criterion flips RELAY_CAPABLE on after the first
        //      registration. The guardians must hold the new bit to name us.
        let capable = self.relay_capable();
        if capable != self.nat.advertised_relay_capable && self.dht.registered.is_some() {
            self.nat.advertised_relay_capable = capable;
            self.dht.registered = None;
            self.register_self();
        }
        if self.reach == Reachability::Cone && self.dht.registered.is_some() {
            let due = self
                .nat
                .next_keepalive
                .map(|t| self.now >= t)
                .unwrap_or(true);
            if due {
                self.nat.next_keepalive = Some(self.now + self.params.tau_nat);
                let guardians = self.dht_registered_addrs();
                for g in guardians {
                    self.send_ping(g);
                }
            }
        }
        // A bound bridge whose child never joined releases its budget.
        let now = self.now;
        let timeout = self.params.bridge_timeout;
        let unused: Vec<(PeerAddr, u8)> = self
            .nat
            .bridges
            .iter()
            .filter(|((addr, t), b)| {
                now.duration_since(b.bound_at) > timeout
                    && !self
                        .trees
                        .get(TreeId(*t).index())
                        .map(|x| x.children.contains_key(addr))
                        .unwrap_or(false)
            })
            .map(|(k, _)| *k)
            .collect();
        for (addr, t) in unused {
            if let Some(client) = self.nat.bridges.get(&(addr, t)).map(|b| b.client) {
                self.emit(Event::BridgeExpired { tree: t, client });
            }
            self.nat_child_removed(addr, TreeId(t));
        }
        // A proposal without an answer: try the next relay.
        let stale: Vec<u8> = self
            .nat
            .requests
            .iter()
            .filter(|(_, r)| self.now.duration_since(r.since) > timeout)
            .map(|(t, _)| *t)
            .collect();
        for t in stale {
            if let Some(r) = self.nat.requests.remove(&t) {
                self.nat.tried_relays.insert(r.relay.node_id);
                self.nat.bridges_rejected += 1;
                self.request_bridge(TreeId(t));
            }
        }
        if self.nat.punched.len() > 256 {
            let now = self.now;
            self.nat
                .punched
                .retain(|_, t| now.duration_since(*t) < Duration::from_secs(10));
        }
    }

    // ------------------------------------------------------------------ bridges: the blocked peer

    /// Whether tree `tree` is served to us through a bridge.
    pub fn bridged_parent(&self, tree: TreeId) -> Option<PeerAddr> {
        self.nat.bridged_parent.get(&tree.0).copied()
    }

    /// No reachable parent for `tree`: ask a RELAY_CAPABLE peer for a bridge.
    pub(super) fn request_bridge(&mut self, tree: TreeId) {
        if self.nat.requests.contains_key(&tree.0) || self.is_source() {
            return;
        }
        // A candidate we already hold and have not tried is asked at once.
        let known: Vec<PeerRecord> = self
            .passive
            .values()
            .chain(self.membership.active.values().map(|a| &a.record))
            .filter(|r| r.flags.relay_capable && !self.nat.tried_relays.contains(&r.node_id))
            .filter(|r| r.node_id != self.node_id())
            .copied()
            .collect();
        // Distinct relays per tree where the sample offers them (Ch1 §1.2.1).
        let used: BTreeSet<PeerAddr> = self.nat.bridged_parent.values().copied().collect();
        let pick = known
            .iter()
            .filter(|r| !used.contains(&r.addr.0))
            .min_by_key(|r| r.node_id)
            .or_else(|| known.iter().min_by_key(|r| r.node_id))
            .copied();
        if let Some(rec) = pick {
            self.propose_bridge(tree, rec);
            return;
        }
        if !self.discovery_inflight {
            self.nat.want_relay = true;
            self.request_discovery(TreeSet::single(tree));
        }
    }

    /// Whether the next GET_PEERS asks for relays, and clears the wish.
    pub(super) fn take_want_relay(&mut self) -> bool {
        std::mem::take(&mut self.nat.want_relay)
    }

    /// Discovery answered: send proposals for trees that wait on a relay.
    pub(super) fn on_relay_records(&mut self, records: &[PeerRecord]) {
        let waiting: Vec<TreeId> = self
            .trees
            .iter()
            .filter(|t| {
                t.wants_parent()
                    && t.parent.is_none()
                    && !self.nat.requests.contains_key(&t.id.0)
                    && self.join_stats[t.id.index()].failed_rounds
                        >= self.params.bridge_after_failed_rounds
            })
            .map(|t| t.id)
            .collect();
        for tree in waiting {
            let pick = records
                .iter()
                .filter(|r| r.flags.relay_capable && !self.nat.tried_relays.contains(&r.node_id))
                .min_by_key(|r| r.node_id)
                .copied();
            if let Some(rec) = pick {
                self.propose_bridge(tree, rec);
            }
        }
    }

    fn propose_bridge(&mut self, tree: TreeId, relay: PeerRecord) {
        let addr = relay.addr.0;
        let open = self.sessions.get(&addr).map(|s| s.open).unwrap_or(false);
        self.nat.requests.insert(
            tree.0,
            BridgeRequest {
                relay,
                sent: false,
                since: self.now,
            },
        );
        self.passive_insert(relay);
        if open {
            self.send_proposal(tree, addr);
        } else {
            self.open_session(addr);
        }
    }

    fn send_proposal(&mut self, tree: TreeId, addr: PeerAddr) {
        if let Some(r) = self.nat.requests.get_mut(&tree.0) {
            r.sent = true;
        }
        let p = RelayProposal {
            target: NodeId::ZERO,
            target_port: 0,
            tree_id: tree,
            bind_flags: 0,
        };
        self.emit(Event::BridgeProposed { tree: tree.0 });
        self.send(addr, Channel::Control, Frame::RelayProposal(p), None);
    }

    /// A session opened: proposals waiting on it go out.
    pub(super) fn nat_session_opened(&mut self, peer: PeerAddr) {
        if self
            .nat
            .ingress_requests
            .get(&peer)
            .map(|(_, sent, _)| !*sent)
            .unwrap_or(false)
        {
            self.send_ingress_proposal(peer);
        }
        let trees: Vec<u8> = self
            .nat
            .requests
            .iter()
            .filter(|(_, r)| !r.sent && r.relay.addr.0 == peer)
            .map(|(t, _)| *t)
            .collect();
        for t in trees {
            self.send_proposal(TreeId(t), peer);
        }
    }

    /// RELAY_BIND from a relay we proposed to.
    pub(super) fn on_relay_bind(&mut self, from: PeerAddr, b: RelayBind) {
        if b.bind_flags & BIND_SOURCE_INGRESS != 0 {
            self.on_ingress_bind(from, b);
            return;
        }
        let tree = b.tree_id;
        let Some(req) = self.nat.requests.remove(&tree.0) else {
            return;
        };
        if req.relay.addr.0 != from || b.client_a != self.node_id() {
            return;
        }
        if b.rejected() {
            self.nat.tried_relays.insert(req.relay.node_id);
            self.nat.bridges_rejected += 1;
            self.emit(Event::BridgeRejected { tree: tree.0 });
            self.request_bridge(tree);
            return;
        }
        if self.trees[tree.index()].parent.is_some() {
            return;
        }
        self.nat.bridged_parent.insert(tree.0, from);
        self.nat.bridges_bound += 1;
        self.emit(Event::BridgeBound {
            tree: tree.0,
            relay: req.relay.node_id,
        });
        // An ordinary join to the relay: it holds a bridge slot for us.
        self.trees[tree.index()].join = JoinState::Idle;
        self.request_next(tree, vec![(req.relay, 0.0, 0, 0.0)], 0);
    }

    /// Our parent in `tree` went away: forget the bridge.
    pub(super) fn nat_parent_lost(&mut self, tree: TreeId, addr: PeerAddr) {
        if self.nat.bridged_parent.get(&tree.0) == Some(&addr) {
            self.nat.bridged_parent.remove(&tree.0);
        }
    }

    // ------------------------------------------------------------------ bridges: the relay

    /// Upload committed to bridges, kbps.
    pub(super) fn bridge_load_kbps(&self) -> u32 {
        self.nat.bridges.values().map(|b| b.kbps).sum()
    }

    /// Upload a bridge in `tree` costs, kbps: the stripe times Ω.
    fn bridge_cost_kbps(&self, tree: TreeId) -> u32 {
        let b_m = self
            .tree_info(tree)
            .map(|t| t.bitrate_kbps as u32)
            .unwrap_or(0);
        let omega = (1.0 + self.params.default_parity as f64 / bs_wire::consts::K_BLOCK as f64)
            * (1.0 + self.params.f_frame);
        (b_m as f64 * omega) as u32
    }

    /// Upload promised to proposals accepted but not yet bound, kbps.
    fn pending_bridge_kbps(&self) -> u32 {
        self.nat
            .pending_bridges
            .iter()
            .map(|(_, _, t)| self.bridge_cost_kbps(*t))
            .sum()
    }

    /// Whether one more bridge in `tree` fits the bridge budget (Ch6 §6.3.1).
    fn bridge_affordable(&self, tree: TreeId) -> bool {
        let budget = self.params.bridge_budget_share
            * (1.0 - self.params.r_pull)
            * self.cfg.upload_kbps as f64;
        let committed = self.bridge_load_kbps() + self.pending_bridge_kbps();
        (committed + self.bridge_cost_kbps(tree)) as f64 <= budget
    }

    /// Bridges served in `tree`.
    pub(super) fn bridge_count(&self, tree: TreeId) -> u16 {
        self.nat
            .bridges
            .keys()
            .filter(|(_, t)| *t == tree.0)
            .count() as u16
    }

    /// Whether `from` holds a bridge slot in `tree`.
    pub fn is_bridge_child(&self, from: PeerAddr, tree: TreeId) -> bool {
        self.nat.bridges.contains_key(&(from, tree.0))
    }

    /// Whether this node is bridged in any tree.
    pub fn is_bridged(&self) -> bool {
        !self.nat.bridged_parent.is_empty()
    }

    /// RELAY_PROPOSAL from a NAT-blocked peer (Ch6 §6.3.1).
    pub(super) fn on_relay_proposal(&mut self, from: PeerAddr, p: RelayProposal) {
        if p.bind_flags & BIND_SOURCE_INGRESS != 0 {
            self.on_ingress_proposal(from);
            return;
        }
        let Some(client) = self.sessions.get(&from).and_then(|s| s.node_id) else {
            return;
        };
        let tree = p.tree_id;
        let idx = tree.index();
        let cost = self.bridge_cost_kbps(tree);
        // RULE: Bridges take at most half of the tree budget (Ch6 §6.3.1). A relay
        //       without a slot in the tree binds nothing.
        let affordable = self.relay_capable()
            && idx < self.trees.len()
            && tree.is_tree()
            && cost > 0
            && self.bridge_affordable(tree);
        if !affordable {
            self.send_bind(from, client, tree, true);
            return;
        }
        if self.trees[idx].parent.is_some() && self.trees[idx].verified_segments > 0 {
            self.bind_bridge(from, client, tree, cost);
            return;
        }
        // We do not hold this tree yet: join it, then bind.
        self.nat.pending_bridges.push((client, from, tree));
        if !self.trees[idx].bridging {
            self.trees[idx].bridging = true;
            if !self.trees[idx].join.is_active() && self.trees[idx].parent.is_none() {
                self.begin_probing(tree);
            }
        }
    }

    fn bind_bridge(&mut self, from: PeerAddr, client: NodeId, tree: TreeId, kbps: u32) {
        self.nat.bridges.insert(
            (from, tree.0),
            Bridge {
                client,
                kbps,
                bound_at: self.now,
            },
        );
        self.recompute_slots();
        self.emit(Event::BridgeServed {
            tree: tree.0,
            client,
        });
        self.send_bind(from, client, tree, false);
    }

    fn send_bind(&mut self, to: PeerAddr, client: NodeId, tree: TreeId, reject: bool) {
        let parent = self
            .trees
            .get(tree.index())
            .and_then(|t| t.parent.as_ref().map(|p| p.node_id));
        let b = RelayBind {
            client_a: client,
            client_b: parent.unwrap_or(NodeId::ZERO),
            tree_id: tree,
            bind_flags: if reject { BIND_REJECTED } else { 0 },
        };
        self.send(to, Channel::Control, Frame::RelayBind(b), None);
    }

    /// We attached in `tree`: bind the proposals that waited for it.
    pub(super) fn nat_attached(&mut self, tree: TreeId) {
        let pending: Vec<(NodeId, PeerAddr, TreeId)> = self
            .nat
            .pending_bridges
            .iter()
            .filter(|(_, _, t)| *t == tree)
            .copied()
            .collect();
        self.nat.pending_bridges.retain(|(_, _, t)| *t != tree);
        for (client, addr, t) in pending {
            // RULE: Check the budget again. Proposals queued while we had no parent
            //       can exceed it by the time the tree is held.
            if self.bridge_affordable(t) {
                let cost = self.bridge_cost_kbps(t);
                self.bind_bridge(addr, client, t, cost);
            } else {
                self.send_bind(addr, client, t, true);
            }
        }
    }

    /// A bridge child left: release its budget.
    pub(super) fn nat_child_removed(&mut self, addr: PeerAddr, tree: TreeId) {
        if self.nat.bridges.remove(&(addr, tree.0)).is_some() {
            if self.bridge_count(tree) == 0 && !self.trees[tree.index()].subscribed {
                self.trees[tree.index()].bridging = false;
            }
            self.recompute_slots();
        }
    }

    /// Ask for a bridge in `tree` now (a test hook; silent rounds decide this in production).
    #[doc(hidden)]
    pub fn force_bridge(&mut self, tree: TreeId) {
        self.request_bridge(tree);
    }

    /// Records with a remembered referrer.
    #[doc(hidden)]
    pub fn referrer_count(&self) -> usize {
        self.nat.referrers.len()
    }

    /// Counters for reports.
    pub fn nat_counters(&self) -> (u64, u64, u64, u64) {
        (
            self.nat.punches_sent,
            self.nat.punches_forwarded,
            self.nat.bridges_bound,
            self.nat.bridges_rejected,
        )
    }

    /// Our reachability.
    pub fn reachability(&self) -> Reachability {
        self.reach
    }

    /// When the wait for a second reflection ends, if a wait is active.
    pub(super) fn nat_next_timer(&self) -> Option<Instant> {
        let hold = self
            .nat
            .local_held
            .values()
            .map(|(since, _)| *since + LOCAL_HOLD)
            .chain(
                self.nat
                    .local_paths
                    .values()
                    .filter(|p| !p.confirmed)
                    .map(|p| {
                        p.since
                            + if p.retried {
                                LOCAL_UNCONFIRMED
                            } else {
                                LOCAL_RETRY
                            }
                    }),
            )
            .min();
        match (self.nat.reflection_deadline, hold) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}
