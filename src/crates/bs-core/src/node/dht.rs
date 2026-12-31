//! DHT integration (Ch2): bootstrap, S/Kademlia lookups, guardian storage for our
//! stream, registration and the publisher's `STORE_RECORD` loop. Pure structures
//! live in [`crate::dht`]; this file is the RPC and timer glue on [`Node`].

use std::collections::{BTreeMap, BTreeSet};

use bs_crypto::Signer;
use bs_wire::frames::{
    FindFrame, FindRequest, FindResponse, FindResult, GetPeers, GetPeersFrame, GetPeersResponse,
    Pong, RegisterPeer, StoreRecord, StoreRecordAck, ACK_TREES,
};
use bs_wire::{
    Frame, FrameType, NodeClass, NodeId, PeerFlags, PeerRecord, Reachability, StreamRecord,
    TreeSet, WireAddr,
};
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};

use super::{Lifecycle, Node};
use crate::dht::{in_register_sample, stream_key, Key, Lookup, LookupKind, Purpose, RoutingTable};
use crate::io::{Channel, Event, Output, PeerAddr};
use crate::time::{Duration, Instant};

/// How long after a request its late answer is still used to learn contacts.
///
/// WHY: A contact behind a saturated uplink answers after the RPC timeout. A joiner
///      that discards those answers keeps re-asking the one contact it knows.
const LATE_ANSWER_WINDOW: Duration = Duration::from_secs(5);
/// How long a guardian lookup waits for each answer.
///
/// WHY: The uplink queue of a loaded source delays each request by more than the RPC
///      timeout. With that timeout no answer counts, and the source finds no
///      guardian. No viewer waits for a guardian lookup, so it can be slow.
const GUARDIAN_ANSWER_WAIT: Duration = Duration::from_secs(2);
/// Registrations a guardian holds, as a multiple of the sample target `N_0`.
///
/// WHY: The sample exponent follows the swarm size with a delay of one Stream
///      Record, so an honest sample can pass `N_0` for a time.
const REGISTRATIONS_PER_N0: usize = 4;
/// The sample of RELAY_CAPABLE registrants is this many powers of two denser.
const RELAY_CAPABLE_DENSER_LOG2: u8 = 3;
/// First delay before the self-lookup is retried while the table is empty.
const BOOTSTRAP_RETRY_MIN: Duration = Duration::from_secs(2);
/// Longest delay between self-lookup retries while the table is empty.
const BOOTSTRAP_RETRY_MAX: Duration = Duration::from_secs(30);

/// How a node finds peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryMode {
    /// The real S/Kademlia DHT over plain-UDP frames (Ch2).
    #[default]
    Dht,
    /// The simulator's oracle answers `Output::Discover` (M1 stand-in).
    Oracle,
}

/// A registration held by this node as a guardian.
#[derive(Debug, Clone)]
struct Reg {
    record: PeerRecord,
    last_seen: Instant,
}

/// Guardian-side storage for one stream (Ch2 §2.3.2).
#[derive(Debug, Default)]
pub struct GuardianStore {
    regs: BTreeMap<NodeId, Reg>,
    /// Latest accepted Stream Record.
    pub record: Option<StreamRecord>,
    /// When `record` was last written; the record expires `tau_ttl` later.
    record_at: Option<Instant>,
    /// Distinct GET_PEERS senders in the last 10 s and their starved bits.
    queriers: BTreeMap<NodeId, (Instant, TreeSet)>,
    /// Queries served.
    pub queries: u64,
    /// Registrations accepted.
    pub registrations: u64,
}

impl GuardianStore {
    fn register(&mut self, record: PeerRecord, now: Instant) {
        self.regs.insert(
            record.node_id,
            Reg {
                record,
                last_seen: now,
            },
        );
    }

    fn set_record(&mut self, record: StreamRecord, now: Instant) {
        self.record = Some(record);
        self.record_at = Some(now);
    }

    fn expire(&mut self, now: Instant, ttl: Duration) {
        self.regs
            .retain(|_, r| now.duration_since(r.last_seen) < ttl);
        // WHY: A live publisher rewrites the record every segment, so a record older
        //      than the TTL belongs to a dead run. A restarted publisher numbers its
        //      records from 1 again. Without expiry the stale record wins the version
        //      check and is served until the process ends.
        if self.record_at.is_some_and(|t| now.duration_since(t) >= ttl) {
            self.record = None;
            self.record_at = None;
        }
        self.queriers
            .retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(10));
    }

    fn active(&self, now: Instant, window: Duration) -> impl Iterator<Item = &PeerRecord> {
        self.regs
            .values()
            .filter(move |r| now.duration_since(r.last_seen) < window)
            .map(|r| &r.record)
    }

    fn counts(&self, now: Instant, window: Duration) -> (u32, u32, [u16; ACK_TREES]) {
        let mut active = 0u32;
        let mut relay = 0u32;
        let mut per_tree = [0u16; ACK_TREES];
        for r in self.active(now, window) {
            active += 1;
            if r.node_class == NodeClass::Relay {
                relay += 1;
                for (m, c) in per_tree.iter_mut().enumerate() {
                    if r.assigned_trees.contains(bs_wire::TreeId(m as u8 + 1)) {
                        *c = c.saturating_add(1);
                    }
                }
            }
        }
        (active, relay, per_tree)
    }

    fn query_counts(&self) -> (u16, [u16; ACK_TREES]) {
        let mut starved = [0u16; ACK_TREES];
        for (_, s) in self.queriers.values() {
            for (m, c) in starved.iter_mut().enumerate() {
                if s.contains(bs_wire::TreeId(m as u8 + 1)) {
                    *c = c.saturating_add(1);
                }
            }
        }
        (self.queriers.len().min(u16::MAX as usize) as u16, starved)
    }
}

/// An in-progress discovery (`GET_PEERS` round).
#[derive(Debug)]
struct DiscoveryRun {
    wanted: TreeSet,
    starved: TreeSet,
    /// Guardian lookup this run waits for.
    lookup: Option<u32>,
    /// GET_PEERS targets asked, and the deadline for their answers.
    asked: usize,
    deadline: Option<Instant>,
    responses: Vec<GetPeersResponse>,
}

/// DHT state on a node.
pub struct DhtState {
    /// Discovery mode.
    pub mode: DiscoveryMode,
    /// Bootstrap contacts (Ch2 §2.1.3 step 1).
    pub bootstrap: Vec<PeerAddr>,
    /// The k-buckets.
    pub table: RoutingTable,
    lookups: Vec<Lookup>,
    next_lookup_id: u32,
    /// Contacts pinged before insertion (Ch2 §2.3.2 rule 1).
    pending_pings: BTreeMap<PeerAddr, (Option<PeerRecord>, Instant)>,
    self_lookup_started: bool,
    /// The self-lookup can go out: a seed reflected our address, or the node states
    /// its reachability and waits for no reflection.
    seeds_answered: bool,
    next_bootstrap: Option<Instant>,
    /// Delay before the next self-lookup retry; doubles per retry up to
    /// `BOOTSTRAP_RETRY_MAX`.
    bootstrap_backoff: Duration,
    /// The guardians of `K_s` from the last full lookup (registration targets).
    pub guardians: Vec<PeerRecord>,
    guardians_at: Option<Instant>,
    /// Whether the last guardian lookup found another set than the one before.
    guardians_moved: bool,
    /// Whether a full guardian lookup is running.
    guardians_lookup: Option<u32>,
    /// Record holders reached by the last discovery lookup (`GET_PEERS` targets).
    holders: Vec<PeerRecord>,
    discovery: Option<DiscoveryRun>,
    /// Guardian storage for our stream.
    pub store: GuardianStore,
    next_register: Option<Instant>,
    pub(super) registered: Option<PeerRecord>,
    /// Retry of the initial discovery while no Stream Record has arrived.
    next_discovery_retry: Option<Instant>,
    /// FIND requests sent, by target, so an answer after the timeout still teaches us.
    find_asked: BTreeMap<PeerAddr, (PeerRecord, Instant)>,
    /// GET_PEERS requests sent, by target, so a late answer is still used.
    peers_asked: BTreeMap<PeerAddr, Instant>,
    /// Guardians that hold our current registration.
    pub(super) registered_with: BTreeSet<NodeId>,
    /// Their addresses, for the CONE keep-alive.
    registered_addrs: Vec<PeerAddr>,
    /// STORE_RECORD_ACKs collected since the last record (publisher).
    acks: Vec<StoreRecordAck>,
    /// Addresses the last STORE_RECORD went to that did not answer yet.
    store_asked: BTreeSet<PeerAddr>,
    /// Counters.
    pub rpc_sent: u64,
    /// Counters.
    pub rpc_served: u64,
    /// Lookups completed.
    pub lookups_done: u64,
}

impl DhtState {
    /// New state for `local`.
    pub fn new(local: NodeId, mode: DiscoveryMode, bootstrap: Vec<PeerAddr>, k: usize) -> Self {
        Self {
            mode,
            bootstrap,
            table: RoutingTable::new(local, k),
            lookups: Vec::new(),
            next_lookup_id: 1,
            pending_pings: BTreeMap::new(),
            self_lookup_started: false,
            seeds_answered: false,
            next_bootstrap: None,
            bootstrap_backoff: BOOTSTRAP_RETRY_MIN,
            guardians: Vec::new(),
            guardians_at: None,
            guardians_moved: false,
            guardians_lookup: None,
            holders: Vec::new(),
            discovery: None,
            store: GuardianStore::default(),
            next_register: None,
            registered: None,
            next_discovery_retry: None,
            find_asked: BTreeMap::new(),
            peers_asked: BTreeMap::new(),
            registered_with: BTreeSet::new(),
            registered_addrs: Vec::new(),
            acks: Vec::new(),
            store_asked: BTreeSet::new(),
            rpc_sent: 0,
            rpc_served: 0,
            lookups_done: 0,
        }
    }
}

fn usable_contact(r: &PeerRecord) -> bool {
    r.node_class == NodeClass::Relay && r.flags.reachability != Reachability::Symmetric
}

fn median(v: &mut [u32]) -> Option<u32> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[v.len() / 2])
}

impl Node {
    // ------------------------------------------------------------------ accessors

    /// Contacts in the routing table.
    pub fn dht_contacts(&self) -> usize {
        self.dht.table.len()
    }
    /// Registrations this node holds as a guardian.
    pub fn dht_registrations(&self) -> usize {
        self.dht.store.regs.len()
    }
    /// DHT RPCs answered.
    pub fn dht_rpc_served(&self) -> u64 {
        self.dht.rpc_served
    }
    /// Discovery mode.
    pub fn discovery_mode(&self) -> DiscoveryMode {
        self.dht.mode
    }
    /// The routing table's contacts (records), for invariant checks.
    pub fn dht_contact_records(&self) -> Vec<PeerRecord> {
        self.dht.table.contacts().map(|c| c.record).collect()
    }

    fn k_s(&self) -> Key {
        stream_key(&self.stream_id())
    }

    /// Only reachable relay-class nodes answer DHT RPCs (Ch2 §2.3.2 rule 1).
    pub(super) fn serves_dht(&self) -> bool {
        self.dht.mode == DiscoveryMode::Dht && usable_contact(&self.peer_record())
    }

    // ------------------------------------------------------------------ bootstrap

    /// Bootstrap (Ch2 §2.1.3, A.1): a node that detects its reachability PINGs the
    /// seeds, and the first PONG starts the self-lookup. A node that states its
    /// reachability starts the self-lookup at once. The answers fill the first buckets.
    pub(super) fn dht_start(&mut self) {
        if self.dht.mode != DiscoveryMode::Dht {
            return;
        }
        if !self.dht.self_lookup_started && !self.dht.bootstrap.is_empty() {
            self.dht.self_lookup_started = true;
            if self.cfg.reachability.is_some() {
                // WHY: A stated reachability never rebinds, so no reflection changes
                //      the block the self-lookup carries. The PING costs one round trip.
                self.dht.seeds_answered = true;
                let me = self.node_id().0;
                self.start_lookup(me, LookupKind::Node, Purpose::SelfLookup, 0);
            } else {
                self.dht_ping_seeds();
            }
            self.dht.next_bootstrap = Some(self.now + Duration::from_secs(1));
        }
    }

    /// PING every seed. The PONG reflects our address and starts the self-lookup.
    ///
    /// WHY: A viewer behind a NAT binds its identity to the address it knows, not
    ///      the one the seeds observe. A seed verifies FIND_NODE against the source
    ///      address and drops a block bound to the wrong one. The PONG arrives
    ///      before the first FIND_NODE, so `maybe_rebind` runs first.
    fn dht_ping_seeds(&mut self) {
        for a in self.dht.bootstrap.clone() {
            self.send_ping(a);
        }
    }

    /// Address-only placeholders for the seeds; a FIND answer supplies the real id.
    fn seed_records(&self) -> Vec<PeerRecord> {
        self.dht
            .bootstrap
            .iter()
            .filter(|a| **a != self.cfg.addr)
            .map(|a| {
                let mut h = Vec::with_capacity(40);
                h.extend_from_slice(b"seed:");
                h.extend_from_slice(a.to_string().as_bytes());
                PeerRecord {
                    node_id: NodeId(bs_crypto::blake3_hash(&h).0),
                    node_class: NodeClass::Relay,
                    assigned_trees: TreeSet::EMPTY,
                    flags: PeerFlags::PUBLIC,
                    addr: WireAddr(*a),
                }
            })
            .collect()
    }

    /// Whether a PING to `addr` waits for its PONG: a ping-before-insert, or the
    /// PING to a seed that did not answer yet.
    pub(super) fn dht_ping_pending(&self, addr: PeerAddr) -> bool {
        self.dht.pending_pings.contains_key(&addr)
            || (self.dht.self_lookup_started
                && !self.dht.seeds_answered
                && self.dht.bootstrap.contains(&addr))
    }

    fn dht_ping(&mut self, addr: PeerAddr, rec: Option<PeerRecord>) {
        if self.dht.pending_pings.contains_key(&addr) {
            return;
        }
        self.dht.pending_pings.insert(addr, (rec, self.now));
        self.send_ping(addr);
    }

    /// A candidate contact learned from a record: ping before insertion.
    fn dht_learn(&mut self, rec: PeerRecord) {
        if rec.node_id == self.node_id() || !usable_contact(&rec) {
            return;
        }
        if self.dht.table.contains(&rec.node_id) {
            self.dht.table.touch(&rec.node_id, self.now);
            return;
        }
        if self.dht.table.has_room(&rec.node_id) {
            self.dht_ping(rec.addr.0, Some(rec));
        }
    }

    /// A contact that just answered one of our RPCs is reachable: insert directly.
    fn dht_insert_responsive(&mut self, rec: PeerRecord) {
        if rec.node_id != self.node_id() && usable_contact(&rec) {
            let cap = self.prefix_cap(self.params.dht_k);
            self.dht.table.insert(rec, self.now, cap);
        }
    }

    /// PONG hook: start the self-lookup on the first verified seed answer, and
    /// complete a ping-before-insert. Runs after the reflection was applied to our
    /// address.
    pub(super) fn dht_on_pong(&mut self, from: PeerAddr, p: &Pong, verified: bool) {
        // RULE: Accept the seed's PONG however late it arrives. A seed behind a
        //       saturated uplink answers after the RPC timeout.
        if verified
            && self.dht.self_lookup_started
            && !self.dht.seeds_answered
            && self.dht.bootstrap.contains(&from)
        {
            self.dht.seeds_answered = true;
            let me = self.node_id().0;
            self.start_lookup(me, LookupKind::Node, Purpose::SelfLookup, 0);
        }
        let Some((rec, _)) = self.dht.pending_pings.remove(&from) else {
            return;
        };
        let Some(rec) = rec else { return };
        if rec.node_id != self.node_id() && rec.node_id == p.validation.node_id {
            let cap = self.prefix_cap(self.params.dht_k);
            self.dht.table.insert(rec, self.now, cap);
        }
    }

    // ------------------------------------------------------------------ lookups

    pub(super) fn start_lookup(
        &mut self,
        target: Key,
        kind: LookupKind,
        purpose: Purpose,
        stop_at_holders: usize,
    ) -> Option<u32> {
        let exclude = BTreeSet::from([self.node_id()]);
        let mut seeds = self.dht.table.closest(&target, self.params.dht_k, &exclude);
        if seeds.is_empty() {
            seeds = self.seed_records();
        }
        if seeds.is_empty() {
            return None;
        }
        let id = self.dht.next_lookup_id;
        self.dht.next_lookup_id += 1;
        let mut l = Lookup::new(
            id,
            self.node_id(),
            target,
            kind,
            purpose,
            seeds,
            self.params.dht_alpha,
            self.params.dht_k,
            self.now,
        );
        l.stop_at_holders = stop_at_holders;
        self.dht.lookups.push(l);
        self.dht_drive_lookups();
        Some(id)
    }

    fn send_find(&mut self, to: PeerAddr, kind: LookupKind, target: Key) {
        let ty = match kind {
            LookupKind::Node => FrameType::FIND_NODE,
            LookupKind::Value => FrameType::FIND_VALUE,
        };
        let vb = self.validation_block(to, ty, &target);
        let req = FindFrame::Request(FindRequest {
            validation: vb,
            target: NodeId(target),
        });
        let f = match kind {
            LookupKind::Node => Frame::FindNode(req),
            LookupKind::Value => Frame::FindValue(req),
        };
        self.dht.rpc_sent += 1;
        self.send(to, Channel::Udp, f, None);
    }

    fn dht_drive_lookups(&mut self) {
        let now = self.now;
        let timeout = self.params.dht_rpc_timeout;
        let mut sends: Vec<(PeerRecord, LookupKind, Key)> = Vec::new();
        for l in &mut self.dht.lookups {
            let wait = match l.purpose {
                Purpose::Guardians => GUARDIAN_ANSWER_WAIT,
                _ => timeout,
            };
            for rec in l.poll(now, wait) {
                sends.push((rec, l.kind, l.target));
            }
        }
        for (rec, kind, target) in sends {
            // RULE: Keep the first unanswered send time. A repeat ask must not restart
            //       the eviction clock, or a contact asked every second never expires.
            let since = self
                .dht
                .find_asked
                .get(&rec.addr.0)
                .map_or(now, |(_, t)| *t);
            self.dht.find_asked.insert(rec.addr.0, (rec, since));
            self.send_find(rec.addr.0, kind, target);
        }
        let done: Vec<Lookup> = {
            let (done, rest): (Vec<Lookup>, Vec<Lookup>) = std::mem::take(&mut self.dht.lookups)
                .into_iter()
                .partition(|l| l.is_done());
            self.dht.lookups = rest;
            done
        };
        for l in done {
            self.dht_finish_lookup(l);
        }
    }

    fn dht_finish_lookup(&mut self, l: Lookup) {
        self.dht.lookups_done += 1;
        let ms = self
            .now
            .duration_since(l.started)
            .as_millis()
            .min(u32::MAX as u64) as u32;
        self.emit(Event::DhtLookup {
            purpose: l.purpose.label(),
            hops: l.hops(),
            queried: l.queried,
            found: l.responders().min(u16::MAX as usize) as u16,
            ms,
        });
        match l.purpose {
            Purpose::SelfLookup => {}
            Purpose::Discovery => {
                // The guardians reached are the record holders; fall back to the closest
                // responders when nobody holds the record yet (a swarm before its first
                // STORE_RECORD).
                self.dht.holders = if l.holders.is_empty() {
                    l.result()
                } else {
                    l.holders.clone()
                };
                let waiting = self
                    .dht
                    .discovery
                    .as_ref()
                    .map(|d| d.lookup == Some(l.id))
                    .unwrap_or(false);
                if waiting {
                    if let Some(d) = self.dht.discovery.as_mut() {
                        d.lookup = None;
                    }
                    self.dht_send_get_peers();
                }
                // Refresh the full guardian set in the background for registration.
                let stale = self
                    .dht
                    .guardians_at
                    .map(|t| self.now.duration_since(t) >= self.params.dht_guardian_cache)
                    .unwrap_or(true);
                if stale && self.dht.guardians_lookup.is_none() {
                    let ks = self.k_s();
                    self.dht.guardians_lookup =
                        self.start_lookup(ks, LookupKind::Node, Purpose::Guardians, 0);
                }
            }
            Purpose::Resolve => {}
            Purpose::Guardians => {
                // RULE: Keep the last set if nobody answered.
                let found = l.result();
                if !found.is_empty() {
                    let known: BTreeSet<NodeId> =
                        self.dht.guardians.iter().map(|g| g.node_id).collect();
                    self.dht.guardians_moved = found.iter().any(|g| !known.contains(&g.node_id));
                    self.dht.guardians = found;
                }
                self.dht.guardians_at = Some(self.now);
                self.dht.guardians_lookup = None;
                // WHY: The first registration went to the few contacts known at join.
                //      A guardian found later must hold the record too. Otherwise the
                //      counts the source sizes the forest on stay low for 90 s.
                let untold = self
                    .dht
                    .guardians
                    .iter()
                    .any(|g| !self.dht.registered_with.contains(&g.node_id));
                if (self.dht.registered.is_none() || untold) && self.matrix.is_some() {
                    self.dht.registered = None;
                    self.register_self();
                }
            }
        }
    }

    fn dht_on_find_response(&mut self, from: PeerAddr, resp: FindResponse) {
        let Some(idx) = self.dht.lookups.iter().position(|l| l.awaits(from)) else {
            self.dht_on_late_find_response(from, resp);
            return;
        };
        self.dht.find_asked.remove(&from);
        let (nodes, value) = match resp.result {
            FindResult::Nodes(v) => (v, None),
            FindResult::Value(s) => (Vec::new(), Some(*s)),
        };
        self.note_local_peers(&nodes, from);
        // The responder answered: it is reachable and belongs in the table.
        let mut responder_rec = self.dht.lookups[idx].outstanding_record(from);
        let learned = self.dht.lookups[idx]
            .on_response(from, resp.responder, nodes.clone(), value, self.now)
            .unwrap_or_default();
        if let Some(r) = responder_rec.as_mut() {
            r.node_id = resp.responder;
            // Prefer the responder's own record if it named itself (class, trees, flags).
            if let Some(own) = nodes.iter().find(|n| n.node_id == resp.responder) {
                *r = *own;
            }
            self.dht_insert_responsive(*r);
        }
        for r in learned {
            self.dht_learn(r);
        }
        self.dht_drive_lookups();
    }

    /// Learn from a FIND answer that came after its lookup gave up on the contact.
    ///
    /// The answer counts if the request went out within `LATE_ANSWER_WINDOW`.
    fn dht_on_late_find_response(&mut self, from: PeerAddr, resp: FindResponse) {
        let Some((mut rec, sent)) = self.dht.find_asked.remove(&from) else {
            return;
        };
        if self.now.duration_since(sent) > LATE_ANSWER_WINDOW {
            return;
        }
        let nodes = match resp.result {
            FindResult::Nodes(v) => v,
            FindResult::Value(_) => Vec::new(),
        };
        rec.node_id = resp.responder;
        if let Some(own) = nodes.iter().find(|n| n.node_id == resp.responder) {
            rec = *own;
        }
        self.dht_insert_responsive(rec);
        for n in nodes {
            self.dht_learn(n);
        }
    }

    // ------------------------------------------------------------------ discovery (GET_PEERS)

    /// DHT-mode `request_discovery`: resolve the guardians of `K_s`, then ask α of them.
    pub(super) fn dht_discover(&mut self, wanted: TreeSet, starved: TreeSet) {
        self.dht.discovery = Some(DiscoveryRun {
            wanted,
            starved,
            lookup: None,
            asked: 0,
            deadline: None,
            responses: Vec::new(),
        });
        let fresh = self
            .dht
            .guardians_at
            .map(|t| self.now.duration_since(t) < self.params.dht_guardian_cache)
            .unwrap_or(false);
        // WHY: A viewer with no Stream Record asked nodes that do not hold it. The
        //      same nodes stay in the cache, so only a new lookup can find a holder.
        if fresh && !self.dht.guardians.is_empty() && self.matrix.is_some() {
            self.dht_send_get_peers();
        } else {
            self.dht_begin_guardian_lookup();
        }
    }

    fn dht_begin_guardian_lookup(&mut self) {
        let ks = self.k_s();
        let alpha = self.params.dht_alpha.max(1);
        if let Some(id) = self.start_lookup(ks, LookupKind::Value, Purpose::Discovery, alpha) {
            if let Some(d) = self.dht.discovery.as_mut() {
                d.lookup = Some(id);
            }
        } else if let Some(d) = self.dht.discovery.as_mut() {
            // WHY: Nobody to ask yet. The run ends on the timer, never here. A
            //      synchronous end re-enters the join that asked. On a node with no
            //      contact (the DHT seed) that loop has no bound.
            d.deadline = Some(self.now + self.params.dht_rpc_timeout);
        }
    }

    fn dht_send_get_peers(&mut self) {
        let Some(d) = self.dht.discovery.as_ref() else {
            return;
        };
        let (wanted, starved) = (d.wanted, d.starved);
        let me = self.node_id();
        let mut targets: Vec<PeerAddr> = self
            .dht
            .holders
            .iter()
            .filter(|g| g.node_id != me)
            .map(|g| g.addr.0)
            .collect();
        if targets.is_empty() {
            targets = self
                .dht
                .guardians
                .iter()
                .filter(|g| g.node_id != me)
                .map(|g| g.addr.0)
                .collect();
        }
        if targets.is_empty() {
            let exclude = BTreeSet::from([self.node_id()]);
            let ks = self.k_s();
            targets = self
                .dht
                .table
                .closest(&ks, self.params.dht_alpha, &exclude)
                .iter()
                .map(|r| r.addr.0)
                .collect();
        }
        targets.shuffle(&mut self.rng);
        targets.truncate(self.params.dht_alpha.max(1));
        if targets.is_empty() {
            self.dht_finish_discovery();
            return;
        }
        let sid = self.stream_id();
        let mut body = Vec::with_capacity(36);
        body.extend_from_slice(sid.as_bytes());
        body.push(starved.0);
        body.push(wanted.0);
        let want_relay = self.take_want_relay();
        body.push(want_relay as u8);
        body.push(0);
        for to in &targets {
            let vb = self.validation_block(*to, FrameType::GET_PEERS, &body);
            let f = GetPeers {
                validation: vb,
                stream_id: sid,
                starved_trees: starved,
                wanted_trees: wanted,
                want_relay_capable: want_relay,
            };
            self.dht.rpc_sent += 1;
            self.send(
                *to,
                Channel::Udp,
                Frame::GetPeers(GetPeersFrame::Request(f)),
                None,
            );
        }
        for to in &targets {
            self.dht.peers_asked.insert(*to, self.now);
        }
        if let Some(d) = self.dht.discovery.as_mut() {
            d.asked = targets.len();
            d.deadline = Some(self.now + self.params.dht_rpc_timeout);
        }
    }

    fn dht_on_get_peers_response(&mut self, from: PeerAddr, r: GetPeersResponse) {
        // SECURITY: The response is unsigned. Only an address asked in the open round
        //           or inside the late window answers, once. A round that asked no
        //           address takes no answer.
        let Some(asked_at) = self.dht.peers_asked.remove(&from) else {
            return;
        };
        self.note_referrer(&r.records, from);
        if let Some(d) = self.dht.discovery.as_mut() {
            if d.deadline.is_some() {
                d.responses.push(r);
                if d.responses.len() >= d.asked {
                    self.dht_finish_discovery();
                }
                return;
            }
        }
        // A late answer to a run that already gave up is still the swarm's answer.
        if self.now.duration_since(asked_at) > LATE_ANSWER_WINDOW {
            return;
        }
        for rec in &r.records {
            self.dht_learn(*rec);
        }
        self.on_discovered(r.records, r.stream_record);
    }

    fn dht_finish_discovery(&mut self) {
        let Some(d) = self.dht.discovery.take() else {
            return;
        };
        let mut seen = BTreeSet::new();
        let mut records = Vec::new();
        let mut sr: Option<StreamRecord> = None;
        for resp in d.responses {
            for r in resp.records {
                if seen.insert(r.node_id) {
                    records.push(r);
                }
            }
            if let Some(s) = resp.stream_record {
                if sr
                    .as_ref()
                    .map(|c| s.manifest_version > c.manifest_version)
                    .unwrap_or(true)
                {
                    sr = Some(s);
                }
            }
        }
        for r in &records {
            self.dht_learn(*r);
        }
        self.on_discovered(records, sr);
    }

    /// RELAY_CAPABLE registrations we hold as a guardian.
    pub(super) fn dht_relay_capable_records(&self) -> Vec<PeerRecord> {
        self.dht
            .store
            .regs
            .values()
            .map(|r| r.record)
            .filter(|r| r.flags.relay_capable)
            .collect()
    }

    /// A registration we hold as a guardian.
    pub(super) fn dht_stored_record(&self, id: &NodeId) -> Option<PeerRecord> {
        self.dht.store.regs.get(id).map(|r| r.record)
    }

    /// The guardians our registration went to.
    pub(super) fn dht_registered_addrs(&self) -> Vec<PeerAddr> {
        self.dht.registered_addrs.clone()
    }

    // ------------------------------------------------------------------ registration

    /// Register (or refresh) our record: with the oracle in oracle mode, with the
    /// guardians of `K_s` in DHT mode (Ch2 §2.3.2).
    pub(super) fn register_self(&mut self) {
        let rec = self.peer_record();
        if self.dht.mode == DiscoveryMode::Oracle {
            self.out.push_back(Output::Register(rec));
            return;
        }
        // Refresh every τ_ttl/2 and immediately on a change of class, trees or flags
        // (Ch2 §2.3.2 step 4); an unchanged record inside the window is not re-sent.
        let due = self
            .dht
            .next_register
            .map(|t| self.now >= t)
            .unwrap_or(true);
        if self.dht.registered == Some(rec) && !due {
            return;
        }
        let s = self.register_sample_log2();
        let sampled = in_register_sample(&rec.node_id, s) || rec.flags.source;
        self.dht.registered = Some(rec);
        self.dht.next_register =
            Some(self.now + Duration::from_micros(self.params.tau_ttl.as_micros() / 2));
        if !sampled {
            return;
        }
        // We may be one of the guardians ourselves.
        if self.serves_dht() {
            self.dht.store.register(rec, self.now);
        }
        let exclude = BTreeSet::from([self.node_id()]);
        let mut chosen: Vec<PeerRecord> = self
            .dht
            .guardians
            .iter()
            .filter(|g| g.node_id != rec.node_id)
            .copied()
            .collect();
        if chosen.is_empty() {
            let ks = self.k_s();
            chosen = self.dht.table.closest(&ks, self.params.dht_k, &exclude);
        }
        self.dht.registered_with = chosen.iter().map(|g| g.node_id).collect();
        let targets: Vec<PeerAddr> = chosen.iter().map(|g| g.addr.0).collect();
        self.dht.registered_addrs = targets.clone();
        if targets.is_empty() {
            // Nobody to tell yet: retry as soon as the first lookup completes.
            self.dht.registered = None;
            return;
        }
        let sid = self.stream_id();
        let port = self.cfg.addr.port();
        let ts = self.wall_us();
        let msg = RegisterPeer::signable_bytes(
            &sid,
            &rec.node_id,
            port,
            rec.node_class,
            rec.assigned_trees,
            rec.flags,
            ts,
        );
        let signature = self.identity.sign(&msg);
        let mut body = Vec::with_capacity(72);
        body.extend_from_slice(&port.to_be_bytes());
        body.push(RegisterPeer::PROTOCOL_UDP);
        body.push(rec.node_class as u8);
        body.push(rec.assigned_trees.0);
        body.push(rec.flags.to_byte());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(signature.as_bytes());
        for to in targets {
            let vb = self.identity.validation_block(
                FrameType::REGISTER_PEER,
                self.dyn_nonce_for(to),
                ts,
                &body,
            );
            let f = RegisterPeer {
                stream_id: sid,
                validation: vb,
                port,
                node_class: rec.node_class,
                assigned_trees: rec.assigned_trees,
                flags: rec.flags,
                signature,
            };
            self.dht.rpc_sent += 1;
            self.send(to, Channel::Udp, Frame::RegisterPeer(f), None);
        }
    }

    fn register_sample_log2(&self) -> u8 {
        if let Some(p) = self.publisher.as_ref() {
            return p.sample_log2;
        }
        self.dht
            .store
            .record
            .as_ref()
            .map(|r| r.register_sample_log2)
            .unwrap_or(self.known_sample_log2)
    }

    // ------------------------------------------------------------------ publisher STORE_RECORD

    /// The k nodes closest to `K_s` among the guardian lookups and the table.
    ///
    /// A running lookup counts with the nodes that answered so far.
    ///
    /// WHY: The table holds k contacts for each bucket. If the publisher is far from
    ///      `K_s`, one bucket covers up to half of the swarm. Its contacts are then
    ///      not the guardians that a viewer finds. The table alone serves a young
    ///      swarm.
    fn store_targets(&self) -> Vec<PeerAddr> {
        let (ks, me) = (self.k_s(), self.node_id());
        let near = self
            .dht
            .table
            .closest(&ks, self.params.dht_k, &BTreeSet::from([me]));
        let running = self
            .dht
            .lookups
            .iter()
            .filter(|l| l.purpose == Purpose::Guardians)
            .flat_map(|l| l.result());
        let by_distance: BTreeMap<Key, PeerAddr> = near
            .into_iter()
            .chain(self.dht.guardians.iter().copied())
            .chain(running)
            .filter(|r| r.node_id != me)
            .map(|r| (crate::dht::distance(&r.node_id.0, &ks), r.addr.0))
            .collect();
        by_distance.into_values().take(self.params.dht_k).collect()
    }

    /// DHT-mode `store_record`: fold the guardians' counts into the record, keep a
    /// copy ourselves and write it to the k closest contacts (Ch2 §2.3.2).
    pub(super) fn dht_store_record(&mut self) {
        let s = self.publisher.as_ref().map(|p| p.sample_log2).unwrap_or(0);
        let scale = 1u32 << s.min(16);
        let acks = std::mem::take(&mut self.dht.acks);
        self.forest_note_acks(&acks);
        if !acks.is_empty() {
            let mut a: Vec<u32> = acks.iter().map(|x| x.active_count).collect();
            let mut r: Vec<u32> = acks.iter().map(|x| x.relay_count).collect();
            if let (Some(a), Some(r)) = (median(&mut a), median(&mut r)) {
                self.swarm_size = a.saturating_mul(scale).max(1);
                self.relay_count = r.saturating_mul(scale);
            }
        } else if self.serves_dht() {
            let (a, r, _) = self
                .dht
                .store
                .counts(self.now, self.params.registration_active);
            self.swarm_size = a.max(1);
            self.relay_count = r;
        }
        // s = max(0, ceil(log2(N / N_0)))
        let n0 = self.params.n0_register.max(1) as f64;
        let want = if self.swarm_size as f64 > n0 {
            ((self.swarm_size as f64 / n0).log2().ceil() as u8).min(15)
        } else {
            0
        };
        let (n, r, now) = (self.swarm_size, self.relay_count, self.now);
        let unix_s = self.wall_us() / 1_000_000;
        let Some(p) = self.publisher.as_mut() else {
            return;
        };
        p.sample_log2 = want;
        let rec = p.stream_record(n, r, unix_s);
        self.dht.store.set_record(rec.clone(), now);
        let targets = self.store_targets();
        let body = bs_wire::Encode::to_vec(&rec);
        self.dht.store_asked = targets.iter().copied().collect();
        for to in targets {
            let vb = self.validation_block(to, FrameType::STORE_RECORD, &body);
            self.dht.rpc_sent += 1;
            self.send(
                to,
                Channel::Udp,
                Frame::StoreRecord(StoreRecord {
                    validation: vb,
                    record: Box::new(rec.clone()),
                }),
                None,
            );
        }
    }

    // ------------------------------------------------------------------ server side

    /// Dispatch for every DHT frame arriving on plain UDP.
    pub(super) fn on_dht_frame(&mut self, from: PeerAddr, frame: Frame) {
        match frame {
            Frame::FindNode(FindFrame::Request(r)) => {
                self.dht_serve_find(from, r, LookupKind::Node)
            }
            Frame::FindValue(FindFrame::Request(r)) => {
                self.dht_serve_find(from, r, LookupKind::Value)
            }
            Frame::FindNode(FindFrame::Response(r)) | Frame::FindValue(FindFrame::Response(r)) => {
                self.dht_on_find_response(from, r)
            }
            Frame::RegisterPeer(r) => self.dht_serve_register(from, r),
            Frame::GetPeers(GetPeersFrame::Request(g)) => self.dht_serve_get_peers(from, g),
            Frame::GetPeers(GetPeersFrame::Response(r)) => self.dht_on_get_peers_response(from, r),
            Frame::StoreRecord(s) => self.dht_serve_store(from, s),
            // SECURITY: The ack is unsigned and its counts size the forest. One ack
            //           counts per address the current record went to.
            Frame::StoreRecordAck(a)
                if self.publisher.is_some() && self.dht.store_asked.remove(&from) =>
            {
                self.dht.acks.push(a)
            }
            _ => {}
        }
    }

    fn dht_serve_find(&mut self, from: PeerAddr, r: FindRequest, kind: LookupKind) {
        if !self.serves_dht() {
            return;
        }
        let ty = match kind {
            LookupKind::Node => FrameType::FIND_NODE,
            LookupKind::Value => FrameType::FIND_VALUE,
        };
        if !self.verify_vb(&r.validation, ty, &r.target.0, from, NodeClass::Leaf) {
            return;
        }
        self.dht.rpc_served += 1;
        self.dht.store.expire(self.now, self.params.tau_ttl);
        let result = if kind == LookupKind::Value
            && r.target.0 == self.k_s()
            && self.is_guardian_candidate()
        {
            match self.dht.store.record.clone() {
                Some(sr) => FindResult::Value(Box::new(sr)),
                None => FindResult::Nodes(self.dht_closest_for(&r.target.0, &r.validation.node_id)),
            }
        } else {
            FindResult::Nodes(self.dht_closest_for(&r.target.0, &r.validation.node_id))
        };
        self.emit(Event::DhtServed {
            rpc: match kind {
                LookupKind::Node => "find_node",
                LookupKind::Value => "find_value",
            },
        });
        let resp = FindFrame::Response(FindResponse {
            responder: self.node_id(),
            result,
        });
        let f = match kind {
            LookupKind::Node => Frame::FindNode(resp),
            LookupKind::Value => Frame::FindValue(resp),
        };
        self.send(from, Channel::Udp, f, None);
    }

    /// Whether we are among the k closest contacts to `K_s` that we know of: only
    /// then do we act as a guardian toward lookups (Ch2 §2.3.2 "Who Is a Guardian").
    fn is_guardian_candidate(&self) -> bool {
        let ks = self.k_s();
        let me = crate::dht::distance(&self.node_id().0, &ks);
        let exclude = BTreeSet::from([self.node_id()]);
        let closest = self.dht.table.closest(&ks, self.params.dht_k, &exclude);
        closest.len() < self.params.dht_k
            || closest
                .last()
                .map(|r| crate::dht::distance(&r.node_id.0, &ks) > me)
                .unwrap_or(true)
    }

    fn dht_closest_for(&self, target: &Key, requester: &NodeId) -> Vec<PeerRecord> {
        let exclude = BTreeSet::from([*requester]);
        let mut v = self.dht.table.closest(target, self.params.dht_k, &exclude);
        // We are a contact too: a joiner must be able to learn about the responder's
        // neighbourhood including the responder itself (it already knows our address,
        // but not our record).
        let me = self.peer_record();
        if usable_contact(&me) && v.len() < self.params.dht_k && *requester != me.node_id {
            v.push(me);
        }
        v.truncate(self.params.dht_k);
        v
    }

    fn dht_serve_register(&mut self, from: PeerAddr, r: RegisterPeer) {
        if !self.serves_dht() || r.stream_id != self.stream_id() {
            return;
        }
        let mut body = Vec::with_capacity(72);
        body.extend_from_slice(&r.port.to_be_bytes());
        body.push(RegisterPeer::PROTOCOL_UDP);
        body.push(r.node_class as u8);
        body.push(r.assigned_trees.0);
        body.push(r.flags.to_byte());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(r.signature.as_bytes());
        if !self.verify_vb(
            &r.validation,
            FrameType::REGISTER_PEER,
            &body,
            from,
            r.node_class,
        ) {
            return;
        }
        let msg = RegisterPeer::signable_bytes(
            &r.stream_id,
            &r.validation.node_id,
            r.port,
            r.node_class,
            r.assigned_trees,
            r.flags,
            r.validation.timestamp_us,
        );
        if bs_crypto::Verifier::verify(&r.validation.public_key, &msg, &r.signature).is_err() {
            return;
        }
        let record = PeerRecord {
            node_id: r.validation.node_id,
            node_class: r.node_class,
            assigned_trees: r.assigned_trees,
            flags: r.flags,
            addr: WireAddr(std::net::SocketAddr::new(from.ip(), r.port)),
        };
        // RULE: A registrant outside the sample of the Stream Record this guardian
        //       holds is refused (Ch2 §2.3.2). The flags name the three exceptions.
        let s = self.register_sample_log2();
        let sampled = in_register_sample(&record.node_id, s)
            || r.flags.source
            || r.flags.source_ingress
            || (r.flags.relay_capable
                && in_register_sample(
                    &record.node_id,
                    s.saturating_sub(RELAY_CAPABLE_DENSER_LOG2),
                ));
        if !sampled {
            return;
        }
        // SECURITY: The store holds `REGISTRATIONS_PER_N0 · N_0` registrations. A full
        //           store refuses new NodeIDs until entries expire, so a flood of
        //           identities evicts no registrant.
        let now = self.now;
        let cap = REGISTRATIONS_PER_N0 * self.params.n0_register.max(1) as usize;
        if self.dht.store.regs.len() >= cap {
            self.dht.store.expire(now, self.params.tau_ttl);
        }
        if self.dht.store.regs.len() >= cap && !self.dht.store.regs.contains_key(&record.node_id) {
            return;
        }
        self.dht.store.register(record, self.now);
        self.dht.store.registrations += 1;
        self.dht.rpc_served += 1;
        self.emit(Event::DhtServed { rpc: "register" });
        // The registrant is a candidate contact (Ch2 §2.1.3 step 4).
        self.dht_learn(record);
    }

    fn dht_serve_get_peers(&mut self, from: PeerAddr, g: GetPeers) {
        if !self.serves_dht() || g.stream_id != self.stream_id() {
            return;
        }
        let mut body = Vec::with_capacity(36);
        body.extend_from_slice(g.stream_id.as_bytes());
        body.push(g.starved_trees.0);
        body.push(g.wanted_trees.0);
        body.push(g.want_relay_capable as u8);
        body.push(0);
        if !self.verify_vb(
            &g.validation,
            FrameType::GET_PEERS,
            &body,
            from,
            NodeClass::Leaf,
        ) {
            return;
        }
        let now = self.now;
        self.dht.store.expire(now, self.params.tau_ttl);
        self.dht
            .store
            .queriers
            .insert(g.validation.node_id, (now, g.starved_trees));
        self.dht.store.queries += 1;
        self.dht.rpc_served += 1;
        let who = g.validation.node_id;
        let window = self.params.registration_active;
        let membership = g.wanted_trees.is_empty() || g.want_relay_capable;
        let mut pool: Vec<PeerRecord> = self
            .dht
            .store
            .active(now, window)
            .filter(|r| r.node_id != who)
            .filter(|r| {
                // WANT_RELAY_CAPABLE asks for bridges, not parents (Ch6 §6.3.1).
                if g.want_relay_capable {
                    return r.flags.relay_capable;
                }
                membership
                    || (r.node_class == NodeClass::Relay
                        && !r.assigned_trees.intersection(g.wanted_trees).is_empty())
            })
            .copied()
            .collect();
        // Uniformly random per query, stratified across the wanted trees.
        pool.shuffle(&mut self.rng);
        let max = bs_wire::consts::MAX_GET_PEERS_RECORDS;
        let mut out: Vec<PeerRecord> = Vec::with_capacity(max);
        if !membership {
            let trees: Vec<bs_wire::TreeId> = (1..=8u8)
                .map(bs_wire::TreeId)
                .filter(|t| g.wanted_trees.contains(*t))
                .collect();
            let mut taken = BTreeSet::new();
            'outer: loop {
                let mut progress = false;
                for t in &trees {
                    if let Some(r) = pool
                        .iter()
                        .find(|r| !taken.contains(&r.node_id) && r.assigned_trees.contains(*t))
                    {
                        taken.insert(r.node_id);
                        out.push(*r);
                        progress = true;
                        if out.len() >= max {
                            break 'outer;
                        }
                    }
                }
                if !progress {
                    break;
                }
            }
        } else {
            out.extend(pool.into_iter().take(max));
        }
        self.emit(Event::DhtServed { rpc: "get_peers" });
        let resp = GetPeersResponse {
            guardian: self.node_id(),
            sampled: self.register_sample_log2() > 0,
            records: out,
            stream_record: self.dht.store.record.clone(),
        };
        self.send(
            from,
            Channel::Udp,
            Frame::GetPeers(GetPeersFrame::Response(resp)),
            None,
        );
    }

    fn dht_serve_store(&mut self, from: PeerAddr, s: StoreRecord) {
        if !self.serves_dht() {
            return;
        }
        let body = bs_wire::Encode::to_vec(&*s.record);
        if !self.verify_vb(
            &s.validation,
            FrameType::STORE_RECORD,
            &body,
            from,
            NodeClass::Relay,
        ) {
            return;
        }
        let rec = *s.record;
        let key_ok = bs_crypto::stream_id(&rec.publisher_pubkey) == self.stream_id();
        let sig_ok = bs_crypto::Verifier::verify(
            &rec.publisher_pubkey,
            &rec.signable_bytes(),
            &rec.signature,
        )
        .is_ok();
        let now = self.now;
        // RULE: Expire before the version check, or a dead run's record blocks the new one.
        self.dht.store.expire(now, self.params.tau_ttl);
        let newer = self
            .dht
            .store
            .record
            .as_ref()
            .map(|c| rec.manifest_version >= c.manifest_version)
            .unwrap_or(true);
        let accepted = key_ok && sig_ok && newer;
        if accepted {
            self.dht.store.set_record(rec, now);
            // Viewers learn the matrix and live edge from the record they hold as guardians.
            if self.publisher.is_none() && self.matrix.is_none() {
                if let Some(r) = self.dht.store.record.clone() {
                    self.on_discovered(Vec::new(), Some(r));
                }
            }
        }
        let (active, relay, per_tree) = self.dht.store.counts(now, self.params.registration_active);
        let (query_count, starved) = self.dht.store.query_counts();
        self.dht.rpc_served += 1;
        self.emit(Event::DhtServed { rpc: "store" });
        let ack = StoreRecordAck {
            guardian: self.node_id(),
            accepted,
            resp_flags: 0,
            query_count,
            active_count: active,
            relay_count: relay,
            per_tree_relay: per_tree,
            starved,
        };
        self.send(from, Channel::Udp, Frame::StoreRecordAck(ack), None);
    }

    // ------------------------------------------------------------------ timers

    pub(super) fn dht_next_timer(&self) -> Option<Instant> {
        if self.dht.mode != DiscoveryMode::Dht {
            return None;
        }
        let mut t: Option<Instant> = None;
        let mut m = |x: Option<Instant>| {
            if let Some(x) = x {
                t = Some(t.map_or(x, |c| c.min(x)));
            }
        };
        let to = self.params.dht_rpc_timeout;
        if !self.dht.lookups.is_empty() {
            m(Some(self.now + to));
        }
        if let Some(d) = self.dht.discovery.as_ref() {
            m(d.deadline);
        }
        m(self.dht.next_register);
        m(self.dht.next_bootstrap);
        m(self.dht.next_discovery_retry);
        if let Some((_, t0)) = self.dht.pending_pings.values().min_by_key(|(_, t)| *t) {
            m(Some(*t0 + to * 2));
        }
        t
    }

    pub(super) fn dht_timers(&mut self) {
        if self.dht.mode != DiscoveryMode::Dht || self.state == Lifecycle::Terminated {
            return;
        }
        let now = self.now;
        let to = self.params.dht_rpc_timeout;
        // WHY: A contact that answers no FIND within the late-answer window is gone
        //      (restarted on another address, or offline). Without eviction the table
        //      keeps dead contacts forever and the seeds are never asked again.
        let gone: Vec<NodeId> = self
            .dht
            .find_asked
            .iter()
            .filter(|(_, (_, t))| now.duration_since(*t) > LATE_ANSWER_WINDOW)
            .map(|(_, (rec, _))| rec.node_id)
            .collect();
        self.dht
            .find_asked
            .retain(|_, (_, t)| now.duration_since(*t) <= LATE_ANSWER_WINDOW);
        for id in gone {
            self.dht.table.remove(&id);
        }
        self.dht
            .peers_asked
            .retain(|_, t| now.duration_since(*t) <= LATE_ANSWER_WINDOW);
        // Pings that went unanswered: the contact is not reachable (or not there).
        let dead: Vec<PeerAddr> = self
            .dht
            .pending_pings
            .iter()
            .filter(|(_, (_, t))| now.duration_since(*t) >= to * 2)
            .map(|(a, _)| *a)
            .collect();
        for a in dead {
            if let Some((Some(rec), _)) = self.dht.pending_pings.remove(&a) {
                self.dht.table.remove(&rec.node_id);
            }
        }
        // Bootstrap retry while the table is empty (seed down, answer lost, or every
        // contact evicted after the swarm moved) or no seed reflected our address yet.
        // RULE: Retry the PING with a filled table too. A discovery answer can fill
        //       the table before the PONG, and the self-lookup is still owed.
        let waiting = self.dht.table.is_empty() || !self.dht.seeds_answered;
        if waiting && self.dht.self_lookup_started && !self.dht.bootstrap.is_empty() {
            match self.dht.next_bootstrap {
                Some(t) if now >= t => {
                    // RULE: Gate on a self-lookup in flight only. Discovery and guardian
                    //       lookups run back to back while the table is empty.
                    let in_flight = self
                        .dht
                        .lookups
                        .iter()
                        .any(|l| l.purpose == Purpose::SelfLookup);
                    if !self.dht.seeds_answered {
                        // PING or PONG lost.
                        self.dht_ping_seeds();
                    } else if !in_flight {
                        let me = self.node_id().0;
                        self.start_lookup(me, LookupKind::Node, Purpose::SelfLookup, 0);
                    }
                    let b = self.dht.bootstrap_backoff;
                    self.dht.next_bootstrap = Some(now + b);
                    self.dht.bootstrap_backoff = (b * 2).min(BOOTSTRAP_RETRY_MAX);
                }
                Some(_) => {}
                // RULE: Re-arm whenever the table empties, not only at start.
                None => self.dht.next_bootstrap = Some(now + self.dht.bootstrap_backoff),
            }
        } else {
            self.dht.next_bootstrap = None;
            self.dht.bootstrap_backoff = BOOTSTRAP_RETRY_MIN;
        }
        if !self.dht.lookups.is_empty() {
            self.dht_drive_lookups();
        }
        if let Some(d) = self.dht.discovery.as_ref() {
            if d.deadline.map(|t| now >= t).unwrap_or(false) {
                self.dht_finish_discovery();
            }
        }
        if let Some(t) = self.dht.next_register {
            if now >= t {
                self.register_self();
            }
        }
        // WHY: The guardian set is refreshed on its own cadence, not only when
        //      discovery runs, so a registration refresh reaches today's guardians.
        //      A short set (a young swarm, or a lookup cut short) is refreshed sooner.
        let short = self.dht.guardians.len() < self.params.dht_k;
        // RULE: The publisher refreshes a set that still changes sooner too. In a
        //       growing swarm the new guardians hold no record until it finds them.
        let moved = self.publisher.is_some() && self.dht.guardians_moved;
        let ttl = if short && self.publisher.is_some() {
            // WHY: The first viewers join within seconds, and then their requests fill
            //      the uplink of the source. A lookup before that finds the guardians
            //      fast.
            Duration::from_secs(1)
        } else if short || moved {
            Duration::from_secs(5)
        } else {
            self.params.dht_guardian_cache
        };
        let stale = self
            .dht
            .guardians_at
            .map(|t| now.duration_since(t) >= ttl)
            // RULE: The publisher runs no discovery, so its first guardian lookup
            //       starts here, when it has a contact to ask.
            .unwrap_or(self.publisher.is_some() && !self.dht.table.is_empty());
        if stale && self.dht.guardians_lookup.is_none() && self.matrix.is_some() {
            let ks = self.k_s();
            self.dht.guardians_lookup =
                self.start_lookup(ks, LookupKind::Node, Purpose::Guardians, 0);
        }
        // A viewer without a Stream Record (lost GET_PEERS answer, empty guardian)
        // re-queries; nothing else would, since join rounds need the matrix.
        if self.state == Lifecycle::Discovery && self.matrix.is_none() && self.publisher.is_none() {
            match self.dht.next_discovery_retry {
                None => self.dht.next_discovery_retry = Some(now + Duration::from_secs(1)),
                Some(t) if now >= t => {
                    self.dht.next_discovery_retry = Some(now + Duration::from_secs(1));
                    if self.dht.discovery.is_none() {
                        self.discovery_inflight = false;
                        self.request_discovery(TreeSet::EMPTY);
                    }
                }
                _ => {}
            }
        } else {
            self.dht.next_discovery_retry = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::NodeConfig;
    use crate::params::Params;
    use crate::Role;

    /// A started publisher that knows no peer.
    fn publisher() -> Node {
        let mut node = Node::new(NodeConfig {
            role: Role::Publisher {
                ladder: bs_media::Ladder::reference(),
                forest_size: 3,
            },
            node_class: NodeClass::Relay,
            upload_kbps: 100_000,
            addr: "10.0.0.1:4001".parse().unwrap(),
            stream_id: bs_wire::StreamId::ZERO,
            bootstrap: Vec::new(),
            discovery: DiscoveryMode::Dht,
            reachability: Some(bs_wire::Reachability::Public),
            params: Params::for_simulation(),
            seed: 1,
        });
        node.handle(
            crate::io::Input::Cmd(crate::io::Command::Start),
            Instant::ZERO,
        );
        node
    }

    /// A relay at XOR distance `d` in the last byte from the stream key.
    fn relay_near(node: &Node, d: u8) -> PeerRecord {
        let mut id = node.k_s();
        id[31] ^= d;
        PeerRecord {
            node_id: NodeId(id),
            node_class: NodeClass::Relay,
            assigned_trees: TreeSet::EMPTY,
            flags: PeerFlags::PUBLIC,
            addr: WireAddr(std::net::SocketAddr::from(([10, 0, d, 1], 4001))),
        }
    }

    #[test]
    fn the_record_goes_to_the_closest_nodes_of_lookup_and_table() {
        let mut node = publisher();
        let k = node.params.dht_k as u8;
        // The table knows the far half, and the guardian lookup found the near half.
        for d in k + 1..=2 * k {
            let r = relay_near(&node, d);
            assert!(node.dht.table.insert(r, node.now, usize::MAX));
        }
        let addrs = |node: &Node, ds: std::ops::RangeInclusive<u8>| -> Vec<PeerAddr> {
            ds.map(|d| relay_near(node, d).addr.0).collect()
        };
        assert_eq!(node.store_targets(), addrs(&node, k + 1..=2 * k));
        node.dht.guardians = (1..=k).map(|d| relay_near(&node, d)).collect();
        assert_eq!(node.store_targets(), addrs(&node, 1..=k));
    }

    #[test]
    fn a_publisher_looks_its_guardians_up_when_it_has_a_contact() {
        let mut node = publisher();
        node.dht_timers();
        assert!(node.dht.guardians_lookup.is_none(), "nobody to ask");
        let r = relay_near(&node, 1);
        node.dht.table.insert(r, node.now, usize::MAX);
        node.dht_timers();
        assert!(node.dht.guardians_lookup.is_some());
    }
}
