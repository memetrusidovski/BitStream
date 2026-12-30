//! Per-tree overlay state: the parent link, child links, depth and slots
//! (Ch1 §1.2).

use std::collections::BTreeMap;

use bs_wire::{NodeClass, NodeId, SegmentSeq, TreeId, TreeSet};

use crate::io::PeerAddr;
use crate::join::JoinState;
use crate::time::{Duration, Instant};

/// Our parent in one tree.
#[derive(Debug, Clone)]
pub struct ParentLink {
    /// Address.
    pub addr: PeerAddr,
    /// Identity.
    pub node_id: NodeId,
    /// Parent's advertised depth (from ACCEPTED, refreshed by BLOCK_PROOF).
    pub parent_depth: u8,
    /// Last packet received from the parent on any channel.
    pub last_rx: Instant,
    /// Whether we already PINGed during this silence episode.
    pub pinged: bool,
    /// Smoothed RTT estimate.
    pub srtt: Duration,
    /// RTT variance estimate.
    pub rttvar: Duration,
    /// When we attached.
    pub attached_at: Instant,
    /// First block received from this parent (repair timing).
    pub first_block_at: Option<Instant>,
    /// Whether a block that this parent pushed passed verification.
    pub block_verified: bool,
    /// Slot granted but pending a drain (ACCEPTED.PENDING).
    pub pending: bool,
    /// Blocks from this parent that failed verification (Ch4 §4.1.2: flag the parent).
    pub rejected_blocks: u32,
    /// Attached as the replacement in a repair or drain; its first block ends the repair.
    pub attached_as_repair: bool,
    /// Whether this parent holds a RANK_PROOF with a rank above 0 from us.
    pub rank_shown: bool,
}

/// Time for a new depth to pass through the subtree of a child.
///
/// WHY: The depth moves down one level with each forwarded block. A node on the way
///      that gets no block for one stall window loses its parent.
pub const DEPTH_SETTLE: Duration = Duration::from_secs(2);

/// The depth of this node that one child, and the subtree of the child, can hold.
#[derive(Debug, Clone, Copy)]
pub struct ToldDepth {
    /// Depth sent last.
    depth: u8,
    /// Smallest depth sent before that, which counts until `until`.
    before: u8,
    until: Instant,
}

impl ToldDepth {
    /// Start with the depth in the ACCEPTED of the child.
    pub fn new(depth: u8) -> Self {
        Self {
            depth,
            before: u8::MAX,
            until: Instant::ZERO,
        }
    }

    /// Record a new depth sent to the child. `u8::MAX` (unknown) changes nothing.
    fn tell(&mut self, depth: u8, now: Instant) {
        if depth == u8::MAX || depth == self.depth {
            return;
        }
        if depth > self.depth {
            self.before = self.lowest(now);
            self.until = now + DEPTH_SETTLE;
        }
        self.depth = depth;
    }

    /// Smallest depth that a node of the subtree can still hold.
    fn lowest(&self, now: Instant) -> u8 {
        if now < self.until {
            self.depth.min(self.before)
        } else {
            self.depth
        }
    }
}

/// A child we serve in one tree.
#[derive(Debug, Clone)]
pub struct ChildLink {
    /// Address.
    pub addr: PeerAddr,
    /// Identity.
    pub node_id: NodeId,
    /// Class declared in NEIGHBOR.
    pub node_class: NodeClass,
    /// Assigned trees declared in NEIGHBOR.
    pub assigned_trees: TreeSet,
    /// Last packet we sent it on any channel.
    pub last_tx: Instant,
    /// Last packet we received from it.
    pub last_rx: Instant,
    /// When admitted.
    pub admitted_at: Instant,
    /// Parity symbols per block on this link.
    pub parity: u16,
    /// Drain in progress: keep serving until this segment.
    pub draining_until: Option<SegmentSeq>,
    /// Admitted with `ACCEPTED.PENDING`: not served until a draining child leaves
    /// (sequential handover, Ch1 §1.2.2 "Handover budget").
    pub pending: bool,
    /// Rank the child proved at admission (Θ^rate / B); 0 without a proof.
    pub rank: f64,
    /// Smoothed round trip to the child.
    pub srtt: Duration,
    /// Round-trip variation to the child.
    pub rttvar: Duration,
    /// Whether `srtt` holds a measured sample. An admission starts with an estimate.
    pub rtt_measured: bool,
    /// PINGs sent since the last packet from the child.
    pub pings: u8,
    /// When the first of those PINGs left.
    pub first_ping_at: Instant,
    /// When the latest of those PINGs left.
    pub last_ping_at: Instant,
    /// Depth of this node that the child holds, for the cycle guard.
    pub told: ToldDepth,
}

impl ChildLink {
    /// Whether the child is silent for long enough to lose the slot (Ch3 §3.3.1).
    ///
    /// RULE: A child sends on no schedule, so silence alone proves nothing. The
    ///       child must also leave `CHILD_PINGS_MIN` PINGs with no answer, and the
    ///       first PING must be older than the round-trip part of `tau_evict`.
    /// RULE: The child has `CHILD_EVICT_FACTOR` times `tau_evict`. The answer of a
    ///       relay waits in its uplink queue behind the media that the relay sends.
    ///       A child also sends one receipt each segment, so a live child is
    ///       seldom silent for that long and seldom gets a PING.
    ///
    /// Args:
    ///     now: Current time.
    ///     tau_evict: Eviction timeout for the round trip to the child.
    ///     tau_ping: Heartbeat interval.
    pub fn timed_out(&self, now: Instant, tau_evict: Duration, tau_ping: Duration) -> bool {
        let answer_wait = Duration(tau_evict.0.saturating_sub(tau_ping.0 * 2));
        now.duration_since(self.last_rx) > tau_evict * CHILD_EVICT_FACTOR
            && self.pings >= CHILD_PINGS_MIN
            && now.duration_since(self.first_ping_at) >= answer_wait
    }

    /// Whether a liveness PING to the child is due.
    ///
    /// The first PING leaves after `CHILD_PING_FACTOR` times `tau_evict` of silence,
    /// and one more follows each heartbeat interval until the child answers.
    pub fn ping_due(&self, now: Instant, tau_evict: Duration, tau_ping: Duration) -> bool {
        let silence = now.duration_since(self.last_rx);
        silence > tau_evict * CHILD_PING_FACTOR
            && (self.pings == 0 || now.duration_since(self.last_ping_at) >= tau_ping)
    }

    /// Count one liveness PING sent at `now`.
    pub fn note_ping(&mut self, now: Instant) {
        if self.pings == 0 {
            self.first_ping_at = now;
        }
        self.pings = self.pings.saturating_add(1);
        self.last_ping_at = now;
    }

    /// Record a packet from the child at `now`.
    pub fn note_rx(&mut self, now: Instant) {
        self.last_rx = now;
        self.pings = 0;
    }

    /// Fold one round trip to the child into the estimator (RFC 6298 weights).
    pub fn rtt_sample(&mut self, sample: Duration) {
        if !self.rtt_measured {
            self.rtt_measured = true;
            self.srtt = sample;
            self.rttvar = sample.div_by(2);
            return;
        }
        let diff = if sample > self.srtt {
            sample - self.srtt
        } else {
            self.srtt - sample
        };
        self.rttvar = Duration((self.rttvar.0 * 3 + diff.0) / 4);
        self.srtt = Duration((self.srtt.0 * 7 + sample.0) / 8);
    }
}

/// Unanswered PINGs before a silent child can lose its slot.
pub const CHILD_PINGS_MIN: u8 = 2;
/// Multiple of τ_evict that a child can stay silent before it loses its slot.
pub const CHILD_EVICT_FACTOR: u64 = 4;
/// Multiple of τ_evict of silence after which the parent sends PINGs to a child.
///
/// WHY: The segment period is twice the floor of τ_evict, and a child sends one
///      receipt each segment. A PING before that silence goes to every live child
///      and changes nothing.
pub const CHILD_PING_FACTOR: u64 = 3;

/// State of one tree at this node.
#[derive(Debug)]
pub struct TreeState {
    /// Tree id.
    pub id: TreeId,
    /// Parent, if attached.
    pub parent: Option<ParentLink>,
    /// The previous parent during a warm handover: it keeps delivering until the
    /// new parent's first block arrives, then receives `DISCONNECT_CHOKE`
    /// (Ch1 §1.2.2 The Drain Path, step 3).
    pub old_parent: Option<ParentLink>,
    /// Children, by address (ordered: iteration order must be deterministic).
    pub children: BTreeMap<PeerAddr, ChildLink>,
    /// Our hop depth from the source (0 = source; `u8::MAX` = unknown/unparented).
    pub depth: u8,
    /// Depth held before the parent was lost (cycle guard while children remain).
    pub last_depth: u8,
    /// Last pushed block verified from the current parent (data-stall detection).
    pub last_block_at: Option<Instant>,
    /// A probe round for a shallower parent is in progress (Ch1 §1.2.3 migration).
    pub migrating: bool,
    /// A parent the next join must not pick (left on purpose by `shop_parent`).
    pub avoid_parent: Option<NodeId>,
    /// This relay leaves the tree at the next forest switch; its children drain.
    pub reassigning: bool,
    /// Held only to bridge it to NAT-blocked peers (Ch6 §6.3.1).
    pub bridging: bool,
    /// When a subscriber last lost its slot to a relay in repair with no drain.
    pub released_at: Option<Instant>,
    /// Slot count `K_v(m)`.
    pub k_v: u16,
    /// Whether we relay this tree (assigned) — leaves never do.
    pub assigned: bool,
    /// Whether we subscribe to this tree (render its layer).
    pub subscribed: bool,
    /// Segments verified in this tree. One or more keeps the tree warm when the
    /// parent changes.
    pub verified_segments: u32,
    /// Highest segment verified in this tree.
    pub live_edge: SegmentSeq,
    /// Per-tree CHURN_REPAIR sub-state.
    pub repairing: bool,
    /// When the parent was lost (for repair timing).
    pub lost_at: Option<Instant>,
    /// Parent selection state.
    pub join: JoinState,
    /// Segments in which at least one block arrived (for live edge accounting).
    pub last_segment_seen: SegmentSeq,
    /// Segment whose blocks `rate_blocks` counts.
    pub rate_segment: SegmentSeq,
    /// Blocks of the tree verified in `rate_segment`.
    pub rate_blocks: u32,
    /// Bitrate of the tree as it is forwarded, kbps: whole blocks, with the padding
    /// that fills the last block of each chunk. 0 until one segment is complete.
    pub measured_kbps: u32,
    /// Declared bitrate of the tree while `measured_kbps` was measured. A resize or
    /// a fold changes what the tree carries, and the measurement then starts again.
    pub measured_under: u16,
    /// Whole segments counted into `measured_kbps`, up to `RATE_WINDOW`.
    pub rate_samples: u32,
    /// Value of `measured_kbps` when the slots last followed it, kbps.
    pub rate_applied_kbps: u32,
}

impl TreeState {
    /// New, detached tree state.
    pub fn new(id: TreeId) -> Self {
        Self {
            id,
            parent: None,
            old_parent: None,
            children: BTreeMap::new(),
            depth: u8::MAX,
            last_depth: u8::MAX,
            last_block_at: None,
            migrating: false,
            avoid_parent: None,
            reassigning: false,
            bridging: false,
            released_at: None,
            k_v: 0,
            assigned: false,
            subscribed: false,
            verified_segments: 0,
            live_edge: SegmentSeq::NONE,
            repairing: false,
            lost_at: None,
            join: JoinState::Idle,
            last_segment_seen: SegmentSeq::NONE,
            rate_segment: SegmentSeq::NONE,
            rate_blocks: 0,
            measured_kbps: 0,
            measured_under: 0,
            rate_samples: 0,
            rate_applied_kbps: 0,
        }
    }

    /// Whether a parent search is due: no parent, or the parent is the one that is
    /// draining us. A parent attached as the repair itself is given its first block.
    ///
    /// WHY: A probe before the repair parent pushed anything made a node leave it
    ///      on every timer pass and re-join the same parent in a loop.
    pub fn needs_parent_search(&self) -> bool {
        match &self.parent {
            None => true,
            Some(p) => self.repairing && !p.attached_as_repair,
        }
    }

    /// Whether this node should hold a parent here (subscribed or assigned).
    pub fn wants_parent(&self) -> bool {
        self.subscribed || self.assigned || self.bridging
    }

    /// Bitrate that sizes the slots of this tree, kbps.
    ///
    /// RULE: Slots are sized from the rate the tree is forwarded at. Each chunk is
    ///       padded to whole blocks, so a tree can cost a quarter more than its
    ///       declared bitrate, and the slots must fit the uplink. The slot headroom
    ///       covers a measured rate within 8 % of the declared one.
    pub fn slot_rate(&self, declared: u16) -> u16 {
        let measured = if self.measured_under == declared {
            self.measured_kbps.min(u16::MAX as u32) as u16
        } else {
            0
        };
        if measured as u32 * 100 > declared as u32 * 108 {
            measured
        } else {
            declared
        }
    }

    /// Free slots advertised to joiners: 0 while warming (Ch1 §1.2.2 warm-up gating),
    /// 0 if not assigned, else `K_v − children` (draining children still count).
    ///
    /// RULE: Before the stream starts no relay can verify a segment. A parented relay
    ///       then advertises its slots, or the forest has one level when data begins.
    pub fn k_avail(&self, is_source: bool, prestream: bool) -> u16 {
        if !self.assigned {
            return 0;
        }
        let warm = self.warm() || prestream;
        if !is_source && (!warm || self.parent.is_none()) {
            return 0;
        }
        self.k_v.saturating_sub(self.children.len() as u16)
    }

    /// `TreeState` for PROBE_RESPONSE. Before the stream starts a parented relay reports
    /// `SERVING`, as in `k_avail`.
    pub fn probe_state(&self, is_source: bool, prestream: bool) -> bs_wire::TreeState {
        if is_source {
            return bs_wire::TreeState::Serving;
        }
        match &self.parent {
            None => bs_wire::TreeState::Unparented,
            Some(_) if !self.warm() && !prestream => bs_wire::TreeState::Warming,
            Some(_) => bs_wire::TreeState::Serving,
        }
    }

    /// Whether the tree has data to forward (Ch1 §1.2.2 warm-up gating).
    ///
    /// WHY: One block from the parent proves the feed. A wait for a complete segment
    ///      holds the slots back for 1 to 2 seconds at each level of a new tree.
    /// SECURITY: The block must pass verification. A BLOCK_PROOF alone proves nothing,
    ///           and a parent that poisons its blocks sends one too.
    pub fn warm(&self) -> bool {
        self.verified_segments > 0 || self.parent.as_ref().is_some_and(|p| p.block_verified)
    }

    /// Depth for the cycle guard: a candidate deeper than this can be a descendant.
    ///
    /// RULE: The depth that a child holds counts if it is smaller than the depth of
    ///       this node. A child learns the depth from ACCEPTED and from each block
    ///       forwarded to it. A PENDING child gets no block and keeps the old depth.
    ///
    /// Returns `u8::MAX` if the node never held a depth in this tree.
    pub fn guard_depth(&self, now: Instant) -> u8 {
        let held = if self.depth != u8::MAX {
            self.depth
        } else {
            self.last_depth
        };
        self.children
            .values()
            .map(|c| c.told.lowest(now))
            .fold(held, u8::min)
    }

    /// Record that a block forwarded to `child` gave it the depth `depth`.
    pub fn tell_depth(&mut self, child: &PeerAddr, depth: u8, now: Instant) {
        if let Some(c) = self.children.get_mut(child) {
            c.told.tell(depth, now);
        }
    }

    /// Lowest-ranked child that rank preemption can take, with its rank.
    ///
    /// Draining children are skipped. Ties go to the most recent admission.
    ///
    /// RULE: A child that relays the tree with a proved rank above 0 is never
    ///       preempted (Ch1 §1.2.2 case 2). The children of that child would lose
    ///       the tree with it. A new relay has `grace` to prove a rank.
    /// RULE: Only a joiner that relays the tree can take a relay with no proved
    ///       rank. A subscriber in that seat would take slots away from the tree.
    /// SECURITY: The rendezvous rule decides who relays the tree, and a RANK_PROOF
    ///           decides who delivers. The declared bit alone would let any child
    ///           make itself safe from preemption.
    ///
    /// Args:
    ///     m: Forest size M of the current slicing matrix.
    ///     now: Current time.
    ///     grace: Time after admission in which a relay with rank 0 is safe.
    ///     joiner_relays: Whether the joiner relays this tree by the rendezvous rule.
    pub fn preempt_victim(
        &self,
        m: u8,
        now: Instant,
        grace: Duration,
        joiner_relays: bool,
    ) -> Option<(PeerAddr, NodeId, f64)> {
        let relays = |c: &ChildLink| {
            (c.rank > 0.0 || now.duration_since(c.admitted_at) < grace || !joiner_relays)
                && c.node_class == NodeClass::Relay
                && c.assigned_trees.contains(self.id)
                && bs_crypto::rendezvous::rendezvous_rank(&c.node_id, m)
                    .iter()
                    .take(2)
                    .any(|t| *t == self.id)
        };
        self.children
            .values()
            .filter(|c| c.draining_until.is_none())
            .filter(|c| !relays(c))
            .min_by(|a, b| {
                a.rank
                    .partial_cmp(&b.rank)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(b.admitted_at.cmp(&a.admitted_at))
            })
            .map(|c| (c.addr, c.node_id, c.rank))
    }

    /// Whether the depth rule allows another child under us (`h + 1 <= D_max − ?`):
    /// a candidate advertising `h_p >= D_max` is not a legal parent.
    pub fn depth_allows_children(&self, d_max: u8) -> bool {
        self.depth < d_max
    }

    /// Current hop depth for advertisement (source = 0).
    pub fn advertised_depth(&self) -> u8 {
        self.depth
    }

    /// Detach the parent, returning it.
    pub fn detach_parent(&mut self, now: Instant) -> Option<ParentLink> {
        let p = self.parent.take();
        if p.is_some() {
            self.lost_at = Some(now);
            if self.depth != u8::MAX {
                self.last_depth = self.depth;
            }
            self.depth = u8::MAX;
            self.last_block_at = None;
        }
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: u8 = 3;
    const GRACE: Duration = Duration::from_millis(10_000);
    /// A time after the grace of a child admitted at `Instant::ZERO`.
    const LATE: Instant = Instant(20_000_000);

    fn addr(i: u16) -> PeerAddr {
        PeerAddr::from(([198, 51, 100, 1], 4000 + i))
    }

    /// A NodeID for which the rendezvous rule ranks `tree` first or second, or not.
    fn node_id(tree: TreeId, relays: bool) -> NodeId {
        (0u8..=255)
            .map(|b| NodeId([b; 32]))
            .find(|id| {
                let top2 = bs_crypto::rendezvous::rendezvous_rank(id, M);
                top2.iter().take(2).any(|t| *t == tree) == relays
            })
            .expect("a NodeID of the wanted kind")
    }

    fn child(i: u16, node_id: NodeId, bit: bool, rank: f64) -> ChildLink {
        let mut assigned_trees = TreeSet::EMPTY;
        if bit {
            assigned_trees.insert(TreeId(3));
        }
        ChildLink {
            addr: addr(i),
            node_id,
            node_class: NodeClass::Relay,
            assigned_trees,
            last_tx: Instant::ZERO,
            last_rx: Instant::ZERO,
            admitted_at: Instant::ZERO,
            parity: 1,
            draining_until: None,
            pending: false,
            rank,
            srtt: Duration::from_millis(10),
            rttvar: Duration::from_millis(5),
            rtt_measured: true,
            pings: 0,
            first_ping_at: Instant::ZERO,
            last_ping_at: Instant::ZERO,
            told: ToldDepth::new(u8::MAX),
        }
    }

    fn parent(first_block_at: Option<Instant>) -> ParentLink {
        let block_verified = first_block_at.is_some();
        ParentLink {
            addr: addr(0),
            node_id: NodeId([9; 32]),
            parent_depth: 0,
            last_rx: Instant::ZERO,
            pinged: false,
            srtt: Duration::from_millis(10),
            rttvar: Duration::from_millis(5),
            attached_at: Instant::ZERO,
            first_block_at,
            block_verified,
            pending: false,
            rejected_blocks: 0,
            attached_as_repair: false,
            rank_shown: false,
        }
    }

    #[test]
    fn slots_open_at_the_first_block_from_the_parent() {
        let mut t = TreeState::new(TreeId(1));
        t.assigned = true;
        t.k_v = 3;
        t.depth = 1;
        assert_eq!(t.probe_state(false, false), bs_wire::TreeState::Unparented);
        t.parent = Some(parent(None));
        assert_eq!(t.k_avail(false, false), 0);
        assert_eq!(t.probe_state(false, false), bs_wire::TreeState::Warming);
        t.parent = Some(parent(Some(Instant::ZERO)));
        assert_eq!(t.k_avail(false, false), 3);
        assert_eq!(t.probe_state(false, false), bs_wire::TreeState::Serving);
    }

    #[test]
    fn a_new_parent_keeps_a_relay_with_a_verified_segment_warm() {
        let mut t = TreeState::new(TreeId(1));
        t.assigned = true;
        t.k_v = 2;
        t.verified_segments = 1;
        t.parent = Some(parent(None));
        assert_eq!(t.k_avail(false, false), 2);
        assert_eq!(t.probe_state(false, false), bs_wire::TreeState::Serving);
    }

    #[test]
    fn preemption_takes_the_weakest_subscriber_and_no_relay_of_the_tree() {
        let tree = TreeId(3);
        let mut t = TreeState::new(tree);
        let relay = child(1, node_id(tree, true), true, 0.1);
        let strong = child(2, node_id(tree, false), false, 0.9);
        let weak = child(3, node_id(tree, false), false, 0.2);
        for c in [relay, strong, weak] {
            t.children.insert(c.addr, c);
        }
        let (victim, _, rank) = t
            .preempt_victim(M, LATE, GRACE, true)
            .expect("a subscriber to preempt");
        assert_eq!(victim, addr(3));
        assert_eq!(rank, 0.2);
    }

    #[test]
    fn a_tree_of_relays_has_no_victim() {
        let tree = TreeId(3);
        let mut t = TreeState::new(tree);
        let c = child(1, node_id(tree, true), true, 0.3);
        t.children.insert(c.addr, c);
        assert_eq!(t.preempt_victim(M, LATE, GRACE, true), None);
    }

    #[test]
    fn the_declared_bit_alone_does_not_protect_a_child() {
        let tree = TreeId(3);
        let mut t = TreeState::new(tree);
        let liar = child(1, node_id(tree, false), true, 0.1);
        t.children.insert(liar.addr, liar);
        assert_eq!(
            t.preempt_victim(M, LATE, GRACE, true).map(|v| v.0),
            Some(addr(1))
        );
    }

    #[test]
    fn a_relay_with_no_proved_rank_is_a_victim() {
        let tree = TreeId(3);
        let mut t = TreeState::new(tree);
        let c = child(1, node_id(tree, true), true, 0.0);
        t.children.insert(c.addr, c);
        assert_eq!(
            t.preempt_victim(M, LATE, GRACE, true).map(|v| v.0),
            Some(addr(1))
        );
    }

    #[test]
    fn a_subscriber_takes_no_relay_of_the_tree() {
        let tree = TreeId(3);
        let mut t = TreeState::new(tree);
        let c = child(1, node_id(tree, true), true, 0.0);
        t.children.insert(c.addr, c);
        assert_eq!(t.preempt_victim(M, LATE, GRACE, false), None);
    }

    #[test]
    fn a_new_relay_has_time_to_prove_a_rank() {
        let tree = TreeId(3);
        let mut t = TreeState::new(tree);
        let c = child(1, node_id(tree, true), true, 0.0);
        t.children.insert(c.addr, c);
        let early = Instant(9_000_000);
        assert_eq!(t.preempt_victim(M, early, GRACE, true), None);
    }

    #[test]
    fn a_draining_child_is_no_victim() {
        let tree = TreeId(3);
        let mut t = TreeState::new(tree);
        let mut c = child(1, node_id(tree, false), false, 0.1);
        c.draining_until = Some(SegmentSeq(9));
        t.children.insert(c.addr, c);
        assert_eq!(t.preempt_victim(M, LATE, GRACE, true), None);
    }

    #[test]
    fn a_proof_with_no_verified_block_opens_no_slot() {
        let mut t = TreeState::new(TreeId(1));
        t.assigned = true;
        t.k_v = 3;
        t.depth = 1;
        let mut p = parent(Some(Instant::ZERO));
        p.block_verified = false;
        t.parent = Some(p);
        assert_eq!(t.k_avail(false, false), 0);
        assert_eq!(t.probe_state(false, false), bs_wire::TreeState::Warming);
    }

    fn told(t: &mut TreeState, i: u16, depth: u8) {
        let mut c = child(i, NodeId([i as u8; 32]), false, 0.0);
        c.told = ToldDepth::new(depth);
        t.children.insert(addr(i), c);
    }

    #[test]
    fn the_cycle_guard_keeps_the_depth_that_the_children_hold() {
        let at = |ms: u64| Instant(ms * 1000);
        let mut t = TreeState::new(TreeId(1));
        t.depth = 1;
        told(&mut t, 1, 1);
        assert_eq!(t.guard_depth(at(0)), 1);
        // Two repairs under parents that deliver no block: the child holds depth 1.
        t.depth = 2;
        assert_eq!(t.guard_depth(at(0)), 1);
        t.depth = u8::MAX;
        t.last_depth = 3;
        assert_eq!(t.guard_depth(at(0)), 1);
        // A forwarded block gives the child the new depth. The subtree of the child
        // gets the depth later.
        t.depth = 3;
        t.tell_depth(&addr(1), 3, at(100));
        assert_eq!(t.guard_depth(at(100)), 1);
        assert_eq!(t.guard_depth(at(2_099)), 1);
        assert_eq!(t.guard_depth(at(2_100)), 3);
        t.children.clear();
        t.depth = 5;
        assert_eq!(t.guard_depth(at(2_100)), 5);
    }

    #[test]
    fn a_child_that_gets_no_block_holds_the_guard_at_the_old_depth() {
        let at = |ms: u64| Instant(ms * 1000);
        let mut t = TreeState::new(TreeId(1));
        t.depth = 3;
        told(&mut t, 1, 3);
        told(&mut t, 2, 3);
        // The node moves to depth 5 and forwards to the first child only.
        t.depth = 5;
        t.tell_depth(&addr(1), 5, at(0));
        assert_eq!(t.guard_depth(at(10_000)), 3);
        t.tell_depth(&addr(2), 5, at(10_000));
        assert_eq!(t.guard_depth(at(12_000)), 5);
    }

    #[test]
    fn two_moves_down_in_one_settle_time_keep_the_smallest_depth() {
        let at = |ms: u64| Instant(ms * 1000);
        let mut d = ToldDepth::new(2);
        d.tell(4, at(0));
        d.tell(6, at(1_500));
        assert_eq!(d.lowest(at(3_000)), 2);
        assert_eq!(d.lowest(at(3_500)), 6);
        // A smaller depth counts at once.
        d.tell(3, at(3_600));
        assert_eq!(d.lowest(at(3_600)), 3);
    }

    const TAU_PING: Duration = Duration::from_millis(100);
    const TAU_EVICT: Duration = Duration::from_millis(500);

    fn at(ms: u64) -> Instant {
        Instant(ms * 1000)
    }

    #[test]
    fn a_silent_child_is_pinged_after_three_tau_evict_and_then_each_heartbeat_interval() {
        let mut c = child(1, NodeId([1; 32]), false, 0.0);
        assert!(!c.ping_due(at(1_500), TAU_EVICT, TAU_PING));
        assert!(c.ping_due(at(1_501), TAU_EVICT, TAU_PING));
        c.note_ping(at(1_501));
        assert!(!c.ping_due(at(1_550), TAU_EVICT, TAU_PING));
        assert!(c.ping_due(at(1_601), TAU_EVICT, TAU_PING));
    }

    #[test]
    fn a_child_that_answers_no_ping_loses_the_slot_at_four_tau_evict() {
        let mut c = child(1, NodeId([1; 32]), false, 0.0);
        c.note_ping(at(1_501));
        c.note_ping(at(1_601));
        assert!(!c.timed_out(at(2_000), TAU_EVICT, TAU_PING));
        assert!(c.timed_out(at(2_001), TAU_EVICT, TAU_PING));
    }

    #[test]
    fn silence_alone_evicts_no_child() {
        let mut c = child(1, NodeId([1; 32]), false, 0.0);
        // No PING left: the node did not ask, so the silence proves nothing.
        assert!(!c.timed_out(at(5_000), TAU_EVICT, TAU_PING));
        c.note_ping(at(5_000));
        assert!(!c.timed_out(at(5_050), TAU_EVICT, TAU_PING));
        // The second PING is out, but the first one is too recent for an answer.
        c.note_ping(at(5_100));
        assert!(!c.timed_out(at(5_200), TAU_EVICT, TAU_PING));
        assert!(c.timed_out(at(5_300), TAU_EVICT, TAU_PING));
    }

    #[test]
    fn a_packet_from_the_child_starts_the_count_again() {
        let mut c = child(1, NodeId([1; 32]), false, 0.0);
        c.note_ping(at(1_501));
        c.note_ping(at(1_601));
        c.note_rx(at(1_900));
        assert_eq!(c.pings, 0);
        assert!(!c.timed_out(at(3_800), TAU_EVICT, TAU_PING));
        assert!(!c.ping_due(at(3_400), TAU_EVICT, TAU_PING));
        assert!(c.ping_due(at(3_401), TAU_EVICT, TAU_PING));
    }

    #[test]
    fn a_far_child_has_one_round_trip_to_answer_the_first_ping() {
        let mut c = child(1, NodeId([1; 32]), false, 0.0);
        c.rtt_measured = false;
        c.rtt_sample(Duration::from_millis(400));
        assert_eq!(c.srtt, Duration::from_millis(400));
        assert_eq!(c.rttvar, Duration::from_millis(200));
        // tau_evict = 2 * 100 + 400 + 4 * 200 = 1400 ms.
        let tau_evict = Duration::from_millis(1400);
        // A late first PING: the answer has tau_evict less two heartbeat intervals.
        c.note_ping(at(5_500));
        c.note_ping(at(5_600));
        assert!(!c.timed_out(at(6_699), tau_evict, TAU_PING));
        assert!(c.timed_out(at(6_700), tau_evict, TAU_PING));
    }
}
