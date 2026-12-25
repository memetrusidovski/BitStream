//! Coverage and balance grants (Ch1 §1.2.1 §1.4): a relay takes its second-ranked
//! tree when that tree has no relay, or too few.
//!
//! In a swarm of a few relays, rendezvous assignment can leave a tree with no relay.
//! The source is then its only parent, and viewers beyond the source's slots never
//! play. A relay whose second-ranked tree is the empty one covers it.
//!
//! Rendezvous assignment gives each tree a binomial share of the relays. In a swarm
//! of tens of relays one tree can hold half its share, and its viewers then find no
//! free slot (ISSUE-089). The relays whose second-ranked tree is the short one fill
//! the gap, each with the probability the gap calls for.

use bs_crypto::rendezvous;
use bs_wire::{NodeClass, Reachability, TreeId};

use super::{Lifecycle, Node};
use crate::time::{Duration, Instant};

/// Time between two evaluations of the grant.
const BALANCE_PERIOD: Duration = Duration::from_secs(2);
/// Relay records a node must know before it judges the balance of the trees.
const MIN_SAMPLE: usize = 12;
/// Mean relays per tree a node must know before it judges one tree short.
const MIN_MEAN: f64 = 6.0;
/// Time after a forest resize in which no grant is taken.
const RESIZE_QUIET: Duration = Duration::from_secs(60);
/// A tree is short when its relay count is below this share of the mean.
const SHORT_SHARE: f64 = 0.6;
/// A grant with no child is kept at least this long, so a tree is not left and
/// taken again on every evaluation.
const GRANT_HOLD: Duration = Duration::from_secs(30);
/// Time a tree must show no relay before a relay covers it. A node that joined a
/// moment ago knows few records, and a relay of the tree can be among the unknown.
const COVER_WAIT: Duration = Duration::from_secs(4);
/// Probes for a tree this relay does not relay count as one demand while they
/// arrive no further apart than this.
const DEMAND_GAP: Duration = Duration::from_secs(6);

/// Balance-grant state of a node.
#[derive(Debug)]
pub struct BalanceState {
    /// The second-ranked tree this relay serves beside its first-ranked one.
    pub(super) granted: Option<TreeId>,
    /// The grant is a coverage grant: the tree had no relay, or too few for the swarm.
    coverage: bool,
    /// The granted tree replaces the first-ranked tree: the relay cannot hold both.
    pub(super) swapped: bool,
    /// Since when the second-ranked tree shows too few relays to seat the swarm.
    empty_since: Option<Instant>,
    granted_at: Instant,
    pub(super) next_round: Instant,
    /// First and last PROBE of the present demand for the second-ranked tree.
    demand: Option<(Instant, Instant)>,
    /// Forest size at the last evaluation.
    last_m: u8,
    /// No grant is taken before this instant: the forest was resized.
    quiet_until: Instant,
}

impl Default for BalanceState {
    fn default() -> Self {
        Self {
            granted: None,
            coverage: false,
            swapped: false,
            empty_since: None,
            granted_at: Instant::ZERO,
            next_round: Instant::ZERO,
            demand: None,
            last_m: 0,
            quiet_until: Instant::ZERO,
        }
    }
}

impl Node {
    /// The tree this relay serves under a balance grant, if any.
    pub fn granted_tree(&self) -> Option<TreeId> {
        self.balance.granted
    }

    /// Count a PROBE for a tree this relay receives and does not relay.
    ///
    /// RULE: A viewer with no seat in a tree probes the relays ranked second for the
    ///       tree (Ch1 §1.2.1 §1.4). The probes show a shortage that the records hide:
    ///       the record of a dead relay names its tree until the record expires.
    pub(super) fn note_seat_demand(&mut self, tree: TreeId) {
        let m = self.trees.len() as u8;
        if m < 2 || self.trees[tree.index()].assigned {
            return;
        }
        if rendezvous::rendezvous_rank(&self.node_id(), m)[1] != tree {
            return;
        }
        let first = match self.balance.demand {
            Some((first, last)) if self.now.duration_since(last) <= DEMAND_GAP => first,
            _ => self.now,
        };
        self.balance.demand = Some((first, self.now));
    }

    /// Relay records this node knows, itself included, per tree: index `m - 1`.
    fn known_relays_per_tree(&self, m: u8) -> (Vec<usize>, usize) {
        let mut counts = vec![0usize; m as usize];
        let mut relays = 0;
        let own = self.peer_record();
        let records = self
            .passive
            .values()
            .chain(self.membership.active.values().map(|a| &a.record))
            .filter(|r| r.node_id != own.node_id)
            .chain(std::iter::once(&own));
        let mut seen = std::collections::BTreeSet::new();
        for r in records {
            if r.node_class != NodeClass::Relay
                || r.flags.source
                || r.flags.reachability == Reachability::Symmetric
                || !seen.insert(r.node_id)
            {
                continue;
            }
            relays += 1;
            for (i, c) in counts.iter_mut().enumerate() {
                if r.assigned_trees.contains(TreeId(i as u8 + 1)) {
                    *c += 1;
                }
            }
        }
        (counts, relays)
    }

    /// Peers and relays of the swarm, as far as this node can tell.
    ///
    /// The registration replies carry both counts, and a node hears a new reply only
    /// when it registers again. The records this node holds are a lower bound that
    /// grows within seconds of a join burst.
    ///
    /// RULE: The lower bound applies to a tree of the base layer, and to any tree
    ///       while a viewer has no seat in it. The relay count gives every relay the
    ///       slots of this node. With the true swarm size, a tree of large relays
    ///       then looks short, and relays leave a higher layer for nothing.
    ///
    /// Args:
    ///     known: Known relays of all trees.
    ///     floor: Apply the lower bound.
    fn swarm_estimate(&self, known: usize, floor: bool) -> (f64, f64) {
        if !floor {
            return (self.swarm_size as f64, self.relay_count as f64);
        }
        let mut seen = std::collections::BTreeSet::new();
        seen.insert(self.node_id());
        for r in self
            .passive
            .values()
            .chain(self.membership.active.values().map(|a| &a.record))
        {
            if !r.flags.source {
                seen.insert(r.node_id);
            }
        }
        let relays = (self.relay_count as usize).max(known);
        let peers = (self.swarm_size as usize).max(seen.len());
        (peers as f64, relays as f64)
    }

    /// Whether the relays of `tree` have fewer child slots than the swarm has peers.
    ///
    /// Each relay is taken to hold the slots this node would hold. A node knows a
    /// sample of the relays, so the count is scaled to the relay count of the swarm.
    ///
    /// Args:
    ///     matrix: The slicing matrix in force.
    ///     tree: The tree to judge.
    ///     in_tree: Known relays of the tree.
    ///     known: Known relays of all trees.
    fn tree_lacks_seats(
        &self,
        matrix: &bs_media::SlicingMatrix,
        tree: TreeId,
        in_tree: usize,
        known: usize,
    ) -> bool {
        if in_tree == 0 {
            return true;
        }
        let Some(info) = matrix.tree(tree) else {
            return false;
        };
        let slots = self.params.slots(
            self.cfg.upload_kbps,
            1,
            self.trees[tree.index()].slot_rate(info.bitrate_kbps),
            self.mean_child_parity(),
        );
        let (peers, relays) = self.swarm_estimate(known, info.layer == 0);
        let scale = (relays / known.max(1) as f64).max(1.0);
        in_tree as f64 * scale * (slots as f64) < peers
    }

    /// Whether this relay gives up its first-ranked tree for its second-ranked one.
    ///
    /// RULE: A lower layer is seated first (Ch1 §1.2.1 §1.4). The second-ranked tree
    ///       must carry a lower layer and lack seats for the swarm. A relay that
    ///       cannot hold two trees then leaves its first-ranked tree. A viewer with
    ///       no seat in the base layer plays nothing.
    ///
    /// Each candidate has a draw that comes from its NodeID. The candidates with the
    /// lowest draws move, as many as the shortfall calls for, so every relay names
    /// the same set.
    ///
    /// Args:
    ///     matrix: The slicing matrix in force.
    ///     first: The first-ranked tree of this relay.
    ///     second: The second-ranked tree, which cannot seat the swarm.
    ///     in_second: Known relays of the second-ranked tree.
    ///     known: Known relays of all trees.
    ///     unseated: A viewer found no seat in the second-ranked tree.
    fn swap_draw(
        &self,
        matrix: &bs_media::SlicingMatrix,
        first: TreeId,
        second: TreeId,
        in_second: usize,
        known: usize,
        unseated: bool,
    ) -> bool {
        let (Some(a), Some(b)) = (matrix.tree(first), matrix.tree(second)) else {
            return false;
        };
        if b.layer_end >= a.layer {
            return false;
        }
        let slots = self.params.slots(
            self.cfg.upload_kbps,
            1,
            self.trees[second.index()].slot_rate(b.bitrate_kbps),
            self.mean_child_parity(),
        );
        if slots == 0 {
            return false;
        }
        let m = matrix.m();
        let (peers, relays) = self.swarm_estimate(known, unseated || b.layer == 0);
        let scale = (relays / known.max(1) as f64).max(1.0);
        let mut short = (peers / slots as f64).ceil() - in_second as f64 * scale;
        // RULE: A viewer with no seat proves the tree short by one relay at least. The
        //       count gives every relay a full share of slots. A relay that holds two
        //       trees has fewer.
        if unseated {
            short = short.max(1.0);
        }
        // Relays that the same rule lets move: a higher layer first, this tree second.
        // The relays with the lowest draws move, as many as the shortfall calls for.
        let draw = |id: &bs_wire::NodeId| {
            let mut seed = id.0.to_vec();
            seed.extend_from_slice(b"cover-swap");
            bs_crypto::blake3_hash(&seed).0
        };
        let own = self.peer_record();
        let own_draw = draw(&own.node_id);
        let mut seen = std::collections::BTreeSet::new();
        let ahead = self
            .passive
            .values()
            .chain(self.membership.active.values().map(|a| &a.record))
            .filter(|r| {
                r.node_id != own.node_id
                    && r.node_class == NodeClass::Relay
                    && !r.flags.source
                    && r.flags.reachability != Reachability::Symmetric
                    && !r.assigned_trees.contains(second)
                    && seen.insert(r.node_id)
            })
            .filter(|r| {
                let rank = rendezvous::rendezvous_rank(&r.node_id, m);
                rank[1] == second && matrix.tree(rank[0]).is_some_and(|t| t.layer > b.layer_end)
            })
            .filter(|r| draw(&r.node_id) < own_draw)
            .count();
        (ahead as f64) * scale < short
    }

    /// Take or release the balance grant. Runs every `BALANCE_PERIOD`.
    pub(super) fn balance_round(&mut self) {
        if self.now < self.balance.next_round {
            return;
        }
        self.balance.next_round = self.now + BALANCE_PERIOD;
        let Some(matrix) = self.matrix.clone() else {
            return;
        };
        let m = matrix.m();
        if m < 2
            || !(self.params.balance_grant || self.params.coverage_grant)
            || !matches!(self.state, Lifecycle::Active | Lifecycle::Connecting)
            || self.is_source()
            || self.is_ingress()
            || self.effective_class() != NodeClass::Relay
        {
            return;
        }
        // RULE: No grant around a resize. The forest ladder sizes M to the relay
        //       count and reassigns relays itself. A grant taken under one M is
        //       undone by the next, and each change costs repairs.
        if self.balance.last_m != m {
            if self.balance.last_m != 0 {
                self.balance.quiet_until = self.now + RESIZE_QUIET;
            }
            self.balance.last_m = m;
        }
        // A pending update that keeps the forest size keeps the rank of every relay.
        let pending = self
            .pending_update
            .as_ref()
            .is_some_and(|p| p.matrix.m() != m);
        let quiet = self.now < self.balance.quiet_until || pending;
        let rank = rendezvous::rendezvous_rank(&self.node_id(), m);
        let (first, second) = (rank[0], rank[1]);
        let (counts, relays) = self.known_relays_per_tree(m);
        let mean = counts.iter().sum::<usize>() as f64 / m as f64;
        let in_second = counts[second.index()] as f64;

        if let Some(g) = self.balance.granted {
            // RULE: The grant lapses when the granted tree holds no child of ours.
            //       The tree must also be no longer short (Ch1 §1.2.1 §1.3).
            let idle = self.trees[g.index()].children.is_empty()
                && self.now.duration_since(self.balance.granted_at) >= GRANT_HOLD;
            // `in_second` counts this relay. A covered tree needs one relay more, and
            // the other relays must seat the swarm without this relay.
            let filled = if self.balance.coverage {
                in_second >= 2.0
                    && !self.tree_lacks_seats(&matrix, second, counts[second.index()] - 1, relays)
            } else {
                relays >= MIN_SAMPLE && in_second >= mean
            };
            if g != second || (idle && filled) {
                self.set_grant(None);
            } else {
                // Slots move to the granted tree as the first tree's children leave.
                self.recompute_slots();
            }
            return;
        }
        // RULE: A tree with no relay is covered at any swarm size (coverage grant).
        //       So is a tree whose relays cannot seat the swarm. Among a few relays
        //       the share rule below says nothing, and one relay for a tree leaves
        //       viewers with no parent. The tree must stay short for `COVER_WAIT`.
        let lacks = self.tree_lacks_seats(&matrix, second, counts[second.index()], relays);
        if !lacks {
            self.balance.empty_since = None;
        } else if self.balance.empty_since.is_none() {
            self.balance.empty_since = Some(self.now);
        }
        // RULE: A relay that finds no free slot in the tree for `COVER_WAIT` takes the
        //       tree as short. The records can say otherwise. The record of a relay
        //       that left the tree at a resize names the tree until its refresh.
        let seatless = self.trees[second.index()].parent.is_none()
            && self
                .join_stats
                .get(second.index())
                .and_then(|j| j.seatless_since)
                .is_some_and(|t| self.now.duration_since(t) >= COVER_WAIT);
        // RULE: Probes for the tree over `COVER_WAIT` show viewers with no seat there.
        let asked = self.balance.demand.is_some_and(|(first, last)| {
            self.now.duration_since(last) <= DEMAND_GAP && last.duration_since(first) >= COVER_WAIT
        });
        let cover = self.params.coverage_grant
            && (seatless
                || asked
                || self
                    .balance
                    .empty_since
                    .is_some_and(|t| self.now.duration_since(t) >= COVER_WAIT));
        // RULE: The quiet time after a resize holds back the balance grant only. A
        //       tree that cannot seat the swarm starves viewers until a relay covers
        //       the tree. The ladder shrinks only after the registrations of lost
        //       relays expire.
        if pending || (quiet && !cover) {
            return;
        }
        if !cover {
            // RULE: Trees of a few relays each are uneven by chance alone. Below
            //       `MIN_MEAN` relays per tree the count says nothing about a shortage.
            if !self.params.balance_grant || relays < MIN_SAMPLE || mean < MIN_MEAN {
                return;
            }
            // RULE: Only a relay of a tree at or above the mean gives half its slots away.
            if in_second >= SHORT_SHARE * mean || (counts[first.index()] as f64) < mean {
                return;
            }
        }
        // The relay must receive the tree it is to relay.
        let t = &self.trees[second.index()];
        let receives = t.subscribed && t.parent.is_some() && t.verified_segments > 0;
        // Capacity gate: one slot at least in each of the two trees. Spare capacity
        // must also buy one slot in the granted tree now.
        let parity = self.mean_child_parity();
        let slots = |tree: TreeId, trees: u32| {
            matrix
                .tree(tree)
                .map(|i| {
                    self.params
                        .slots(self.cfg.upload_kbps, trees, i.bitrate_kbps, parity)
                })
                .unwrap_or(0)
        };
        let whole = slots(first, 1).max(1);
        let held = self.trees[first.index()]
            .children
            .values()
            .filter(|c| c.draining_until.is_none())
            .count() as u16;
        let spare = 1.0 - held.clamp(slots(first, 2), whole) as f64 / whole as f64;
        let both = slots(first, 2) >= 1
            && slots(second, 2) >= 1
            && (slots(second, 1) as f64 * spare) >= 1.0;
        if !(receives && both) {
            if !cover {
                return;
            }
            if seatless && both {
                // The relay joins the tree as its relay and then seats others.
                self.balance.coverage = true;
                self.set_grant(Some(second));
            } else if self.swap_draw(
                &matrix,
                first,
                second,
                counts[second.index()],
                relays,
                seatless || asked,
            ) {
                self.balance.coverage = true;
                self.balance.swapped = true;
                self.set_grant(Some(second));
                // The first-ranked tree is no longer relayed: its children drain.
                self.shed_capacity(first);
            }
            return;
        }
        if cover {
            // Every relay ranked second for an empty tree covers it: no draw.
            self.balance.coverage = true;
            self.set_grant(Some(second));
            return;
        }
        // RULE: Each candidate volunteers with the probability the gap calls for, drawn
        //       from its NodeID. The draw is the same at every evaluation, so the set
        //       of volunteers is stable. A filled gap attracts no further relay.
        let share = 1.0 - in_second / mean;
        let mut seedb = self.node_id().0.to_vec();
        seedb.extend_from_slice(b"balance-grant");
        let h = bs_crypto::blake3_hash(&seedb);
        let mut first8 = [0u8; 8];
        first8.copy_from_slice(&h.0[..8]);
        let draw = u64::from_be_bytes(first8) as f64 / u64::MAX as f64;
        if draw < share {
            self.balance.coverage = false;
            self.set_grant(Some(second));
        }
    }

    /// Split the slots of a relay that holds a balance grant between its
    /// first-ranked tree and the granted tree.
    ///
    /// RULE: A grant spends spare capacity only. The first-ranked tree keeps every
    ///       child it has, and its slot count falls to the half share as children
    ///       leave. A grant that drained children would trade one repair per child
    ///       for the balance it buys.
    pub(super) fn balance_split_slots(
        &mut self,
        matrix: &bs_media::SlicingMatrix,
        upload_kbps: u32,
        parity: f64,
        bridge_counts: &[u16],
    ) {
        let Some(granted) = self.balance.granted else {
            return;
        };
        let Some(first) = self
            .trees
            .iter()
            .find(|t| t.assigned && t.id != granted)
            .map(|t| t.id)
        else {
            return;
        };
        let rate = |tree: TreeId| matrix.tree(tree).map(|i| i.bitrate_kbps).unwrap_or(0);
        let (b_first, b_granted) = (rate(first), rate(granted));
        if b_first == 0 || b_granted == 0 {
            return;
        }
        let whole = self.params.slots(upload_kbps, 1, b_first, parity);
        let half = self.params.slots(upload_kbps, 2, b_first, parity);
        let held = self.trees[first.index()]
            .children
            .values()
            .filter(|c| c.draining_until.is_none())
            .count() as u16;
        let own = held.saturating_sub(bridge_counts[first.index()]);
        let k_first = own.clamp(half, whole.max(half));
        // The share of the upload the first tree does not use buys granted slots.
        let spare = 1.0 - k_first as f64 / whole.max(1) as f64;
        let k_granted =
            (self.params.slots(upload_kbps, 1, b_granted, parity) as f64 * spare).floor() as u16;
        self.trees[first.index()].k_v = k_first + bridge_counts[first.index()];
        self.trees[granted.index()].k_v = k_granted + bridge_counts[granted.index()];
    }

    /// Apply a grant change: roles, slots and the registered record follow.
    fn set_grant(&mut self, tree: Option<TreeId>) {
        if tree.is_none() {
            self.balance.swapped = false;
        }
        self.balance.granted = tree;
        self.balance.granted_at = self.now;
        self.configure_tree_roles();
        self.recompute_slots();
        self.reregister_if_needed();
    }
}
