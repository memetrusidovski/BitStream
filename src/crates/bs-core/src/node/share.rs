//! Thin parents (Ch3 §3.3.1): a parent that pushes only a part of its tree.
//!
//! The stall rule sees a parent that pushes nothing. A leech that pushes one block
//! per stall window passes that rule, and PULL then carries the rest of the tree.
//! This rule compares the symbols that a parent pushed in one segment with the
//! blocks that the tree carries in that segment.

use std::collections::BTreeMap;

use bs_wire::consts::{CHUNKS_PER_SEGMENT, K_BLOCK};
use bs_wire::frames::RaptorQSymbol;
use bs_wire::{SegmentSeq, TreeId};

use super::Node;
use crate::io::PeerAddr;
use crate::time::Instant;

/// Segments behind the live edge at which a segment is judged.
///
/// WHY: The live edge moves with the first manifest of a segment. The pushes of the
///      segment before that one can still be on the way.
const JUDGE_BEHIND: u32 = 2;

/// The record of one parent in one tree.
#[derive(Debug, Clone, Copy)]
struct Seat {
    /// Start of the parent link. A new link starts a new record.
    attached_at: Instant,
    /// Last segment judged, or the segment in which the first block arrived.
    judged: u32,
    /// Consecutive thin segments.
    thin: u8,
}

/// Push shares of the current parents.
#[derive(Debug, Default)]
pub struct ShareState {
    /// Symbols that a parent pushed, by (segment, block, parent). At most `K_BLOCK`
    /// symbols count for one block.
    symbols: BTreeMap<(u32, u16, PeerAddr), u8>,
    seats: BTreeMap<u8, Seat>,
    /// Live edge at the last judgement.
    edge: u32,
}

impl ShareState {
    /// Consecutive thin segments of the current parent of `tree`.
    pub(super) fn thin_segments(&self, tree: TreeId) -> u8 {
        self.seats.get(&tree.0).map_or(0, |s| s.thin)
    }

    /// Close the record of the parent of `tree`.
    pub(super) fn forget(&mut self, tree: TreeId) {
        self.seats.remove(&tree.0);
    }
}

impl Node {
    /// Count one symbol from a tree parent.
    ///
    /// RULE: A symbol of a block that this node already holds counts too. A parent
    ///       that runs behind the PULL zone still pays for its seat.
    pub(super) fn share_symbol(&mut self, from: PeerAddr, s: &RaptorQSymbol) {
        let n = self
            .share
            .symbols
            .entry((s.segment.0, s.block.0, from))
            .or_insert(0);
        *n = (*n + 1).min(K_BLOCK as u8);
    }

    /// Share of tree `tree` that `parent` pushed in segment `seg`, from 0 to 1.
    ///
    /// Returns `None` if this node holds no live manifest of the segment with a
    /// block of the tree.
    fn push_share(&self, seg: u32, tree: TreeId, parent: PeerAddr) -> Option<f64> {
        let (mut blocks, mut symbols) = (0u32, 0u32);
        for chunk in 0..CHUNKS_PER_SEGMENT as u8 {
            let Some(c) = self.swarm.chunk(SegmentSeq(seg), chunk) else {
                continue;
            };
            if c.backfill {
                continue;
            }
            for (j, _) in c.tree_of.iter().enumerate().filter(|(_, t)| **t == tree) {
                let Ok(idx) = bs_wire::BlockIndex::new(chunk, j as u16) else {
                    continue;
                };
                blocks += 1;
                symbols += self
                    .share
                    .symbols
                    .get(&(seg, idx.0, parent))
                    .map_or(0, |n| *n as u32);
            }
        }
        (blocks > 0).then(|| symbols as f64 / (blocks as f64 * K_BLOCK as f64))
    }

    /// Trees whose parent pushed less than `thin_share` of the tree in each of the
    /// last `thin_segments` segments.
    pub(super) fn thin_parents(&mut self) -> Vec<TreeId> {
        let edge = self.swarm.live_edge.0;
        // PERFORMANCE: The timers run many times in one segment. The shares change
        //              only when the live edge moves.
        if edge == self.share.edge {
            return Vec::new();
        }
        self.share.edge = edge;
        let ready = edge.saturating_sub(JUDGE_BEHIND);
        // RULE: A switch of the forest layout moves blocks between trees. No parent
        //       is judged on a segment of the switch.
        // RULE: A node whose own download link cannot carry its trees blames no
        //       parent. The link then loses the pushes of every parent.
        if self.pending_update.is_some() || self.downlink_too_slow() {
            self.share.seats.clear();
        }
        let mut out = Vec::new();
        for i in 0..self.trees.len() {
            let t = &self.trees[i];
            let (id, tree) = (t.id.0, t.id);
            // RULE: The record starts with the first block. The silent-parent rule
            //       judges a parent before then.
            let Some((addr, attached_at)) = t
                .parent
                .as_ref()
                .filter(|p| p.block_verified && !p.pending)
                .map(|p| (p.addr, p.attached_at))
            else {
                self.share.seats.remove(&id);
                continue;
            };
            let mut seat = match self.share.seats.get(&id) {
                Some(s) if s.attached_at == attached_at => *s,
                _ => Seat {
                    attached_at,
                    judged: edge,
                    thin: 0,
                },
            };
            while seat.judged < ready {
                seat.judged += 1;
                let Some(share) = self.push_share(seat.judged, tree, addr) else {
                    continue;
                };
                if share < self.params.thin_share {
                    seat.thin = seat.thin.saturating_add(1);
                } else {
                    seat.thin = 0;
                }
            }
            if seat.thin >= self.params.thin_segments {
                out.push(tree);
            }
            self.share.seats.insert(id, seat);
        }
        self.share
            .symbols
            .retain(|(s, _, _), _| *s + 2 * JUDGE_BEHIND > edge);
        out
    }
}
