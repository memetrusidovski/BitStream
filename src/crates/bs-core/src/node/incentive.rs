//! Incentives (Ch5): PROOF_OF_UPLOAD receipts and their ledger, the receipt deadline,
//! adaptive per-link parity (Ch4 §4.2.2) and the Tit-for-Tat PULL unchoker (Ch5 §5.1).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bs_crypto::Signer;
use bs_wire::consts::{BLOCK_SIZE, K_BLOCK};
use bs_wire::frames::{ChokeState, ProofOfUpload, RxFlags};
use bs_wire::{Frame, NodeId, PublicKeyBytes, SegmentSeq, TreeId};
use bytes::Bytes;

use super::{Lifecycle, Node};
use crate::io::{Channel, Event, PeerAddr};
use crate::swarm::VerifiedBlock;
use crate::time::Instant;

/// The canonical key of a receipt: (segment, tree, flags, downloader), Ch5 §5.2.2.
pub type ReceiptKey = (u32, u8, u8, [u8; 32]);

/// The smallest key of a segment, for range bounds.
fn segment_floor(segment: u32) -> ReceiptKey {
    (segment, 0, 0, [0u8; 32])
}

/// The largest key of a segment, for range bounds.
fn segment_ceil(segment: u32) -> ReceiptKey {
    (segment, u8::MAX, u8::MAX, [u8::MAX; 32])
}

/// A receipt we hold as uploader.
#[derive(Debug, Clone)]
pub struct StoredReceipt {
    /// The receipt.
    pub pou: ProofOfUpload,
    /// `min(Bytes, Cap)` for the rate (Ch5 §5.2.2).
    pub capped_bytes: u64,
    /// `w_j`: 3 for RELAYED, else 1.
    pub weight: u32,
    /// When accepted (our clock), for the decayed score.
    pub at: Instant,
}

#[derive(Debug, Clone)]
struct Delivered {
    bitmap: [u8; ProofOfUpload::MAX_BITMAP],
    blocks: u16,
    chunks: u8,
}

impl Default for Delivered {
    fn default() -> Self {
        Self {
            bitmap: [0u8; ProofOfUpload::MAX_BITMAP],
            blocks: 0,
            chunks: 0,
        }
    }
}

#[derive(Debug, Clone)]
struct ChildReceipts {
    /// Highest segment receipted.
    last_receipted: u32,
    /// Deadlines checked up to this segment.
    checked_up_to: u32,
    /// Consecutive unreceipted segments.
    missed: u8,
    /// Time credit, µs, the deadline check can still spend: one segment of credit
    /// moves `checked_up_to` one segment.
    credit_us: u64,
    /// When `credit_us` was last topped up.
    credit_at: Instant,
    /// Segments with a block pushed to the child, not older than the oldest
    /// segment a later check can name.
    pushed: BTreeSet<u32>,
}

impl ChildReceipts {
    /// Start the count of a child at segment `seg`.
    fn new(seg: u32, now: Instant) -> Self {
        Self {
            // WHY: The admission segment is partial in most cases. The first receipt
            //      due is for the first full segment after the admission.
            last_receipted: seg,
            checked_up_to: seg,
            missed: 0,
            credit_us: 0,
            credit_at: now,
            pushed: BTreeSet::new(),
        }
    }

    /// Move the deadline check up to segment `seg`, which the parent pushes now.
    ///
    /// Args:
    ///     seg: Segment of the block that the parent pushes to the child.
    ///     grace: Extra segments that the path to the child adds to the deadline.
    ///     now: Current time.
    ///     segment_us: Length of one segment, µs.
    ///
    /// Returns:
    ///     The count of consecutive misses if the check counted a new miss.
    fn advance(&mut self, seg: u32, grace: u32, now: Instant, segment_us: u64) -> Option<u8> {
        self.pushed.insert(seg);
        // RULE: The check moves one segment per segment of time. A parent that
        //       catches up after a join or a repair pushes several segments in one
        //       second. Counted by segment number alone, a child admitted a second
        //       ago then missed three receipts and was evicted.
        // The credit holds two segments at most: one for the steady pace and one so
        // that a check a moment early is not put off by a whole segment.
        self.credit_us =
            (self.credit_us + now.duration_since(self.credit_at).as_micros()).min(2 * segment_us);
        self.credit_at = now;
        let allowed = (self.credit_us / segment_us.max(1)) as u32;
        let seg = seg.min(self.checked_up_to.saturating_add(allowed));
        if seg <= self.checked_up_to {
            return None;
        }
        self.credit_us -= (seg - self.checked_up_to) as u64 * segment_us;
        let mut newly_missed = None;
        for k in (self.checked_up_to + 1)..=seg {
            let due = k.saturating_sub(2 + grace);
            if due == 0 {
                continue;
            }
            // RULE: A segment with no block pushed to the child owes no receipt. A
            //       parent that lost its own feed pushes nothing for some segments.
            // RULE: A receipt is late only after a later segment reached the child.
            //       The first block of that segment is what makes the child sign.
            let asked = self.pushed.range(due + 1..k).next().is_some();
            if self.last_receipted >= due {
                self.missed = 0;
            } else if asked && self.pushed.contains(&due) {
                self.missed = self.missed.saturating_add(1);
                newly_missed = Some(self.missed);
            }
        }
        self.checked_up_to = seg;
        let oldest = seg.saturating_sub(2 + RECEIPT_GRACE_MAX);
        self.pushed = self.pushed.split_off(&oldest);
        newly_missed
    }
}

#[derive(Debug, Clone)]
struct ChokeEntry {
    state: ChokeState,
    optimistic_until: Option<Instant>,
}

/// Incentive state on a node.
#[derive(Debug, Default)]
pub struct IncentiveState {
    /// Public keys (and static nonces) learned from validation blocks, by NodeID.
    pub known_keys: BTreeMap<NodeId, (PublicKeyBytes, u64)>,
    /// The NodeIDs of `known_keys`, oldest first.
    key_order: VecDeque<NodeId>,
    // ---- downloader side
    delivered: BTreeMap<(u32, u8, PeerAddr), Delivered>,
    /// Keys already receipted: a second receipt for a key would be an equivocation.
    issued: BTreeSet<(u32, u8, PeerAddr)>,
    /// Symbols a parent pushed for a block this node already held, as a bitmap of
    /// ESIs by (segment, block, parent). `DUP_VOID` marks a symbol that did not match.
    dup_pushed: BTreeMap<(u32, u16, PeerAddr), u32>,
    link_loss: BTreeMap<PeerAddr, VecDeque<(Instant, i32, u16)>>,
    pull_ingress: BTreeMap<PeerAddr, VecDeque<(Instant, u32)>>,
    /// Providers that have unchoked us (we only ask these).
    pub unchoked_by: BTreeSet<PeerAddr>,
    // ---- uploader side
    /// Receipts naming us as uploader, within the rank window, keyed by canonical key
    /// (segment, tree, flags, downloader) so the window trims and the proof's sorted
    /// list are range operations (ISSUE-088).
    pub receipts: BTreeMap<ReceiptKey, StoredReceipt>,
    child_receipts: BTreeMap<(u8, PeerAddr), ChildReceipts>,
    /// Peers that missed a receipt deadline (ingress counts as 0 this cycle).
    deadline_missed: BTreeSet<PeerAddr>,
    /// Evicted identities and prefixes, banned from our trees until the instant.
    evicted_ids: BTreeMap<NodeId, Instant>,
    evicted_prefixes: BTreeMap<[u8; 8], Instant>,
    // ---- Tit-for-Tat
    choke: BTreeMap<PeerAddr, ChokeEntry>,
    first_seen: BTreeMap<PeerAddr, Instant>,
    /// Peers that asked us for PULL service: (first request, last request).
    wanted: BTreeMap<PeerAddr, (Instant, Instant)>,
    cooldown_id: BTreeMap<NodeId, Instant>,
    cooldown_prefix: BTreeMap<[u8; 8], Instant>,
    next_tft: Option<Instant>,
    /// Counters.
    pub receipts_issued: u64,
    /// Counters.
    pub receipts_accepted: u64,
    /// Counters.
    pub receipts_rejected: u64,
    /// Counters.
    pub deadline_evictions: u64,
    /// Counters.
    pub pulls_choked: u64,
}

pub(super) use crate::dht::prefix_key;

/// Round trip to a child per extra segment of receipt deadline.
const RECEIPT_GRACE_RTT: crate::time::Duration = crate::time::Duration::from_millis(150);
/// Most extra segments a far child gets for its receipt.
const RECEIPT_GRACE_MAX: u32 = 3;
/// Verified keys held at once.
const KNOWN_KEYS_MAX: usize = 1024;
/// Mark of a duplicate push with a source symbol that differs from the block held.
const DUP_VOID: u32 = u32::MAX;
/// Segments behind the live edge for which duplicate pushes are still counted.
const DUP_SEGMENTS: u32 = 8;

/// Parity for a reported loss byte (Ch4 §4.2.2).
pub fn parity_for_loss(loss_byte: u8) -> u16 {
    bs_media::fec::parity_for_loss(loss_byte as f64 / 255.0)
}

impl Node {
    // ------------------------------------------------------------------ accessors

    /// Children evicted for missed receipt deadlines.
    pub fn deadline_evictions(&self) -> u64 {
        self.incentive.deadline_evictions
    }

    /// NodeIDs with a known public key.
    #[doc(hidden)]
    pub fn known_key_count(&self) -> usize {
        self.incentive.known_keys.len()
    }

    /// Receipts held as uploader.
    pub fn receipt_count(&self) -> usize {
        self.incentive.receipts.len()
    }

    /// Mean parity we currently send across all children (Ē_v, Ch1 §1.2.1).
    pub fn mean_child_parity(&self) -> f64 {
        let mut n = 0usize;
        let mut sum = 0u64;
        for t in &self.trees {
            for c in t.children.values() {
                n += 1;
                sum += c.parity as u64;
            }
        }
        if n == 0 {
            self.params.default_parity as f64
        } else {
            sum as f64 / n as f64
        }
    }

    /// Undecayed 60-segment delivered-throughput rate Θ^rate, bit/s (Ch5 §5.2.2).
    pub fn theta_rate(&self) -> f64 {
        let edge = self.swarm.live_edge.0;
        let lo = edge.saturating_sub(self.params.rank_window_segments);
        let bytes: u64 = self
            .incentive
            .receipts
            .range(segment_floor(lo)..=segment_ceil(edge))
            .map(|(_, r)| r.weight as u64 * r.capped_bytes)
            .sum();
        bytes as f64 * 8.0 / 60.0
    }

    /// Decayed Swarm Contribution Score Θ_A = Σ w · bytes · e^{−λ·age} (Ch5 §5.2.2).
    pub fn theta_decayed(&self) -> f64 {
        let lambda = self.params.receipt_decay_lambda;
        self.incentive
            .receipts
            .values()
            .map(|r| {
                let age = self.now.duration_since(r.at).as_secs_f64();
                r.weight as f64 * r.capped_bytes as f64 * (-lambda * age).exp()
            })
            .sum()
    }

    /// Rank: full-stream-equivalents currently delivered (Θ^rate / B).
    pub fn rank(&self) -> f64 {
        let b_bits = self.stream_bitrate_bits();
        if b_bits <= 0.0 {
            0.0
        } else {
            self.theta_rate() / b_bits
        }
    }

    /// Declared stream bitrate `B` in bit/s (sum of the matrix's tree bitrates).
    pub(super) fn stream_bitrate_bits(&self) -> f64 {
        self.matrix
            .as_ref()
            .map(|m| {
                m.to_entries()
                    .iter()
                    .map(|t| t.bitrate_kbps as f64)
                    .sum::<f64>()
                    * 1000.0
            })
            .unwrap_or(0.0)
    }

    /// Bytes one receipt can honestly attest (Ch5 §5.2.2).
    ///
    /// A PULL receipt is capped at `β_pull` over one second. A tree receipt is capped
    /// at 1.5 times the named tree's declared bitrate over one segment.
    pub(super) fn receipt_cap(&self, pou: &ProofOfUpload) -> u64 {
        if pou.rx_flags.pull {
            self.params.beta_pull_kbps as u64 * 1000 / 8
        } else {
            let kbps = self
                .matrix
                .as_ref()
                .and_then(|m| m.tree(pou.tree_id))
                .map(|t| t.bitrate_kbps as u64)
                .unwrap_or(0);
            (kbps * 1000 / 8) * 3 / 2
        }
    }

    /// Refuse `id` at `from` for the eviction cooldown (forged proof, Ch7 §7.1.1).
    pub(super) fn ban_peer(&mut self, from: PeerAddr, id: NodeId) {
        let until = self.now + self.params.eviction_cooldown;
        self.incentive.evicted_ids.insert(id, until);
        if prefix_counts(from.ip()) {
            self.incentive
                .evicted_prefixes
                .insert(prefix_key(from.ip()), until);
        }
    }

    /// Whether we currently serve PULL requests from `peer`.
    pub fn serves_pull_to(&self, peer: PeerAddr) -> bool {
        matches!(
            self.incentive.choke.get(&peer).map(|c| c.state),
            Some(ChokeState::Unchoke) | Some(ChokeState::UnchokeOptimistic)
        )
    }

    /// Record a peer's key from a verified validation block.
    pub(super) fn learn_key(&mut self, vb: &bs_wire::ValidationBlock) {
        self.remember_key(vb.node_id, vb.public_key, vb.static_nonce);
    }

    /// Record a verified key. A full table drops its oldest key whose NodeID holds
    /// no session.
    ///
    /// SECURITY: An identity costs little, so a flood of identities fills the table.
    ///           The keys of session peers verify receipts and must stay.
    pub(super) fn remember_key(&mut self, id: NodeId, pk: PublicKeyBytes, nonce: u64) {
        if self.incentive.known_keys.insert(id, (pk, nonce)).is_some() {
            return;
        }
        self.incentive.key_order.push_back(id);
        if self.incentive.known_keys.len() <= KNOWN_KEYS_MAX {
            return;
        }
        let held: BTreeSet<NodeId> = self.sessions.values().filter_map(|s| s.node_id).collect();
        for _ in 0..self.incentive.key_order.len() {
            let Some(old) = self.incentive.key_order.pop_front() else {
                break;
            };
            if held.contains(&old) {
                self.incentive.key_order.push_back(old);
            } else {
                self.incentive.known_keys.remove(&old);
                break;
            }
        }
    }

    pub(super) fn k_s_hash(&self) -> bs_wire::Hash {
        bs_wire::Hash(crate::dht::stream_key(&self.stream_id()))
    }

    // ------------------------------------------------------------------ downloader: issuing receipts

    /// Set the bit of one block in the receipt that `from` gets for the segment.
    ///
    /// Returns false if the receipt for the segment already went out.
    fn credit_block(
        &mut self,
        segment: u32,
        tree: u8,
        index: bs_wire::BlockIndex,
        from: PeerAddr,
    ) -> bool {
        let Some(bit) = ProofOfUpload::bit(index.chunk(), index.j()) else {
            return false;
        };
        // RULE: One receipt per (segment, tree, provider). A block that arrives after
        //       that receipt went out is not receipted again (Ch5 §5.2.1).
        if self.incentive.issued.contains(&(segment, tree, from)) {
            return false;
        }
        let d = self
            .incentive
            .delivered
            .entry((segment, tree, from))
            .or_default();
        if d.bitmap[bit / 8] & (0x80 >> (bit % 8)) == 0 {
            d.bitmap[bit / 8] |= 0x80 >> (bit % 8);
            d.blocks += 1;
        }
        d.chunks = d.chunks.max(index.chunk() + 1);
        true
    }

    /// A parent pushed a symbol of a block that this node already holds.
    ///
    /// RULE: A receipt covers each block that the parent delivered on its tree. A block
    ///       that the child held from another path counts too (Ch5 §5.2.1). A parent
    ///       that runs late is otherwise never paid, and its child reads as a free rider.
    /// SECURITY: The credit needs `K_BLOCK` symbols, the cost of the block, and each
    ///           source symbol must match the block held. A parent gains nothing
    ///           from a part of a block or from false bytes.
    ///
    /// Args:
    ///     from: Parent that pushed the symbol.
    ///     tree: Tree in which `from` is the parent and which carries the block.
    ///     s: The symbol.
    ///     held: Verified bytes of the block.
    ///
    /// Returns:
    ///     True at the symbol that completes the duplicate block.
    pub(super) fn note_duplicate_symbol(
        &mut self,
        from: PeerAddr,
        tree: TreeId,
        s: &bs_wire::frames::RaptorQSymbol,
        held: &Bytes,
    ) -> bool {
        let edge = self.swarm.live_edge.0;
        if s.segment.0.saturating_add(DUP_SEGMENTS) < edge {
            return false;
        }
        let esi = s.esi as usize;
        let matches = esi >= K_BLOCK
            || held
                .get(esi * bs_wire::consts::SYMBOL_SIZE..(esi + 1) * bs_wire::consts::SYMBOL_SIZE)
                .is_some_and(|b| b == &s.payload[..]);
        let seen = self
            .incentive
            .dup_pushed
            .entry((s.segment.0, s.block.0, from))
            .or_insert(0);
        if *seen == DUP_VOID {
            return false;
        }
        if !matches {
            *seen = DUP_VOID;
            return false;
        }
        let before = seen.count_ones();
        *seen |= 1 << (esi.min(30) as u32);
        // An ESI above 30 shares one bit, so the count never runs ahead of the symbols.
        let complete = before < K_BLOCK as u32 && seen.count_ones() >= K_BLOCK as u32;
        if self.incentive.dup_pushed.len() > 4096 {
            let floor = edge.saturating_sub(DUP_SEGMENTS);
            self.incentive
                .dup_pushed
                .retain(|(seg, _, _), _| *seg >= floor);
        }
        if complete && self.credit_block(s.segment.0, tree.0, s.block, from) {
            self.flush_receipts_before(s.segment.0, false);
        }
        complete
    }

    /// A block verified: remember who delivered it, and its link loss, for the receipt.
    pub(super) fn note_delivered(&mut self, vb: &VerifiedBlock, from: PeerAddr, via_pull: bool) {
        let tree = if via_pull { 0 } else { vb.tree.0 };
        if !self.credit_block(vb.segment.0, tree, vb.index, from) {
            return;
        }
        // The loss belongs to the tree parent that pushed the block, also when a
        // PULL provider finished it.
        let pusher = if via_pull {
            self.trees
                .get(vb.tree.index())
                .and_then(|t| t.parent.as_ref())
                .map(|p| p.addr)
        } else {
            Some(from)
        };
        if let (Some(lost), Some(pusher)) = (vb.source_lost, pusher) {
            let q = self.incentive.link_loss.entry(pusher).or_default();
            q.push_back((self.now, lost as i32, K_BLOCK as u16));
        }
        if via_pull {
            self.note_pull_ingress(from, BLOCK_SIZE as u32);
        }
        // Tree receipts for earlier segments are due now. PULL receipts wait for the
        // pull zone to close on their segment, so repairs are credited in full.
        self.flush_receipts_before(vb.segment.0, false);
    }

    /// A source symbol from `from` arrived after its block decoded: take back the
    /// loss that the block counted for the symbol.
    pub(super) fn credit_late_source(&mut self, from: PeerAddr) {
        if let Some(q) = self.incentive.link_loss.get_mut(&from) {
            q.push_back((self.now, -1, 0));
        }
    }

    /// Bytes a provider served us on the PULL path (reciprocity input).
    pub(super) fn note_pull_ingress(&mut self, from: PeerAddr, bytes: u32) {
        let q = self.incentive.pull_ingress.entry(from).or_default();
        q.push_back((self.now, bytes));
    }

    fn link_loss_byte(&mut self, from: PeerAddr) -> u8 {
        let window = self.params.tft_window;
        let now = self.now;
        let Some(q) = self.incentive.link_loss.get_mut(&from) else {
            return 0;
        };
        while q
            .front()
            .map(|(t, _, _)| now.duration_since(*t) > window)
            .unwrap_or(false)
        {
            q.pop_front();
        }
        let (lost, sent) = q.iter().fold((0i64, 0u32), |(l, s), (_, a, b)| {
            (l + *a as i64, s + *b as u32)
        });
        if sent == 0 {
            0
        } else {
            ((lost.max(0) as f64 / sent as f64) * 255.0)
                .floor()
                .min(255.0) as u8
        }
    }

    /// Issue receipts for every entry with segment < `before`; PULL entries only when
    /// `pull` is set.
    fn flush_receipts_before(&mut self, before: u32, pull: bool) {
        let due: Vec<((u32, u8, PeerAddr), Delivered)> = self
            .incentive
            .delivered
            .iter()
            .filter(|((s, t, _), _)| *s < before && (pull || *t != 0))
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        for (key, d) in due {
            self.incentive.delivered.remove(&key);
            self.incentive.issued.insert(key);
            self.issue_receipt(key.0, key.1, key.2, &d);
        }
        let floor = self.swarm.live_edge.0.saturating_sub(80);
        self.incentive.issued.retain(|(s, _, _)| *s >= floor);
    }

    /// Flush every pending receipt (stream end, quit).
    pub(super) fn flush_all_receipts(&mut self) {
        self.flush_receipts_before(u32::MAX, true);
    }

    fn issue_receipt(&mut self, segment: u32, tree: u8, provider: PeerAddr, d: &Delivered) {
        if d.blocks == 0 {
            return;
        }
        let uploader = match self.sessions.get(&provider).and_then(|s| s.node_id) {
            Some(id) => id,
            None => match self.trees.iter().find_map(|t| {
                t.parent
                    .as_ref()
                    .filter(|p| p.addr == provider)
                    .map(|p| p.node_id)
            }) {
                Some(id) => id,
                None => return,
            },
        };
        let pull = tree == 0;
        let loss = if pull {
            0
        } else {
            self.link_loss_byte(provider)
        };
        let len = (d.chunks as usize * ProofOfUpload::BLOCKS_PER_CHUNK / 8)
            .min(ProofOfUpload::MAX_BITMAP);
        let bitmap = Bytes::copy_from_slice(&d.bitmap[..len]);
        let rec = self.peer_record();
        let k_avail = if pull {
            0
        } else {
            self.trees
                .get(TreeId(tree).index())
                .map(|t| t.k_avail(self.is_source(), self.prestream()))
                .unwrap_or(0)
        };
        let mut pou = ProofOfUpload {
            segment: SegmentSeq(segment),
            tree_id: TreeId(tree),
            rx_flags: RxFlags {
                // Served through an emergent relay: weighted 3× by verifiers (Ch6 §6.3.2).
                relayed: !pull && self.bridged_parent(TreeId(tree)) == Some(provider),
                pull,
            },
            loss_rate: loss,
            bitmap,
            k_avail,
            assigned_trees: rec.assigned_trees,
            node_class: rec.node_class,
            stream_key: self.k_s_hash(),
            uploader,
            downloader: self.node_id(),
            timestamp_us: self.wall_us(),
            signature: bs_wire::SignatureBytes::ZERO,
        };
        pou.signature = self.identity.sign(&pou.signable_bytes());
        let channel = if pull {
            Channel::Control
        } else {
            Channel::Tree(TreeId(tree))
        };
        self.incentive.receipts_issued += 1;
        self.emit(Event::ReceiptIssued {
            tree,
            segment,
            blocks: d.blocks,
            loss,
        });
        self.send(provider, channel, Frame::ProofOfUpload(pou), None);
    }

    // ------------------------------------------------------------------ uploader: verifying receipts

    pub(super) fn on_receipt(&mut self, from: PeerAddr, pou: ProofOfUpload) {
        let reject = |this: &mut Node, reason: &'static str| {
            this.incentive.receipts_rejected += 1;
            this.emit(Event::ReceiptRejected { reason });
        };
        if pou.uploader != self.node_id() {
            return reject(self, "wrong_uploader");
        }
        if pou.stream_key != self.k_s_hash() {
            return reject(self, "wrong_stream");
        }
        let edge = self.swarm.live_edge.0;
        if pou.segment.0 + self.params.rank_window_segments < edge {
            return reject(self, "stale");
        }
        if let Some(Some(id)) = self.sessions.get(&from).map(|s| s.node_id) {
            if id != pou.downloader {
                return reject(self, "wrong_downloader");
            }
        }
        let Some((pk, _)) = self.incentive.known_keys.get(&pou.downloader).copied() else {
            return reject(self, "unknown_key");
        };
        if bs_crypto::Verifier::verify(&pk, &pou.signable_bytes(), &pou.signature).is_err() {
            return reject(self, "bad_signature");
        }
        let capped = pou.byte_value().min(self.receipt_cap(&pou).max(1));
        let weight = if pou.rx_flags.relayed { 3 } else { 1 };
        let key = pou.canonical_key();
        // One receipt per canonical key. A replacement with another bitmap is an
        // equivocation by the signer (Ch5 §5.3.3).
        if let Some(old) = self.incentive.receipts.get(&key).map(|r| r.pou.clone()) {
            self.audit_check_equivocation(&old, &pou);
        }
        let (tree, seg, loss) = (pou.tree_id, pou.segment.0, pou.loss_rate);
        // WHY: A child gains relay duties after admission (a late matrix, a balance
        //      grant). The displacement rule reads these fields to spare relays.
        //      The parent takes them from each receipt (Ch1 §1.2.3).
        if let Some(c) = tree
            .is_tree()
            .then(|| self.trees.get_mut(tree.index()))
            .flatten()
            .and_then(|t| t.children.get_mut(&from))
        {
            c.assigned_trees = pou.assigned_trees;
            c.node_class = pou.node_class;
        }
        self.incentive.receipts.insert(
            key,
            StoredReceipt {
                pou,
                capped_bytes: capped,
                weight,
                at: self.now,
            },
        );
        self.incentive.receipts_accepted += 1;
        self.emit(Event::ReceiptAccepted {
            tree: tree.0,
            segment: seg,
            bytes: capped,
        });
        // Deadline bookkeeping for tree receipts.
        if tree.is_tree() {
            // RULE: Only a child of the tree has a count. A receipt that arrives
            //       after the child left must not start a count with no end.
            let is_child = self
                .trees
                .get(tree.index())
                .is_some_and(|t| t.children.contains_key(&from));
            if is_child {
                let e = self
                    .incentive
                    .child_receipts
                    .entry((tree.0, from))
                    .or_insert(ChildReceipts::new(seg, self.now));
                if seg >= e.last_receipted {
                    e.last_receipted = seg;
                    e.missed = 0;
                    self.incentive.deadline_missed.remove(&from);
                }
            }
            self.apply_loss_report(from, tree, loss);
        }
        // Trim the ledger to the rank window: one split at the window's first segment.
        let lo = edge.saturating_sub(self.params.rank_window_segments);
        let kept = self.incentive.receipts.split_off(&segment_floor(lo));
        self.incentive.receipts = kept;
    }

    /// Adaptive parity: recompute this child's parity from its loss report, and the
    /// slot count from the mean parity (Ch4 §4.2.2 rule 5, Ch1 §1.2.1).
    fn apply_loss_report(&mut self, child: PeerAddr, tree: TreeId, loss: u8) {
        let e = parity_for_loss(loss);
        let mut changed = false;
        let mut child_id = None;
        if let Some(c) = self
            .trees
            .get_mut(tree.index())
            .and_then(|t| t.children.get_mut(&child))
        {
            child_id = Some(c.node_id);
            if c.parity != e {
                c.parity = e;
                changed = true;
            }
        }
        if changed {
            if let Some(id) = child_id {
                self.emit(Event::ParityChanged {
                    child: id,
                    parity: e,
                    loss,
                });
            }
            self.recompute_slots();
        }
    }

    /// A fallen `K_v(m)` releases the newest non-draining child through the drain path
    /// (reason CAPACITY), never by dropping it (Ch1 §1.2.1 §1.3).
    pub(super) fn shed_capacity(&mut self, tree: TreeId) {
        let idx = tree.index();
        let over = self.trees[idx]
            .children
            .values()
            .filter(|c| c.draining_until.is_none())
            .count()
            .saturating_sub(self.trees[idx].k_v as usize);
        if over == 0 {
            return;
        }
        let deadline = SegmentSeq(self.swarm.live_edge.0 + self.params.tau_drain_segments);
        // A bridge child holds a slot of its own budget: never the victim here.
        let mut victims: Vec<(Instant, PeerAddr)> = self.trees[idx]
            .children
            .values()
            .filter(|c| c.draining_until.is_none())
            .filter(|c| !self.is_bridge_child(c.addr, tree))
            .map(|c| (c.admitted_at, c.addr))
            .collect();
        victims.sort();
        for (_, v) in victims.into_iter().rev().take(over) {
            let d = bs_wire::frames::DrainNotice {
                tree_id: tree,
                reason: bs_wire::DisconnectReason::Capacity,
                scope: bs_wire::frames::DrainScope::ThisChild,
                deadline,
            };
            self.send(v, Channel::Tree(tree), Frame::DrainNotice(d), None);
            if let Some(c) = self.trees[idx].children.get_mut(&v) {
                c.draining_until = Some(deadline);
            }
        }
    }

    /// Before pushing segment `seg` to `child` in `tree`: the receipt for `seg − 2` is
    /// due (Ch5 §5.2.1). A miss chokes at the next TFT cycle; three consecutive misses
    /// evict (`DISCONNECT` EVICTION). Returns `false` when the child was evicted.
    pub(super) fn check_receipt_deadline(
        &mut self,
        tree: TreeId,
        child: PeerAddr,
        seg: u32,
    ) -> bool {
        // RULE: A receipt crosses the link once. Its trigger, the first block of the
        //       next segment, crosses the link once before. On a long path both
        //       take a share of the one-segment margin. A loss on the control
        //       stream adds a round trip. The deadline moves one segment per
        //       `RECEIPT_GRACE_RTT` of round trip. A far child is then not evicted
        //       as a free rider.
        let grace = self
            .session_rtt(child)
            .map(|rtt| (rtt.0 / RECEIPT_GRACE_RTT.0).min(RECEIPT_GRACE_MAX as u64) as u32)
            .unwrap_or(0);
        let now = self.now;
        let segment_us =
            self.params.chunk_period.as_micros() * bs_wire::consts::CHUNKS_PER_SEGMENT as u64;
        let newly_missed = self
            .incentive
            .child_receipts
            .entry((tree.0, child))
            .or_insert(ChildReceipts::new(seg, now))
            .advance(seg, grace, now, segment_us);
        if let Some(missed) = newly_missed {
            self.incentive.deadline_missed.insert(child);
            let id = self
                .trees
                .get(tree.index())
                .and_then(|t| t.children.get(&child))
                .map(|c| c.node_id)
                .unwrap_or(NodeId::ZERO);
            self.emit(Event::ReceiptMissed {
                tree: tree.0,
                child: id,
                consecutive: missed,
            });
            if missed >= self.params.receipt_evict_after {
                let f = bs_wire::frames::Disconnect {
                    sender: self.node_id(),
                    reason: bs_wire::DisconnectReason::Eviction,
                    tree_id: tree,
                };
                self.send(child, Channel::Control, Frame::Disconnect(f), None);
                self.incentive.deadline_evictions += 1;
                self.incentive.child_receipts.remove(&(tree.0, child));
                self.record_receipt_ban(child, (id != NodeId::ZERO).then_some(id));
                self.remove_child_from_tree(tree, child, "receipt deadline");
                return false;
            }
        }
        true
    }

    /// Whether a join from `from`/`id` is refused because of a recent eviction.
    pub(super) fn admission_banned(&mut self, from: PeerAddr, id: NodeId) -> bool {
        let now = self.now;
        self.incentive.evicted_ids.retain(|_, t| *t > now);
        self.incentive.evicted_prefixes.retain(|_, t| *t > now);
        self.incentive.evicted_ids.contains_key(&id)
            || self
                .incentive
                .evicted_prefixes
                .contains_key(&prefix_key(from.ip()))
    }

    /// Refuse `child` and its public prefix a tree slot for the eviction cooldown.
    ///
    /// SECURITY: The ban names the prefix too (Ch5 §5.2.1). A new NodeID costs about
    ///           10 ms of CPU. A new public prefix costs an address.
    fn record_receipt_ban(&mut self, child: PeerAddr, id: Option<NodeId>) {
        let until = self.now + self.params.eviction_cooldown;
        if let Some(id) = id {
            self.incentive.evicted_ids.insert(id, until);
        }
        if prefix_counts(child.ip()) {
            self.incentive
                .evicted_prefixes
                .insert(prefix_key(child.ip()), until);
        }
    }

    /// Forget the receipt bookkeeping of a child that left one tree.
    ///
    /// RULE: A child that returns starts a new count. With the old count kept, the
    ///       segments of its absence read as missed receipts, and the parent
    ///       evicted the child on the first block it pushed after the return.
    pub(super) fn forget_child_receipts_in(&mut self, tree: TreeId, child: PeerAddr) {
        self.incentive.child_receipts.remove(&(tree.0, child));
    }

    /// Forget receipt bookkeeping for a departed child.
    pub(super) fn forget_child_receipts(&mut self, child: PeerAddr) {
        self.incentive
            .child_receipts
            .retain(|(_, a), _| *a != child);
    }

    // ------------------------------------------------------------------ Tit-for-Tat unchoker

    pub(super) fn incentive_start(&mut self) {
        self.incentive.next_tft = Some(self.now + self.params.tau_tft);
    }

    pub(super) fn incentive_next_timer(&self) -> Option<Instant> {
        self.incentive.next_tft
    }

    pub(super) fn incentive_timers(&mut self) {
        if self.state == Lifecycle::Terminated {
            return;
        }
        if let Some(t) = self.incentive.next_tft {
            if self.now >= t {
                self.incentive.next_tft = Some(self.now + self.params.tau_tft);
                self.tft_cycle();
                self.audit_tick();
                // Receipts for segments two behind the live edge are overdue: issue them
                // even if no newer block arrived from that provider.
                let edge = self.swarm.live_edge.0;
                if edge >= 2 {
                    self.flush_receipts_before(edge - 1, false);
                }
                if edge >= 5 {
                    self.flush_receipts_before(edge - 4, true);
                }
            }
        }
    }

    fn ingress_rate_kbps(&mut self, peer: PeerAddr) -> f64 {
        let window = self.params.tft_window;
        let now = self.now;
        let Some(q) = self.incentive.pull_ingress.get_mut(&peer) else {
            return 0.0;
        };
        while q
            .front()
            .map(|(t, _)| now.duration_since(*t) > window)
            .unwrap_or(false)
        {
            q.pop_front();
        }
        let bytes: u64 = q.iter().map(|(_, b)| *b as u64).sum();
        bytes as f64 * 8.0 / window.as_secs_f64() / 1000.0
    }

    /// PullSlots = ⌊(r_pull·u − Σ_handovers B_m Ω) / β_pull⌋ (Ch5 §5.1.2).
    fn pull_slots(&self) -> usize {
        let omega = (1.0 + self.mean_child_parity() / K_BLOCK as f64) * (1.0 + self.params.f_frame);
        let mut handover_kbps = 0.0;
        for t in &self.trees {
            let over = t.children.len().saturating_sub(t.k_v as usize);
            if over > 0 && t.children.values().any(|c| c.draining_until.is_some()) {
                let b = self
                    .matrix
                    .as_ref()
                    .and_then(|m| m.tree(t.id))
                    .map(|x| x.bitrate_kbps as f64)
                    .unwrap_or(0.0);
                handover_kbps += over as f64 * b * omega;
            }
        }
        let reserve = self.params.r_pull * self.cfg.upload_kbps as f64 - handover_kbps;
        (reserve / self.params.beta_pull_kbps as f64)
            .floor()
            .max(0.0) as usize
    }

    fn set_choke(&mut self, peer: PeerAddr, state: ChokeState, optimistic_until: Option<Instant>) {
        let prev = self.incentive.choke.get(&peer).map(|c| c.state);
        self.incentive.choke.insert(
            peer,
            ChokeEntry {
                state,
                optimistic_until,
            },
        );
        if prev != Some(state) {
            let id = self
                .sessions
                .get(&peer)
                .and_then(|s| s.node_id)
                .unwrap_or(NodeId::ZERO);
            self.emit(Event::ChokeChanged {
                peer: id,
                state: match state {
                    ChokeState::Choke => "choke",
                    ChokeState::Unchoke => "unchoke",
                    ChokeState::UnchokeOptimistic => "optimistic",
                },
            });
            self.send(peer, Channel::Control, Frame::ChokeState(state), None);
        }
    }

    /// One sliding-window unchoker cycle (Ch5 §5.1.2–§5.1.3).
    fn tft_cycle(&mut self) {
        let now = self.now;
        let peers: Vec<PeerAddr> = self
            .active_peers()
            .into_iter()
            .filter(|p| self.sessions.get(p).map(|s| s.open).unwrap_or(false))
            .collect();
        // Forget departed peers.
        let alive: BTreeSet<PeerAddr> = peers.iter().copied().collect();
        self.incentive.choke.retain(|p, _| alive.contains(p));
        self.incentive.first_seen.retain(|p, _| alive.contains(p));
        self.forget_departed(&alive);
        for p in &peers {
            self.incentive.first_seen.entry(*p).or_insert(now);
        }
        let pull_slots = self.pull_slots();
        let threshold = self.params.tft_threshold_min_kbps as f64;
        // Close optimistic windows that ended: promote or re-choke with cooldown.
        let ended: Vec<PeerAddr> = self
            .incentive
            .choke
            .iter()
            .filter(|(_, c)| {
                c.state == ChokeState::UnchokeOptimistic
                    && c.optimistic_until.map(|t| now >= t).unwrap_or(false)
            })
            .map(|(p, _)| *p)
            .collect();
        for p in ended {
            let rate = self.ingress_rate_kbps(p);
            if rate >= threshold {
                self.set_choke(p, ChokeState::Unchoke, None);
            } else {
                let until = now + self.params.optimistic_cooldown;
                if let Some(Some(id)) = self.sessions.get(&p).map(|s| s.node_id) {
                    self.incentive.cooldown_id.insert(id, until);
                }
                self.incentive
                    .cooldown_prefix
                    .insert(prefix_key(p.ip()), until);
                self.set_choke(p, ChokeState::Choke, None);
            }
        }
        self.incentive.cooldown_id.retain(|_, t| *t > now);
        self.incentive.cooldown_prefix.retain(|_, t| *t > now);
        // Rank neighbours by what they gave us (a missed receipt deadline counts as 0).
        let mut ranked: Vec<(f64, Instant, PeerAddr)> = peers
            .iter()
            .map(|p| {
                let r = if self.incentive.deadline_missed.contains(p) {
                    0.0
                } else {
                    self.ingress_rate_kbps(*p)
                };
                (r, self.incentive.first_seen[p], *p)
            })
            .collect();
        ranked.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap().then(a.1.cmp(&b.1)));
        // Bootstrap queue: zero contributors that are actually waiting (they asked us
        // for PULL service within the window) and not in cooldown, FIFO by first ask.
        let stale = self.params.tft_window * 5;
        self.incentive
            .wanted
            .retain(|_, (_, last)| now.duration_since(*last) <= stale);
        let wanted = self.incentive.wanted.clone();
        let mut queue: Vec<(Instant, PeerAddr)> = ranked
            .iter()
            .filter(|(r, _, p)| {
                *r <= 0.0
                    && wanted.contains_key(p)
                    && !self
                        .sessions
                        .get(p)
                        .and_then(|s| s.node_id)
                        .map(|id| self.incentive.cooldown_id.contains_key(&id))
                        .unwrap_or(false)
                    && !self
                        .incentive
                        .cooldown_prefix
                        .contains_key(&prefix_key(p.ip()))
            })
            .map(|(_, _, p)| (wanted[p].0, *p))
            .collect();
        queue.sort();
        let j_new = queue.len();
        let optimistic_slots = if pull_slots <= 1 {
            0
        } else {
            (j_new.div_ceil(3)).min(4).min(pull_slots / 2)
        };
        let regular = pull_slots.saturating_sub(optimistic_slots.min(pull_slots / 2));
        let currently_optimistic: Vec<PeerAddr> = self
            .incentive
            .choke
            .iter()
            .filter(|(_, c)| c.state == ChokeState::UnchokeOptimistic)
            .map(|(p, _)| *p)
            .collect();
        // Regular slots to the top reciprocators; a slot no reciprocator claims is
        // spent on a waiting peer instead of held idle (the budget stays PullSlots).
        let mut unchoked: BTreeSet<PeerAddr> = BTreeSet::new();
        for (r, _, p) in ranked.iter().take(regular) {
            if *r > 0.0 {
                unchoked.insert(*p);
            }
        }
        let optimistic_slots = (pull_slots - unchoked.len()).min(pull_slots);
        // Optimistic slots: keep windows still open, fill free ones from the queue head.
        let mut optimistic: Vec<PeerAddr> = currently_optimistic
            .into_iter()
            .filter(|p| !unchoked.contains(p))
            .collect();
        for (_, p) in queue {
            if optimistic.len() >= optimistic_slots {
                break;
            }
            if !unchoked.contains(&p) && !optimistic.contains(&p) {
                optimistic.push(p);
            }
        }
        optimistic.truncate(optimistic_slots);
        let opt_set: BTreeSet<PeerAddr> = optimistic.iter().copied().collect();
        for p in peers {
            if unchoked.contains(&p) {
                self.set_choke(p, ChokeState::Unchoke, None);
            } else if opt_set.contains(&p) {
                let until = self
                    .incentive
                    .choke
                    .get(&p)
                    .and_then(|c| {
                        (c.state == ChokeState::UnchokeOptimistic).then_some(c.optimistic_until)
                    })
                    .flatten()
                    .unwrap_or(now + self.params.optimistic_window);
                self.set_choke(p, ChokeState::UnchokeOptimistic, Some(until));
            } else {
                self.set_choke(p, ChokeState::Choke, None);
            }
        }
        self.incentive.deadline_missed.clear();
    }

    /// A provider told us its choke state toward us.
    pub(super) fn on_choke_state(&mut self, from: PeerAddr, s: ChokeState) {
        match s {
            ChokeState::Choke => {
                self.incentive.unchoked_by.remove(&from);
            }
            ChokeState::Unchoke | ChokeState::UnchokeOptimistic => {
                self.incentive.unchoked_by.insert(from);
            }
        }
    }

    /// Drop per-peer state of peers that are gone.
    ///
    /// WHY: A relay that runs for days meets every peer of a swarm with churn. A
    ///      table that keeps one entry per peer ever met grows without bound.
    fn forget_departed(&mut self, alive: &BTreeSet<PeerAddr>) {
        let now = self.now;
        let window = self.params.tft_window;
        // RULE: Keep a departed peer's samples for one window. A parent that left
        //       and came back inside the window keeps its loss history.
        self.incentive.link_loss.retain(|p, q| {
            q.retain(|(t, _, _)| now.duration_since(*t) <= window);
            alive.contains(p) || !q.is_empty()
        });
        self.incentive.pull_ingress.retain(|p, q| {
            q.retain(|(t, _)| now.duration_since(*t) <= window);
            alive.contains(p) || !q.is_empty()
        });
        self.incentive.unchoked_by.retain(|p| alive.contains(p));
        self.pull.bitfields.retain(|p, _| alive.contains(p));
        let version = self.descriptor.as_ref().map(|d| d.version);
        let sessions = &self.sessions;
        self.descriptor_sent
            .retain(|(v, peer)| Some(*v) == version && sessions.contains_key(peer));
    }

    /// A peer asked us for PULL service: it is waiting (bootstrap queue input).
    pub(super) fn note_pull_want(&mut self, from: PeerAddr) {
        let now = self.now;
        self.incentive
            .wanted
            .entry(from)
            .and_modify(|(_, last)| *last = now)
            .or_insert((now, now));
    }

    /// Whether a PULL_REQUEST from `from` is served now. A waiting peer takes a free
    /// optimistic slot at once rather than at the next 2 s boundary: the slot budget
    /// is unchanged, only the wait is removed (Ch5 §5.1.3 fills slots from the queue
    /// head; nothing there requires holding a free slot idle).
    pub(super) fn pull_allowed(
        &mut self,
        from: PeerAddr,
        r: &bs_wire::frames::PullRequest,
    ) -> bool {
        if self.serves_pull_to(from) {
            return true;
        }
        // A child repairing a block of the stripe *we* push to it is not free-riding:
        // its receipts for that tree already pay for those bytes, and the loss was on
        // our link. Served within the PULL budget regardless of choke state (ISSUE-066).
        let tree = self
            .swarm
            .chunk(r.segment, r.block.chunk())
            .and_then(|c| c.tree_of.get(r.block.j() as usize).copied());
        if let Some(t) = tree {
            if self
                .trees
                .get(t.index())
                .map(|ts| ts.children.contains_key(&from))
                .unwrap_or(false)
            {
                return true;
            }
        }
        if self.try_optimistic_now(from) {
            return true;
        }
        self.incentive.pulls_choked += 1;
        self.emit(Event::PullChoked);
        false
    }

    fn try_optimistic_now(&mut self, from: PeerAddr) -> bool {
        let now = self.now;
        if !self.sessions.get(&from).map(|s| s.open).unwrap_or(false) {
            return false;
        }
        let pull_slots = self.pull_slots();
        if pull_slots <= 1 {
            return false;
        }
        let in_cooldown = self
            .sessions
            .get(&from)
            .and_then(|s| s.node_id)
            .map(|id| {
                self.incentive
                    .cooldown_id
                    .get(&id)
                    .map(|t| *t > now)
                    .unwrap_or(false)
            })
            .unwrap_or(false)
            || self
                .incentive
                .cooldown_prefix
                .get(&prefix_key(from.ip()))
                .map(|t| *t > now)
                .unwrap_or(false);
        if in_cooldown {
            return false;
        }
        let used = self
            .incentive
            .choke
            .values()
            .filter(|c| c.state != ChokeState::Choke)
            .count();
        let optimistic = self
            .incentive
            .choke
            .values()
            .filter(|c| c.state == ChokeState::UnchokeOptimistic)
            .count();
        if used >= pull_slots || optimistic >= pull_slots / 2 {
            return false;
        }
        self.incentive.first_seen.entry(from).or_insert(now);
        self.set_choke(
            from,
            ChokeState::UnchokeOptimistic,
            Some(now + self.params.optimistic_window),
        );
        true
    }
}

/// Whether the prefix of `ip` is subject to the prefix rules: the ban after an
/// eviction, and the cap on parents and on child slots.
///
/// RULE: A prefix is banned because a public address is costly to change. A private,
///       loopback or link-local prefix costs nothing and holds every peer of a LAN
///       or a VPN. One eviction there would lock all of them out of the parent.
pub(super) fn prefix_counts(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => !(v4.is_private() || v4.is_loopback() || v4.is_link_local()),
        // Unique local (fc00::/7) and link-local (fe80::/10) addresses are the IPv6
        // counterparts.
        std::net::IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEGMENT_US: u64 = 1_000_000;

    fn at(seconds: u64) -> Instant {
        Instant::ZERO + crate::time::Duration::from_secs(seconds)
    }

    /// Push segments `from..=to`, one per second, with no receipt.
    fn push(e: &mut ChildReceipts, from: u32, to: u32) -> Vec<Option<u8>> {
        (from..=to)
            .map(|k| e.advance(k, 0, at(k as u64), SEGMENT_US))
            .collect()
    }

    #[test]
    fn a_pushed_segment_with_no_receipt_is_a_miss() {
        let mut e = ChildReceipts::new(10, at(10));
        e.pushed.insert(10);
        // Segment 11 is due at the push of segment 13.
        assert_eq!(
            push(&mut e, 11, 15),
            [None, None, Some(1), Some(2), Some(3)]
        );
        assert_eq!(e.missed, 3);
    }

    #[test]
    fn a_segment_never_pushed_owes_no_receipt() {
        let mut e = ChildReceipts::new(10, at(10));
        e.pushed.insert(10);
        assert_eq!(push(&mut e, 11, 11), [None]);
        e.last_receipted = 11;
        // The parent pushes nothing of segments 12 to 14: it had no feed.
        assert_eq!(push(&mut e, 15, 18), [None, None, None, None]);
        assert_eq!(e.checked_up_to, 16, "the check passed the gap");
        assert_eq!(e.missed, 0, "the gap is no miss");
        // Segment 15 was pushed and has no receipt.
        assert_eq!(push(&mut e, 19, 19), [Some(1)]);
    }

    #[test]
    fn a_receipt_is_not_late_before_a_later_segment_was_pushed() {
        let mut e = ChildReceipts::new(10, at(10));
        e.pushed.insert(10);
        assert_eq!(push(&mut e, 11, 11), [None]);
        e.last_receipted = 10;
        // The parent skips segment 12. The child has no block that ends segment 11.
        assert_eq!(push(&mut e, 13, 13), [None]);
        assert_eq!(e.missed, 0);
        // Segment 13 reached the child, and the receipt for it stays out.
        assert_eq!(push(&mut e, 14, 16), [None, Some(1), Some(2)]);
    }

    #[test]
    fn a_later_receipt_clears_the_debt() {
        let mut e = ChildReceipts::new(10, at(10));
        e.pushed.insert(10);
        assert_eq!(push(&mut e, 11, 13), [None, None, Some(1)]);
        e.last_receipted = 12;
        assert_eq!(push(&mut e, 14, 14), [None]);
        assert_eq!(e.missed, 0);
    }

    #[test]
    fn the_pushed_set_stays_small() {
        let mut e = ChildReceipts::new(10, at(10));
        push(&mut e, 11, 200);
        assert!(e.pushed.len() <= 3 + RECEIPT_GRACE_MAX as usize);
    }
}
