//! Slow download link (Ch1 §1.1.5): a viewer whose own link cannot carry its layers
//! sheds the top layer.
//!
//! Two measurements of the push bursts must agree, and neither is enough alone.
//!
//! Loss inside the burst. A parent sends the `BLOCK_PROOF` of a block on a reliable
//! stream and pushes the symbols back to back behind the proof. A source symbol
//! that is still absent a short wait after the first frame of its block was lost,
//! not delayed upstream. Late data moves the whole burst and loses none of it. The
//! loss alone does not name the link: a parent with a full uplink loses the same
//! symbols.
//!
//! Rate of the burst. Symbols that leave back to back arrive no closer than the
//! slowest link of the path lets them. The fast bursts of a window are therefore
//! a measure of the node's own download link, whatever the queues hold and
//! whatever the node sends on its uplink. A link that is slower than the
//! trees the node receives cannot carry them.

use std::collections::{BTreeMap, VecDeque};

use bs_wire::consts::K_BLOCK;
use bs_wire::frames::{Disconnect, RaptorQSymbol};
use bs_wire::{DisconnectReason, Frame, SegmentSeq, TreeId};

use super::Node;
use crate::io::{Channel, Event, PeerAddr};
use crate::time::{Duration, Instant};

/// Closed bursts one tree link needs in the window before the link counts.
const MIN_BURSTS: u32 = 8;
/// Symbols a burst needs before its arrival rate is a sample of the link.
const TRAIN_MIN: u32 = 8;
/// Quantile of the burst rates that measures the link, as a fraction: 9 of 10.
const RATE_RANK: (usize, usize) = (9, 10);
/// Steady chunks the short-chunk test looks at.
const SHORT_WINDOW: u32 = 8;
/// Short chunks among the last `SHORT_WINDOW` that confirm the two measurements.
const SHORT_MIN: u32 = 4;
/// Largest number of times the wait before a return doubles after a link shed.
const BACKOFF_STEPS_MAX: u32 = 3;

/// A parent in one tree: the parent's address and the tree number.
type TreeLink = (PeerAddr, u8);

/// The push burst of one block from one parent.
#[derive(Debug)]
struct Burst {
    at: Instant,
    from: PeerAddr,
    /// Tree the block arrived on, once a proof or the manifest named the tree.
    tree: Option<u8>,
    /// Source symbols that arrived, one bit per ESI.
    got: u16,
    /// Symbols that arrived, and the payload bytes of all but the first.
    symbols: u32,
    bytes_after_first: u32,
    first_symbol: Instant,
    last_symbol: Instant,
    closed: bool,
}

impl Burst {
    /// Rate at which the symbols arrived, kbps of payload. `None` for a burst too
    /// short to tell.
    ///
    /// The first symbol opens the interval, so only the bytes after it count.
    fn rate_kbps(&self) -> Option<u32> {
        if self.symbols < TRAIN_MIN {
            return None;
        }
        let us = self
            .last_symbol
            .duration_since(self.first_symbol)
            .as_micros();
        // A burst that arrives at one instant shows no limit at all.
        if us == 0 {
            return Some(u32::MAX);
        }
        let kbps = self.bytes_after_first as u64 * 8_000 / us;
        Some(kbps.min(u32::MAX as u64) as u32)
    }
}

/// Slow-link state of a node.
#[derive(Debug, Default)]
pub struct DownlinkState {
    bursts: BTreeMap<(u32, u16), Burst>,
    /// Closed bursts: (close time, tree link, source symbols lost).
    samples: VecDeque<(Instant, TreeLink, u8)>,
    /// Arrival rate of each closed burst: (close time, kbps of payload).
    rates: VecDeque<(Instant, u32)>,
    /// Whether each of the last steady chunks played short, newest in bit 0.
    short: u32,
    /// Highest layer the link carried at the latest link shed.
    pub(super) cap: Option<u8>,
    /// Link sheds since the node last held every layer it wants.
    sheds: u32,
    /// Link sheds since the node started.
    total_sheds: u64,
    /// No decision before this instant: the link still drains the old load.
    quiet_until: Option<Instant>,
}

impl DownlinkState {
    /// Open the burst of a block, or name the tree of an open burst.
    ///
    /// WHY: The proof travels on a reliable stream. A burst that lost every symbol
    ///      is still counted, and a full link loses whole bursts.
    fn note_frame(&mut self, key: (u32, u16), tree: Option<u8>, from: PeerAddr, now: Instant) {
        let b = self.bursts.entry(key).or_insert(Burst {
            at: now,
            from,
            tree,
            got: 0,
            symbols: 0,
            bytes_after_first: 0,
            first_symbol: now,
            last_symbol: now,
            closed: false,
        });
        if b.from == from && b.tree.is_none() {
            b.tree = tree;
        }
    }

    /// Count one pushed symbol of `bytes` payload toward the burst of its block.
    fn note_symbol(
        &mut self,
        key: (u32, u16),
        tree: Option<u8>,
        esi: u16,
        bytes: u32,
        from: PeerAddr,
        now: Instant,
    ) {
        self.note_frame(key, tree, from, now);
        let Some(b) = self.bursts.get_mut(&key) else {
            return;
        };
        // RULE: A burst belongs to the parent that opened it. A symbol from a second
        //       peer is a repair and says nothing about the burst.
        if b.closed || b.from != from {
            return;
        }
        if (esi as usize) < K_BLOCK {
            b.got |= 1 << esi;
        }
        if b.symbols == 0 {
            b.first_symbol = now;
        } else {
            b.bytes_after_first += bytes;
        }
        b.last_symbol = now;
        b.symbols += 1;
    }

    /// Close every burst older than `wait` and forget what left the `window`.
    fn roll(&mut self, now: Instant, wait: Duration, window: Duration) {
        for b in self.bursts.values_mut() {
            if !b.closed && now.duration_since(b.at) >= wait {
                b.closed = true;
                let lost = K_BLOCK as u32 - b.got.count_ones();
                if let Some(tree) = b.tree {
                    self.samples.push_back((now, (b.from, tree), lost as u8));
                }
                if let Some(kbps) = b.rate_kbps() {
                    self.rates.push_back((now, kbps));
                }
            }
        }
        // WHY: A closed burst stays for one window. A symbol that arrives after the
        //      close would otherwise open a second burst that looks almost empty.
        self.bursts
            .retain(|_, b| now.duration_since(b.at) < wait + window);
        while self
            .samples
            .front()
            .is_some_and(|(t, _, _)| now.duration_since(*t) > window)
        {
            self.samples.pop_front();
        }
        while self
            .rates
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > window)
        {
            self.rates.pop_front();
        }
    }

    /// Share of pushed source symbols lost over the window on the tree links in
    /// `links`. `None` if no link holds `MIN_BURSTS` closed bursts.
    fn loss(&self, links: &[TreeLink]) -> Option<f64> {
        let mut per: BTreeMap<TreeLink, (u32, u32)> = BTreeMap::new();
        for (_, link, lost) in &self.samples {
            if links.contains(link) {
                let e = per.entry(*link).or_default();
                e.0 += *lost as u32;
                e.1 += 1;
            }
        }
        per.retain(|_, (_, n)| *n >= MIN_BURSTS);
        if per.is_empty() {
            return None;
        }
        let (lost, n) = per.values().fold((0, 0), |(l, n), (a, b)| (l + *a, n + *b));
        Some(lost as f64 / (n as f64 * K_BLOCK as f64))
    }

    /// Payload rate the download link can carry, kbps: the `RATE_RANK` quantile of
    /// the burst rates in the window. `None` if the window holds fewer than
    /// `MIN_BURSTS` rate samples.
    ///
    /// WHY: A burst from a slow parent arrives slower than the link allows, so the
    ///      measure sits high in the window. The fastest burst is no measure: a
    ///      receive batch can stamp a whole burst with almost one instant.
    fn link_kbps(&self) -> Option<u32> {
        if (self.rates.len() as u32) < MIN_BURSTS {
            return None;
        }
        let mut rates: Vec<u32> = self.rates.iter().map(|(_, r)| *r).collect();
        rates.sort_unstable();
        Some(rates[(rates.len() - 1) * RATE_RANK.0 / RATE_RANK.1])
    }

    fn note_chunk(&mut self, short: bool) {
        self.short = (self.short << 1 | short as u32) & ((1 << SHORT_WINDOW) - 1);
    }

    fn short_chunks(&self) -> u32 {
        self.short.count_ones()
    }
}

impl Node {
    /// Layers shed for the node's own download link since the node started.
    pub fn link_sheds(&self) -> u64 {
        self.downlink.total_sheds
    }

    /// The parent of `tree` sent the proof of a block: the push burst begins.
    pub(super) fn downlink_proof(
        &mut self,
        from: PeerAddr,
        tree: TreeId,
        seg: SegmentSeq,
        block: u16,
    ) {
        if !self.is_source() {
            self.downlink
                .note_frame((seg.0, block), Some(tree.0), from, self.now);
        }
    }

    /// A symbol arrived as a datagram: count it if a tree parent pushed it.
    pub(super) fn downlink_symbol(&mut self, from: PeerAddr, s: &RaptorQSymbol) {
        let key = (s.segment.0, s.block.0);
        if self.is_source() || self.pull.pending.contains_key(&key) {
            return;
        }
        let pushed = self
            .trees
            .iter()
            .any(|t| t.parent.as_ref().is_some_and(|p| p.addr == from));
        if !pushed {
            return;
        }
        let tree = self
            .swarm
            .chunk(s.segment, s.block.chunk())
            .and_then(|c| c.tree_of.get(s.block.j() as usize))
            .map(|t| t.0);
        let bytes = s.payload.len() as u32;
        self.downlink
            .note_symbol(key, tree, s.esi, bytes, from, self.now);
    }

    /// Loss on the tree links, if at least one link can be measured.
    fn downlink_loss(&mut self) -> Option<f64> {
        self.downlink.roll(
            self.now,
            self.params.downlink_burst_wait,
            self.params.downlink_window,
        );
        let links: Vec<TreeLink> = self
            .trees
            .iter()
            .filter_map(|t| t.parent.as_ref().map(|p| (p.addr, t.id.0)))
            .collect();
        self.downlink.loss(&links)
    }

    /// Payload rate of the pushes for layers `0..=top`, kbps: the trees of those
    /// layers and the trees this node relays, with the default parity.
    fn downlink_load_kbps(&self, top: u8) -> u32 {
        let Some(matrix) = self.matrix.as_ref() else {
            return 0;
        };
        let layers = matrix.trees_for_layer_prefix(top.min(matrix.layer_count.saturating_sub(1)));
        let rate: u32 = self
            .trees
            .iter()
            .filter(|t| layers.contains(t.id) || t.assigned || t.bridging)
            .filter_map(|t| {
                matrix
                    .tree(t.id)
                    .map(|i| t.slot_rate(i.bitrate_kbps) as u32)
            })
            .sum();
        let k = K_BLOCK as u32;
        rate * (k + self.params.default_parity as u32) / k
    }

    /// Whether the download link carries layers `0..=top`. `None` if the link has
    /// no measure.
    ///
    /// RULE: The pushes can take `downlink_usable` of the link. The rest is for
    ///       the PULL zone and the control frames.
    fn downlink_fits(&self, top: u8) -> Option<bool> {
        let link = self.downlink.link_kbps()?;
        let usable = link as f64 * self.params.downlink_usable;
        Some(usable >= self.downlink_load_kbps(top) as f64)
    }

    /// Whether the download link is measured and cannot carry the trees of this node.
    pub(super) fn downlink_too_slow(&self) -> bool {
        self.downlink_fits(self.top_layer) == Some(false)
    }

    /// A chunk played: shed the top layer if the node's own link lost the data
    /// (Ch1 §1.1.5). `short` tells whether a steady chunk played short.
    pub(super) fn downlink_chunk(&mut self, short: Option<bool>) {
        if self.is_source() {
            return;
        }
        if let Some(short) = short {
            self.downlink.note_chunk(short);
        }
        let loss = self.downlink_loss();
        if self.top_layer == 0 || self.downlink.quiet_until.is_some_and(|t| self.now < t) {
            return;
        }
        let (Some(loss), Some(fits)) = (loss, self.downlink_fits(self.top_layer)) else {
            return;
        };
        // RULE: Loss on a link that carries the trees is a fault of a parent or of a
        //       path. A slow link that loses nothing costs nothing. Only both
        //       together cost a layer.
        if loss < self.params.downlink_loss_share || fits {
            return;
        }
        // RULE: Loss that the parity and the PULL zone repair costs no layer. The
        //       shed also needs chunks that play short.
        if self.downlink.short_chunks() >= SHORT_MIN {
            self.link_shed(loss);
        }
    }

    fn link_shed(&mut self, loss: f64) {
        let top = self.top_layer - 1;
        let link_kbps = self.downlink.link_kbps().unwrap_or(0);
        self.downlink.sheds += 1;
        self.downlink.total_sheds += 1;
        self.downlink.cap = Some(top);
        self.downlink.short = 0;
        // WHY: After the shed the PULL zone repairs the chunks still in the buffer.
        //      Parents that the full link stalled attach again. That load keeps the
        //      link full for some seconds, and the loss then is no second verdict.
        self.downlink.quiet_until =
            Some(self.now + self.params.delta_buffer + self.params.downlink_window);
        self.emit(Event::LinkShed {
            top_layer: top,
            loss_permille: (loss * 1000.0) as u16,
            link_kbps,
        });
        self.configure_tree_roles();
        self.shed_to(top);
        self.release_unassigned_children();
        self.recompute_slots();
        self.dht.registered = None;
        self.register_self();
        // RULE: A link does not get faster within one hysteresis. The first return
        //       waits four times as long, and each link shed after that doubles the wait.
        let steps = 2 + (self.downlink.sheds - 1).min(BACKOFF_STEPS_MAX);
        self.shed_retry_at = Some(self.now + self.params.shed_hysteresis * (1u64 << steps));
    }

    /// Release the children of every tree this node no longer relays.
    ///
    /// RULE: The release is immediate (`DISCONNECT` reason DEMOTED). The node left
    ///       its parent in that tree, and a drain would hold the children with no data.
    fn release_unassigned_children(&mut self) {
        for idx in 0..self.trees.len() {
            if self.trees[idx].assigned {
                continue;
            }
            let id: TreeId = self.trees[idx].id;
            let children: Vec<PeerAddr> = self.trees[idx].children.keys().copied().collect();
            for c in children {
                if self.is_bridge_child(c, id) {
                    continue;
                }
                let f = Disconnect {
                    sender: self.identity.node_id(),
                    reason: DisconnectReason::Demoted,
                    tree_id: id,
                };
                self.send(c, Channel::Tree(id), Frame::Disconnect(f), None);
                self.remove_child_from_tree(id, c, "demoted");
            }
        }
    }

    /// Whether a layer that the link shed can return now.
    ///
    /// RULE: A layer returns only to a link that is measured and carries the layer.
    ///       The bursts of the layers the node still holds measure the link. A
    ///       trial of the layer would cost the lower layers their data.
    pub(super) fn downlink_allows_return(&self) -> bool {
        self.downlink.cap.is_none() || self.downlink_fits(self.top_layer + 1) == Some(true)
    }

    /// Every wanted layer is back: the node relays its trees again.
    pub(super) fn downlink_recovered(&mut self) {
        if self.downlink.sheds == 0 {
            return;
        }
        self.downlink.sheds = 0;
        self.downlink.cap = None;
        self.configure_tree_roles();
        self.recompute_slots();
        self.dht.registered = None;
        self.register_self();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(i: u16) -> PeerAddr {
        format!("10.0.0.{i}:4000").parse().unwrap()
    }

    const WAIT: Duration = Duration::from_millis(400);
    const WINDOW: Duration = Duration::from_secs(2);
    /// Payload bytes of one symbol in these tests.
    const SYMBOL: u32 = 1000;

    /// Push `blocks` bursts on `link` from `at`, each with the first `kept` source
    /// symbols, `gap` apart.
    fn push_spaced(
        d: &mut DownlinkState,
        link: TreeLink,
        first: u16,
        blocks: u16,
        kept: u16,
        at: Instant,
        gap: Duration,
    ) {
        for b in first..first + blocks {
            d.note_frame((1, b), Some(link.1), link.0, at);
            for esi in 0..kept {
                let t = at + gap * esi as u64;
                d.note_symbol((1, b), None, esi, SYMBOL, link.0, t);
            }
        }
    }

    fn push(
        d: &mut DownlinkState,
        link: TreeLink,
        first: u16,
        blocks: u16,
        kept: u16,
        at: Instant,
    ) {
        push_spaced(d, link, first, blocks, kept, at, Duration::ZERO);
    }

    /// Ch1 §1.1.5: the loss is the share of source symbols over every tree link.
    #[test]
    fn loss_on_two_links_is_measured() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(1);
        let (a, b) = ((peer(1), 1), (peer(2), 2));
        push(&mut d, a, 0, 10, 12, t0);
        push(&mut d, b, 10, 10, 16, t0);
        d.roll(t0 + WAIT, WAIT, WINDOW);
        assert!((d.loss(&[a, b]).unwrap() - 0.125).abs() < 1e-9);
        // A link that is no parent now does not count.
        assert_eq!(d.loss(&[b]).unwrap(), 0.0);
    }

    /// Ch1 §1.1.5: a burst that lost every symbol counts through its proof.
    #[test]
    fn whole_lost_bursts_are_counted() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(1);
        let a = (peer(1), 1);
        push(&mut d, a, 0, 5, 16, t0);
        push(&mut d, a, 5, 5, 0, t0);
        d.roll(t0 + WAIT, WAIT, WINDOW);
        assert!((d.loss(&[a]).unwrap() - 0.5).abs() < 1e-9);
    }

    /// Ch1 §1.1.5: a burst that arrives late and whole shows no loss.
    #[test]
    fn late_whole_bursts_show_no_loss() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(5);
        let (a, b) = ((peer(1), 1), (peer(2), 2));
        push(&mut d, a, 0, 10, 16, t0);
        push(&mut d, b, 10, 10, 16, t0 + Duration::from_millis(300));
        d.roll(t0 + Duration::from_secs(1), WAIT, WINDOW);
        assert_eq!(d.loss(&[a, b]).unwrap(), 0.0);
    }

    /// A link with fewer than `MIN_BURSTS` closed bursts gives no verdict.
    #[test]
    fn few_bursts_give_no_verdict() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(1);
        let a = (peer(1), 1);
        push(&mut d, a, 0, MIN_BURSTS as u16 - 1, 8, t0);
        d.roll(t0 + WAIT, WAIT, WINDOW);
        assert_eq!(d.loss(&[a]), None);
    }

    /// A symbol after the close of its burst opens no second burst.
    #[test]
    fn symbol_after_close_is_ignored() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(1);
        let a = (peer(1), 1);
        push(&mut d, a, 0, 10, 16, t0);
        d.roll(t0 + WAIT, WAIT, WINDOW);
        d.note_symbol((1, 0), Some(1), 3, SYMBOL, a.0, t0 + WAIT * 2);
        d.roll(t0 + WAIT * 4, WAIT, WINDOW);
        assert_eq!(d.loss(&[a]).unwrap(), 0.0);
    }

    /// Samples leave the window, and the verdict leaves with them.
    #[test]
    fn samples_expire_with_the_window() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(1);
        let a = (peer(1), 1);
        push(&mut d, a, 0, 10, 8, t0);
        d.roll(t0 + WAIT, WAIT, WINDOW);
        assert!(d.loss(&[a]).is_some());
        d.roll(t0 + WAIT + WINDOW + Duration::from_millis(1), WAIT, WINDOW);
        assert_eq!(d.loss(&[a]), None);
    }

    /// Ch1 §1.1.5: symbols 2 ms apart show a link of 4 Mbps, late or not.
    #[test]
    fn burst_spacing_measures_the_link() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(1);
        let a = (peer(1), 1);
        push_spaced(&mut d, a, 0, 10, 16, t0, Duration::from_millis(2));
        d.roll(t0 + WAIT, WAIT, WINDOW);
        assert_eq!(d.link_kbps(), Some(4000));
    }

    /// Ch1 §1.1.5: the fast bursts are the link. A slow parent does not hide it.
    #[test]
    fn fast_bursts_are_the_link() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(1);
        let (a, b) = ((peer(1), 1), (peer(2), 2));
        push_spaced(&mut d, a, 0, 10, 16, t0, Duration::from_millis(4));
        push_spaced(&mut d, b, 10, 3, 16, t0, Duration::from_micros(400));
        d.roll(t0 + WAIT, WAIT, WINDOW);
        assert_eq!(d.link_kbps(), Some(20_000));
    }

    /// One burst that a receive batch compressed does not raise the measure.
    #[test]
    fn one_compressed_burst_is_no_measure() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(1);
        let a = (peer(1), 1);
        push_spaced(&mut d, a, 0, 19, 16, t0, Duration::from_millis(2));
        push_spaced(&mut d, a, 19, 1, 16, t0, Duration::from_micros(1));
        d.roll(t0 + WAIT, WAIT, WINDOW);
        assert_eq!(d.link_kbps(), Some(4000));
    }

    /// A burst that lost symbols still shows the link: the rest keep their spacing.
    #[test]
    fn lossy_burst_keeps_its_rate() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(1);
        let a = (peer(1), 1);
        push_spaced(&mut d, a, 0, 10, 10, t0, Duration::from_millis(2));
        d.roll(t0 + WAIT, WAIT, WINDOW);
        assert_eq!(d.link_kbps(), Some(4000));
    }

    /// Too few symbols, or too few bursts, give no measure of the link.
    #[test]
    fn short_bursts_give_no_rate() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(1);
        let a = (peer(1), 1);
        push_spaced(
            &mut d,
            a,
            0,
            10,
            TRAIN_MIN as u16 - 1,
            t0,
            Duration::from_millis(2),
        );
        push_spaced(
            &mut d,
            a,
            10,
            MIN_BURSTS as u16 - 1,
            16,
            t0,
            Duration::from_millis(2),
        );
        d.roll(t0 + WAIT, WAIT, WINDOW);
        assert_eq!(d.link_kbps(), None);
    }

    /// A burst that arrives at one instant shows no limit.
    #[test]
    fn instant_burst_shows_no_limit() {
        let mut d = DownlinkState::default();
        let t0 = Instant::ZERO + Duration::from_secs(1);
        let a = (peer(1), 1);
        push(&mut d, a, 0, 10, 16, t0);
        d.roll(t0 + WAIT, WAIT, WINDOW);
        assert_eq!(d.link_kbps(), Some(u32::MAX));
    }
}
