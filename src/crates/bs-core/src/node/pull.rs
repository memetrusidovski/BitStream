//! The PULL zone (Ch4 §4.3): bitfield gossip, the deadline-aware rarest-first
//! scheduler, pull responses, and late-join backfill.
//!
//! Until HyParView lands, the "Active Set" a node pulls from is every peer it
//! holds a session with for tree duty: parents, children and a draining parent.

use rand::Rng;
use std::collections::{BTreeMap, BTreeSet};

use bs_media::fec::{repair_esi_base, FecEncoder};
use bs_wire::consts::K_BLOCK;
use bs_wire::frames::{
    BlockTransmission, BufferStateBitfield, ManifestRequest, ManifestSelector, PullRequest,
};
use bs_wire::{Frame, SegmentSeq};

use super::Node;
use crate::io::{Channel, Event, PeerAddr};
use crate::swarm::MissingBlock;
use crate::time::{Duration, Instant};

/// Segments behind the live edge whose bitfields are kept.
const BITFIELD_SEGMENTS_BEHIND: u32 = 12;
/// Bitfields kept for one peer: one per chunk of the segments kept, plus the
/// segments a manifest can be ahead of the live edge.
const BITFIELDS_PER_PEER_MAX: usize = 64;

/// Per-node pull state.
#[derive(Debug, Default)]
pub struct PullState {
    /// Latest bitfield per neighbour per (segment, chunk).
    pub bitfields: BTreeMap<PeerAddr, BTreeMap<(u32, u8), BufferStateBitfield>>,
    /// Outstanding requests by (segment, block).
    pub pending: BTreeMap<(u32, u16), PendingPull>,
    /// Last broadcast want per block.
    pub broadcast_at: BTreeMap<(u32, u16), Instant>,
    /// Next bitfield gossip.
    pub next_gossip: Instant,
    /// Next scheduler pass.
    pub next_sched: Instant,
    /// PULL service budget: bytes available now, refilled at `r_pull · upload`.
    pub budget_bytes: f64,
    /// Last refill.
    pub budget_at: Instant,
    /// Counters for KPIs.
    pub pulls_sent: u64,
    /// Requests answered.
    pub pulls_served: u64,
    /// Blocks completed through the pull path.
    pub blocks_pulled: u64,
    /// Requests refused for budget.
    pub pulls_refused: u64,
    /// Requests awaiting service, served each τ_sched in urgency order within the budget.
    pub serve_queue: Vec<QueuedPull>,
}

/// An outstanding PULL_REQUEST of ours.
#[derive(Debug, Clone)]
pub struct PendingPull {
    /// Last request time.
    pub at: Instant,
    /// Requests sent for this block so far.
    pub attempts: u8,
    /// Providers already asked (each is asked once per block).
    pub tried: Vec<PeerAddr>,
    /// Every peer sent a request for the block, over all rounds.
    pub asked: BTreeSet<PeerAddr>,
    /// Whether the last request went to no provider that serves this node.
    pub unserved: bool,
}

/// How a provider stands for one missing block. The scheduler asks in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Provider {
    /// Serves this node, and its bitfield shows the block.
    Serves,
    /// The parent of the tree of the block, with no bitfield for the chunk yet.
    ParentUntold,
    /// Its bitfield shows the block, and it chokes this node.
    Chokes,
    /// The parent of the tree of the block, and its bitfield lacks the block.
    ParentLacks,
}

/// Choose the providers to ask next for one block.
///
/// `tried` holds the providers asked in the current round. A new round clears
/// `tried`. `waiting` tells that the retry wait of the last request still runs.
///
/// Returns the best class not yet tried, with its providers within 20 ms of the
/// best round trip. Returns `None` if `waiting` holds and no provider that serves
/// this node is left in the round.
fn next_providers(
    mut candidates: Vec<(Provider, Duration, PeerAddr)>,
    tried: &mut Vec<PeerAddr>,
    waiting: bool,
) -> Option<(Provider, Vec<PeerAddr>)> {
    if candidates.iter().all(|(_, _, p)| tried.contains(p)) {
        if waiting {
            return None;
        }
        tried.clear();
    }
    candidates.retain(|(_, _, p)| !tried.contains(p));
    candidates.sort();
    let (class, best, _) = *candidates.first()?;
    // RULE: The wait protects the queue of a provider that serves this node. A
    //       request to a provider that chokes this node starts no wait for the others.
    if waiting && class == Provider::Chokes {
        return None;
    }
    // Spread load: any provider within 20 ms of the best RTT is as good.
    let near = candidates
        .iter()
        .filter(|(c, rtt, _)| *c == class && *rtt <= best + Duration::from_millis(20))
        .map(|(_, _, p)| *p)
        .collect();
    Some((class, near))
}

/// A PULL_REQUEST waiting for service.
#[derive(Debug, Clone)]
pub struct QueuedPull {
    /// Requester.
    pub from: PeerAddr,
    /// Its playout deadline for the block (our clock).
    pub deadline: Instant,
    /// Layer of the block. Layer 0 is the base layer.
    pub layer: u8,
    /// The request.
    pub req: PullRequest,
}

impl Node {
    /// Peers we exchange bitfields and pulls with: tree peers plus the HyParView Active Set.
    pub(super) fn active_peers(&self) -> BTreeSet<PeerAddr> {
        let mut s = BTreeSet::new();
        for t in &self.trees {
            if let Some(p) = &t.parent {
                s.insert(p.addr);
            }
            if let Some(p) = &t.old_parent {
                s.insert(p.addr);
            }
            for c in t.children.values() {
                if !c.pending {
                    s.insert(c.addr);
                }
            }
        }
        for a in self.membership.active.keys() {
            s.insert(*a);
        }
        s
    }

    /// Earliest pull timer.
    pub(super) fn pull_next_timer(&self) -> Option<Instant> {
        self.matrix.as_ref()?;
        if self.is_source() && self.pull.serve_queue.is_empty() {
            return Some(self.pull.next_gossip);
        }
        Some(self.pull.next_gossip.min(self.pull.next_sched))
    }

    /// Run due pull timers.
    pub(super) fn pull_timers(&mut self) {
        let now = self.now;
        if self.matrix.is_none() {
            return;
        }
        if now >= self.pull.next_gossip {
            self.pull.next_gossip = now + self.params.tau_gossip;
            self.gossip_bitfields();
        }
        if now >= self.pull.next_sched {
            self.pull.next_sched = now + self.params.tau_sched;
            self.serve_pull_queue();
            if !self.is_source() {
                self.schedule_pulls();
            }
        }
    }

    /// Advertise availability of the last three segments to every active peer.
    fn gossip_bitfields(&mut self) {
        let peers = self.active_peers();
        if peers.is_empty() {
            return;
        }
        let chunks = self.swarm.recent_chunks(3);
        let mut frames = Vec::with_capacity(chunks.len());
        for (seg, c) in chunks {
            if let Some(bf) = self.swarm.bitfield(seg, c) {
                frames.push(Frame::BufferStateBitfield(bf));
            }
        }
        for p in peers {
            for f in &frames {
                self.send(p, Channel::Control, f.clone(), None);
            }
        }
    }

    /// A peer that served us a retained manifest holds that chunk's blocks: record a
    /// full bitfield so backfill pulls go to it directly instead of by broadcast.
    pub(super) fn note_implicit_provider(
        &mut self,
        from: PeerAddr,
        m: &bs_wire::frames::ManifestBody,
    ) {
        let n = m.block_count() as usize;
        let Ok(start) = bs_wire::BlockIndex::new(m.chunk_index, 0) else {
            return;
        };
        let bf = BufferStateBitfield::from_flags(m.segment, start, &vec![true; n]);
        self.pull
            .bitfields
            .entry(from)
            .or_default()
            .insert((m.segment.0, m.chunk_index), bf);
    }

    /// Bitfields held, over all senders.
    #[doc(hidden)]
    pub fn bitfield_count(&self) -> usize {
        self.pull.bitfields.values().map(|per| per.len()).sum()
    }

    /// Whether this node sent `from` a PULL_REQUEST for the block.
    pub(super) fn pull_asked(
        &self,
        from: PeerAddr,
        segment: SegmentSeq,
        block: bs_wire::BlockIndex,
    ) -> bool {
        self.pull
            .pending
            .get(&(segment.0, block.0))
            .is_some_and(|p| p.asked.contains(&from))
    }

    /// A neighbour's bitfield.
    pub(super) fn on_bitfield(&mut self, from: PeerAddr, bf: BufferStateBitfield) {
        // SECURITY: One table per tree peer or Active Set member. Both sets are
        //           bounded. Every other session peer is never asked for a block.
        if !self.membership.active.contains_key(&from) && !self.tree_peer_addrs().contains(&from) {
            return;
        }
        let key = (bf.segment.0, bf.start.chunk());
        let per = self.pull.bitfields.entry(from).or_default();
        per.insert(key, bf);
        // Forget old segments.
        let floor = self
            .swarm
            .live_edge
            .0
            .saturating_sub(BITFIELD_SEGMENTS_BEHIND);
        per.retain(|(s, _), _| *s >= floor);
        // SECURITY: A peer that names segments far ahead evicts its own entries only.
        while per.len() > BITFIELDS_PER_PEER_MAX {
            per.pop_first();
        }
    }

    /// PULL window `W_pull` for the current parent RTTs (Ch4 §4.3.1).
    fn w_pull(&self) -> Duration {
        let mut srtt_max = Duration::ZERO;
        let mut evict_max = self.params.tau_evict_floor;
        for t in &self.trees {
            if let Some(p) = &t.parent {
                srtt_max = srtt_max.max(p.srtt);
                evict_max = evict_max.max(self.params.tau_evict(p.srtt, p.rttvar));
            }
        }
        self.params.w_pull(evict_max, srtt_max)
    }

    /// Whether no parent pushes `m`: the chunk of `m` is older than the repair that
    /// attached the parent of its tree.
    fn before_repair(&self, m: &MissingBlock) -> bool {
        self.trees
            .get(m.tree.index())
            .and_then(|t| t.parent.as_ref())
            .is_some_and(|p| {
                p.attached_as_repair
                    && !p.pending
                    && m.deadline < p.attached_at + self.params.delta_buffer
            })
    }

    /// The scheduler of Ch4 §4.3.3: one pass over the missing blocks in the PULL zone.
    fn schedule_pulls(&mut self) {
        let now = self.now;
        let window = self.w_pull();
        // RULE: A parent pushes the blocks made after it attached. A block from
        //       before a repair is in the PULL zone at once (Ch4 §4.3.1).
        let mut missing = self
            .swarm
            .missing_in_window(now, self.params.delta_buffer.max(window));
        missing.retain(|m| m.deadline.duration_since(now) <= window || self.before_repair(m));
        if missing.is_empty() {
            return;
        }
        // RULE: A chunk plays its leading complete layers. A block of a lower layer
        //       goes first (Ch4 §4.3.3).
        missing.sort_by_key(|m| (m.backfill, m.layer, m.deadline));
        let peers = self.active_peers();
        const RETRY_MS: u64 = 300;
        let mut sent_this_pass = 0usize;
        for m in missing {
            if sent_this_pass >= 32 {
                break;
            }
            // Only blocks of trees this node is attached to (or repairing, or serving
            // children in). A shed layer's blocks are missing by design, and a tree
            // still in its initial join is not the PULL zone's job: pulling a whole
            // stripe while waiting for a parent turns repair into a second
            // distribution path and saturates the provider (Ch4 §4.3.3).
            let wanted = self
                .trees
                .get(m.tree.index())
                .map(|t| {
                    t.parent.is_some()
                        || t.old_parent.is_some()
                        || t.lost_at.is_some()
                        || (t.assigned && !t.children.is_empty())
                })
                .unwrap_or(false);
            if !wanted {
                continue;
            }
            let key = (m.segment.0, m.index.0);
            // Retry with backoff (300, 600, then 1200 ms): a provider that has not
            // answered is budget-bound, and re-asking every 300 ms only fills its queue
            // with requests that expire (Ch4 §4.3.3 registers one pending request per
            // block, not a stream of them). Retries never stop while the block is in
            // the zone: providers serve in urgency order, so the request nearest its
            // deadline is the one they answer.
            let attempts = self.pull.pending.get(&key).map(|x| x.attempts).unwrap_or(0);
            let waiting = self.pull.pending.get(&key).is_some_and(|pp| {
                let wait = Duration::from_millis(RETRY_MS << pp.attempts.saturating_sub(1).min(2));
                now.duration_since(pp.at) < wait
            });
            let unserved = self.pull.pending.get(&key).is_some_and(|pp| pp.unserved);
            if waiting && !unserved {
                continue;
            }
            let urgency_ms = m
                .deadline
                .duration_since(now)
                .as_millis()
                .min(u16::MAX as u64) as u16;
            let missing_symbols = if m.symbols_held >= K_BLOCK / 2 {
                K_BLOCK.saturating_sub(m.symbols_held).max(1) as u8
            } else {
                0
            };
            // Ask each provider one time for the block in a round.
            let mut tried: Vec<PeerAddr> = self
                .pull
                .pending
                .get(&key)
                .map(|x| x.tried.clone())
                .unwrap_or_default();
            let holders: Vec<PeerAddr> = peers
                .iter()
                .filter(|p| {
                    self.pull
                        .bitfields
                        .get(p)
                        .and_then(|b| b.get(&(m.segment.0, m.index.chunk())))
                        .map(|bf| bf.has(m.index))
                        .unwrap_or(false)
                })
                .copied()
                .collect();
            let mut asked = self
                .pull
                .pending
                .get(&key)
                .map(|x| x.asked.clone())
                .unwrap_or_default();
            let tree_parents: Vec<PeerAddr> = self
                .trees
                .get(m.tree.index())
                .map(|t| {
                    t.parent
                        .iter()
                        .chain(t.old_parent.iter())
                        .map(|p| p.addr)
                        .collect()
                })
                .unwrap_or_default();
            // RULE: The parent of the tree of the block serves the block whatever its
            //       choke state (`pull_allowed`).
            let serves =
                |p: &PeerAddr| self.incentive.unchoked_by.contains(p) || tree_parents.contains(p);
            let mut candidates: Vec<(Provider, Duration, PeerAddr)> = holders
                .iter()
                .map(|p| {
                    let class = if serves(p) {
                        Provider::Serves
                    } else {
                        Provider::Chokes
                    };
                    (class, self.peer_srtt(*p), *p)
                })
                .collect();
            // RULE: The parent holds the stripe that it pushes. The parent is a
            //       candidate with no bitfield, which comes up to τ_gossip after the
            //       attach.
            if let Some(p) = self
                .trees
                .get(m.tree.index())
                .and_then(|t| t.parent.as_ref())
                .filter(|p| !p.pending && !holders.contains(&p.addr))
            {
                let told = self
                    .pull
                    .bitfields
                    .get(&p.addr)
                    .is_some_and(|b| b.contains_key(&(m.segment.0, m.index.chunk())));
                let class = if told {
                    Provider::ParentLacks
                } else {
                    Provider::ParentUntold
                };
                candidates.push((class, p.srtt, p.addr));
            }
            let chosen = if candidates.is_empty() {
                if waiting {
                    continue;
                }
                None
            } else {
                let Some((class, near)) = next_providers(candidates, &mut tried, waiting) else {
                    continue;
                };
                Some((
                    near[self.rng.random_range(0..near.len())],
                    class == Provider::Chokes,
                ))
            };
            match chosen {
                Some((provider, unserved)) => {
                    let req = PullRequest {
                        segment: m.segment,
                        block: m.index,
                        missing_symbols,
                        urgency_ms,
                        broadcast_want: false,
                    };
                    self.send(provider, Channel::Control, Frame::PullRequest(req), None);
                    tried.push(provider);
                    asked.insert(provider);
                    self.pull.pending.insert(
                        key,
                        PendingPull {
                            at: now,
                            attempts: attempts + 1,
                            tried,
                            asked,
                            unserved,
                        },
                    );
                    self.pull.pulls_sent += 1;
                    sent_this_pass += 1;
                    self.emit(Event::PullSent {
                        segment: m.segment.0,
                        block: m.index.0,
                        urgency_ms,
                        broadcast: false,
                    });
                }
                None => {
                    // Rarity signal: the spec bounds it to one broadcast per block per τ_sched;
                    // until HyParView supplies bitfields from more neighbours we use 5·τ_sched.
                    if self
                        .pull
                        .broadcast_at
                        .get(&key)
                        .map(|t| now.duration_since(*t) < self.params.tau_sched * 5)
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    if peers.is_empty() {
                        continue;
                    }
                    let req = PullRequest {
                        segment: m.segment,
                        block: m.index,
                        missing_symbols: 0,
                        urgency_ms,
                        broadcast_want: true,
                    };
                    for p in &peers {
                        self.send(*p, Channel::Control, Frame::PullRequest(req.clone()), None);
                    }
                    self.pull.broadcast_at.insert(key, now);
                    asked.extend(peers.iter().copied());
                    // A broadcast asks everyone once; a later directed retry may ask any of
                    // them again once their bitfields show the block.
                    self.pull.pending.insert(
                        key,
                        PendingPull {
                            at: now,
                            attempts: attempts + 1,
                            tried,
                            asked,
                            unserved: true,
                        },
                    );
                    self.pull.pulls_sent += 1;
                    sent_this_pass += 1;
                    self.emit(Event::PullSent {
                        segment: m.segment.0,
                        block: m.index.0,
                        urgency_ms,
                        broadcast: true,
                    });
                }
            }
        }
        // Drop bookkeeping for blocks that are verified or past.
        let floor = self.swarm.live_edge.0.saturating_sub(12);
        self.pull.pending.retain(|(s, _), _| *s >= floor);
        self.pull.broadcast_at.retain(|(s, _), _| *s >= floor);
    }

    /// Smoothed RTT toward a peer (parents measure it; others get a default).
    fn peer_srtt(&self, p: PeerAddr) -> Duration {
        for t in &self.trees {
            if let Some(pl) = &t.parent {
                if pl.addr == p {
                    return pl.srtt;
                }
            }
        }
        Duration::from_millis(60)
    }

    /// Refill and spend the PULL service budget (`r_pull` of the uplink).
    fn pull_budget_take(&mut self, bytes: usize) -> bool {
        let now = self.now;
        let rate = self.params.r_pull * self.cfg.upload_kbps as f64 * 1000.0 / 8.0; // bytes/s
        let elapsed = now.duration_since(self.pull.budget_at).as_secs_f64();
        self.pull.budget_at = now;
        // Pace, do not burst: pull responses share the uplink with the push path, and
        // a burst of blocks delays every child's symbols behind it. Allow at most
        // 100 ms of reserve (never less than one block) to accumulate.
        let burst = (0.1 * rate).max(bs_wire::consts::BLOCK_SIZE as f64 + 256.0);
        self.pull.budget_bytes = (self.pull.budget_bytes + elapsed * rate).min(burst);
        if self.pull.budget_bytes >= bytes as f64 {
            self.pull.budget_bytes -= bytes as f64;
            true
        } else {
            false
        }
    }

    /// Queue a `PULL_REQUEST`; the scheduler serves the most urgent first (Ch4 §4.3.3).
    pub(super) fn on_pull_request(&mut self, from: PeerAddr, r: PullRequest) {
        // Tit-for-Tat (Ch5 §5.1.2): PULL service goes to unchoked peers only. The
        // request still marks the peer as waiting, which is what the bootstrap
        // queue orders by.
        self.note_pull_want(from);
        if !self.pull_allowed(from, &r) {
            return;
        }
        if self.swarm.block_with_proof(r.segment, r.block).is_none() {
            // A broadcast want we cannot serve stays silent; a directed request we
            // cannot serve means the requester's view of our buffer was wrong.
            if !r.broadcast_want {
                self.emit(Event::PullUnheld {
                    segment: r.segment.0,
                    block: r.block.0,
                });
            }
            return;
        }
        let deadline = self.now + Duration::from_millis(r.urgency_ms as u64);
        let layer = self
            .swarm
            .chunk(r.segment, r.block.chunk())
            .and_then(|c| c.layer_of.get(r.block.j() as usize).copied())
            .unwrap_or(u8::MAX);
        if let Some(q) = self
            .pull
            .serve_queue
            .iter_mut()
            .find(|q| q.from == from && q.req.segment == r.segment && q.req.block == r.block)
        {
            q.deadline = deadline;
            q.req = r;
            return;
        }
        if self.pull.serve_queue.len() >= 512 {
            self.pull.pulls_refused += 1;
            self.emit(Event::PullRefused {
                segment: r.segment.0,
                block: r.block.0,
            });
            return;
        }
        self.pull.serve_queue.push(QueuedPull {
            from,
            deadline,
            layer,
            req: r,
        });
        // Serve immediately if the budget allows; otherwise the tick will.
        self.serve_pull_queue();
    }

    /// Serve queued requests in deadline order while the PULL budget lasts; drop
    /// requests whose deadline has passed (the requester has moved on).
    fn serve_pull_queue(&mut self) {
        if self.pull.serve_queue.is_empty() {
            return;
        }
        let now = self.now;
        let mut expired = Vec::new();
        self.pull.serve_queue.retain(|q| {
            let keep = q.deadline > now;
            if !keep {
                expired.push((q.req.segment.0, q.req.block.0));
            }
            keep
        });
        self.pull.pulls_refused += expired.len() as u64;
        for (segment, block) in expired {
            self.emit(Event::PullRefused { segment, block });
        }
        // RULE: A chunk with no base layer shows no picture. A block of a lower layer
        //       goes first, then the nearer deadline (Ch4 §4.3.3).
        self.pull.serve_queue.sort_by_key(|q| (q.layer, q.deadline));
        let i = 0;
        while i < self.pull.serve_queue.len() {
            let q = self.pull.serve_queue[i].clone();
            let Some((bytes, siblings)) = self.swarm.block_with_proof(q.req.segment, q.req.block)
            else {
                self.pull.serve_queue.remove(i);
                continue;
            };
            let cost = if q.req.missing_symbols == 0 {
                bytes.len() + 32 * siblings.len() + 16
            } else {
                (q.req.missing_symbols as usize + 1) * 1100
            };
            if !self.pull_budget_take(cost) {
                break; // out of budget until the next tick
            }
            self.pull.serve_queue.remove(i);
            if q.req.missing_symbols == 0 {
                let f = BlockTransmission {
                    segment: q.req.segment,
                    block: q.req.block,
                    siblings,
                    data: bytes,
                };
                self.send(q.from, Channel::Pull, Frame::BlockTransmission(f), None);
            } else {
                let n = q.req.missing_symbols as usize + 1;
                let enc = FecEncoder::new(q.req.segment, q.req.block, bytes);
                let base = repair_esi_base(&self.node_id());
                let proof = bs_wire::frames::BlockProof {
                    segment: q.req.segment,
                    block: q.req.block,
                    sender_hop_depth: u8::MAX,
                    siblings,
                };
                self.send(q.from, Channel::Control, Frame::BlockProof(proof), None);
                for sym in enc.repair_symbols(base, n as u16) {
                    self.send(q.from, Channel::Datagram, Frame::RaptorQSymbol(sym), None);
                }
            }
            self.pull.pulls_served += 1;
            self.emit(Event::PullServed {
                segment: q.req.segment.0,
                block: q.req.block.0,
                to: q.from.to_string(),
            });
        }
        // Whatever is left past this point waited; count refusals only when dropped by age.
        let mut expired = Vec::new();
        self.pull.serve_queue.retain(|q| {
            let keep = q.deadline > now;
            if !keep {
                expired.push((q.req.segment.0, q.req.block.0));
            }
            keep
        });
        self.pull.pulls_refused += expired.len() as u64;
        for (segment, block) in expired {
            self.emit(Event::PullRefused { segment, block });
        }
    }

    /// A pulled block arrived.
    pub(super) fn on_block_transmission(&mut self, from: PeerAddr, bt: BlockTransmission) {
        let from_id = self
            .sessions
            .get(&from)
            .and_then(|s| s.node_id)
            .unwrap_or(bs_wire::NodeId::ZERO);
        let key = (bt.segment.0, bt.block.0);
        match self
            .swarm
            .add_full_block(bt.segment, bt.block, bt.data, bt.siblings, from_id)
        {
            Ok(Some(vb)) => {
                self.pull.pending.remove(&key);
                self.pull.blocks_pulled += 1;
                self.emit(Event::BlockPulled {
                    segment: bt.segment.0,
                    block: bt.block.0,
                });
                self.on_verified(vb, Some(from), true);
            }
            Ok(None) => {}
            Err(_) => {
                self.emit(Event::BlockRejected {
                    tree: 0,
                    segment: bt.segment.0,
                    block: bt.block.0,
                    from: from_id,
                });
            }
        }
    }

    /// After the first attach: fetch the manifests of the retained segments before
    /// the live edge so their blocks can be pulled ahead of the playout deadline
    /// (Ch4 §4.3.1 steps 3 and 5).
    pub(super) fn backfill_from(&mut self, parent: PeerAddr) {
        let edge = self.swarm.live_edge;
        if !edge.is_some() {
            return;
        }
        for back in 1..=1u32 {
            if edge.0 > back {
                let req = ManifestRequest {
                    segment: SegmentSeq(edge.0 - back),
                    selector: ManifestSelector::AllChunks,
                };
                self.send(parent, Channel::Control, Frame::ManifestRequest(req), None);
                let sessions = &self.sessions;
                self.manifest_asked.retain(|a| sessions.contains_key(a));
                self.manifest_asked.insert(parent);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(i: u16) -> PeerAddr {
        format!("10.0.0.{i}:4000").parse().unwrap()
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn a_provider_that_serves_is_asked_before_one_that_chokes() {
        let all = vec![
            (Provider::ParentLacks, ms(10), peer(4)),
            (Provider::Chokes, ms(10), peer(3)),
            (Provider::ParentUntold, ms(90), peer(2)),
            (Provider::Serves, ms(90), peer(1)),
        ];
        let mut tried = Vec::new();
        for want in [
            Provider::Serves,
            Provider::ParentUntold,
            Provider::Chokes,
            Provider::ParentLacks,
        ] {
            let (class, near) = next_providers(all.clone(), &mut tried, false).unwrap();
            assert_eq!(class, want);
            assert_eq!(near.len(), 1);
            tried.push(near[0]);
        }
        // Every provider was asked: the next call starts a new round.
        let (class, _) = next_providers(all, &mut tried, false).unwrap();
        assert_eq!(class, Provider::Serves);
        assert!(tried.is_empty());
    }

    #[test]
    fn the_retry_wait_holds_for_a_provider_that_chokes_only() {
        let chokes = (Provider::Chokes, ms(60), peer(3));
        let parent = (Provider::ParentUntold, ms(60), peer(2));
        // The last request went to peer 3, which chokes this node.
        let mut tried = vec![peer(3)];
        let next = next_providers(vec![chokes, parent], &mut tried, true);
        assert_eq!(next, Some((Provider::ParentUntold, vec![peer(2)])));
        // No provider that serves this node is left: the wait holds.
        let mut tried = vec![peer(2)];
        assert_eq!(next_providers(vec![chokes, parent], &mut tried, true), None);
        let mut tried = vec![peer(2), peer(3)];
        assert_eq!(next_providers(vec![chokes, parent], &mut tried, true), None);
        assert_eq!(tried.len(), 2, "a wait starts no new round");
    }

    #[test]
    fn providers_of_one_class_near_the_best_round_trip_share_the_load() {
        let all = vec![
            (Provider::Serves, ms(40), peer(1)),
            (Provider::Serves, ms(55), peer(2)),
            (Provider::Serves, ms(90), peer(3)),
            (Provider::ParentUntold, ms(41), peer(4)),
        ];
        let (class, near) = next_providers(all, &mut Vec::new(), false).unwrap();
        assert_eq!(class, Provider::Serves);
        assert_eq!(near, vec![peer(1), peer(2)]);
    }
}
