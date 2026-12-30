//! KPI collection (Ch8 §8.2) and the end-to-end data-correctness check.

use std::collections::HashMap;

use bs_core::{Event, Instant};
use bs_media::LayeredChunk;
use bs_wire::{FrameType, Hash, NodeClass};
use serde::Serialize;

use crate::invariants::Invariants;
use crate::report::EventLog;
use crate::scenario::Scenario;
use crate::sim::SimNode;

/// Per-node statistics.
#[derive(Debug, Clone, Default, Serialize)]
pub struct NodeStats {
    /// Label.
    pub label: String,
    /// Class.
    pub class: String,
    /// Publisher?
    pub is_publisher: bool,
    /// Start.
    pub started_us: Option<u64>,
    /// First fully-played base-layer chunk.
    pub first_chunk_us: Option<u64>,
    /// Reached ACTIVE.
    pub active_us: Option<u64>,
    /// Died.
    pub died_us: Option<u64>,
    /// Chunks played (all).
    pub played: u64,
    /// Chunks played with the base layer complete.
    pub played_ok: u64,
    /// Chunks played after the first ok chunk.
    pub steady_played: u64,
    /// ... of which starved.
    pub steady_starved: u64,
    /// Chunks where every subscribed layer was complete.
    pub played_full: u64,
    /// Layer hash mismatches (data corruption).
    pub hash_mismatches: u64,
    /// Layer-chunks hash-checked.
    pub hash_checked: u64,
    /// Parent losses.
    pub parent_lost: u64,
    /// Repairs completed.
    pub repairs: u64,
    /// Layers shed.
    pub sheds: u64,
    /// Failed join rounds.
    pub failed_join_rounds: u64,
    /// DHT lookups finished.
    pub dht_lookups: u64,
    /// Sum of lookup hops.
    pub dht_hops: u64,
    /// Sum of lookup wall times, ms.
    pub dht_lookup_ms: u64,
    /// Sum of FIND requests sent by lookups.
    pub dht_queried: u64,
    /// DHT RPCs served.
    pub dht_served: u64,
    /// GET_PEERS served.
    pub dht_get_peers_served: u64,
    /// Blocks rejected (poison).
    pub blocks_rejected: u64,
    /// Receipts issued (as downloader).
    pub receipts_issued: u64,
    /// Receipts accepted (as uploader).
    pub receipts_accepted: u64,
    /// Receipts rejected.
    pub receipts_rejected: u64,
    /// Receipt deadlines missed by our children.
    pub receipts_missed: u64,
    /// Children evicted for missed receipts.
    pub deadline_evictions: u64,
    /// Choke-state changes toward peers: chokes.
    pub chokes: u64,
    /// ... unchokes (regular).
    pub unchokes: u64,
    /// ... optimistic unchokes.
    pub optimistic: u64,
    /// PULL_REQUESTs refused because the requester was choked.
    pub pulls_choked: u64,
    /// RANK_PROOFs sent / verified / rejected, and rank preemptions performed.
    pub rank_proofs_sent: u64,
    /// RANK_PROOFs verified.
    pub rank_proofs_verified: u64,
    /// RANK_PROOFs rejected.
    pub rank_proofs_rejected: u64,
    /// Rank preemptions this node performed as a parent.
    pub preemptions: u64,
    /// Accusations this node signed.
    pub accusations_made: u64,
    /// Accusations this node re-verified and counted.
    pub accusations_counted: u64,
    /// Accusations this node did not count.
    pub accusations_dropped: u64,
    /// `MANIFEST_UPDATE`s announced (source) or accepted (peer).
    pub forest_updates: u64,
    /// Forest switches performed.
    pub forest_switches: u64,
    /// Rendezvous reassignments at a resize.
    pub relay_reassignments: u64,
    /// Chunks played with fewer complete layers than the node subscribes to.
    pub layer_short: u64,
    /// Sum of the complete layers of each chunk played.
    pub layers_sum: u64,
    /// PUNCH_REQUESTs sent to referrers.
    pub punches_sent: u64,
    /// Identity rebinds to a reflected address.
    pub rebinds: u64,
    /// The reachability the node detected last, if it detected one.
    pub reach_detected: Option<bs_wire::Reachability>,
    /// RELAY_PROPOSALs sent.
    pub bridges_proposed: u64,
    /// Bridges bound for this node.
    pub bridges_bound: u64,
    /// Bridges declined or unanswered.
    pub bridges_rejected: u64,
    /// Bridges this node serves as a relay.
    pub bridges_served: u64,
    /// Bridges released because the child never joined.
    pub bridges_expired: u64,
    /// Ingress relays bound by this source.
    pub ingress_bound: u64,
    /// Rank proofs discounted for subnet clustering.
    pub subnet_penalties: u64,
    /// Sum of parity values set by loss reports, and their count.
    pub parity_sum: u64,
    /// Count for `parity_sum`.
    pub parity_n: u64,
    /// Backfilled chunks played / complete.
    pub backfill_played: u64,
    /// Backfilled chunks complete at their deadline.
    pub backfill_ok: u64,
    /// Chunks short of the base layer after the first complete chunk, backfill included.
    pub visible_starved: u64,
    /// PULL_REQUESTs sent.
    pub pulls_sent: u64,
    /// PULL_REQUESTs served.
    pub pulls_served: u64,
    /// PULL_REQUESTs refused (budget).
    pub pulls_refused: u64,
    /// Directed PULL_REQUESTs received for blocks not held.
    pub pulls_unheld: u64,
    /// Blocks completed via PULL.
    pub blocks_pulled: u64,
    /// Final depth per tree (255 = none).
    pub depth: Vec<u8>,
    /// Final children per tree.
    pub children: Vec<usize>,
}

/// Aggregate KPIs.
pub struct Kpis {
    /// Chunks the source emitted.
    pub chunks_published: u64,
    source_hashes: HashMap<(u32, u8, u8), Hash>,
    /// Per node.
    pub nodes: Vec<NodeStats>,
    /// Bytes by frame type: (count, bytes).
    pub bytes: HashMap<FrameType, (u64, u64)>,
    /// Repair durations, µs.
    pub repairs_us: Vec<u64>,
    /// Depth snapshots: (t_us, mean, max, active viewers, alive viewers).
    pub depth_series: Vec<(u64, f64, u8, usize, usize)>,
    /// Session-bound sends dropped for lack of a session.
    pub no_session_drops: u64,
    /// Frames dropped by scripted misbehaviour (free riders).
    pub freeload_drops: u64,
    /// Receipt rejections by reason.
    pub receipt_reject_reasons: std::collections::BTreeMap<String, u64>,
    /// RANK_PROOF rejections by reason.
    pub rank_reject_reasons: std::collections::BTreeMap<String, u64>,
    /// Accusation drops by reason.
    pub accusation_drop_reasons: std::collections::BTreeMap<String, u64>,
    /// Suspects evicted by consensus, one entry per eviction.
    pub consensus_evictions: Vec<bs_wire::NodeId>,
    /// Parents dropped because they attached and delivered no block.
    pub silent_parents: Vec<bs_wire::NodeId>,
    /// Parents dropped because they pushed only a part of their tree.
    pub thin_parents: Vec<bs_wire::NodeId>,
    /// Silent-parent drops by the state of the parent at the drop.
    pub silent_causes: std::collections::BTreeMap<String, u64>,
    /// No-session drops by frame type.
    pub no_session_by_type: std::collections::BTreeMap<String, u64>,
}

impl Kpis {
    /// New.
    pub fn new(_s: &Scenario) -> Self {
        Self {
            chunks_published: 0,
            source_hashes: HashMap::new(),
            nodes: Vec::new(),
            bytes: HashMap::new(),
            repairs_us: Vec::new(),
            depth_series: Vec::new(),
            no_session_drops: 0,
            freeload_drops: 0,
            receipt_reject_reasons: Default::default(),
            rank_reject_reasons: Default::default(),
            accusation_drop_reasons: Default::default(),
            consensus_evictions: Vec::new(),
            silent_parents: Vec::new(),
            thin_parents: Vec::new(),
            silent_causes: Default::default(),
            no_session_by_type: std::collections::BTreeMap::new(),
        }
    }
    fn stats(&mut self, i: usize) -> &mut NodeStats {
        if self.nodes.len() <= i {
            self.nodes.resize(i + 1, NodeStats::default());
        }
        &mut self.nodes[i]
    }
    /// Node started.
    pub fn node_started(&mut self, i: usize, now: Instant, class: NodeClass, is_pub: bool) {
        let s = self.stats(i);
        s.started_us = Some(now.as_micros());
        s.class = format!("{class:?}");
        s.is_publisher = is_pub;
    }
    /// Node died.
    pub fn node_died(&mut self, i: usize, now: Instant) {
        self.stats(i).died_us = Some(now.as_micros());
    }
    /// Node terminated itself.
    pub fn node_terminated(&mut self, i: usize, now: Instant) {
        let s = self.stats(i);
        if s.died_us.is_none() {
            s.died_us = Some(now.as_micros());
        }
    }
    /// Source emitted a chunk: remember per-layer hashes.
    pub fn publish_chunk(&mut self, c: &LayeredChunk) {
        self.chunks_published += 1;
        for (l, bytes) in c.layers.iter().enumerate() {
            self.source_hashes.insert(
                (c.segment.0, c.chunk_index, l as u8),
                bs_crypto::blake3_hash(bytes),
            );
        }
    }
    /// Bytes sent.
    pub fn bytes(&mut self, ty: FrameType, size: usize) {
        let e = self.bytes.entry(ty).or_insert((0, 0));
        e.0 += 1;
        e.1 += size as u64;
    }
    /// A chunk was delivered to a viewer's application: check every delivered layer.
    pub fn delivered(
        &mut self,
        i: usize,
        now: Instant,
        c: &LayeredChunk,
        layers_complete: u8,
        layers_subscribed: u8,
        inv: &mut Invariants,
        log: &mut EventLog,
    ) {
        if layers_complete >= layers_subscribed.max(1) {
            self.stats(i).played_full += 1;
        }
        for (l, bytes) in c.layers.iter().enumerate().take(layers_complete as usize) {
            let key = (c.segment.0, c.chunk_index, l as u8);
            let s = self.stats(i);
            s.hash_checked += 1;
            match self.source_hashes.get(&key) {
                Some(h) if *h == bs_crypto::blake3_hash(bytes) => {}
                Some(_) => {
                    self.stats(i).hash_mismatches += 1;
                    inv.violation(
                        now,
                        i,
                        "data_integrity",
                        format!(
                            "segment {} chunk {} layer {} bytes differ from the source",
                            key.0, key.1, key.2
                        ),
                        true,
                        log,
                    );
                }
                None => {
                    inv.violation(
                        now,
                        i,
                        "data_integrity",
                        format!(
                            "delivered segment {} chunk {} layer {} that the source never emitted",
                            key.0, key.1, key.2
                        ),
                        true,
                        log,
                    );
                }
            }
        }
    }
    /// A node event.
    pub fn event(&mut self, i: usize, now: Instant, e: &Event) {
        let t = now.as_micros();
        let s = self.stats(i);
        match e {
            Event::State { to, .. } => {
                if *to == bs_core::Lifecycle::Active && s.active_us.is_none() {
                    s.active_us = Some(t);
                }
            }
            Event::ChunkPlayed {
                ok,
                backfill,
                layers_complete,
                layers_subscribed,
                ..
            } => {
                s.played += 1;
                s.layers_sum += *layers_complete as u64;
                if layers_complete < layers_subscribed {
                    s.layer_short += 1;
                }
                if *ok {
                    s.played_ok += 1;
                } else if s.first_chunk_us.is_some() {
                    s.visible_starved += 1;
                }
                if *backfill {
                    s.backfill_played += 1;
                    if *ok {
                        s.backfill_ok += 1;
                    }
                } else if s.first_chunk_us.is_some() {
                    s.steady_played += 1;
                    if !ok {
                        s.steady_starved += 1;
                    }
                }
            }
            Event::FirstChunk { .. } => {
                s.first_chunk_us = Some(t);
            }
            Event::ParentLost { parent, reason, .. } => {
                s.parent_lost += 1;
                if reason == "silent parent" {
                    self.silent_parents.push(*parent);
                }
                if reason == "thin parent" {
                    self.thin_parents.push(*parent);
                }
            }
            Event::RepairDone { duration_us, .. } => {
                s.repairs += 1;
                self.repairs_us.push(*duration_us);
            }
            Event::LayerShed { .. } => s.sheds += 1,
            Event::JoinRoundFailed { .. } => s.failed_join_rounds += 1,
            Event::DhtLookup {
                hops, ms, queried, ..
            } => {
                s.dht_lookups += 1;
                s.dht_hops += *hops as u64;
                s.dht_lookup_ms += *ms as u64;
                s.dht_queried += *queried as u64;
            }
            Event::DhtServed { rpc } => {
                s.dht_served += 1;
                if *rpc == "get_peers" {
                    s.dht_get_peers_served += 1;
                }
            }
            Event::BlockRejected { .. } => s.blocks_rejected += 1,
            Event::ReceiptIssued { .. } => s.receipts_issued += 1,
            Event::ReceiptAccepted { .. } => s.receipts_accepted += 1,
            Event::ReceiptRejected { reason } => {
                s.receipts_rejected += 1;
                *self
                    .receipt_reject_reasons
                    .entry(reason.to_string())
                    .or_default() += 1;
            }
            Event::ReceiptMissed { .. } => s.receipts_missed += 1,
            Event::ChokeChanged { state, .. } => match *state {
                "choke" => s.chokes += 1,
                "unchoke" => s.unchokes += 1,
                _ => s.optimistic += 1,
            },
            Event::PullChoked => s.pulls_choked += 1,
            Event::RankProofSent { .. } => s.rank_proofs_sent += 1,
            Event::RankProofVerified { .. } => s.rank_proofs_verified += 1,
            Event::RankProofRejected { reason } => {
                s.rank_proofs_rejected += 1;
                *self
                    .rank_reject_reasons
                    .entry(reason.to_string())
                    .or_default() += 1;
            }
            Event::RankPreempted { .. } => s.preemptions += 1,
            Event::ForestUpdateAnnounced { .. } => s.forest_updates += 1,
            Event::ForestSwitched { .. } => s.forest_switches += 1,
            Event::RelayReassigned { .. } => s.relay_reassignments += 1,
            Event::PunchSent { .. } => s.punches_sent += 1,
            Event::AddressRebound { .. } => s.rebinds += 1,
            Event::ReachabilityDetected { reach } => s.reach_detected = Some(*reach),
            Event::BridgeProposed { .. } => s.bridges_proposed += 1,
            Event::BridgeBound { .. } => s.bridges_bound += 1,
            Event::BridgeRejected { .. } => s.bridges_rejected += 1,
            Event::BridgeServed { .. } => s.bridges_served += 1,
            Event::BridgeExpired { .. } => s.bridges_expired += 1,
            Event::IngressBound { .. } => s.ingress_bound += 1,
            Event::AccusationMade { .. } => s.accusations_made += 1,
            Event::AccusationCounted { .. } => s.accusations_counted += 1,
            Event::AccusationDropped { reason } => {
                s.accusations_dropped += 1;
                *self
                    .accusation_drop_reasons
                    .entry(reason.to_string())
                    .or_default() += 1;
            }
            Event::ConsensusEviction { suspect, .. } => {
                self.consensus_evictions.push(*suspect);
            }
            Event::SubnetPenalty { .. } => s.subnet_penalties += 1,
            Event::ParityChanged { parity, .. } => {
                s.parity_sum += *parity as u64;
                s.parity_n += 1;
            }
            Event::PullSent { .. } => s.pulls_sent += 1,
            Event::PullServed { .. } => s.pulls_served += 1,
            Event::PullRefused { .. } => s.pulls_refused += 1,
            Event::PullUnheld { .. } => s.pulls_unheld += 1,
            Event::BlockPulled { .. } => s.blocks_pulled += 1,
            _ => {}
        }
    }
    /// Periodic snapshot of depth and membership.
    pub fn snapshot(&mut self, now: Instant, alive: &[&SimNode]) {
        let mut depths = Vec::new();
        let mut active = 0usize;
        let mut viewers = 0usize;
        for n in alive {
            if n.node.is_source() {
                continue;
            }
            viewers += 1;
            if n.node.state() == bs_core::Lifecycle::Active {
                active += 1;
            }
            for t in n.node.trees() {
                if t.subscribed && t.parent.is_some() && t.depth != u8::MAX {
                    depths.push(t.depth);
                }
            }
        }
        let mean = if depths.is_empty() {
            0.0
        } else {
            depths.iter().map(|d| *d as f64).sum::<f64>() / depths.len() as f64
        };
        let max = depths.iter().copied().max().unwrap_or(0);
        self.depth_series
            .push((now.as_micros(), mean, max, active, viewers));
    }
    /// Record final per-node topology fields.
    pub fn finalize_nodes(&mut self, nodes: &[SimNode]) {
        for (i, n) in nodes.iter().enumerate() {
            let s = self.stats(i);
            s.label = n.label.clone();
            s.depth = n.node.trees().iter().map(|t| t.depth).collect();
            s.children = n.node.trees().iter().map(|t| t.children.len()).collect();
        }
    }

    /// Steady-state PSR over viewers.
    pub fn psr(&self) -> (f64, u64, u64) {
        let (mut st, mut pl) = (0u64, 0u64);
        for s in self.nodes.iter().filter(|s| !s.is_publisher) {
            st += s.steady_starved;
            pl += s.steady_played;
        }
        (if pl == 0 { 1.0 } else { st as f64 / pl as f64 }, st, pl)
    }
    /// PSR as Ch8 §8.2 defines it, and the share of chunks short of a subscribed
    /// layer. Both count every chunk a viewer played: backfill and the chunks
    /// before the first complete one are in the denominator.
    pub fn psr_spec(&self) -> (f64, f64) {
        let (mut bad, mut short, mut played) = (0u64, 0u64, 0u64);
        for s in self.nodes.iter().filter(|s| !s.is_publisher) {
            bad += s.played - s.played_ok;
            short += s.layer_short;
            played += s.played;
        }
        if played == 0 {
            (1.0, 1.0)
        } else {
            (bad as f64 / played as f64, short as f64 / played as f64)
        }
    }
    /// Startup join latencies, seconds, for viewers that got a first chunk.
    pub fn sjl(&self) -> Vec<f64> {
        let mut v: Vec<f64> = self
            .nodes
            .iter()
            .filter(|s| !s.is_publisher)
            .filter_map(|s| Some((s.first_chunk_us? as f64 - s.started_us? as f64) / 1e6))
            .collect();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v
    }
    /// Control-to-data overhead.
    pub fn cdo(&self) -> (f64, u64, u64) {
        let mut media = 0u64;
        let mut control = 0u64;
        for (ty, (_, b)) in &self.bytes {
            if matches!(
                ty,
                FrameType::RAPTORQ_SYMBOL | FrameType::BLOCK_TRANSMISSION
            ) {
                media += b;
            } else {
                control += b;
            }
        }
        let total = media + control;
        (
            if total == 0 {
                0.0
            } else {
                control as f64 / total as f64
            },
            control,
            media,
        )
    }
    /// Fraction of started, alive viewers that are ACTIVE at the end.
    pub fn active_fraction(&self, nodes: &[SimNode]) -> f64 {
        let mut n = 0;
        let mut a = 0;
        for (i, node) in nodes.iter().enumerate().skip(1) {
            if !node.alive || self.nodes.get(i).and_then(|s| s.started_us).is_none() {
                continue;
            }
            n += 1;
            if node.node.state() == bs_core::Lifecycle::Active {
                a += 1;
            }
        }
        if n == 0 {
            1.0
        } else {
            a as f64 / n as f64
        }
    }
}

/// Percentile of a sorted slice.
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
