//! Every tunable constant of the protocol, named as in Appendix B, in one place.
//! `Params::default()` is the specification. Simulation scenarios override fields.
//! Nothing else in `bs-core` may hardcode a protocol constant.

use serde::{Deserialize, Serialize};

use crate::time::Duration;

/// Protocol parameters (Appendix B).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Params {
    // ---- B.1.1 Timeouts & intervals ----
    /// τ_ping: heartbeat after this much silence toward a child; child probes after it.
    pub tau_ping: Duration,
    /// Floor of τ_evict: `max(500 ms, 2τ_ping + SRTT + 4·RTTVAR)`.
    pub tau_evict_floor: Duration,
    /// Source pacing: a chunk's symbols leave over at most this fraction of the chunk period.
    pub source_pacing_fraction: f64,
    /// τ_tft: Tit-for-Tat cycle.
    pub tau_tft: Duration,
    /// τ_gossip: bitfield gossip interval.
    pub tau_gossip: Duration,
    /// τ_sched: buffer scheduler / PULL evaluation cycle.
    pub tau_sched: Duration,
    /// τ_roster: roster distribution interval.
    pub tau_roster: Duration,
    /// τ_deputy: orphan's Deputy-response timer.
    pub tau_deputy: Duration,
    /// τ_forest: minimum dwell between forest-size changes.
    pub tau_forest: Duration,
    /// Migration window, segments.
    pub migration_window_segments: u32,
    /// τ_drain, segments a parent keeps serving a released child.
    pub tau_drain_segments: u32,
    /// τ_retain: seconds of verified segments kept for late joiners.
    pub tau_retain: Duration,
    /// Chunks that must be buffered past the first chunk before playback starts.
    pub start_buffer_chunks: u8,
    /// τ_ttl: DHT registration TTL.
    pub tau_ttl: Duration,
    /// Probe timeout during parent selection.
    pub probe_timeout: Duration,
    /// Whether the node tells a referrer its local address to reach a peer behind
    /// the same NAT (Ch6 §6.2.3).
    pub local_path: bool,
    /// A local path with no frame from the peer for this long is dropped.
    pub tau_local: Duration,
    /// Failed join rounds before a layer is shed.
    pub shed_after_failed_rounds: u32,
    /// Consecutive join rounds a WARMING candidate may exempt from the shed
    /// counter before warming is treated as saturation (ISSUE-063; the spec's
    /// exemption is unbounded).
    pub warming_exempt_rounds: u32,
    /// Hysteresis before re-joining a shed layer.
    pub shed_hysteresis: Duration,
    /// Time after the first symbol of a block at which an absent source symbol
    /// counts as lost on the link (Ch1 §1.1.5).
    pub downlink_burst_wait: Duration,
    /// Time span of closed bursts the slow-link test looks at.
    pub downlink_window: Duration,
    /// Share of pushed source symbols lost over the parent links at which the
    /// slow-link test holds.
    pub downlink_loss_share: f64,
    /// Share of the measured download link that the pushed trees can take.
    pub downlink_usable: f64,
    /// Greedy upward-migration evaluation interval (Ch1 §1.2.3).
    pub tau_migrate: Duration,
    /// Join retry backoff base.
    pub join_backoff: Duration,

    // ---- B.1.2 Overlay sizing ----
    /// c_a: Active Set target.
    pub c_a: usize,
    /// c_p: Passive Set target.
    pub c_p: usize,
    /// TTL_active: FORWARD_JOIN random-walk hops.
    pub ttl_active: u8,
    /// PR_gossip: hop count at which walkers file the joiner into their Passive Set.
    pub pr_gossip: u8,
    /// D_max: maximum hop depth.
    pub d_max: u8,
    /// Δ_buffer: playout deadline behind the live edge.
    pub delta_buffer: Duration,
    /// W_pull floor and ceiling.
    pub w_pull_min: Duration,
    /// W_pull ceiling.
    pub w_pull_max: Duration,
    /// r_pull: fraction of upload reserved for PULL service.
    pub r_pull: f64,
    /// Sustained draw per unchoked PULL slot β_pull, kbps (App B: 0.5 Mbps).
    pub beta_pull_kbps: u32,
    /// Reciprocity window for ingress rates (Ch5 §5.1.2: 2 s).
    pub tft_window: Duration,
    /// Optimistic unchoke evaluation window (Ch5 §5.1.3: 2 s).
    pub optimistic_window: Duration,
    /// Cooldown after a failed optimistic window (Ch5 §5.1.3: 30 s).
    pub optimistic_cooldown: Duration,
    /// Threshold_min: ingress rate that earns a regular slot, kbps.
    pub tft_threshold_min_kbps: u32,
    /// Consecutive unreceipted segments before a child is evicted (App B: 3).
    pub receipt_evict_after: u8,
    /// An evicted NodeID and its /24 (/48) prefix cannot re-enter our trees for this long
    /// (Ch5 §5.2.1 Known Limitation).
    pub eviction_cooldown: Duration,
    /// Time for which a child does not ask a silent parent again for the same tree.
    /// A silent parent attached and delivered no block for one stall window (Ch3
    /// §3.3.1, App B: 60 s).
    pub silent_parent_cooldown: Duration,
    /// Smallest share of its tree that a parent must push in a segment (Ch3 §3.3.1,
    /// App B: 0.75). A segment below the share is thin.
    pub thin_share: f64,
    /// Consecutive thin segments before a child drops the parent (App B: 3).
    pub thin_segments: u8,
    /// Receipt age decay λ, 1/s (App B: 0.005).
    pub receipt_decay_lambda: f64,
    /// Receipts count toward the rate within this many segments of the live edge (App B: 60).
    pub rank_window_segments: u32,
    /// Preemption margin: r_new > margin · r_min (Ch1 §1.2.2 Rank Admission Rule).
    pub rank_preempt_margin: f64,
    /// A verified RANK_PROOF stands for this long at the verifier.
    pub rank_proof_ttl: Duration,
    /// Time a new relay of an enhancement tree has to prove a rank before rank
    /// preemption can take it (Ch1 §1.2.2 case 2).
    pub relay_proof_grace: Duration,
    /// Collusion detection is suppressed below this swarm size (App B: 20).
    pub n_collusion: u32,
    /// Receipts in both directions within this window form a symmetric pair (60 s).
    pub symmetry_window: Duration,
    /// Byte values within this fraction count as equal in a symmetric pair (0.1).
    pub symmetry_tolerance: f64,
    /// Verified accusations count for this long (App B: 10 min).
    pub tau_accuse: Duration,
    /// Minimum accuser rank to be counted (App B: 0.25).
    pub r_accuser: f64,
    /// Consensus ban on the first eviction (App B: 10 min), doubled per repeat.
    pub tau_ban: Duration,
    /// Longest consensus ban (24 h).
    pub ban_cap: Duration,
    /// Accusations accepted per accuser per minute (4).
    pub accusations_per_minute: u32,
    /// Resolved signers in one prefix above this share discount a rank proof (0.2).
    pub subnet_cluster_share: f64,
    /// S/Kademlia bucket capacity `k` (App B).
    pub dht_k: usize,
    /// Lookup concurrency `α`: disjoint paths per lookup (Ch2 §2.1.2).
    pub dht_alpha: usize,
    /// Plain-UDP DHT RPC timeout.
    pub dht_rpc_timeout: Duration,
    /// How long a resolved guardian set is reused before a fresh lookup.
    pub dht_guardian_cache: Duration,
    /// A registration is active for this long after its last refresh (App B: 135 s).
    pub registration_active: Duration,
    /// Registration sample target `N_0` (App B).
    pub n0_register: u32,
    /// f_frame: framing overhead fraction on media bytes.
    pub f_frame: f64,
    /// Leaf share of base-layer slots.
    pub leaf_share: f64,
    /// Rank preemption margin (1.25).
    pub preempt_margin: f64,
    /// Forest ladder: relay counts at which M steps to 2..=6 (index = M).
    pub forest_ladder_relays: Vec<u32>,
    /// Whether the source resizes and folds the forest at all.
    pub dynamic_forest: bool,
    /// Whether a relay takes its second-ranked tree when that tree is short of
    /// relays (Ch1 §1.2.1 §1.3, balance grant).
    pub balance_grant: bool,
    /// A relay takes its second-ranked tree when that tree has no relay
    /// (Ch1 §1.2.1 §1.4, coverage grant).
    pub coverage_grant: bool,
    /// Segments between a `MANIFEST_UPDATE` and its switch (the migration window).
    pub resize_window_segments: u32,
    /// τ_fold for a starved base layer.
    pub tau_fold_base: Duration,
    /// τ_fold for any other starved layer.
    pub tau_fold: Duration,
    /// s_fold: starved share of the swarm that triggers a fold.
    pub s_fold: f64,
    /// Relay growth since the fold that restores a folded layer.
    pub unfold_growth: f64,
    /// τ_nat: a CONE registrant PINGs its guardians this often (App D §D.4.14).
    pub tau_nat: Duration,
    /// Wait for a second PONG reflection before one reflection equal to the own
    /// address decides PUBLIC. Ch2 §2.1.3 asks for two reflections; App B lists no
    /// wait.
    pub reflection_timeout: Duration,
    /// How long a NAT mapping stays open after the last outbound packet (simulator).
    pub nat_mapping_ttl: Duration,
    /// Upload a node needs to be RELAY_CAPABLE, kbps (Ch6 §6.3.1).
    pub relay_capable_kbps: u32,
    /// Uptime a node needs to be RELAY_CAPABLE (Ch6 §6.3.1).
    pub relay_capable_uptime: Duration,
    /// Rounds without a reachable parent before a bridge is asked for.
    pub bridge_after_failed_rounds: u32,
    /// Share of the tree budget a relay may spend on bridges (Ch6 §6.3.1).
    pub bridge_budget_share: f64,
    /// How long a proposal waits for RELAY_BIND, and a bound bridge for its child.
    pub bridge_timeout: Duration,
    /// Ingress relays a source behind a NAT binds (Ch6 §6.3.3 recommends two).
    pub ingress_relays: u32,
    /// Share of the uplink kept free of slots (ISSUE-072).
    ///
    /// A relay at the cap runs its link at 100 %, and the queueing delay starves its
    /// last children.
    pub slot_headroom: f64,

    // ---- Scoring (Ch1 §1.2.2 §2.1.1) ----
    /// w_c: ms of credit per √K_avail.
    pub w_c: f64,
    /// w_h: ms per unit of exponential depth penalty.
    pub w_h: f64,
    /// λ in HopPenalty = e^{λh} − 1.
    pub lambda_hop: f64,
    /// K_ref: slot count where capacity credit saturates.
    pub k_ref: f64,

    // ---- B.1.3 Crypto & encoding ----
    /// C1 static PoW bits.
    pub c1: u32,
    /// C2 floor.
    pub c2_min: u32,
    /// Chunk period.
    pub chunk_period: Duration,
    /// Manifest acceptance window ahead of the live edge, segments (Ch7 §7.1.2).
    pub manifest_window_ahead: u32,
    /// Default parity when no loss report exists yet.
    pub default_parity: u16,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            tau_ping: Duration::from_millis(100),
            tau_evict_floor: Duration::from_millis(500),
            source_pacing_fraction: 0.5,
            tau_tft: Duration::from_millis(500),
            tau_gossip: Duration::from_millis(1000),
            tau_sched: Duration::from_millis(100),
            tau_roster: Duration::from_millis(1000),
            tau_deputy: Duration::from_millis(45),
            tau_forest: Duration::from_secs(30),
            migration_window_segments: 5,
            tau_drain_segments: 5,
            tau_retain: Duration::from_secs(8),
            start_buffer_chunks: 4,
            tau_ttl: Duration::from_secs(180),
            probe_timeout: Duration::from_millis(200),
            local_path: true,
            tau_local: Duration::from_secs(60),
            shed_after_failed_rounds: 2,
            warming_exempt_rounds: 4,
            shed_hysteresis: Duration::from_secs(10),
            downlink_burst_wait: Duration::from_millis(400),
            downlink_window: Duration::from_secs(2),
            downlink_loss_share: 0.12,
            downlink_usable: 0.8,
            tau_migrate: Duration::from_secs(5),
            join_backoff: Duration::from_millis(250),
            c_a: 8,
            c_p: 32,
            ttl_active: 4,
            pr_gossip: 2,
            d_max: 8,
            delta_buffer: Duration::from_secs(3),
            w_pull_min: Duration::from_millis(1500),
            w_pull_max: Duration::from_millis(2000),
            r_pull: 0.10,
            beta_pull_kbps: 500,
            tft_window: Duration::from_secs(2),
            optimistic_window: Duration::from_secs(2),
            optimistic_cooldown: Duration::from_secs(30),
            tft_threshold_min_kbps: 64,
            receipt_evict_after: 3,
            eviction_cooldown: Duration::from_secs(60),
            silent_parent_cooldown: Duration::from_secs(60),
            thin_share: 0.75,
            thin_segments: 3,
            receipt_decay_lambda: 0.005,
            rank_window_segments: 60,
            rank_preempt_margin: 1.25,
            rank_proof_ttl: Duration::from_secs(10),
            relay_proof_grace: Duration::from_secs(10),
            n_collusion: 20,
            symmetry_window: Duration::from_secs(60),
            symmetry_tolerance: 0.1,
            tau_accuse: Duration::from_secs(600),
            r_accuser: 0.25,
            tau_ban: Duration::from_secs(600),
            ban_cap: Duration::from_secs(86_400),
            accusations_per_minute: 4,
            subnet_cluster_share: 0.2,
            dht_k: 20,
            dht_alpha: 3,
            dht_rpc_timeout: Duration::from_millis(400),
            dht_guardian_cache: Duration::from_secs(30),
            registration_active: Duration::from_secs(135),
            n0_register: 10_000,
            // Ch1 §1.2 §1.3 fixes f_frame = 0.085 (Ω = 1.15 at the parity floor); App B
            // still says 0.03 (ISSUE-062 addendum). Measured per-symbol framing is ~6–7 %,
            // and the remaining ~2 % is the only headroom the control plane (bitfields,
            // gossip, proofs) gets, since the PULL reserve is spent on pulls.
            f_frame: 0.085,
            leaf_share: 0.20,
            preempt_margin: 1.25,
            forest_ladder_relays: vec![0, 0, 0, 12, 18, 24, 30],
            dynamic_forest: false,
            balance_grant: true,
            coverage_grant: true,
            resize_window_segments: 5,
            tau_fold_base: Duration::from_secs(10),
            tau_fold: Duration::from_secs(30),
            s_fold: 0.05,
            unfold_growth: 1.5,
            tau_nat: Duration::from_secs(25),
            reflection_timeout: Duration::from_secs(1),
            nat_mapping_ttl: Duration::from_secs(30),
            relay_capable_kbps: 20_000,
            relay_capable_uptime: Duration::from_secs(1800),
            bridge_after_failed_rounds: 2,
            bridge_budget_share: 0.5,
            bridge_timeout: Duration::from_secs(12),
            slot_headroom: 0.05,
            ingress_relays: 2,
            w_c: 12.0,
            w_h: 20.0,
            lambda_hop: 0.5,
            k_ref: 256.0,
            c1: 16,
            c2_min: 8,
            chunk_period: Duration::from_millis(250),
            manifest_window_ahead: 3,
            default_parity: 1,
        }
    }
}

impl Params {
    /// Parameters with cheap proof-of-work for simulation and tests.
    pub fn for_simulation() -> Self {
        Self {
            c1: 4,
            c2_min: 2,
            ..Self::default()
        }
    }

    /// τ_evict for a connection with the given RTT estimator state (Ch3 §3.3.1).
    pub fn tau_evict(&self, srtt: Duration, rttvar: Duration) -> Duration {
        let computed = self.tau_ping * 2 + srtt + rttvar * 4;
        if computed > self.tau_evict_floor {
            computed
        } else {
            self.tau_evict_floor
        }
    }

    /// τ_drain as a time: `tau_drain_segments` segment periods.
    pub fn tau_drain(&self) -> Duration {
        self.chunk_period
            * bs_wire::consts::CHUNKS_PER_SEGMENT as u64
            * self.tau_drain_segments as u64
    }

    /// W_pull = clamp(τ_evict_max + 6·SRTT_max, 1.5 s, 2.0 s) (Ch4 §4.3.1).
    pub fn w_pull(&self, tau_evict_max: Duration, srtt_max: Duration) -> Duration {
        let w = tau_evict_max + srtt_max * 6;
        w.clamp(self.w_pull_min, self.w_pull_max)
    }

    /// Multivariate score in ms (Ch1 §1.2.2 §2.1):
    /// `w_c · min(√K_avail, √K_ref) · R − RTT − w_h · (e^{λh} − 1)`.
    pub fn score(&self, k_avail: u16, reliability: f32, rtt_ms: f64, hop: u8) -> f64 {
        let cap = (k_avail as f64).sqrt().min(self.k_ref.sqrt()) * reliability as f64;
        let hop_pen = (self.lambda_hop * hop as f64).exp() - 1.0;
        self.w_c * cap - rtt_ms - self.w_h * hop_pen
    }

    /// θ_join = max(1, min(4, N − 1)) (Ch1 §1.3.1).
    pub fn theta_join(&self, swarm_size: u32) -> usize {
        (swarm_size.saturating_sub(1)).clamp(1, 4) as usize
    }

    /// Forest size M for a relay count, from the ladder (Ch1 §1.2.1 §1.4).
    pub fn forest_size(&self, relay_count: u32) -> u8 {
        let mut m = 2u8;
        for (i, &thr) in self.forest_ladder_relays.iter().enumerate().skip(3) {
            if relay_count >= thr {
                m = i as u8;
            }
        }
        m.clamp(2, 6)
    }

    /// Per-tree slot count `K_v(m) = ⌊(1 − r_pull)·u_v / (t_v · B_m · Ω_v)⌋` with
    /// `Ω = (1 + Ē/K)(1 + f_frame)` (Ch1 §1.2.1 §1.3). Inputs in kbps.
    pub fn slots(
        &self,
        upload_kbps: u32,
        assigned_tree_count: u32,
        tree_bitrate_kbps: u16,
        mean_parity: f64,
    ) -> u16 {
        if tree_bitrate_kbps == 0 || assigned_tree_count == 0 {
            return 0;
        }
        let omega = (1.0 + mean_parity / bs_wire::consts::K_BLOCK as f64) * (1.0 + self.f_frame);
        let k = (1.0 - self.r_pull - self.slot_headroom) * upload_kbps as f64
            / (assigned_tree_count as f64 * tree_bitrate_kbps as f64 * omega);
        k.floor().clamp(0.0, u16::MAX as f64) as u16
    }

    /// Per-tree slot counts of a node assigned to every tree in `bitrates_kbps`.
    ///
    /// Each tree gets the even split of `slots`. The split can leave a tree with no
    /// slot although the budget pays for one child in every tree. Each tree then
    /// takes one slot first and the remainder is split evenly (Ch1 §1.2.1 §1.3).
    pub fn slots_per_tree(
        &self,
        upload_kbps: u32,
        bitrates_kbps: &[u16],
        mean_parity: f64,
    ) -> Vec<u16> {
        let count = bitrates_kbps.len() as u32;
        let even: Vec<u16> = bitrates_kbps
            .iter()
            .map(|b| self.slots(upload_kbps, count, *b, mean_parity))
            .collect();
        if even.iter().all(|k| *k > 0) || bitrates_kbps.contains(&0) {
            return even;
        }
        let omega = (1.0 + mean_parity / bs_wire::consts::K_BLOCK as f64) * (1.0 + self.f_frame);
        let budget = (1.0 - self.r_pull - self.slot_headroom) * upload_kbps as f64;
        let one_each: f64 = bitrates_kbps.iter().map(|b| *b as f64 * omega).sum();
        if one_each > budget {
            return even;
        }
        let share = (budget - one_each) / count as f64;
        bitrates_kbps
            .iter()
            .map(|b| 1 + (share / (*b as f64 * omega)).floor() as u16)
            .collect()
    }

    /// Upload, in kbps, below which a source cannot push a stream of `total_kbps`
    /// to one child in every tree (Ch1 §1.2.1 §1.3).
    pub fn source_upload_floor_kbps(&self, total_kbps: u32, mean_parity: f64) -> u32 {
        let omega = (1.0 + mean_parity / bs_wire::consts::K_BLOCK as f64) * (1.0 + self.f_frame);
        (total_kbps as f64 * omega / (1.0 - self.r_pull - self.slot_headroom)).ceil() as u32
    }

    /// Leaf share `R_leaf(m) = ⌈0.2 · K_v(m)⌉`.
    pub fn leaf_slots(&self, k_v: u16) -> u16 {
        (self.leaf_share * k_v as f64).ceil() as u16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// App B: τ_evict is the 500 ms floor at 20 and 80 ms RTT and follows the path
    /// above it (RTTVAR = RTT/4 assumed).
    #[test]
    fn tau_evict_examples() {
        let p = Params::default();
        let f = |rtt: u64| {
            p.tau_evict(Duration::from_millis(rtt), Duration::from_millis(rtt / 4))
                .as_millis()
        };
        assert_eq!(f(20), 500);
        assert_eq!(f(80), 500);
        assert_eq!(f(250), 698); // 200 + 250 + 4·62 (integer µs arithmetic)
        assert_eq!(
            p.tau_evict(Duration::from_millis(0), Duration::ZERO)
                .as_millis(),
            500
        );
    }

    /// Ch1 §1.2.2 §2.1.1 worked comparisons at R = 1.
    #[test]
    fn score_table() {
        let p = Params::default();
        // The spec table rounds each term before combining; allow ±1 ms.
        let r = |k, rtt, h, want: f64| {
            assert!(
                (p.score(k, 1.0, rtt, h) - want).abs() <= 1.0,
                "k={k} rtt={rtt} h={h}"
            )
        };
        r(10, 20.0, 3, -52.0);
        r(10_000, 250.0, 1, -71.0);
        r(10_000, 20.0, 1, 159.0);
        r(1, 20.0, 3, -78.0);
        r(10, 20.0, 7, -625.0);
    }

    /// Ch1 §1.3.1 θ_join table.
    #[test]
    fn theta_join_table() {
        let p = Params::default();
        assert_eq!(p.theta_join(2), 1);
        assert_eq!(p.theta_join(3), 2);
        assert_eq!(p.theta_join(4), 3);
        assert_eq!(p.theta_join(5), 4);
        assert_eq!(p.theta_join(1_000_000), 4);
        assert_eq!(p.theta_join(1), 1);
    }

    /// Ch1 §1.2.5: 8 Mbps relay, 0.75 Mbps stripe, one tree → 8 slots (worked figure).
    #[test]
    fn slot_count_example() {
        let p = Params::default();
        // The spec's figure is ⌊7.2 / 0.8625⌋ = 8 with Ω = 1.15 and no headroom. With
        // the 5 % headroom of ISSUE-072 the same relay holds 7.
        let k = p.slots(8000, 1, 750, 1.0);
        assert!((7..=9).contains(&k), "got {k}");
        assert_eq!(p.slots(8000, 1, 0, 1.0), 0);
        assert_eq!(p.leaf_slots(6), 2);
        assert_eq!(p.leaf_slots(1), 1);
        assert_eq!(p.leaf_slots(0), 0);
    }

    /// A 12 Mbps source on the reference ladder seats one child in every tree.
    #[test]
    fn slots_per_tree_seats_every_tree() {
        let p = Params::default();
        let ladder = [1500, 1500, 3000];
        assert_eq!(p.slots(12_000, 3, 3000, 1.0), 0);
        assert_eq!(p.slots_per_tree(12_000, &ladder, 1.0), vec![1, 1, 1]);
        // Below one child per tree the even split stands.
        assert_eq!(p.slots_per_tree(7_000, &ladder, 1.0), vec![1, 1, 0]);
        // A node with a slot in every tree keeps the even split.
        let even: Vec<u16> = ladder
            .iter()
            .map(|b| p.slots(100_000, 3, *b, 1.0))
            .collect();
        assert_eq!(p.slots_per_tree(100_000, &ladder, 1.0), even);
    }
}
