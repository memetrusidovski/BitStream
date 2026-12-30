//! Core state-machine tests. Each test names the specification section it
//! enforces. They drive `Node`s through the in-test harness in `common/`.

mod common;

use bs_core::{Channel, Command, Duration, Event, Input, Instant, Lifecycle};
use bs_crypto::blake3_hash;
use bs_wire::frames::*;
use bs_wire::{
    BlockIndex, DisconnectReason, Frame, FrameType, NodeClass, NodeId, SegmentSeq, SignatureBytes,
    TreeId, TreeSet,
};
use common::*;

fn secs(s: f64) -> Duration {
    Duration::from_secs_f64(s)
}

/// Publisher + one relay viewer subscribing to all three layers, attached in
/// every tree. Publisher has ample capacity.
fn pub_and_viewer(h: &mut Harness) -> (std::net::SocketAddr, std::net::SocketAddr) {
    let p = addr(1);
    let v = addr(2);
    h.add_publisher(p, 100_000, 1);
    h.add_viewer(v, NodeClass::Relay, 2, 10_000, 7);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(v);
    h.run_for(secs(2.0));
    (p, v)
}

fn sends_of(
    h: &Harness,
    a: std::net::SocketAddr,
    ty: FrameType,
) -> Vec<(Instant, std::net::SocketAddr, Frame, Option<Instant>)> {
    h.sends(a)
        .into_iter()
        .filter(|(_, _, _, f, _)| f.frame_type() == ty)
        .map(|(t, to, _, f, nb)| (t, to, f, nb))
        .collect()
}

/// Ch4 §4.1 / Ch3 §3.3.2 / Ch2 §2.3.3: the publisher registers as a relay of
/// every tree with the SOURCE flag, stores a Stream Record, goes ACTIVE, sends no
/// media without children, and with a child sends MANIFEST before any
/// BLOCK_PROOF of that chunk and paces symbols within half a chunk period.
#[test]
fn publisher_start_and_pacing() {
    let mut h = Harness::new();
    let p = addr(1);
    h.add_publisher(p, 100_000, 1);
    h.start(p);
    let reg = h
        .items(p)
        .iter()
        .find_map(|(_, i)| {
            if let TraceItem::Register(r) = i {
                Some(*r)
            } else {
                None
            }
        })
        .expect("registered");
    assert!(reg.flags.source);
    assert_eq!(reg.assigned_trees, TreeSet::first_n(3));
    assert!(h
        .items(p)
        .iter()
        .any(|(_, i)| matches!(i, TraceItem::StoreRecord)));
    assert_eq!(h.node(p).state(), Lifecycle::Active);
    h.start_publishing();
    h.run_for(secs(1.0));
    assert!(
        sends_of(&h, p, FrameType::RAPTORQ_SYMBOL).is_empty(),
        "no children, no media"
    );
    assert!(sends_of(&h, p, FrameType::BLOCK_PROOF).is_empty());

    let v = addr(2);
    h.add_viewer(v, NodeClass::Relay, 2, 10_000, 7);
    h.start(v);
    h.run_for(secs(2.0));
    let items = h.items(p);
    // MANIFEST for (seg, chunk) to v precedes the first BLOCK_PROOF of that chunk to v.
    let mut checked = 0;
    for (k, (_, it)) in items.iter().enumerate() {
        if let TraceItem::Send {
            to,
            frame: Frame::BlockProof(bp),
            ..
        } = it
        {
            if *to != v {
                continue;
            }
            let has_manifest = items[..k].iter().any(|(_, j)| matches!(j, TraceItem::Send { to: t2, frame: Frame::Manifest(m), .. } if *t2 == v && m.body.segment == bp.segment && m.body.chunk_index == bp.block.chunk()));
            assert!(
                has_manifest,
                "BLOCK_PROOF {:?} {:?} before its MANIFEST",
                bp.segment, bp.block
            );
            checked += 1;
        }
    }
    assert!(
        checked > 10,
        "expected many forwarded blocks, got {checked}"
    );
    // Pacing: not_before within ½ chunk period of the send time.
    let half = h.params.chunk_period.mul_f64(0.5);
    let mut symbols = 0;
    for (t, _, _, f, nb) in h.sends(p) {
        if let Frame::RaptorQSymbol(_) = f {
            let nb = nb.expect("source pacing sets not_before");
            assert!(
                nb >= t && nb.duration_since(t) <= half,
                "pacing offset {} > {}",
                nb.duration_since(t),
                half
            );
            symbols += 1;
        }
    }
    assert!(symbols > 100);
}

/// Ch1 §1.2.2 §2.2 and §1.3.1: a viewer discovers, probes over UDP, opens a
/// session, sends NEIGHBOR on the control stream, receives ACCEPTED, attaches at
/// depth 1 in every subscribed tree and becomes ACTIVE.
#[test]
fn viewer_join_happy_path() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let i_disc = h
        .find_from(v, 0, |i| matches!(i, TraceItem::Discover))
        .expect("discover");
    let i_conn = h
        .find_from(v, i_disc, |i| {
            matches!(
                i,
                TraceItem::Event(Event::State {
                    to: Lifecycle::Connecting,
                    ..
                })
            )
        })
        .expect("connecting");
    let i_probe = h.find_from(v, i_conn, |i| matches!(i, TraceItem::Send { channel: Channel::Udp, frame: Frame::Probe(_), to, .. } if *to == p)).expect("probe");
    // The session to the publisher already exists from the HyParView JOIN, so the
    // tree request rides it directly (OpenSession happened during JOINING).
    let i_open = h
        .find_from(
            v,
            i_disc,
            |i| matches!(i, TraceItem::OpenSession(a) if *a == p),
        )
        .expect("open session");
    let i_nb = h.find_from(v, i_probe, |i| matches!(i, TraceItem::Send { channel: Channel::Control, frame: Frame::Neighbor(n), .. } if n.tree_id.is_tree())).expect("neighbor");
    let i_att = h
        .find_from(v, i_nb, |i| {
            matches!(i, TraceItem::Event(Event::ParentAttached { depth: 1, .. }))
        })
        .expect("attached");
    let i_act = h
        .find_from(v, i_att, |i| {
            matches!(
                i,
                TraceItem::Event(Event::State {
                    to: Lifecycle::Active,
                    ..
                })
            )
        })
        .expect("active");
    assert!(
        i_disc < i_conn
            && i_disc < i_open
            && i_conn < i_probe
            && i_open < i_nb
            && i_nb < i_att
            && i_att < i_act
    );
    assert_eq!(
        h.count_events(v, |e| matches!(e, Event::ParentAttached { .. })),
        3,
        "one parent per tree"
    );
    // The publisher answered with ACCEPTED, not a rejection.
    assert!(sends_of(&h, p, FrameType::ACCEPTED).len() >= 3);
    assert!(sends_of(&h, p, FrameType::DISCONNECT).is_empty());
    for t in h.node(v).trees() {
        assert_eq!(t.depth, 1);
        assert!(t.parent.is_some());
    }
}

/// Ch4 §4.1.2: a relay forwards a block only after verifying it, and the
/// BLOCK_PROOF it sends carries its own depth (Ch1 §1.2.2 Depth Propagation).
#[test]
fn verify_then_forward() {
    let mut h = Harness::new();
    let (_p, r, l) = chain_topology(&mut h);
    h.run_for(secs(2.0));
    let items = h.items(r);
    let mut forwards = 0;
    for (t, it) in items.iter() {
        if let TraceItem::Send {
            to,
            frame: Frame::BlockProof(bp),
            ..
        } = it
        {
            assert_eq!(*to, l);
            assert_eq!(bp.sender_hop_depth, 1, "relay sits at depth 1");
            // Verification and forwarding happen in the same `handle` call, so the
            // BlockVerified event carries the same instant as the send; it must never
            // be later.
            let verified = items.iter().any(|(tv, j)| *tv <= *t && matches!(j, TraceItem::Event(Event::BlockVerified { segment, block, .. }) if *segment == bp.segment.0 && *block == bp.block.0));
            assert!(
                verified,
                "forwarded {:?} {:?} without verifying it",
                bp.segment, bp.block
            );
            forwards += 1;
        }
    }
    // And nothing was forwarded that the relay never verified at all.
    assert!(h.count_events(r, |e| matches!(e, Event::BlockRejected { .. })) == 0);
    assert!(forwards > 8, "relay forwarded {forwards} blocks");
}

/// Ch4 §4.1.2: corrupted symbols fail Merkle verification, are never forwarded
/// or delivered, and the delivering parent is flagged and evicted.
#[test]
fn poisoned_symbols_are_rejected_and_parent_evicted() {
    let mut h = Harness::new();
    let (_p, r, l) = chain_topology(&mut h);
    h.poison_all_from = Some(r);
    h.run_for(secs(3.0));
    assert!(h.count_events(l, |e| matches!(e, Event::BlockRejected { .. })) >= 3);
    assert_eq!(
        h.count_events(
            l,
            |e| matches!(e, Event::ParentLost { reason, .. } if reason == "poisoned blocks")
        ),
        1
    );
    // Nothing corrupted reached the application.
    for (_, chunk, complete, _) in h.delivers(l) {
        let src = h
            .published
            .iter()
            .find(|c| c.segment == chunk.segment && c.chunk_index == chunk.chunk_index)
            .expect("source chunk");
        for li in 0..complete as usize {
            assert_eq!(blake3_hash(&chunk.layers[li]), blake3_hash(&src.layers[li]));
        }
    }
    // The leaf never forwarded anything (it has no children) and never sent a
    // symbol at all.
    assert!(sends_of(&h, l, FrameType::RAPTORQ_SYMBOL).is_empty());
}

/// Ch7 §7.1.2: manifests are admitted by sequence window — a forged signature is
/// rejected, a duplicate is ignored without penalty, and one far ahead of the
/// live edge is outside the window.
#[test]
fn manifest_acceptance_window() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let (acc_seg, acc_chunk) = h
        .events(v)
        .into_iter()
        .find_map(|(_, e)| {
            if let Event::ManifestAccepted { segment, chunk, .. } = e {
                Some((segment, chunk))
            } else {
                None
            }
        })
        .expect("viewer accepted a manifest");
    let real = sends_of(&h, p, FrameType::MANIFEST)
        .into_iter()
        .filter_map(|(_, to, f, _)| {
            if to == v {
                if let Frame::Manifest(m) = f {
                    Some(m)
                } else {
                    None
                }
            } else {
                None
            }
        })
        .find(|m| m.body.segment.0 == acc_seg && m.body.chunk_index == acc_chunk)
        .expect("the accepted manifest was sent by the publisher");
    let accepted_before = h.count_events(v, |e| matches!(e, Event::ManifestAccepted { .. }));
    // Duplicate.
    h.inject(v, p, Channel::Control, Frame::Manifest(real.clone()));
    assert_eq!(
        h.count_events(v, |e| matches!(e, Event::ManifestAccepted { .. })),
        accepted_before
    );
    assert_eq!(
        h.count_events(v, |e| matches!(e, Event::ManifestRejected { .. })),
        0,
        "duplicates are never penalised"
    );
    // Forged signature on a new chunk.
    let live = h.node(v).swarm().live_edge;
    let mut forged = real.clone();
    forged.body.segment = live.next();
    forged.body.chunk_index = 0;
    forged.signature = SignatureBytes([7; 64]);
    h.inject(v, p, Channel::Control, Frame::Manifest(forged));
    assert_eq!(h.count_events(v, |e| matches!(e, Event::ManifestRejected { reason, .. } if reason.contains("BadSignature"))), 1);
    // Far ahead of the live edge.
    let mut ahead = real.clone();
    ahead.body.segment = SegmentSeq(live.0 + h.params.manifest_window_ahead + 5);
    h.inject(v, p, Channel::Control, Frame::Manifest(ahead));
    assert_eq!(h.count_events(v, |e| matches!(e, Event::ManifestRejected { reason, .. } if reason.contains("OutsideWindow"))), 1);
}

/// Ch3 §3.3: after τ_ping of silence the child PINGs its parent; after τ_evict it
/// evicts it, enters per-tree repair and probes for a new parent.
#[test]
fn heartbeat_then_eviction() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let t0 = h.now;
    h.drop_from.insert(p);
    // Frames the publisher already emitted stay in flight for up to the pacing
    // window (½ chunk period) plus latency; silence starts after the last arrives.
    h.run_for(secs(1.0));
    let last_rx = h
        .sends(p)
        .iter()
        .filter(|(t, to, ..)| *to == v && *t <= t0)
        .map(|(t, _, _, _, nb)| nb.unwrap_or(*t) + LATENCY)
        .max()
        .unwrap_or(t0)
        .max(t0);
    let ping = sends_of(&h, v, FrameType::PING)
        .into_iter()
        .find(|(t, to, _, _)| *t >= t0 && *to == p)
        .expect("child PINGs a silent parent");
    let silence_at_ping = ping.0.duration_since(last_rx);
    assert!(
        silence_at_ping >= h.params.tau_ping
            && silence_at_ping < h.params.tau_ping + Duration::from_millis(60),
        "ping after {silence_at_ping} of silence"
    );
    let lost: Vec<(Instant, Event)> = h
        .events(v)
        .into_iter()
        .filter(|(_, e)| matches!(e, Event::ParentLost { reason, .. } if reason == "timeout"))
        .collect();
    assert_eq!(lost.len(), 3, "every tree's parent was the publisher");
    assert!(lost[0].0 > ping.0, "ping precedes eviction");
    let evict_at = lost[0].0.duration_since(last_rx);
    assert!(
        evict_at >= h.params.tau_evict_floor && evict_at < Duration::from_millis(900),
        "evicted after {evict_at} of silence"
    );
    assert!(
        sends_of(&h, v, FrameType::PROBE)
            .iter()
            .any(|(t, _, _, _)| *t >= lost[0].0),
        "repair probes after eviction"
    );
    assert!(h.node(v).trees()[0].parent.is_none());
}

/// Ch4 §4.3.1: chunks reach the application Δ_buffer after the live edge, in
/// presentation order; FirstChunk fires once; steady-state chunks carry every
/// subscribed layer.
#[test]
fn playout_timeline() {
    let mut h = Harness::new();
    let (_p, v) = pub_and_viewer(&mut h);
    h.run_for(secs(6.0));
    let first_manifest = h
        .events(v)
        .into_iter()
        .find(|(_, e)| matches!(e, Event::ManifestAccepted { .. }))
        .expect("manifest")
        .0;
    let firsts: Vec<(Instant, Event)> = h
        .events(v)
        .into_iter()
        .filter(|(_, e)| matches!(e, Event::FirstChunk { .. }))
        .collect();
    assert_eq!(firsts.len(), 1);
    let gap = firsts[0].0.duration_since(first_manifest);
    assert!(
        gap >= Duration::from_millis(300) && gap <= Duration::from_millis(3_600),
        "first playable chunk {gap} after the first manifest (backfill may render earlier than Δ_buffer)"
    );
    let delivers = h.delivers(v);
    let mut keys: Vec<(u32, u8)> = delivers
        .iter()
        .map(|(_, c, _, _)| (c.segment.0, c.chunk_index))
        .collect();
    let sorted = {
        let mut s = keys.clone();
        s.sort();
        s.dedup();
        s
    };
    keys.dedup();
    assert_eq!(keys, sorted, "deliveries in presentation order");
    let after_first: Vec<_> = h
        .events(v)
        .into_iter()
        .filter(|(t, e)| *t > firsts[0].0 && matches!(e, Event::ChunkPlayed { .. }))
        .collect();
    assert!(after_first.len() >= 8);
    for (_, e) in after_first {
        if let Event::ChunkPlayed {
            ok,
            layers_complete,
            layers_subscribed,
            ..
        } = e
        {
            assert!(ok);
            assert_eq!(layers_complete, layers_subscribed);
            assert_eq!(layers_subscribed, 3);
        }
    }
}

/// Ch4 §4.3.1: playback starts at a chunk with a filled buffer behind it. A viewer
/// that holds early chunks with gaps between them plays the gaps unseen.
#[test]
fn playback_starts_on_a_filled_buffer() {
    let mut h = Harness::new();
    // One base-layer block of an early chunk in each of the first three segments
    // never arrives: the push drops it and the publisher serves no PULL.
    for seg in 1..=3u32 {
        h.drop_symbols_of
            .insert((seg, BlockIndex::new(2, 0).unwrap().0));
    }
    h.drop_types
        .insert((addr(1), FrameType::BLOCK_TRANSMISSION));
    let (_p, v) = pub_and_viewer(&mut h);
    h.run_for(secs(8.0));
    let events = h.events(v);
    let (at, first) = events
        .iter()
        .find_map(|(t, e)| match e {
            Event::FirstChunk { segment, chunk } => Some((*t, (*segment, *chunk))),
            _ => None,
        })
        .expect("first chunk");
    assert!(
        first > (3, 2),
        "playback started inside the gaps, at {first:?}"
    );
    let starved_after = events
        .iter()
        .filter(|(t, e)| *t >= at && matches!(e, Event::ChunkPlayed { ok: false, .. }))
        .count();
    assert_eq!(starved_after, 0, "a chunk starved after playback started");
}

/// End to end: publisher → relay → leaf. Every layer the leaf and the relay
/// deliver is byte-identical to what the source emitted.
#[test]
fn data_correctness_end_to_end() {
    let mut h = Harness::new();
    let (_p, r, l) = chain_topology(&mut h);
    h.run_for(secs(4.0));
    for a in [r, l] {
        let d = h.delivers(a);
        let full: Vec<_> = d
            .iter()
            .filter(|(_, _, complete, _)| *complete >= 1)
            .collect();
        assert!(
            full.len() >= 8,
            "{a} delivered only {} complete chunks",
            full.len()
        );
        for (_, chunk, complete, subscribed) in &d {
            assert_eq!(*subscribed, 1, "layer prefix L0 only");
            let src = h
                .published
                .iter()
                .find(|c| c.segment == chunk.segment && c.chunk_index == chunk.chunk_index)
                .expect("source chunk exists");
            for li in 0..*complete as usize {
                assert_eq!(
                    chunk.layers[li], src.layers[li],
                    "layer {li} of {} c{}",
                    chunk.segment, chunk.chunk_index
                );
            }
        }
    }
}

/// ISSUE-059: a refused tree join is answered with DISCONNECT carrying a
/// rejection reason and the tree id — NOT_ASSIGNED when the responder does not
/// relay the tree, SATURATED when it has no free slot for a non-relay requester.
#[test]
fn join_rejections_carry_reason_and_tree() {
    let mut h = Harness::new();
    let (p, r, _l) = chain_topology(&mut h);
    let stranger = addr(9);
    let nb = |tree: u8, class: NodeClass| {
        Frame::Neighbor(Neighbor {
            sender: NodeId([0x55; 32]),
            priority: Priority::Low,
            tree_id: TreeId(tree),
            node_class: class,
            assigned_trees: TreeSet::EMPTY,
        })
    };
    // The relay is assigned to tree 1 only.
    h.open_session_from(r, stranger, NodeId([0x55; 32]));
    h.inject(r, stranger, Channel::Control, nb(2, NodeClass::Leaf));
    let d = sends_of(&h, r, FrameType::DISCONNECT)
        .into_iter()
        .find(|(_, to, _, _)| *to == stranger)
        .expect("rejection sent");
    let Frame::Disconnect(d) = d.2 else {
        unreachable!()
    };
    assert_eq!(d.reason, DisconnectReason::RejectedNotAssigned);
    assert_eq!(d.tree_id, TreeId(2));
    // The publisher's single tree-1 slot is held by the relay.
    h.open_session_from(p, stranger, NodeId([0x55; 32]));
    h.inject(p, stranger, Channel::Control, nb(1, NodeClass::Leaf));
    let d = sends_of(&h, p, FrameType::DISCONNECT)
        .into_iter()
        .find(|(_, to, _, _)| *to == stranger)
        .expect("rejection sent");
    let Frame::Disconnect(d) = d.2 else {
        unreachable!()
    };
    assert_eq!(d.reason, DisconnectReason::RejectedSaturated);
    assert_eq!(d.tree_id, TreeId(1));
    assert!(sends_of(&h, p, FrameType::ACCEPTED)
        .iter()
        .all(|(_, to, _, _)| *to != stranger));
}

/// ISSUE-061: a relay assigned to tree m displaces a pure subscriber holding the
/// last slot in m; the subscriber gets DRAIN_NOTICE(DISPLACED) and keeps being
/// served while it re-selects.
#[test]
fn relay_of_tree_displaces_pure_subscriber() {
    let mut h = Harness::new();
    let p = addr(1);
    let sub = addr(2);
    let relay = addr(3);
    h.add_publisher(p, 8000, 1); // K_v = (1, 1, 0)
    h.add_viewer(sub, NodeClass::Leaf, 0, 1000, 5);
    let seed = seed_for_tree(relay, &h.params.clone(), 3, 1);
    h.add_viewer(relay, NodeClass::Relay, 0, 10_000, seed);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(sub);
    h.run_for(secs(2.0));
    assert!(
        h.node(sub).trees()[0].parent.is_some(),
        "subscriber holds the only tree-1 slot"
    );
    let before = h.now;
    h.start(relay);
    h.run_for(secs(2.0));
    let drains: Vec<_> = sends_of(&h, p, FrameType::DRAIN_NOTICE)
        .into_iter()
        .filter(|(t, to, _, _)| *t >= before && *to == sub)
        .collect();
    assert_eq!(
        drains.len(),
        1,
        "exactly one drain notice to the subscriber"
    );
    let Frame::DrainNotice(d) = &drains[0].2 else {
        unreachable!()
    };
    assert_eq!(d.reason, DisconnectReason::Displaced);
    assert_eq!(d.tree_id, TreeId(1));
    let acc = sends_of(&h, p, FrameType::ACCEPTED)
        .into_iter()
        .find(|(t, to, f, _)| {
            *t >= before
                && *to == relay
                && matches!(f, Frame::Accepted(a) if a.tree_id == TreeId(1))
        })
        .expect("relay accepted in tree 1");
    let Frame::Accepted(a) = acc.2 else {
        unreachable!()
    };
    assert_eq!(a.tree_id, TreeId(1));
    assert!(a.pending, "8 Mbps < 10·B_m·Ω → sequential handover");
    assert_eq!(
        h.count_events(relay, |e| matches!(
            e,
            Event::ParentAttached { tree: 1, .. }
        )),
        1
    );
    // The subscriber was never dropped mid-stream: it kept its parent until it
    // moved (or the drain deadline), and its base layer stayed complete.
    assert_eq!(
        h.count_events(
            sub,
            |e| matches!(e, Event::ParentLost { reason, .. } if reason == "timeout")
        ),
        0
    );
}

/// A NodeID that the rendezvous rule ranks first or second for `tree` at M = 3.
fn relay_id_for(tree: TreeId, skip: usize) -> NodeId {
    (1u8..=255)
        .map(|b| NodeId([b; 32]))
        .filter(|id| {
            bs_crypto::rendezvous::rendezvous_rank(id, 3)
                .iter()
                .take(2)
                .any(|t| *t == tree)
        })
        .nth(skip)
        .expect("a NodeID that relays the tree")
}

/// A NEIGHBOR for `tree` from a relay of that tree that is in repair.
fn repair_neighbor_in(tree: TreeId, sender: NodeId) -> Frame {
    let mut assigned_trees = TreeSet::EMPTY;
    assigned_trees.insert(tree);
    Frame::Neighbor(Neighbor {
        sender,
        priority: Priority::High,
        tree_id: tree,
        node_class: NodeClass::Relay,
        assigned_trees,
    })
}

fn repair_neighbor(sender: NodeId) -> Frame {
    repair_neighbor_in(TreeId(1), sender)
}

/// Ch1 §1.2.2: a relay in repair does not wait behind a drain. The parent releases
/// the displaced subscriber at once and serves the relay, and one tree loses one
/// subscriber per τ_drain at most.
#[test]
fn relay_in_repair_takes_the_slot_of_a_subscriber_at_once() {
    let mut h = Harness::new();
    let p = addr(1);
    let subs = [addr(2), addr(3)];
    h.add_publisher(p, 16_000, 1); // K_v = (2, 2, 1), below 10·B_m·Ω
    h.add_viewer(subs[0], NodeClass::Leaf, 0, 1000, 5);
    h.add_viewer(subs[1], NodeClass::Leaf, 0, 1000, 6);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(subs[0]);
    h.start(subs[1]);
    h.run_for(secs(2.0));
    assert_eq!(
        h.node(p).trees()[0].children.len(),
        2,
        "the subscribers hold both tree-1 slots"
    );
    let before = h.now;
    let (first, second) = (addr(8), addr(9));
    let (first_id, second_id) = (relay_id_for(TreeId(1), 0), relay_id_for(TreeId(1), 1));
    h.open_session_from(p, first, first_id);
    h.inject(p, first, Channel::Control, repair_neighbor(first_id));
    let acc = sends_of(&h, p, FrameType::ACCEPTED)
        .into_iter()
        .find(|(t, to, _, _)| *t >= before && *to == first)
        .expect("the relay in repair is accepted");
    let Frame::Accepted(a) = acc.2 else {
        unreachable!()
    };
    assert!(!a.pending, "the relay is served at once");
    let cut: Vec<_> = sends_of(&h, p, FrameType::DISCONNECT)
        .into_iter()
        .filter(|(t, to, f, _)| {
            *t >= before
                && subs.contains(to)
                && matches!(f, Frame::Disconnect(d)
                    if d.reason == DisconnectReason::Displaced && d.tree_id == TreeId(1))
        })
        .collect();
    assert_eq!(cut.len(), 1, "one subscriber is released with no drain");
    assert!(sends_of(&h, p, FrameType::DRAIN_NOTICE)
        .iter()
        .all(|(t, ..)| *t < before));
    let children = &h.node(p).trees()[0].children;
    assert!(children.contains_key(&first) && !children.contains_key(&cut[0].1));
    // A second relay in repair inside τ_drain takes no second subscriber.
    h.open_session_from(p, second, second_id);
    h.inject(p, second, Channel::Control, repair_neighbor(second_id));
    let refused = sends_of(&h, p, FrameType::DISCONNECT)
        .into_iter()
        .any(|(_, to, f, _)| {
            to == second
                && matches!(f, Frame::Disconnect(d) if d.reason == DisconnectReason::RejectedSaturated)
        });
    assert!(refused, "the second relay is refused");
    assert_eq!(h.node(p).trees()[0].children.len(), 2);
}

/// Ch1 §1.2.2: the release with no drain is for the base layer. In an enhancement
/// tree the parent drains the subscriber and the relay in repair waits.
#[test]
fn relay_in_repair_waits_behind_a_drain_in_an_enhancement_tree() {
    let mut h = Harness::new();
    let p = addr(1);
    let sub = addr(2);
    h.add_publisher(p, 8000, 1); // K_v = (1, 1, 0)
    h.add_viewer(sub, NodeClass::Leaf, 1, 1000, 5);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(sub);
    h.run_for(secs(2.0));
    assert!(h.node(p).trees()[1].children.contains_key(&sub));
    let before = h.now;
    let joiner = addr(9);
    let joiner_id = relay_id_for(TreeId(2), 0);
    h.open_session_from(p, joiner, joiner_id);
    h.inject(
        p,
        joiner,
        Channel::Control,
        repair_neighbor_in(TreeId(2), joiner_id),
    );
    let drained = sends_of(&h, p, FrameType::DRAIN_NOTICE)
        .into_iter()
        .filter(|(t, to, _, _)| *t >= before && *to == sub)
        .count();
    assert_eq!(drained, 1, "the subscriber drains");
    assert!(h.node(p).trees()[1].children.contains_key(&sub));
    let acc = sends_of(&h, p, FrameType::ACCEPTED)
        .into_iter()
        .find(|(t, to, _, _)| *t >= before && *to == joiner)
        .expect("the relay in repair is accepted");
    let Frame::Accepted(a) = acc.2 else {
        unreachable!()
    };
    assert!(a.pending, "the handover stays sequential");
}

/// Ch1 §1.2.2: the release with no drain is for a child that cannot relay the
/// tree. A relay-class child ranked first or second for the tree can hold
/// children there. The parent drains that child and the joiner waits.
#[test]
fn relay_in_repair_waits_behind_a_child_that_can_relay_the_tree() {
    let mut h = Harness::new();
    let p = addr(1);
    h.add_publisher(p, 8000, 1); // K_v = (1, 1, 0)
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    // A relay-class child that declares no duty in tree 1.
    let (child, joiner) = (addr(8), addr(9));
    let (child_id, joiner_id) = (relay_id_for(TreeId(1), 0), relay_id_for(TreeId(1), 1));
    h.open_session_from(p, child, child_id);
    h.inject(
        p,
        child,
        Channel::Control,
        Frame::Neighbor(Neighbor {
            sender: child_id,
            priority: Priority::Low,
            tree_id: TreeId(1),
            node_class: NodeClass::Relay,
            assigned_trees: TreeSet::EMPTY,
        }),
    );
    assert!(h.node(p).trees()[0].children.contains_key(&child));
    h.open_session_from(p, joiner, joiner_id);
    h.inject(p, joiner, Channel::Control, repair_neighbor(joiner_id));
    let drained = sends_of(&h, p, FrameType::DRAIN_NOTICE)
        .into_iter()
        .filter(|(_, to, _, _)| *to == child)
        .count();
    assert_eq!(drained, 1, "the child that can relay the tree drains");
    assert!(h.node(p).trees()[0].children.contains_key(&child));
    let acc = sends_of(&h, p, FrameType::ACCEPTED)
        .into_iter()
        .find(|(_, to, _, _)| *to == joiner)
        .expect("the relay in repair is accepted");
    let Frame::Accepted(a) = acc.2 else {
        unreachable!()
    };
    assert!(a.pending, "the handover stays sequential");
}

/// Ch3 §3.3.1: a packet from the NodeID of a child counts for its child link at any
/// address. A peer that two networks observe at two addresses keeps its slot.
#[test]
fn a_packet_from_another_address_of_the_child_counts_as_liveness() {
    let mut h = Harness::new();
    let p = addr(1);
    h.add_publisher(p, 8000, 1);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    let (child, other) = (addr(8), addr(7));
    let child_id = relay_id_for(TreeId(1), 0);
    let neighbor = |tree: TreeId| {
        Frame::Neighbor(Neighbor {
            sender: child_id,
            priority: Priority::Low,
            tree_id: tree,
            node_class: NodeClass::Relay,
            assigned_trees: TreeSet::EMPTY,
        })
    };
    h.open_session_from(p, child, child_id);
    h.inject(p, child, Channel::Control, neighbor(TreeId(1)));
    let admitted = h.now;
    h.run_for(secs(0.3));
    assert_eq!(h.node(p).trees()[0].children[&child].last_rx, admitted);
    h.open_session_from(p, other, child_id);
    h.inject(p, other, Channel::Control, neighbor(TreeId::NONE));
    assert_eq!(h.node(p).trees()[0].children[&child].last_rx, h.now);
}

/// Ch3 §3.3.1: a parent PINGs a silent child and removes it after four τ_evict
/// with no answer. A dead child does not hold the slot until the session closes.
#[test]
fn silent_child_loses_its_slot_at_four_tau_evict() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    h.run_for(secs(3.0));
    let timeouts = |h: &Harness| {
        h.events(p)
            .into_iter()
            .filter(|(_, e)| matches!(e, Event::ChildRemoved { reason, .. } if reason == "timeout"))
            .collect::<Vec<_>>()
    };
    assert!(
        timeouts(&h).is_empty(),
        "a child that answers keeps its slot"
    );
    let t0 = h.now;
    h.drop_from.insert(v);
    h.run_for(secs(3.0));
    let removed = timeouts(&h);
    assert_eq!(removed.len(), 3, "the child held a slot in every tree");
    let after = removed[0].0.duration_since(t0);
    assert!(
        after >= h.params.tau_evict_floor * 4 && after < Duration::from_millis(2400),
        "removed after {after} of silence"
    );
    assert!(h.node(p).trees().iter().all(|t| t.children.is_empty()));
    let told = sends_of(&h, p, FrameType::DISCONNECT)
        .into_iter()
        .filter(|(t, to, f, _)| {
            *t >= t0
                && *to == v
                && matches!(f, Frame::Disconnect(d) if d.reason == DisconnectReason::Eviction)
        })
        .count();
    assert_eq!(told, 3, "a live child learns of the cut and repairs");
}

/// Ch1 §1.1.5 §5.3 and §1.2.4 §4.2.2: two consecutive failed join rounds for a
/// tree shed that layer and every layer above it; the base layer is never shed
/// and the node still reaches ACTIVE.
#[test]
fn shed_rule_drops_unreachable_layer() {
    let mut h = Harness::new();
    let p = addr(1);
    let v = addr(2);
    h.add_publisher(p, 8000, 1); // K_v = (1, 1, 0): tree 3 has no slot anywhere
    let seed = seed_for_tree(v, &h.params.clone(), 3, 1);
    h.add_viewer(v, NodeClass::Relay, 2, 10_000, seed);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(v);
    h.run_for(secs(4.0));
    assert!(
        h.count_events(v, |e| matches!(e, Event::JoinRoundFailed { tree: 3, .. }))
            >= h.params.shed_after_failed_rounds as usize
    );
    assert_eq!(
        h.count_events(v, |e| matches!(e, Event::LayerShed { top_layer: 1 })),
        1
    );
    assert_eq!(h.node(v).top_layer(), 1);
    assert_eq!(h.node(v).state(), Lifecycle::Active);
    let trees = h.node(v).trees();
    assert!(trees[0].parent.is_some() && trees[1].parent.is_some());
    assert!(!trees[2].subscribed && trees[2].parent.is_none());
}

/// A link toward viewer 2 that loses the last five source symbols of every burst.
fn lossy_tail(to: std::net::SocketAddr, s: &RaptorQSymbol) -> bool {
    to == addr(2) && s.esi >= 11
}

/// A link toward viewer 2 that loses most of every fourth burst.
fn lossy_fourth(to: std::net::SocketAddr, s: &RaptorQSymbol) -> bool {
    to == addr(2) && s.block.j() % 4 == 0 && s.esi >= 6
}

fn link_sheds(h: &Harness, v: std::net::SocketAddr) -> Vec<(Instant, u8, u32)> {
    h.events(v)
        .into_iter()
        .filter_map(|(t, e)| match e {
            Event::LinkShed {
                top_layer,
                link_kbps,
                ..
            } => Some((t, top_layer, link_kbps)),
            _ => None,
        })
        .collect()
}

fn short_chunks(h: &Harness, v: std::net::SocketAddr) -> usize {
    h.count_events(v, |e| {
        matches!(e, Event::ChunkPlayed { layers_complete, layers_subscribed, backfill: false, .. }
            if layers_complete < layers_subscribed)
    })
}

/// Ch1 §1.1.5: a viewer on a link slower than its three trees loses a third of
/// every push burst. The viewer plays short and sheds its top layer. The layer
/// stays away while the bursts show the slow link, and returns on a fast one.
#[test]
fn slow_link_sheds_top_layer_until_the_link_is_faster() {
    let mut h = Harness::new();
    h.params.shed_hysteresis = secs(1.0);
    let (p, v) = pub_and_viewer(&mut h);
    h.run_for(secs(4.0));
    assert!(link_sheds(&h, v).is_empty());
    // The link carries 5 Mbps of symbols and drops what does not fit. The PULL
    // path shares the link, so the repairs do not arrive either.
    h.link_kbps_toward.insert(v, 5000);
    h.drop_symbol_if = Some(lossy_tail);
    h.drop_types.insert((p, FrameType::BLOCK_TRANSMISSION));
    let start = h.now;
    while link_sheds(&h, v).is_empty() && h.now < start + secs(10.0) {
        h.run_for(secs(0.25));
    }
    let sheds = link_sheds(&h, v);
    assert_eq!(sheds.len(), 1, "one link shed");
    let (shed_at, top, link_kbps) = sheds[0];
    assert_eq!(top, 1);
    assert!(
        (4900..=5100).contains(&link_kbps),
        "measured {link_kbps} kbps"
    );
    assert_eq!(h.node(v).top_layer(), 1);
    let trees = h.node(v).trees();
    assert!(!trees[2].subscribed && !trees[2].assigned && trees[2].parent.is_none());
    // Two layers fit the link: the loss stops with the shed, the link stays slow.
    h.drop_symbol_if = None;
    h.drop_types.clear();
    // The first return is due after four times the hysteresis. The link is still
    // too slow for three trees, so no return occurs and no data is put at risk.
    h.run_until(shed_at + secs(9.0));
    assert_eq!(h.node(v).top_layer(), 1);
    assert!(h.node(v).trees()[2].parent.is_none());
    let trees = h.node(v).trees();
    assert!(trees[0].parent.is_some() && trees[1].parent.is_some());
    // The link gets faster, and the layer returns at the next attempt.
    h.link_kbps_toward.clear();
    h.run_for(secs(5.0));
    assert_eq!(h.node(v).top_layer(), 2);
    assert!(h.node(v).trees()[2].parent.is_some());
    assert_eq!(link_sheds(&h, v).len(), 1);
}

/// Ch1 §1.1.5: loss on a link that is fast enough is not the node's own link. The
/// chunks play short, and no layer is shed for the link.
#[test]
fn loss_on_a_fast_link_sheds_no_layer() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    h.run_for(secs(4.0));
    h.drop_symbol_if = Some(lossy_tail);
    h.drop_types.insert((p, FrameType::BLOCK_TRANSMISSION));
    h.run_for(secs(8.0));
    let short = short_chunks(&h, v);
    assert!(short >= 8, "chunks play short: {short}");
    assert!(link_sheds(&h, v).is_empty());
}

/// Ch1 §1.1.5: loss on a slow link that the PULL zone repairs in time costs no layer.
#[test]
fn repaired_loss_on_a_slow_link_sheds_no_layer() {
    let mut h = Harness::new();
    let (_p, v) = pub_and_viewer(&mut h);
    h.run_for(secs(4.0));
    h.link_kbps_toward.insert(v, 6000);
    h.drop_symbol_if = Some(lossy_fourth);
    h.run_for(secs(10.0));
    assert!(h.count_events(v, |e| matches!(e, Event::BlockPulled { .. })) > 0);
    assert!(link_sheds(&h, v).is_empty());
    assert_eq!(h.node(v).top_layer(), 2);
}

/// Ch1 §1.3.1 STREAM_END: the source signs a STREAM_END; children verify it,
/// forward it down their subtrees and terminate; a forged one is ignored.
#[test]
fn stream_end_propagates_and_forgeries_are_ignored() {
    let mut h = Harness::new();
    let (p, r, l) = chain_topology(&mut h);
    // Forgery first: zero signature from the parent.
    let sid = h.node(p).stream_id();
    let forged = StreamEnd {
        stream_id: sid,
        final_segment: SegmentSeq(5),
        timestamp_us: 1,
        signature: SignatureBytes::ZERO,
    };
    h.inject(r, p, Channel::Control, Frame::StreamEnd(forged));
    assert_eq!(
        h.node(r).state(),
        Lifecycle::Active,
        "forged STREAM_END ignored"
    );
    // The real thing. Children stop relaying at once but drain their playout
    // buffers (delta_buffer = 3 s) before reporting TERMINATED.
    h.feed(p, Input::Cmd(Command::EndStream));
    h.run_for(secs(4.5));
    assert_eq!(h.node(p).state(), Lifecycle::Terminated);
    assert!(sends_of(&h, p, FrameType::STREAM_END)
        .iter()
        .any(|(_, to, _, _)| *to == r));
    assert!(
        sends_of(&h, r, FrameType::STREAM_END)
            .iter()
            .any(|(_, to, _, _)| *to == l),
        "relay forwards to its children"
    );
    assert_eq!(h.node(r).state(), Lifecycle::Terminated);
    assert_eq!(h.node(l).state(), Lifecycle::Terminated);
}

/// Ch4 §4.3: a block whose symbols never arrive on the push path is pulled from a
/// neighbour whose bitfield shows it (the parent here), verified through the inline
/// Merkle proof, and played on time; the parent serves it from its retained window.
#[test]
fn missing_block_is_pulled_before_the_deadline() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    // Drop every symbol of segment 5, block c0/j0 toward the viewer.
    let key = (5u32, BlockIndex::new(0, 0).unwrap().0);
    h.drop_symbols_of.insert(key);
    h.run_for(secs(9.0));
    let pulled = h.count_events(
        v,
        |e| matches!(e, Event::BlockPulled { segment: 5, block } if *block == key.1),
    );
    assert_eq!(pulled, 1, "block completed via PULL exactly once");
    assert!(h.count_events(v, |e| matches!(e, Event::PullSent { segment: 5, .. })) >= 1);
    assert!(h.count_events(p, |e| matches!(e, Event::PullServed { segment: 5, .. })) >= 1);
    let played_ok = h.events(v).iter().any(|(_, e)| {
        matches!(
            e,
            Event::ChunkPlayed {
                segment: 5,
                chunk: 0,
                ok: true,
                layers_complete: 3,
                ..
            }
        )
    });
    assert!(
        played_ok,
        "segment 5 chunk 0 played complete after the pull"
    );
    assert!(sends_of(&h, p, FrameType::BLOCK_TRANSMISSION)
        .iter()
        .any(|(_, to, _, _)| *to == v));
}

/// Ch4 §4.3.3: a provider short of PULL budget serves the base layer first. A block
/// of a higher layer waits, although its deadline is nearer.
#[test]
fn pull_service_takes_the_base_layer_first() {
    let mut h = Harness::new();
    let p = addr(1);
    let v = addr(2);
    // The PULL reserve of a 12 Mbps publisher pays about nine blocks a second.
    h.add_publisher(p, 12_000, 1);
    h.add_viewer(v, NodeClass::Relay, 2, 10_000, 7);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(v);
    h.run_for(secs(4.0));
    assert!(h.node(v).trees().iter().all(|t| t.parent.is_some()));
    let segment = h
        .events(p)
        .iter()
        .filter_map(|(_, e)| match e {
            Event::BlockVerified { segment, .. } => Some(*segment),
            _ => None,
        })
        .max()
        .expect("the publisher made blocks")
        - 1;
    let ask = |h: &mut Harness, j: u16, urgency_ms: u16| {
        let req = PullRequest {
            segment: SegmentSeq(segment),
            block: BlockIndex::new(0, j).unwrap(),
            missing_symbols: 0,
            urgency_ms,
            broadcast_want: false,
        };
        h.inject(p, v, Channel::Control, Frame::PullRequest(req));
    };
    // Blocks 3 and 4 are layer 1. Blocks 0 and 1 are the base layer.
    let asked_at = h.now;
    ask(&mut h, 3, 900);
    ask(&mut h, 4, 900);
    ask(&mut h, 0, 1400);
    ask(&mut h, 1, 1400);
    h.run_for(secs(1.5));
    let served: Vec<u16> = h
        .events(p)
        .into_iter()
        .filter(|(t, _)| *t >= asked_at)
        .filter_map(|(_, e)| match e {
            Event::PullServed {
                segment: s, block, ..
            } if s == segment => Some(BlockIndex(block).j()),
            _ => None,
        })
        .collect();
    let at = |j: u16| served.iter().position(|x| *x == j);
    assert!(at(0).is_some() && at(1).is_some(), "served {served:?}");
    assert!(
        at(4).is_none_or(|late| at(0).unwrap() < late && at(1).unwrap() < late),
        "base layer first: served {served:?}"
    );
}

/// Ch4 §4.3.1: after a repair no parent pushes the blocks made before the attach.
/// The node requests them at once, before they come within W_pull of the deadline.
#[test]
fn blocks_from_before_a_repair_are_pulled_at_once() {
    let mut h = Harness::new();
    let (_p, v) = pub_and_viewer(&mut h);
    h.run_for(secs(3.0));
    let far = |h: &Harness| {
        let w_pull_max = h.params.w_pull_max.as_millis() as u16;
        h.count_events(
            v,
            |e| matches!(e, Event::PullSent { urgency_ms, .. } if *urgency_ms > w_pull_max),
        )
    };
    // The base tree stalls: its symbols are lost, and the PULL zone fills the gap.
    h.drop_symbol_if = Some(base_stripe_to_viewer);
    let start = h.now;
    let lost = |h: &Harness| {
        h.count_events(
            v,
            |e| matches!(e, Event::ParentLost { tree: 1, reason, .. } if reason == "data stall"),
        )
    };
    while lost(&h) == 0 && h.now < start + secs(4.0) {
        h.run_for(secs(0.05));
    }
    assert_eq!(lost(&h), 1, "the stalled base tree is repaired");
    assert_eq!(far(&h), 0, "before the repair every pull is inside W_pull");
    h.drop_symbol_if = None;
    h.run_for(secs(4.0));
    assert!(h.node(v).trees()[0].parent.is_some());
    assert!(
        far(&h) > 0,
        "blocks from before the attach are pulled at once"
    );
    let starved = h.count_events(v, |e| {
        matches!(
            e,
            Event::ChunkPlayed {
                ok: false,
                backfill: false,
                ..
            }
        )
    });
    assert_eq!(starved, 0, "no chunk played without its base layer");
}

/// A link toward viewer 2 that loses every pushed symbol of the base layer.
fn base_stripe_to_viewer(to: std::net::SocketAddr, s: &RaptorQSymbol) -> bool {
    to == addr(2) && s.block.j() < 3
}

/// Ch3 §3.1.2 / Ch1 §1.3.1: a viewer JOINs a contact over UDP, the contact admits it
/// once the session is up and answers ACCEPTED(JOIN); the viewer passes through
/// JOINING before CONNECTING and both ends hold each other in their Active Sets.
#[test]
fn hyparview_join_forms_active_set() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let join_udp = h
        .items(v)
        .iter()
        .any(|(_, i)| matches!(i, TraceItem::Send { to, channel: Channel::Udp, frame: Frame::Join(_), .. } if *to == p));
    assert!(join_udp, "JOIN over UDP to the contact");
    let accepted_join = sends_of(&h, p, FrameType::ACCEPTED)
        .into_iter()
        .any(|(_, to, f, _)| to == v && matches!(f, Frame::Accepted(a) if a.tree_id == TreeId::NONE && a.accepted_type == AcceptedType::Join));
    assert!(accepted_join, "contact answers ACCEPTED(JOIN)");
    assert!(
        h.count_events(v, |e| matches!(
            e,
            Event::State {
                to: Lifecycle::Joining,
                ..
            }
        )) == 1
    );
    assert!(
        h.node(v).active_set_len() >= 1,
        "viewer holds the contact in its Active Set"
    );
    assert!(
        h.node(p).active_set_len() >= 1,
        "contact holds the viewer in its Active Set"
    );
    assert_eq!(h.node(v).state(), Lifecycle::Active);
}

/// Ch3 §3.2.2: a GOSSIP_EXCHANGE with a bad HMAC or a stale sequence number is
/// dropped; a genuine exchange is accepted and its records land in the Passive Set.
#[test]
fn gossip_exchange_hmac_and_replay() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let before = h.node(v).membership_stats();
    // Forged: right shape, wrong HMAC.
    let forged = GossipExchange {
        sender: h.node(p).node_id(),
        sequence: 1_000_000,
        wanted_trees: TreeSet::EMPTY,
        records: vec![],
        hmac: bs_wire::Hash([0xAB; 32]),
    };
    h.inject(v, p, Channel::Control, Frame::GossipExchange(forged));
    h.run_for(secs(0.1));
    let after = h.node(v).membership_stats();
    assert_eq!(after.1, before.1 + 1, "forged exchange counted as rejected");
    // Genuine exchanges flow every tau_gossip and are accepted.
    h.run_for(secs(2.5));
    let later = h.node(v).membership_stats();
    assert!(later.0 > before.0, "genuine exchanges accepted: {later:?}");
}

/// Ch5 §5.2: a child signs one PROOF_OF_UPLOAD per segment per tree and the parent
/// verifies it into its ledger; a child that stops signing is choked from PULL service
/// and dropped from the tree after three unreceipted segments (`DISCONNECT` EVICTION),
/// and cannot re-enter that parent's trees during the eviction cooldown.
#[test]
fn receipts_flow_and_silent_child_is_evicted() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    h.run_for(secs(6.0));
    let issued = h.count_events(v, |e| matches!(e, Event::ReceiptIssued { .. }));
    let accepted = h.count_events(p, |e| matches!(e, Event::ReceiptAccepted { .. }));
    assert!(issued >= 3, "viewer issued {issued} receipts");
    assert!(accepted >= 3, "publisher accepted {accepted} receipts");
    assert_eq!(
        h.count_events(p, |e| matches!(e, Event::ReceiptRejected { .. })),
        0
    );
    assert!(h.node(p).receipt_count() >= 3);
    assert!(
        h.node(p).theta_rate() > 0.0,
        "the publisher has rank from its child"
    );
    // The viewer goes silent on receipts only; pushes continue.
    h.drop_types.insert((v, FrameType::PROOF_OF_UPLOAD));
    h.run_for(secs(6.0));
    let missed = h.count_events(p, |e| matches!(e, Event::ReceiptMissed { .. }));
    assert!(missed >= 3, "deadline misses recorded: {missed}");
    assert_eq!(
        h.node(p).deadline_evictions(),
        3,
        "evicted from each of the three trees"
    );
    let evictions = sends_of(&h, p, FrameType::DISCONNECT)
        .into_iter()
        .filter(|(_, to, f, _)| {
            *to == v && matches!(f, Frame::Disconnect(d) if d.reason == DisconnectReason::Eviction)
        })
        .count();
    assert_eq!(evictions, 3);
    assert!(
        h.node(p).trees().iter().all(|t| t.children.is_empty()),
        "publisher dropped the child"
    );
    // Re-joins are refused while the cooldown runs.
    h.run_for(secs(3.0));
    assert!(
        h.count_events(
            p,
            |e| matches!(e, Event::ChildRejected { reason, .. } if reason == "EvictionCooldown")
        ) >= 1,
        "re-join refused during the eviction cooldown"
    );
}

/// Ch5 §5.2.2: a relay that uploaded to a child builds a RANK_PROOF the publisher
/// verifies to a positive rank; a proof with a tampered receipt count fails the Merkle
/// check and the prover is refused for the eviction cooldown.
#[test]
fn rank_proof_round_trip_and_forgery() {
    let mut h = Harness::new();
    let (p, r, _l) = chain_topology(&mut h);
    h.run_for(secs(8.0));
    assert!(
        h.node(r).receipt_count() >= 2,
        "relay holds receipts from its child"
    );
    let proof = h.node(r).build_rank_proof().expect("proof built");
    assert_eq!(proof.pairs.len(), 8);
    assert!(proof.nonce_segment > proof.commit_segment);
    h.inject(p, r, Channel::Control, Frame::RankProof(proof.clone()));
    let verified = h.events(p).iter().rev().find_map(|(_, e)| match e {
        Event::RankProofVerified { rank, .. } => Some(*rank),
        _ => None,
    });
    assert!(
        verified.map(|r| r > 0.0).unwrap_or(false),
        "publisher verified a positive rank: {verified:?}"
    );
    let mut forged = proof;
    forged.receipt_count += 1;
    h.inject(p, r, Channel::Control, Frame::RankProof(forged));
    assert!(
        h.events(p)
            .iter()
            .any(|(_, e)| matches!(e, Event::RankProofRejected { .. })),
        "tampered proof rejected"
    );
}

/// Ch1 §1.2.4 §4.5 and §1.1.5 §5.6: a MANIFEST_UPDATE is announced five segments
/// ahead, accepted by the viewer, and takes effect at EffectiveSegmentSeq on both
/// sides; a forged update is ignored; a fold removes the top layer and chunks keep
/// flowing under the new matrix.
#[test]
fn forest_resize_and_fold() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    assert_eq!(h.node(v).matrix().map(|m| m.m()), Some(3));
    let before = h.delivers(v).len();
    // Forged: a zero signature never installs a pending layout.
    let mut forged = ManifestUpdate {
        body: h.node(p).swarm().manifests_from(SegmentSeq(1))[0]
            .body
            .clone(),
        effective_segment: SegmentSeq(50),
        trees: h.node(p).matrix().unwrap().to_entries(),
        signature: SignatureBytes::ZERO,
    };
    forged.body.slicing_matrix_version = 9;
    h.inject(v, p, Channel::Control, Frame::ManifestUpdate(forged));
    assert!(
        h.node(v).pending_update().is_none(),
        "forged update ignored"
    );
    // Shrink to two trees.
    h.node_mut(p).force_forest(2, 3);
    h.run_for(secs(0.5));
    let pend = h.node(v).pending_update().expect("update accepted");
    assert_eq!(pend.matrix.m(), 2);
    let effective = pend.effective;
    assert!(
        effective.0 > h.node(p).swarm().live_edge.0,
        "announced ahead"
    );
    assert_eq!(
        h.node(p).matrix().map(|m| m.m()),
        Some(3),
        "not yet in force"
    );
    h.run_for(secs(6.0));
    assert_eq!(
        h.node(p).matrix().map(|m| m.m()),
        Some(2),
        "source switched"
    );
    assert_eq!(
        h.node(v).matrix().map(|m| m.m()),
        Some(2),
        "viewer switched"
    );
    assert_eq!(h.node(v).trees().len(), 2, "closed tree removed");
    assert!(
        h.count_events(v, |e| matches!(e, Event::ForestSwitched { m: 2, .. })) == 1,
        "one switch event"
    );
    let mid = h.delivers(v).len();
    assert!(mid > before, "chunks delivered across the resize");
    // Fold the top layer.
    h.node_mut(p).force_forest(2, 2);
    // Five segments to the switch, then the 3 s playout delay.
    h.run_for(secs(10.0));
    let m = h.node(v).matrix().unwrap();
    assert_eq!(m.layer_count, 2, "folded");
    assert_eq!(h.node(p).matrix().unwrap().layer_count, 2);
    let after = h.delivers(v);
    assert!(after.len() > mid, "chunks delivered after the fold");
    let last = &after[after.len() - 1].1;
    assert_eq!(last.layers.len(), 2, "the folded layer is not encoded");
}

/// Ch6 §6.3: a NAT-blocked viewer with no reachable parent proposes a bridge to a
/// RELAY_CAPABLE peer; the relay binds it, admits the viewer as a bridge child in a
/// tree it is not assigned to, and the viewer's receipts to it carry the RELAYED flag.
#[test]
fn emergent_relay_bridges_a_blocked_viewer() {
    let mut h = Harness::new();
    h.params.relay_capable_uptime = Duration::from_secs(0);
    let p = addr(1);
    let r = addr(2);
    let v = addr(3);
    h.add_publisher(p, 100_000, 1);
    h.add_viewer(r, NodeClass::Relay, 2, 40_000, 7);
    h.add_viewer(v, NodeClass::Relay, 2, 10_000, 9);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(r);
    h.run_for(secs(3.0));
    h.start(v);
    h.run_for(secs(2.0));
    assert!(h.node(r).relay_capable(), "40 Mbps public relay qualifies");
    // Leave tree 1 and ask for a bridge instead of re-joining.
    h.node_mut(v).shop_parent(TreeId(1));
    h.node_mut(v).force_bridge(TreeId(1));
    h.run_for(secs(3.0));
    assert!(
        h.count_events(v, |e| matches!(e, Event::BridgeBound { tree: 1, .. })) >= 1,
        "bridge bound"
    );
    assert_eq!(
        h.node(v).bridged_parent(TreeId(1)),
        Some(r),
        "served through the relay"
    );
    assert!(
        h.node(r).is_bridge_child(v, TreeId(1)),
        "relay holds the bridge slot"
    );
    let relayed = sends_of(&h, v, FrameType::PROOF_OF_UPLOAD)
        .into_iter()
        .filter(|(_, to, f, _)| {
            *to == r && matches!(f, Frame::ProofOfUpload(p) if p.rx_flags.relayed && p.tree_id == TreeId(1))
        })
        .count();
    assert!(relayed >= 1, "receipts over the bridge carry RELAYED");
    let before = h.delivers(v).len();
    h.run_for(secs(3.0));
    assert!(
        h.delivers(v).len() > before,
        "chunks keep playing through the bridge"
    );
}

/// Ch2 §2.3.3: a guardian refuses a lower-version Stream Record while the held
/// record is fresh. The held record expires `tau_ttl` after its last write. A
/// restarted publisher numbers its records from 1 again, so the guardian accepts
/// the restarted publisher once the dead run's record expired.
#[test]
fn guardian_expires_stale_stream_record() {
    use bs_core::publisher::Publisher;
    use bs_core::{DiscoveryMode, Node, NodeConfig, Output, Params, Role};
    use bs_crypto::Difficulty;
    use bs_media::Ladder;
    use bs_wire::StreamRecord;

    let params = Params::for_simulation();
    let p = addr(1);
    let g = addr(2);
    let publisher = identity_for(1, p, &params);
    let mut guardian = Node::new(NodeConfig {
        role: Role::Viewer { top_layer: 2 },
        node_class: NodeClass::Relay,
        upload_kbps: 10_000,
        addr: g,
        stream_id: bs_crypto::stream_id(&publisher.public_key()),
        bootstrap: Vec::new(),
        discovery: DiscoveryMode::Dht,
        reachability: Some(bs_wire::Reachability::Public),
        params: params.clone(),
        seed: 7,
    });
    let mut now = Instant::ZERO;
    guardian.handle(Input::Cmd(Command::Start), now);
    while guardian.poll_output().is_some() {}
    let d = Difficulty {
        c1: params.c1,
        c2_min: params.c2_min,
    };
    let nonce = publisher.solve_dynamic(p.ip(), d.dynamic_required(2, NodeClass::Relay, false));
    let store = |guardian: &mut Node, rec: StreamRecord, now: Instant| -> bool {
        let body = bs_wire::Encode::to_vec(&rec);
        let vb = publisher.validation_block(FrameType::STORE_RECORD, nonce, now.as_micros(), &body);
        let request = Frame::StoreRecord(StoreRecord {
            validation: vb,
            record: Box::new(rec),
        });
        // The guardian serves a plain-UDP request only with its cookie.
        guardian.handle(
            Input::Frame {
                from: p,
                channel: Channel::Udp,
                frame: request.clone(),
            },
            now,
        );
        let cookie = std::iter::from_fn(|| guardian.poll_output())
            .find_map(|o| match o {
                Output::Send {
                    frame: Frame::Cookie(c),
                    ..
                } => Some(c),
                _ => None,
            })
            .expect("guardian sends a cookie");
        guardian.handle(
            Input::Frame {
                from: p,
                channel: Channel::Udp,
                frame: Frame::CookieEcho(bs_wire::CookieEcho {
                    cookie,
                    inner: Box::new(request),
                }),
            },
            now,
        );
        let mut accepted = None;
        while let Some(o) = guardian.poll_output() {
            if let Output::Send {
                frame: Frame::StoreRecordAck(a),
                ..
            } = o
            {
                accepted = Some(a.accepted);
            }
        }
        accepted.expect("guardian answers STORE_RECORD_ACK")
    };

    let mut run1 = Publisher::new(publisher.clone(), Ladder::reference(), 3).unwrap();
    let mut v5 = run1.stream_record(1, 0, 0);
    for _ in 0..4 {
        v5 = run1.stream_record(1, 0, 0);
    }
    assert_eq!(v5.manifest_version, 5);
    assert!(store(&mut guardian, v5, now), "first record accepted");

    // The publisher restarts with a clock that went back: the records number from 1 again.
    let mut run2 = Publisher::new(publisher.clone(), Ladder::reference(), 3).unwrap();
    let v1 = run2.stream_record(1, 0, 0);
    assert_eq!(v1.manifest_version, 1);
    now += secs(1.0);
    assert!(
        !store(&mut guardian, v1.clone(), now),
        "lower version refused while the held record is fresh"
    );
    now += params.tau_ttl;
    assert!(
        store(&mut guardian, v1, now),
        "record accepted once the dead run's record expired"
    );

    // A restart with a clock that moved on outranks the held record at once.
    let mut run3 = Publisher::new(publisher.clone(), Ladder::reference(), 3).unwrap();
    let later = run3.stream_record(1, 0, 1_000);
    assert_eq!(later.manifest_version, 1_000);
    assert!(
        store(&mut guardian, later, now),
        "record of a later run accepted while the held record is fresh"
    );
}

/// Ch2 §2.1.3: when every DHT contact stops answering, the viewer evicts them
/// and repeats the self-lookup against the seed with a growing delay. The seed
/// is the publisher; the publisher goes silent after the viewer bootstrapped.
#[test]
fn viewer_rebootstraps_when_every_contact_dies() {
    use bs_core::{DiscoveryMode, Node, NodeConfig, Output, Params, Role};
    use bs_media::Ladder;

    let params = Params::for_simulation();
    let s = addr(1);
    let v = addr(2);
    let mut seed = Node::new(NodeConfig {
        role: Role::Publisher {
            ladder: Ladder::reference(),
            forest_size: 3,
        },
        node_class: NodeClass::Relay,
        upload_kbps: 100_000,
        addr: s,
        stream_id: bs_wire::StreamId::ZERO,
        bootstrap: Vec::new(),
        discovery: DiscoveryMode::Dht,
        reachability: Some(bs_wire::Reachability::Public),
        params: params.clone(),
        seed: 1,
    });
    let mut viewer = Node::new(NodeConfig {
        role: Role::Viewer { top_layer: 2 },
        node_class: NodeClass::Relay,
        upload_kbps: 10_000,
        addr: v,
        stream_id: seed.stream_id(),
        bootstrap: vec![s],
        discovery: DiscoveryMode::Dht,
        reachability: Some(bs_wire::Reachability::Public),
        params: params.clone(),
        seed: 7,
    });
    let me = viewer.node_id();
    let mut now = Instant::ZERO;
    seed.handle(Input::Cmd(Command::Start), now);
    viewer.handle(Input::Cmd(Command::Start), now);

    // Self-lookup FIND_NODEs the viewer sent to the seed, by send time.
    let mut self_lookups: Vec<Instant> = Vec::new();
    let step = Duration::from_millis(10);
    // One 10 ms step: tick both nodes and exchange their UDP frames. Returns
    // whether the viewer sent a self-lookup FIND_NODE to the seed.
    let pump = |seed: &mut Node, viewer: &mut Node, now: Instant, seed_alive: bool| -> bool {
        seed.handle(Input::Tick, now);
        viewer.handle(Input::Tick, now);
        let mut to_seed = Vec::new();
        let mut to_viewer = Vec::new();
        let mut self_lookup = false;
        while let Some(o) = viewer.poll_output() {
            if let Output::Send {
                to,
                channel: Channel::Udp,
                frame,
                ..
            } = o
            {
                // The first lookup goes out twice: bare, then with the cookie of the
                // seed. Only the copy with the cookie counts.
                let echoed = matches!(frame, Frame::CookieEcho(_));
                if let Frame::FindNode(FindFrame::Request(r)) = frame.request() {
                    if echoed && to == s && r.target == me {
                        self_lookup = true;
                    }
                }
                if to == s {
                    to_seed.push(frame);
                }
            }
        }
        while let Some(o) = seed.poll_output() {
            if let Output::Send {
                to,
                channel: Channel::Udp,
                frame,
                ..
            } = o
            {
                if to == v {
                    to_viewer.push(frame);
                }
            }
        }
        if seed_alive {
            for frame in to_seed {
                seed.handle(
                    Input::Frame {
                        from: v,
                        channel: Channel::Udp,
                        frame,
                    },
                    now,
                );
            }
            for frame in to_viewer {
                viewer.handle(
                    Input::Frame {
                        from: s,
                        channel: Channel::Udp,
                        frame,
                    },
                    now,
                );
            }
        }
        self_lookup
    };

    while now < Instant::ZERO + secs(2.0) {
        now += step;
        if pump(&mut seed, &mut viewer, now, true) {
            self_lookups.push(now);
        }
    }
    assert_eq!(viewer.dht_contacts(), 1, "the seed is the viewer's contact");
    assert_eq!(self_lookups.len(), 1, "one self-lookup at start");

    // The seed restarts elsewhere: nothing it is sent is answered any more.
    let cut = now;
    while now < cut + secs(20.0) {
        now += step;
        if pump(&mut seed, &mut viewer, now, false) {
            self_lookups.push(now);
        }
    }
    assert_eq!(viewer.dht_contacts(), 0, "the silent seed left the table");
    let retries: Vec<Instant> = self_lookups.iter().copied().filter(|t| *t > cut).collect();
    assert!(
        retries.len() >= 3,
        "self-lookup repeated against the seed: {retries:?}"
    );
    let gaps: Vec<Duration> = retries
        .windows(2)
        .map(|w| w[1].duration_since(w[0]))
        .collect();
    assert!(
        gaps[0] >= secs(2.0) && gaps.windows(2).all(|g| g[1] >= g[0]),
        "retry delay grows: {gaps:?}"
    );
}

/// Ch2 §2.1.3 and A.1: a viewer behind a NAT pings the seed first and rebinds to
/// the reflected address. Only then does the viewer send a FIND_NODE. The seed
/// drops a FIND_NODE bound to the private address, so the order decides whether
/// the viewer bootstraps at all. The pump below is the NAT: the seed sees the
/// viewer's frames from a public address, and frames to that address reach the
/// viewer.
#[test]
fn nated_viewer_pings_seed_before_first_find_node() {
    use bs_core::{DiscoveryMode, Node, NodeConfig, Output, Params, Role};
    use bs_media::Ladder;

    let params = Params::for_simulation();
    let s = addr(1);
    let lan = addr(2);
    let public: std::net::SocketAddr = "203.0.113.9:40000".parse().unwrap();
    let mut seed = Node::new(NodeConfig {
        role: Role::Publisher {
            ladder: Ladder::reference(),
            forest_size: 3,
        },
        node_class: NodeClass::Relay,
        upload_kbps: 100_000,
        addr: s,
        stream_id: bs_wire::StreamId::ZERO,
        bootstrap: Vec::new(),
        discovery: DiscoveryMode::Dht,
        reachability: Some(bs_wire::Reachability::Public),
        params: params.clone(),
        seed: 1,
    });
    let mut viewer = Node::new(NodeConfig {
        role: Role::Viewer { top_layer: 2 },
        node_class: NodeClass::Relay,
        upload_kbps: 10_000,
        addr: lan,
        stream_id: seed.stream_id(),
        bootstrap: vec![s],
        discovery: DiscoveryMode::Dht,
        reachability: None,
        params: params.clone(),
        seed: 7,
    });
    let mut now = Instant::ZERO;
    seed.handle(Input::Cmd(Command::Start), now);
    viewer.handle(Input::Cmd(Command::Start), now);

    let mut first_find: Option<Instant> = None;
    let mut first_pong: Option<Instant> = None;
    let mut rebound: Option<(Instant, std::net::SocketAddr)> = None;
    let step = Duration::from_millis(10);
    while now < Instant::ZERO + secs(2.0) {
        now += step;
        seed.handle(Input::Tick, now);
        viewer.handle(Input::Tick, now);
        let mut to_seed = Vec::new();
        let mut to_viewer = Vec::new();
        while let Some(o) = viewer.poll_output() {
            match o {
                Output::Send {
                    to,
                    channel: Channel::Udp,
                    frame,
                    ..
                } if to == s => {
                    if frame.request().frame_type() == FrameType::FIND_NODE {
                        first_find.get_or_insert(now);
                    }
                    to_seed.push(frame);
                }
                Output::Event(Event::AddressRebound { addr }) => {
                    rebound.get_or_insert((now, addr));
                }
                _ => {}
            }
        }
        while let Some(o) = seed.poll_output() {
            if let Output::Send {
                to,
                channel: Channel::Udp,
                frame,
                ..
            } = o
            {
                if to == public {
                    to_viewer.push(frame);
                }
            }
        }
        for frame in to_seed {
            seed.handle(
                Input::Frame {
                    from: public,
                    channel: Channel::Udp,
                    frame,
                },
                now,
            );
        }
        for frame in to_viewer {
            if frame.frame_type() == FrameType::PONG {
                first_pong.get_or_insert(now);
            }
            viewer.handle(
                Input::Frame {
                    from: s,
                    channel: Channel::Udp,
                    frame,
                },
                now,
            );
        }
    }

    let (at, addr) = rebound.expect("the viewer rebound to the reflected address");
    assert_eq!(addr, public);
    let pong = first_pong.expect("the seed answered the viewer's PING");
    let find = first_find.expect("the viewer sent a FIND_NODE");
    assert!(
        find >= pong && find >= at,
        "FIND_NODE at {find:?} before the PONG at {pong:?} or the rebind at {at:?}"
    );
    assert!(
        seed.dht_rpc_served() >= 1,
        "the seed served the self-lookup"
    );
    assert_eq!(viewer.dht_contacts(), 1, "the seed is the viewer's contact");
    assert_eq!(
        viewer.reachability(),
        bs_wire::Reachability::Cone,
        "one reflection that differs from the own address does not decide PUBLIC"
    );
}

/// Ch2 §2.1.3 with one responder: a public viewer whose only contact is the seed
/// gets one reflection, equal to its own address. A swarm of two has no second
/// responder. After `reflection_timeout` the viewer decides PUBLIC. Without the
/// wait the viewer keeps the undecided CONE default for the whole session.
#[test]
fn lone_responder_reflecting_own_address_decides_public() {
    use bs_core::{DiscoveryMode, Node, NodeConfig, Output, Params, Role};
    use bs_media::Ladder;

    let params = Params::for_simulation();
    let s = addr(1);
    let v = addr(2);
    let mut seed = Node::new(NodeConfig {
        role: Role::Publisher {
            ladder: Ladder::reference(),
            forest_size: 3,
        },
        node_class: NodeClass::Relay,
        upload_kbps: 100_000,
        addr: s,
        stream_id: bs_wire::StreamId::ZERO,
        bootstrap: Vec::new(),
        discovery: DiscoveryMode::Dht,
        reachability: Some(bs_wire::Reachability::Public),
        params: params.clone(),
        seed: 1,
    });
    let mut viewer = Node::new(NodeConfig {
        role: Role::Viewer { top_layer: 2 },
        node_class: NodeClass::Relay,
        upload_kbps: 10_000,
        addr: v,
        stream_id: seed.stream_id(),
        bootstrap: vec![s],
        discovery: DiscoveryMode::Dht,
        reachability: None,
        params: params.clone(),
        seed: 7,
    });
    let mut now = Instant::ZERO;
    seed.handle(Input::Cmd(Command::Start), now);
    viewer.handle(Input::Cmd(Command::Start), now);

    let mut first_pong: Option<Instant> = None;
    let mut detected: Option<(Instant, bs_wire::Reachability)> = None;
    let step = Duration::from_millis(10);
    while now < Instant::ZERO + params.reflection_timeout * 3 {
        now += step;
        seed.handle(Input::Tick, now);
        viewer.handle(Input::Tick, now);
        let mut to_seed = Vec::new();
        let mut to_viewer = Vec::new();
        while let Some(o) = viewer.poll_output() {
            match o {
                Output::Send {
                    to,
                    channel: Channel::Udp,
                    frame,
                    ..
                } if to == s => to_seed.push(frame),
                Output::Event(Event::ReachabilityDetected { reach }) => {
                    detected.get_or_insert((now, reach));
                }
                Output::Event(Event::AddressRebound { .. }) => {
                    panic!("a public viewer must not rebind");
                }
                _ => {}
            }
        }
        while let Some(o) = seed.poll_output() {
            if let Output::Send {
                to,
                channel: Channel::Udp,
                frame,
                ..
            } = o
            {
                if to == v {
                    to_viewer.push(frame);
                }
            }
        }
        for frame in to_seed {
            seed.handle(
                Input::Frame {
                    from: v,
                    channel: Channel::Udp,
                    frame,
                },
                now,
            );
        }
        for frame in to_viewer {
            if frame.frame_type() == FrameType::PONG {
                first_pong.get_or_insert(now);
            }
            viewer.handle(
                Input::Frame {
                    from: s,
                    channel: Channel::Udp,
                    frame,
                },
                now,
            );
        }
    }

    let pong = first_pong.expect("the seed answered the viewer's PING");
    let (at, reach) = detected.expect("the viewer decided its reachability");
    assert_eq!(reach, bs_wire::Reachability::Public);
    assert!(
        at >= pong + params.reflection_timeout,
        "decided at {at:?}, before the wait for a second responder ended"
    );
    assert_eq!(viewer.reachability(), bs_wire::Reachability::Public);
}

/// Ch2 §2.1.3: a viewer that detects its reachability owes a self-lookup after the
/// seed's PONG. A discovery answer fills the routing table first, and the first PONG
/// is lost. The viewer PINGs the seed again and then sends the self-lookup.
#[test]
fn detecting_viewer_repeats_the_seed_ping_after_a_lost_pong() {
    use bs_core::{DiscoveryMode, Node, NodeConfig, Output, Params, Role};
    use bs_media::Ladder;

    let params = Params::for_simulation();
    let s = addr(1);
    let v = addr(2);
    let mut seed = Node::new(NodeConfig {
        role: Role::Publisher {
            ladder: Ladder::reference(),
            forest_size: 3,
        },
        node_class: NodeClass::Relay,
        upload_kbps: 100_000,
        addr: s,
        stream_id: bs_wire::StreamId::ZERO,
        bootstrap: Vec::new(),
        discovery: DiscoveryMode::Dht,
        reachability: Some(bs_wire::Reachability::Public),
        params: params.clone(),
        seed: 1,
    });
    let mut viewer = Node::new(NodeConfig {
        role: Role::Viewer { top_layer: 2 },
        node_class: NodeClass::Relay,
        upload_kbps: 10_000,
        addr: v,
        stream_id: seed.stream_id(),
        bootstrap: vec![s],
        discovery: DiscoveryMode::Dht,
        reachability: None,
        params: params.clone(),
        seed: 7,
    });
    let me = viewer.node_id();
    let mut now = Instant::ZERO;
    seed.handle(Input::Cmd(Command::Start), now);
    viewer.handle(Input::Cmd(Command::Start), now);

    let mut pings = 0;
    let mut pongs_dropped = 0;
    let mut contacts_at_second_ping = None;
    let mut self_lookup: Option<Instant> = None;
    let step = Duration::from_millis(10);
    while now < Instant::ZERO + secs(4.0) {
        now += step;
        seed.handle(Input::Tick, now);
        viewer.handle(Input::Tick, now);
        let mut to_seed = Vec::new();
        let mut to_viewer = Vec::new();
        while let Some(o) = viewer.poll_output() {
            if let Output::Send {
                to,
                channel: Channel::Udp,
                frame,
                ..
            } = o
            {
                if to != s {
                    continue;
                }
                match frame.request() {
                    Frame::Ping(_) => {
                        pings += 1;
                        if pings == 2 {
                            contacts_at_second_ping = Some(viewer.dht_contacts());
                        }
                    }
                    Frame::FindNode(FindFrame::Request(r)) if r.target == me => {
                        self_lookup.get_or_insert(now);
                    }
                    _ => {}
                }
                to_seed.push(frame);
            }
        }
        while let Some(o) = seed.poll_output() {
            if let Output::Send {
                to,
                channel: Channel::Udp,
                frame,
                ..
            } = o
            {
                if to == v {
                    to_viewer.push(frame);
                }
            }
        }
        for frame in to_seed {
            seed.handle(
                Input::Frame {
                    from: v,
                    channel: Channel::Udp,
                    frame,
                },
                now,
            );
        }
        for frame in to_viewer {
            if frame.frame_type() == FrameType::PONG && pongs_dropped == 0 {
                pongs_dropped += 1;
                continue;
            }
            viewer.handle(
                Input::Frame {
                    from: s,
                    channel: Channel::Udp,
                    frame,
                },
                now,
            );
        }
    }

    assert_eq!(pongs_dropped, 1, "the first PONG was lost");
    assert_eq!(
        contacts_at_second_ping,
        Some(1),
        "the discovery answer filled the table before the second PING"
    );
    assert!(
        self_lookup.is_some(),
        "the viewer sent its self-lookup after the second PING ({pings} PINGs)"
    );
}

/// Ch3 §3.3.1: τ_evict follows the path. The parent estimator starts from the PROBE
/// answer, and transport round-trip samples move it when the path grows longer.
#[test]
fn transport_rtt_samples_move_the_parent_estimator() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let srtt = |h: &Harness| {
        h.node(v).trees()[0]
            .parent
            .as_ref()
            .expect("attached in tree 1")
            .srtt
    };
    let before = srtt(&h);
    assert!(
        before < Duration::from_millis(60),
        "seeded from a short path"
    );
    for _ in 0..40 {
        h.feed(
            v,
            Input::RttSample {
                peer: p,
                rtt: Duration::from_millis(150),
            },
        );
    }
    let after = srtt(&h);
    assert!(
        after > Duration::from_millis(140),
        "estimator follows the transport: {after:?}"
    );
    // The variance does not collapse under smoothed samples: τ_evict keeps its margin.
    let var = h.node(v).trees()[0].parent.as_ref().unwrap().rttvar;
    assert!(
        var >= Duration::from_millis(70),
        "variance stays at half the round trip: {var:?}"
    );
    // A sample for another peer changes nothing.
    h.feed(
        v,
        Input::RttSample {
            peer: addr(9),
            rtt: Duration::from_millis(900),
        },
    );
    assert_eq!(srtt(&h), after);
}

/// Ch2 §2.2: a session proves a NodeID. A joiner whose session with a candidate
/// proved another NodeID than the candidate's record does not send NEIGHBOR to it.
#[test]
fn session_with_another_identity_is_not_asked_to_be_a_parent() {
    let mut h = Harness::new();
    let p = addr(1);
    let v = addr(2);
    h.add_publisher(p, 100_000, 1);
    h.add_viewer(v, NodeClass::Relay, 2, 10_000, 7);
    // The node at the publisher's address completes every handshake as another node.
    h.impersonate.insert(p, NodeId([0xEE; 32]));
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(v);
    h.run_for(secs(3.0));
    assert!(
        sends_of(&h, v, FrameType::NEIGHBOR).iter().all(
            |(_, to, f, _)| *to != p || !matches!(f, Frame::Neighbor(n) if n.tree_id.is_tree())
        ),
        "no tree NEIGHBOR over a session with another identity"
    );
    assert!(
        h.count_events(v, |e| matches!(
            e,
            Event::ValidationRejected { from, .. } if *from == p
        )) >= 1,
        "the mismatch is reported"
    );
    assert!(
        h.node(v).trees().iter().all(|t| t.parent.is_none()),
        "the impostor is nobody's parent"
    );
}

/// App D §D.4.14: a forwarded punch makes the target PING the requester. The target
/// answers a forward from a referrer only, and once per requester per second.
#[test]
fn forwarded_punch_is_answered_for_a_referrer_only() {
    use bs_crypto::Difficulty;
    use bs_wire::{PeerFlags, PeerRecord, WireAddr};

    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let params = h.params.clone();
    let d = Difficulty {
        c1: params.c1,
        c2_min: params.c2_min,
    };
    let stream_id = h.node(v).stream_id();
    let victim = addr(77);
    let forward = |signer: &bs_crypto::Identity, from: std::net::SocketAddr, now: Instant| {
        let requester = PeerRecord {
            node_id: NodeId([0x42; 32]),
            node_class: NodeClass::Leaf,
            assigned_trees: TreeSet::EMPTY,
            flags: PeerFlags::PUBLIC,
            addr: WireAddr(victim),
        };
        let mut body = Vec::new();
        body.extend_from_slice(&requester.node_id.0);
        body.extend_from_slice(stream_id.as_bytes());
        let nonce = signer.solve_dynamic(from.ip(), d.dynamic_required(2, NodeClass::Relay, false));
        Frame::PunchRequest(PunchFrame::Forward(PunchForward {
            validation: signer.validation_block(
                FrameType::PUNCH_REQUEST,
                nonce,
                now.as_micros(),
                &body,
            ),
            requester,
            stream_id,
            local: None,
        }))
    };
    let pings_to_victim = |h: &Harness| {
        sends_of(h, v, FrameType::PING)
            .iter()
            .filter(|(_, to, _, _)| *to == victim)
            .count()
    };

    // A stranger with a valid identity: no session with the viewer, not its guardian.
    let stranger_addr = addr(9);
    let stranger = identity_for(99, stranger_addr, &params);
    let f = forward(&stranger, stranger_addr, h.now);
    h.inject(v, stranger_addr, Channel::Udp, f);
    assert_eq!(
        pings_to_victim(&h),
        0,
        "a stranger cannot aim the viewer's PING"
    );

    // The publisher is the viewer's parent and guardian: a referrer.
    let publisher = identity_for(1, p, &params);
    let f = forward(&publisher, p, h.now);
    h.inject(v, p, Channel::Udp, f);
    assert_eq!(pings_to_victim(&h), 1, "a referrer's forward is answered");
    let f = forward(&publisher, p, h.now);
    h.inject(v, p, Channel::Udp, f);
    assert_eq!(pings_to_victim(&h), 1, "one PING per requester per second");
}

/// Ch5 §5.2.1: a receipt is due two segments after its segment. A child on a long
/// path gets one more segment per 150 ms of round trip. A far child whose receipts
/// stop is therefore evicted later than a near one.
#[test]
fn a_far_child_gets_more_time_for_its_receipt() {
    let first_eviction_after_silence = |rtt_ms: Option<u64>| {
        let mut h = Harness::new();
        let (p, v) = pub_and_viewer(&mut h);
        h.run_for(secs(4.0));
        if let Some(ms) = rtt_ms {
            h.feed(
                p,
                Input::RttSample {
                    peer: v,
                    rtt: Duration::from_millis(ms),
                },
            );
        }
        h.drop_types.insert((v, FrameType::PROOF_OF_UPLOAD));
        let silent_from = h.now;
        for _ in 0..120 {
            h.run_for(secs(0.1));
            if h.node(p).deadline_evictions() > 0 {
                return h.now.duration_since(silent_from);
            }
        }
        panic!("a silent child was never evicted");
    };
    let near = first_eviction_after_silence(None);
    let far = first_eviction_after_silence(Some(320));
    assert!(
        far >= near + secs(1.8),
        "320 ms of round trip buys two segments: near {near:?}, far {far:?}"
    );
}

/// Ch2 §2.2.3: a verifier checks the dynamic puzzle against the source address it
/// observes. A responder on the viewer's LAN observes the LAN address and a far
/// responder observes a translated address. The viewer answers each peer with the
/// nonce for the address that peer observes. The LAN reflection does not make the
/// viewer SYMMETRIC (Ch2 §2.1.3).
#[test]
fn viewer_observed_at_two_addresses_satisfies_both_observers() {
    use bs_core::{DiscoveryMode, Node, NodeConfig, Output, Params, Role};
    use bs_crypto::pow::{verify_dynamic, Difficulty};
    use bs_wire::{Encode, WireAddr};
    use std::net::SocketAddr;

    let params = Params::for_simulation();
    let d = Difficulty {
        c1: params.c1,
        c2_min: params.c2_min,
    };
    let c2 = d.dynamic_required(2, NodeClass::Relay, false);
    let lan: SocketAddr = "192.168.7.20:5000".parse().unwrap();
    let translated: SocketAddr = "203.0.113.9:5000".parse().unwrap();
    let lan_peer: SocketAddr = "192.168.7.9:4000".parse().unwrap();
    let lan_stranger: SocketAddr = "192.168.7.30:4000".parse().unwrap();
    let far_peer: SocketAddr = "198.51.100.4:4000".parse().unwrap();
    let far_stranger: SocketAddr = "198.51.100.200:4000".parse().unwrap();
    let stream_id = bs_wire::StreamId::ZERO;
    let mut viewer = Node::new(NodeConfig {
        role: Role::Viewer { top_layer: 2 },
        node_class: NodeClass::Relay,
        upload_kbps: 10_000,
        addr: lan,
        stream_id,
        // RULE: A PONG counts only from an address the viewer sent a PING to.
        bootstrap: vec![lan_peer, far_peer],
        discovery: DiscoveryMode::Dht,
        reachability: None,
        params: params.clone(),
        seed: 7,
    });
    let me = viewer.node_id();
    let now = Instant::ZERO + secs(1.0);
    viewer.handle(Input::Cmd(Command::Start), now);

    let pong = |seed: u64, from: SocketAddr, reflected: SocketAddr| {
        let id = identity_for(seed, from, &params);
        let reflected = WireAddr(reflected);
        Frame::Pong(Pong {
            validation: id.validation_block(
                FrameType::PONG,
                id.solve_dynamic(from.ip(), c2),
                now.as_micros(),
                &reflected.to_vec(),
            ),
            reflected,
        })
    };
    let ping = |seed: u64, from: SocketAddr| {
        let id = identity_for(seed, from, &params);
        Frame::Ping(Ping {
            validation: id.validation_block(
                FrameType::PING,
                id.solve_dynamic(from.ip(), c2),
                now.as_micros(),
                stream_id.as_bytes(),
            ),
            stream_id,
        })
    };
    let feed = |viewer: &mut Node, from: SocketAddr, frame: Frame| {
        viewer.handle(
            Input::Frame {
                from,
                channel: Channel::Udp,
                frame,
            },
            now,
        );
        let mut rebound = None;
        let mut answer = None;
        while let Some(o) = viewer.poll_output() {
            match o {
                Output::Event(Event::AddressRebound { addr }) => rebound = Some(addr),
                Output::Send {
                    to,
                    frame: Frame::Pong(p),
                    ..
                } if to == from => answer = Some(p.validation.dynamic_nonce),
                _ => {}
            }
        }
        (rebound, answer)
    };

    // The order of the three-machine run: the LAN responder first.
    let (rebound, _) = feed(&mut viewer, lan_peer, pong(1, lan_peer, lan));
    assert_eq!(rebound, None, "the LAN address is the own address");
    let (rebound, _) = feed(&mut viewer, far_peer, pong(2, far_peer, translated));
    assert_eq!(rebound, Some(translated));
    assert_eq!(
        viewer.reachability(),
        bs_wire::Reachability::Cone,
        "one mapping beside the LAN address is a cone, not a mapping per responder"
    );

    for (seed, from, seen) in [
        (1, lan_peer, lan),
        (2, far_peer, translated),
        (3, lan_stranger, lan),
        (4, far_stranger, translated),
    ] {
        let (_, nonce) = feed(&mut viewer, from, ping(seed, from));
        let nonce = nonce.expect("the viewer answers a PING");
        assert!(
            verify_dynamic(&me, seen.ip(), nonce, c2).is_ok(),
            "the PONG to {from} is bound to {}",
            seen.ip()
        );
    }
}

/// A link toward the leaf of `chain_topology` that loses every symbol of segment 9.
fn segment_nine_to_leaf(to: std::net::SocketAddr, s: &RaptorQSymbol) -> bool {
    to == addr(3) && s.segment.0 == 9
}

/// Ch5 §5.2.1: a receipt covers a block that the parent pushed on its tree, also if
/// the child already held the block. A child that repaired a segment by PULL and
/// then gets the late push signs a tree receipt for the blocks it held.
#[test]
fn a_late_push_of_a_block_already_held_is_receipted() {
    let mut h = Harness::new();
    let (_p, r, l) = chain_topology(&mut h);
    h.drop_symbol_if = Some(segment_nine_to_leaf);
    h.run_for(secs(8.0));
    let held = h.count_events(l, |e| matches!(e, Event::BlockPulled { segment: 9, .. }));
    assert!(
        held >= 3,
        "the leaf repaired segment 9 by PULL: {held} blocks"
    );
    let tree_receipt = |h: &Harness| {
        h.events(l).into_iter().find_map(|(_, e)| match e {
            Event::ReceiptIssued {
                tree: 1,
                segment: 9,
                blocks,
                ..
            } => Some(blocks as usize),
            _ => None,
        })
    };
    assert_eq!(tree_receipt(&h), None, "no push of segment 9 arrived");
    // The push of segment 9 arrives late, after the repair.
    h.drop_symbol_if = None;
    let late: Vec<Frame> = h
        .sends(r)
        .into_iter()
        .filter(|(_, to, _, f, _)| {
            *to == l && matches!(f, Frame::RaptorQSymbol(s) if s.segment.0 == 9)
        })
        .map(|(_, _, _, f, _)| f)
        .collect();
    for f in late {
        h.inject(l, r, Channel::Datagram, f);
    }
    h.run_for(secs(2.0));
    assert!(
        tree_receipt(&h).is_some_and(|blocks| blocks >= held),
        "the tree receipt names the blocks held: {:?} of {held}",
        tree_receipt(&h)
    );
}

fn silent_losses(h: &Harness, a: std::net::SocketAddr) -> Vec<Instant> {
    h.events(a)
        .into_iter()
        .filter_map(|(t, e)| match e {
            Event::ParentLost { reason, .. } if reason == "silent parent" => Some(t),
            _ => None,
        })
        .collect()
}

fn seat_requests(h: &Harness, from: std::net::SocketAddr, to: std::net::SocketAddr) -> usize {
    sends_of(h, from, FrameType::NEIGHBOR)
        .into_iter()
        .filter(|(_, x, _, _)| *x == to)
        .count()
}

/// Ch3 §3.3.1: a parent that attaches and delivers no block is dropped after one
/// stall window. The child does not ask that parent again while it knows another
/// relay of the tree.
#[test]
fn a_parent_that_delivers_nothing_is_dropped_and_not_asked_again() {
    let mut h = Harness::new();
    let (p, r1, r2, l) = (addr(1), addr(2), addr(3), addr(4));
    // The publisher and the first relay hold one slot each in tree 1. The leaf
    // can then attach under the second relay only.
    h.add_publisher(p, 8000, 1);
    let params = h.params.clone();
    let tree_one = |a| seed_for_tree(a, &params, 3, 1);
    h.add_viewer(r1, NodeClass::Relay, 0, 2500, tree_one(r1));
    h.add_viewer(r2, NodeClass::Relay, 0, 10_000, tree_one(r2));
    h.add_viewer(l, NodeClass::Leaf, 0, 1000, 99);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(r1);
    h.run_for(secs(3.0));
    h.start(r2);
    h.run_for(secs(3.0));
    assert_eq!(
        h.node(r2).trees()[0].parent.as_ref().map(|x| x.addr),
        Some(r1)
    );
    // The second relay signs its receipts and forwards no symbol.
    h.drop_types.insert((r2, FrameType::RAPTORQ_SYMBOL));
    h.start(l);
    h.run_for(secs(1.0));
    let attached = h
        .events(l)
        .into_iter()
        .find_map(|(t, e)| matches!(e, Event::ParentAttached { tree: 1, .. }).then_some(t))
        .expect("the leaf attached under the second relay");
    h.run_for(secs(9.0));
    let lost = silent_losses(&h, l);
    assert_eq!(lost.len(), 1, "one drop, and no second attach");
    let waited = lost[0].duration_since(attached);
    assert!(
        waited > secs(2.0) && waited < secs(2.5),
        "dropped after one stall window: {waited:?}"
    );
    assert_eq!(
        seat_requests(&h, l, r2),
        1,
        "the silent relay is not asked again"
    );
}

/// A link toward the fourth node that loses every block but one in four.
fn three_in_four_blocks_to_leaf(to: std::net::SocketAddr, s: &RaptorQSymbol) -> bool {
    to == addr(4) && s.block.0 % 4 != 0
}

/// Ch3 §3.3.1: a parent that pushes some blocks passes the stall rule. The child
/// drops the parent after three thin segments and does not ask it again.
#[test]
fn a_parent_that_pushes_a_part_of_its_tree_is_dropped_and_not_asked_again() {
    let mut h = Harness::new();
    let (r2, l) = leaf_under_a_silent_relay(&mut h);
    h.drop_types.remove(&(r2, FrameType::RAPTORQ_SYMBOL));
    h.drop_symbol_if = Some(three_in_four_blocks_to_leaf);
    h.run_for(secs(1.0));
    let attached = attached_at(&h, l);
    h.run_for(secs(11.0));
    let lost: Vec<(Instant, String)> = h
        .events(l)
        .into_iter()
        .filter_map(|(t, e)| match e {
            Event::ParentLost {
                tree: 1, reason, ..
            } => Some((t, reason)),
            _ => None,
        })
        .collect();
    assert_eq!(lost.len(), 1, "one drop, and no second attach: {lost:?}");
    assert_eq!(lost[0].1, "thin parent");
    let waited = lost[0].0.duration_since(attached);
    assert!(
        waited > secs(3.0) && waited < secs(7.0),
        "three whole segments are judged: {waited:?}"
    );
    assert_eq!(seat_requests(&h, l, r2), 1, "the thin relay is not asked");
}

/// Ch3 §3.3.1: one segment lost on the link is no fault of the parent.
#[test]
fn a_parent_keeps_its_child_after_one_thin_segment() {
    let mut h = Harness::new();
    let (_p, _r, l) = chain_topology(&mut h);
    h.drop_symbol_if = Some(segment_nine_to_leaf);
    h.run_for(secs(10.0));
    assert_eq!(
        h.count_events(l, |e| matches!(e, Event::ParentLost { .. })),
        0
    );
}

/// Ch3 §3.3.1: a node that knows no other relay of the tree asks the silent parent
/// again. The rule must not lock a node out of a tree with one relay.
#[test]
fn a_node_with_no_other_relay_asks_a_silent_parent_again() {
    let mut h = Harness::new();
    let (p, r, l) = (addr(1), addr(2), addr(3));
    h.add_publisher(p, 8000, 1);
    let seed = seed_for_tree(r, &h.params.clone(), 3, 1);
    h.add_viewer(r, NodeClass::Relay, 0, 10_000, seed);
    h.add_viewer(l, NodeClass::Leaf, 0, 1000, 99);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(r);
    h.run_for(secs(3.0));
    h.drop_types.insert((r, FrameType::RAPTORQ_SYMBOL));
    h.start(l);
    h.run_for(secs(4.0));
    assert_eq!(silent_losses(&h, l).len(), 1);
    // The relay forwards again, and the leaf takes its seat a second time.
    h.drop_types.remove(&(r, FrameType::RAPTORQ_SYMBOL));
    h.run_for(secs(4.0));
    assert!(
        seat_requests(&h, l, r) >= 2,
        "the only relay is asked again"
    );
    assert_eq!(
        h.node(l).trees()[0].parent.as_ref().map(|x| x.addr),
        Some(r)
    );
    assert_eq!(silent_losses(&h, l).len(), 1);
}

/// Publisher, a relay with one slot, a second relay that sends no symbol, and a
/// leaf that can attach under the second relay only. Returns (silent relay, leaf).
fn leaf_under_a_silent_relay(h: &mut Harness) -> (std::net::SocketAddr, std::net::SocketAddr) {
    let (p, r1, r2, l) = (addr(1), addr(2), addr(3), addr(4));
    h.add_publisher(p, 8000, 1);
    let params = h.params.clone();
    let tree_one = |a| seed_for_tree(a, &params, 3, 1);
    h.add_viewer(r1, NodeClass::Relay, 0, 2500, tree_one(r1));
    h.add_viewer(r2, NodeClass::Relay, 0, 10_000, tree_one(r2));
    h.add_viewer(l, NodeClass::Leaf, 0, 1000, 99);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(r1);
    h.run_for(secs(3.0));
    h.start(r2);
    h.run_for(secs(3.0));
    h.drop_types.insert((r2, FrameType::RAPTORQ_SYMBOL));
    h.start(l);
    (r2, l)
}

fn attached_at(h: &Harness, l: std::net::SocketAddr) -> Instant {
    h.events(l)
        .into_iter()
        .find_map(|(t, e)| matches!(e, Event::ParentAttached { tree: 1, .. }).then_some(t))
        .expect("the leaf attached")
}

/// Ch3 §3.3.1: a parent that repeats its ACCEPTED with PENDING has no feed now. The
/// child then waits longer than one stall window for its first block. The first
/// seat with no block does not end the child's trust in that parent.
#[test]
fn a_parent_that_reports_no_feed_gets_more_than_one_window() {
    let mut h = Harness::new();
    let (r2, l) = leaf_under_a_silent_relay(&mut h);
    h.run_for(secs(1.0));
    let attached = attached_at(&h, l);
    let notice = Accepted {
        sender: h.node(r2).node_id(),
        accepted_type: AcceptedType::Neighbor,
        tree_id: TreeId(1),
        hop_depth: 2,
        pending: true,
    };
    h.inject(l, r2, Channel::Control, Frame::Accepted(notice));
    let lost = |h: &Harness| h.count_events(l, |e| matches!(e, Event::ParentLost { tree: 1, .. }));
    h.run_until(attached + secs(4.5));
    assert_eq!(lost(&h), 0, "the leaf waits past the first stall window");
    // The relay evicts the leaf, which had no block to sign for.
    h.run_for(secs(6.0));
    assert_eq!(lost(&h), 1);
    assert!(seat_requests(&h, l, r2) >= 2, "excused once: asked again");
}

/// Ch3 §3.3.1: the no-feed notice of a parent with no depth is no answer to a join.
/// A node that asks that parent for a seat waits for the true answer.
#[test]
fn a_no_feed_notice_does_not_answer_a_join() {
    let mut h = Harness::new();
    // The true answer never comes, so the leaf stays in the join.
    h.drop_types.insert((addr(3), FrameType::ACCEPTED));
    let (r2, l) = leaf_under_a_silent_relay(&mut h);
    for _ in 0..200 {
        if seat_requests(&h, l, r2) > 0 {
            break;
        }
        h.run_for(secs(0.01));
    }
    assert_eq!(seat_requests(&h, l, r2), 1, "the leaf asked for a seat");
    let notice = Accepted {
        sender: h.node(r2).node_id(),
        accepted_type: AcceptedType::Neighbor,
        tree_id: TreeId(1),
        hop_depth: u8::MAX,
        pending: true,
    };
    h.inject(l, r2, Channel::Control, Frame::Accepted(notice));
    assert!(h.node(l).trees()[0].parent.is_none(), "no seat, no depth");
}

/// Ch3 §3.3.1: a relay that loses its feed tells its children with a PENDING
/// notice. A child that already got a block keeps the plain stall rule.
#[test]
fn a_relay_with_no_feed_tells_its_children() {
    let mut h = Harness::new();
    let (p, r, l) = chain_topology(&mut h);
    let notices = |h: &Harness| {
        sends_of(h, r, FrameType::ACCEPTED)
            .into_iter()
            .filter(|(_, to, f, _)| {
                *to == l && matches!(f, Frame::Accepted(a) if a.tree_id == TreeId(1) && a.pending)
            })
            .count()
    };
    assert_eq!(notices(&h), 0, "a relay with a feed admits with no PENDING");
    // The relay loses its parent: the publisher goes silent.
    h.drop_from.insert(p);
    h.run_for(secs(1.5));
    assert!(
        h.count_events(r, |e| matches!(e, Event::ParentLost { tree: 1, .. })) >= 1,
        "the relay lost its parent"
    );
    assert!(notices(&h) >= 1, "the relay told its child");
    // The leaf already got blocks from the relay: the plain stall rule holds.
    h.run_for(secs(2.0));
    assert_eq!(silent_losses(&h, l).len(), 0);
}
