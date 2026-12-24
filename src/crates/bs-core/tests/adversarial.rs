//! Adversarial tests of the sans-I/O node. Each test names the secure property
//! and asserts a bound on what a hostile peer can cause.
//!
//! RULE: A test that fails on the current code stays strict and carries
//!       `#[ignore = "open: ..."]`. Remove the attribute with the fix.

mod common;

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use bs_core::publisher::Publisher;
use bs_core::{
    Channel, Command, DiscoveryMode, Duration, Event, Input, Instant, Node, NodeConfig, Output,
    Params, Role,
};
use bs_crypto::{Difficulty, Identity};
use bs_media::source::Source;
use bs_media::{Ladder, SyntheticSource};
use bs_wire::consts::{K_BLOCK, SYMBOL_SIZE};
use bs_wire::frames::*;
use bs_wire::{
    BlockIndex, Cookie, CookieEcho, DisconnectReason, Encode, Frame, FrameType, Hash, NodeClass,
    NodeId, PeerFlags, PeerRecord, Reachability, SegmentSeq, StreamId, TreeId, TreeSet,
    ValidationBlock, WireAddr,
};
use bytes::Bytes;
use common::*;

/// Hostile inputs per flood that needs no signature.
const HOSTILE_INPUTS: u32 = 100_000;
/// Hostile inputs per flood where each input costs the test one signature check.
const SIGNED_INPUTS: u32 = 3_000;
/// Entries a map fed by remote input can hold after a flood.
const MAP_BOUND: usize = 1024;
/// The TTL an honest node puts on a SHUFFLE walk.
const SHUFFLE_TTL: u8 = 3;

fn secs(s: f64) -> Duration {
    Duration::from_secs_f64(s)
}

/// An address with no node and no session behind it.
fn stranger() -> SocketAddr {
    "203.0.113.66:4000".parse().unwrap()
}

/// A third party that never sent a frame.
fn victim() -> SocketAddr {
    "198.51.100.7:4000".parse().unwrap()
}

/// Hostile address `i`. Each index has its own /48 in the documentation range 3fff::/20.
fn hostile_addr(i: u32) -> SocketAddr {
    let ip = Ipv6Addr::new(0x3fff, (i >> 16) as u16 & 0x0fff, i as u16, 0, 0, 0, 0, 1);
    SocketAddr::new(IpAddr::V6(ip), 4000)
}

fn hostile_id(i: u32) -> NodeId {
    let mut b = [0xA5; 32];
    b[..4].copy_from_slice(&i.to_be_bytes());
    NodeId(b)
}

/// An unsigned record that claims a public relay of every tree at hostile address `i`.
fn hostile_record(i: u32) -> PeerRecord {
    PeerRecord {
        node_id: hostile_id(i),
        node_class: NodeClass::Relay,
        assigned_trees: TreeSet::first_n(3),
        flags: PeerFlags::PUBLIC,
        addr: WireAddr(hostile_addr(i)),
    }
}

fn hostile_identity(i: u32, params: &Params) -> Identity {
    let mut seed = [0x5A; 32];
    seed[..4].copy_from_slice(&i.to_be_bytes());
    Identity::from_seed(seed, difficulty(params))
}

fn difficulty(params: &Params) -> Difficulty {
    Difficulty {
        c1: params.c1,
        c2_min: params.c2_min,
    }
}

/// A validation block that verifies for a frame from `from`.
///
/// SECURITY: The dynamic puzzle takes the source IP as an input only. A sender
///           that forges the source address solves the puzzle for that address.
fn signed(
    id: &Identity,
    from: SocketAddr,
    ty: FrameType,
    body: &[u8],
    params: &Params,
) -> ValidationBlock {
    let c2 = difficulty(params).dynamic_required(2, NodeClass::Relay, false);
    id.validation_block(ty, id.solve_dynamic(from.ip(), c2), 0, body)
}

fn join_frame(id: &Identity, from: SocketAddr, stream_id: StreamId, params: &Params) -> Frame {
    let mut body = Vec::with_capacity(36);
    body.extend_from_slice(stream_id.as_bytes());
    body.push(NodeClass::Relay as u8);
    body.extend_from_slice(&[0, 0, 0]);
    Frame::Join(Join {
        validation: signed(id, from, FrameType::JOIN, &body, params),
        stream_id,
        node_class: NodeClass::Relay,
    })
}

fn wire_len(f: &Frame) -> usize {
    f.to_bytes().expect("frame encodes").len()
}

/// Publisher and one relay viewer that holds the publisher as parent in every tree.
fn pub_and_viewer(h: &mut Harness) -> (SocketAddr, SocketAddr) {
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

fn parents_at(h: &Harness, node: SocketAddr, parent: SocketAddr) -> usize {
    h.node(node)
        .trees()
        .iter()
        .filter(|t| t.parent.as_ref().map(|p| p.addr) == Some(parent))
        .count()
}

fn parent_losses(h: &Harness, node: SocketAddr) -> usize {
    h.count_events(node, |e| matches!(e, Event::ParentLost { .. }))
}

fn block_rejections(h: &Harness, node: SocketAddr) -> usize {
    h.count_events(node, |e| matches!(e, Event::BlockRejected { .. }))
}

/// Blocks per chunk at the live edge of `node`.
fn blocks_per_chunk(h: &Harness, node: SocketAddr) -> u16 {
    let swarm = h.node(node).swarm();
    swarm
        .chunk(swarm.live_edge, 0)
        .expect("chunk at the live edge")
        .manifest
        .block_count()
}

/// Call `f` for every block of the two segments after the live edge of `node`.
fn for_each_upcoming_block(
    h: &mut Harness,
    node: SocketAddr,
    mut f: impl FnMut(&mut Harness, SegmentSeq, BlockIndex),
) {
    let edge = h.node(node).swarm().live_edge.0;
    let blocks = blocks_per_chunk(h, node);
    for seg in edge + 1..=edge + 2 {
        for chunk in 0..bs_wire::consts::CHUNKS_PER_SEGMENT {
            for j in 0..blocks {
                f(h, SegmentSeq(seg), BlockIndex::new(chunk, j).unwrap());
            }
        }
    }
}

/// A node in DHT mode with a stated public address.
fn dht_node(
    role: Role,
    a: SocketAddr,
    stream_id: StreamId,
    bootstrap: Vec<SocketAddr>,
    seed: u64,
    params: &Params,
) -> Node {
    Node::new(NodeConfig {
        role,
        node_class: NodeClass::Relay,
        upload_kbps: 100_000,
        addr: a,
        stream_id,
        bootstrap,
        discovery: DiscoveryMode::Dht,
        reachability: Some(Reachability::Public),
        params: params.clone(),
        seed,
    })
}

fn publisher_role() -> Role {
    Role::Publisher {
        ladder: Ladder::reference(),
        forest_size: 3,
    }
}

/// Feed one frame from plain UDP and return what the node puts out.
/// Feed one plain-UDP frame with a forged source address: the sender sees no answer.
fn feed_udp_blind(node: &mut Node, from: SocketAddr, frame: Frame, now: Instant) -> Vec<Output> {
    node.handle(
        Input::Frame {
            from,
            channel: Channel::Udp,
            frame,
        },
        now,
    );
    drain(node)
}

/// Feed one plain-UDP frame from a sender that receives at `from`.
///
/// WHY: A hostile peer at its own address gets the cookie that the node sends, and
///      repeats the request with the cookie. The tests must reach past the cookie.
fn feed_udp(node: &mut Node, from: SocketAddr, frame: Frame, now: Instant) -> Vec<Output> {
    let outs = feed_udp_blind(node, from, frame.clone(), now);
    let cookie = match outs.as_slice() {
        [Output::Send {
            to,
            frame: Frame::Cookie(c),
            ..
        }] if *to == from => *c,
        _ => return outs,
    };
    let echo = Frame::CookieEcho(CookieEcho {
        cookie,
        inner: Box::new(frame),
    });
    feed_udp_blind(node, from, echo, now)
}

fn drain(node: &mut Node) -> Vec<Output> {
    std::iter::from_fn(|| node.poll_output()).collect()
}

fn get_peers_request(
    id: &Identity,
    from: SocketAddr,
    stream_id: StreamId,
    params: &Params,
) -> Frame {
    let mut body = Vec::with_capacity(36);
    body.extend_from_slice(stream_id.as_bytes());
    body.extend_from_slice(&[0, 0, 0, 0]);
    Frame::GetPeers(GetPeersFrame::Request(GetPeers {
        validation: signed(id, from, FrameType::GET_PEERS, &body, params),
        stream_id,
        starved_trees: TreeSet::EMPTY,
        wanted_trees: TreeSet::EMPTY,
        want_relay_capable: false,
    }))
}

fn register_frame(id: &Identity, from: SocketAddr, stream_id: StreamId, params: &Params) -> Frame {
    let (class, trees, flags) = (NodeClass::Relay, TreeSet::first_n(3), PeerFlags::PUBLIC);
    let msg = RegisterPeer::signable_bytes(
        &stream_id,
        &id.node_id(),
        from.port(),
        class,
        trees,
        flags,
        0,
    );
    let signature = bs_crypto::Signer::sign(id, &msg);
    let mut body = Vec::with_capacity(72);
    body.extend_from_slice(&from.port().to_be_bytes());
    body.push(RegisterPeer::PROTOCOL_UDP);
    body.push(class as u8);
    body.push(trees.0);
    body.push(flags.to_byte());
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(signature.as_bytes());
    Frame::RegisterPeer(RegisterPeer {
        stream_id,
        validation: signed(id, from, FrameType::REGISTER_PEER, &body, params),
        port: from.port(),
        node_class: class,
        assigned_trees: trees,
        flags,
        signature,
    })
}

// ---------------------------------------------------------------- A1: session frames on plain UDP

/// A1: a DISCONNECT on plain UDP that carries the parent address as source.
#[test]
fn plain_udp_disconnect_from_parent_address_is_ignored() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let held = parents_at(&h, v, p);
    assert!(held > 0, "viewer is attached");
    let lost = parent_losses(&h, v);
    let f = Disconnect {
        sender: h.node(p).node_id(),
        reason: DisconnectReason::Quit,
        tree_id: TreeId::NONE,
    };
    h.inject(v, p, Channel::Udp, Frame::Disconnect(f));
    assert_eq!(parent_losses(&h, v) - lost, 0, "ParentLost events");
    assert_eq!(parents_at(&h, v, p), held, "trees that keep the parent");
}

/// A1: a DRAIN_NOTICE on plain UDP that carries the parent address as source.
#[test]
fn plain_udp_drain_notice_from_parent_address_is_ignored() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let repairing = |h: &Harness| h.node(v).trees().iter().filter(|t| t.repairing).count();
    assert_eq!(repairing(&h), 0);
    for t in 1..=3 {
        let f = DrainNotice {
            tree_id: TreeId(t),
            reason: DisconnectReason::Quit,
            scope: DrainScope::ThisChild,
            deadline: SegmentSeq(0),
        };
        h.inject(v, p, Channel::Udp, Frame::DrainNotice(f));
    }
    assert_eq!(repairing(&h), 0, "trees that began a repair");
}

/// A1: a DISCONNECT on plain UDP that carries a child address as source.
#[test]
fn plain_udp_disconnect_from_child_address_is_ignored() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let children = |h: &Harness| {
        h.node(p)
            .trees()
            .iter()
            .filter(|t| t.children.contains_key(&v))
            .count()
    };
    let held = children(&h);
    assert!(held > 0, "publisher holds the viewer as child");
    let f = Disconnect {
        sender: h.node(v).node_id(),
        reason: DisconnectReason::Quit,
        tree_id: TreeId::NONE,
    };
    h.inject(p, v, Channel::Udp, Frame::Disconnect(f));
    assert_eq!(
        h.count_events(p, |e| matches!(e, Event::ChildRemoved { .. })),
        0,
        "ChildRemoved events"
    );
    assert_eq!(children(&h), held, "trees that keep the child");
}

// ---------------------------------------------------------------- A2, A3: media from a non-parent

/// A2: a stranger sends garbage source symbols for blocks the parent has yet to push.
#[test]
fn symbols_from_a_non_parent_do_not_blame_the_parent() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let held = parents_at(&h, v, p);
    let (rejected, lost) = (block_rejections(&h, v), parent_losses(&h, v));
    let garbage = Bytes::from(vec![0xEE; SYMBOL_SIZE]);
    for_each_upcoming_block(&mut h, v, |h, segment, block| {
        for esi in 0..K_BLOCK as u16 {
            let s = RaptorQSymbol {
                segment,
                block,
                esi,
                payload: garbage.clone(),
            };
            h.inject(v, stranger(), Channel::Udp, Frame::RaptorQSymbol(s));
        }
    });
    h.run_for(secs(3.0));
    let seen = (
        block_rejections(&h, v) - rejected,
        parent_losses(&h, v) - lost,
        held - parents_at(&h, v, p),
    );
    assert_eq!(
        seen,
        (0, 0, 0),
        "(blocks rejected, parents lost, trees without the parent)"
    );
}

/// A3: a stranger sends a false BLOCK_PROOF for blocks the parent has yet to push.
#[test]
fn block_proof_from_a_stranger_does_not_void_the_pushed_block() {
    let mut h = Harness::new();
    let (_p, v) = pub_and_viewer(&mut h);
    let rejected = block_rejections(&h, v);
    for_each_upcoming_block(&mut h, v, |h, segment, block| {
        let bp = BlockProof {
            segment,
            block,
            sender_hop_depth: 0,
            siblings: vec![Hash([0xEE; 32]); 6],
        };
        h.inject(v, stranger(), Channel::Udp, Frame::BlockProof(bp));
    });
    h.run_for(secs(3.0));
    assert_eq!(
        block_rejections(&h, v) - rejected,
        0,
        "BlockRejected events"
    );
}

/// A2: a peer with a session that is no parent sends garbage source symbols.
#[test]
fn symbols_from_a_session_peer_that_is_no_parent_are_dropped() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    h.open_session_from(v, stranger(), hostile_id(0));
    let held = parents_at(&h, v, p);
    let (rejected, lost) = (block_rejections(&h, v), parent_losses(&h, v));
    let garbage = Bytes::from(vec![0xEE; SYMBOL_SIZE]);
    for_each_upcoming_block(&mut h, v, |h, segment, block| {
        for esi in 0..K_BLOCK as u16 {
            let s = RaptorQSymbol {
                segment,
                block,
                esi,
                payload: garbage.clone(),
            };
            h.inject(v, stranger(), Channel::Datagram, Frame::RaptorQSymbol(s));
        }
    });
    h.run_for(secs(3.0));
    let seen = (
        block_rejections(&h, v) - rejected,
        parent_losses(&h, v) - lost,
        held - parents_at(&h, v, p),
    );
    assert_eq!(
        seen,
        (0, 0, 0),
        "(blocks rejected, parents lost, trees without the parent)"
    );
}

/// A3: a peer with a session that was sent no PULL_REQUEST sends a false BLOCK_PROOF.
#[test]
fn block_proof_from_a_session_peer_that_was_not_asked_is_dropped() {
    let mut h = Harness::new();
    let (_p, v) = pub_and_viewer(&mut h);
    h.open_session_from(v, stranger(), hostile_id(0));
    let rejected = block_rejections(&h, v);
    for_each_upcoming_block(&mut h, v, |h, segment, block| {
        let bp = BlockProof {
            segment,
            block,
            sender_hop_depth: 0,
            siblings: vec![Hash([0xEE; 32]); 6],
        };
        h.inject(v, stranger(), Channel::Control, Frame::BlockProof(bp));
    });
    h.run_for(secs(3.0));
    assert_eq!(
        block_rejections(&h, v) - rejected,
        0,
        "BlockRejected events"
    );
}

/// A1: a NEIGHBOR on a session names the NodeID of another node.
#[test]
fn neighbor_that_names_another_node_id_is_dropped() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    h.open_session_from(p, stranger(), hostile_id(0));
    let f = Neighbor {
        sender: h.node(v).node_id(),
        priority: Priority::High,
        tree_id: TreeId(1),
        node_class: NodeClass::Relay,
        assigned_trees: TreeSet::first_n(3),
    };
    let sent = |h: &Harness| {
        h.sends(p)
            .iter()
            .filter(|(_, to, _, _, _)| *to == stranger())
            .count()
    };
    let before = sent(&h);
    h.inject(p, stranger(), Channel::Control, Frame::Neighbor(f));
    assert_eq!(sent(&h) - before, 0, "answers to the false sender");
    assert!(
        !h.node(p).trees()[0].children.contains_key(&stranger()),
        "the false sender is no child"
    );
}

// ---------------------------------------------------------------- A4: replay of an old run

/// A STREAM_END that the publisher key signed in an earlier run of the stream.
fn old_stream_end(h: &Harness, p: SocketAddr) -> Frame {
    let publisher = identity_for(1, p, &h.params);
    let mut e = StreamEnd {
        stream_id: h.node(p).stream_id(),
        final_segment: SegmentSeq(1),
        timestamp_us: 1,
        signature: bs_wire::SignatureBytes::ZERO,
    };
    e.signature = bs_crypto::Signer::sign(&publisher, &e.signable_bytes());
    Frame::StreamEnd(e)
}

/// STREAM_END frames `relay` sent on to `child`.
///
/// WHY: A relay that accepts STREAM_END sends the frame on and stops all repair.
///      The relay stays ACTIVE while the parent still pushes, so the state shows nothing.
fn stream_ends_forwarded(h: &Harness, relay: SocketAddr, child: SocketAddr) -> usize {
    h.sends(relay)
        .iter()
        .filter(|(_, to, _, f, _)| *to == child && f.frame_type() == FrameType::STREAM_END)
        .count()
}

/// A4: a stranger replays a signed STREAM_END on plain UDP.
#[test]
fn stream_end_from_a_non_parent_is_ignored() {
    let mut h = Harness::new();
    let (p, r, l) = chain_topology(&mut h);
    let f = old_stream_end(&h, p);
    h.inject(r, stranger(), Channel::Udp, f);
    assert_eq!(
        stream_ends_forwarded(&h, r, l),
        0,
        "STREAM_END frames sent on"
    );
}

/// A4: a peer with a session that is no parent replays a signed STREAM_END.
#[test]
fn stream_end_from_a_session_peer_that_is_no_parent_is_ignored() {
    let mut h = Harness::new();
    let (p, r, l) = chain_topology(&mut h);
    h.open_session_from(r, stranger(), hostile_id(0));
    let f = old_stream_end(&h, p);
    h.inject(r, stranger(), Channel::Control, f);
    assert_eq!(
        stream_ends_forwarded(&h, r, l),
        0,
        "STREAM_END frames sent on"
    );
}

/// A4: a parent replays the STREAM_END of an earlier run while the stream is live.
#[test]
fn stream_end_of_an_old_run_is_ignored() {
    let mut h = Harness::new();
    let (p, r, l) = chain_topology(&mut h);
    assert!(
        h.node(r).swarm().live_edge > SegmentSeq(3),
        "stream is far past the old end"
    );
    let f = old_stream_end(&h, p);
    h.inject(r, p, Channel::Control, f);
    assert_eq!(
        stream_ends_forwarded(&h, r, l),
        0,
        "STREAM_END frames sent on"
    );
}

/// A4: a stranger sends the MANIFEST an earlier run signed for a chunk that is due next.
#[test]
fn old_run_manifest_does_not_take_a_chunk_slot() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let target = SegmentSeq(h.node(v).swarm().live_edge.0 + 1);
    let mut old_run = Publisher::new(identity_for(1, p, &h.params), h.ladder.clone(), 3).unwrap();
    let mut old_source = SyntheticSource::new(h.ladder.clone(), 4242, None);
    let old = loop {
        let c = old_source
            .next_chunk()
            .expect("synthetic source is infinite");
        if c.segment == target && c.chunk_index == 0 {
            break old_run.build(&c).unwrap().manifest;
        }
    };
    h.inject(v, stranger(), Channel::Udp, Frame::Manifest(old));
    h.run_for(secs(1.5));
    let root = |a: SocketAddr| {
        h.node(a)
            .swarm()
            .chunk(target, 0)
            .map(|c| c.manifest.merkle_root)
    };
    assert!(root(p).is_some(), "publisher cut the chunk");
    assert_eq!(
        root(v),
        root(p),
        "Merkle root the viewer holds for the chunk"
    );
}

// ---------------------------------------------------------------- A5: STORE_RECORD_ACK

/// The swarm size a DHT-mode publisher signs into its Stream Record after one chunk.
fn published_swarm_size(forged_ack: Option<StoreRecordAck>) -> u32 {
    let params = Params::for_simulation();
    let p = addr(1);
    let mut node = dht_node(publisher_role(), p, StreamId::ZERO, Vec::new(), 1, &params);
    let now = Instant::ZERO;
    node.handle(Input::Cmd(Command::Start), now);
    drain(&mut node);
    if let Some(ack) = forged_ack {
        feed_udp(&mut node, stranger(), Frame::StoreRecordAck(ack), now);
    }
    let chunk = SyntheticSource::new(Ladder::reference(), 1, None)
        .next_chunk()
        .unwrap();
    assert_eq!(chunk.chunk_index, 0, "chunk 0 writes the Stream Record");
    node.handle(Input::Cmd(Command::PublishChunk(chunk)), now);
    drain(&mut node);
    let asker = hostile_identity(0, &params);
    let q = get_peers_request(&asker, stranger(), node.stream_id(), &params);
    feed_udp(&mut node, stranger(), q, now)
        .into_iter()
        .find_map(|o| match o {
            Output::Send {
                frame: Frame::GetPeers(GetPeersFrame::Response(r)),
                ..
            } => r.stream_record.map(|s| s.swarm_size),
            _ => None,
        })
        .expect("publisher serves its Stream Record")
}

/// A5: an address that is no guardian sends a STORE_RECORD_ACK with a false count.
#[test]
fn store_record_ack_from_a_stranger_does_not_move_the_swarm_size() {
    let honest = published_swarm_size(None);
    let forged = StoreRecordAck {
        guardian: hostile_id(0),
        accepted: true,
        resp_flags: 0,
        query_count: 0,
        active_count: 1_000_000,
        relay_count: 1_000_000,
        per_tree_relay: Default::default(),
        starved: Default::default(),
    };
    assert_eq!(
        published_swarm_size(Some(forged)),
        honest,
        "swarm size in the Stream Record"
    );
}

// ---------------------------------------------------------------- A6, A7: unsolicited answers

/// A6: an address the viewer did not probe answers in the name of the probed candidate.
#[test]
fn probe_response_from_an_unasked_address_is_ignored() {
    let mut h = Harness::new();
    let p = addr(1);
    let v = addr(2);
    h.add_publisher(p, 100_000, 1);
    h.add_viewer(v, NodeClass::Relay, 2, 10_000, 7);
    h.start(p);
    h.start_publishing();
    h.run_for(secs(0.5));
    h.start(v);
    let probed = |h: &Harness| {
        h.sends(v)
            .iter()
            .any(|(_, _, _, f, _)| f.frame_type() == FrameType::PROBE)
    };
    while !probed(&h) {
        h.run_for(Duration::from_millis(1));
        assert!(h.now < Instant::ZERO + secs(5.0), "viewer probes");
    }
    let f = ProbeResponse {
        sender: h.node(p).node_id(),
        k_avail: u16::MAX,
        reliability: ProbeResponse::reliability_from_f32(1.0),
        hop_count: 0,
        node_class: NodeClass::Relay,
        flags: PeerFlags::PUBLIC,
        tree_state: bs_wire::TreeState::Serving,
        assigned_trees: TreeSet::first_n(3),
        live_edge: SegmentSeq(1),
    };
    h.inject(v, stranger(), Channel::Udp, Frame::ProbeResponse(f));
    h.run_for(secs(2.0));
    let dialled = h
        .items(v)
        .iter()
        .filter(|(_, i)| match i {
            TraceItem::OpenSession(a) => *a == stranger(),
            TraceItem::Send { to, .. } => *to == stranger(),
            _ => false,
        })
        .count();
    assert_eq!(dialled, 0, "sessions and frames toward the unasked address");
}

/// A7: an address the viewer did not ask answers its GET_PEERS round first.
#[test]
fn get_peers_response_from_an_unasked_address_is_ignored() {
    let params = Params::for_simulation();
    let s = addr(1);
    let v = addr(2);
    let mut seed = dht_node(publisher_role(), s, StreamId::ZERO, Vec::new(), 1, &params);
    let mut viewer = dht_node(
        Role::Viewer { top_layer: 2 },
        v,
        seed.stream_id(),
        vec![s],
        7,
        &params,
    );
    let fake = hostile_record(1);
    let mut now = Instant::ZERO;
    seed.handle(Input::Cmd(Command::Start), now);
    viewer.handle(Input::Cmd(Command::Start), now);
    let (mut injected, mut toward_fake) = (false, 0);
    while now < Instant::ZERO + secs(4.0) {
        now += Duration::from_millis(10);
        seed.handle(Input::Tick, now);
        viewer.handle(Input::Tick, now);
        let mut to_seed = Vec::new();
        for o in drain(&mut viewer) {
            match o {
                Output::OpenSession(a) if a == fake.addr.0 => toward_fake += 1,
                Output::Send { to, .. } if to == fake.addr.0 => toward_fake += 1,
                Output::Send {
                    to,
                    channel: Channel::Udp,
                    frame,
                    ..
                } if to == s => {
                    let asks =
                        matches!(frame.request(), Frame::GetPeers(GetPeersFrame::Request(_)));
                    if asks && !injected {
                        injected = true;
                        let r = GetPeersResponse {
                            guardian: hostile_id(0),
                            sampled: false,
                            records: vec![fake],
                            stream_record: None,
                        };
                        let f = Frame::GetPeers(GetPeersFrame::Response(r));
                        viewer.handle(
                            Input::Frame {
                                from: stranger(),
                                channel: Channel::Udp,
                                frame: f,
                            },
                            now,
                        );
                    }
                    to_seed.push(frame);
                }
                _ => {}
            }
        }
        for frame in to_seed {
            for o in feed_udp(&mut seed, v, frame, now) {
                if let Output::Send {
                    to,
                    channel: Channel::Udp,
                    frame,
                    ..
                } = o
                {
                    if to == v {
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
            }
        }
    }
    assert!(injected, "viewer ran a GET_PEERS round");
    assert_eq!(
        toward_fake, 0,
        "sessions and frames toward the record of the unasked answer"
    );
}

/// A6: a PROBE_RESPONSE arrives while the viewer runs no probe round.
#[test]
fn probe_response_with_no_round_open_changes_nothing() {
    let mut h = Harness::new();
    let (p, v) = pub_and_viewer(&mut h);
    let held = parents_at(&h, v, p);
    let (passive, outputs) = (h.node(v).passive_len(), h.items(v).len());
    let f = ProbeResponse {
        sender: hostile_id(1),
        k_avail: u16::MAX,
        reliability: ProbeResponse::reliability_from_f32(1.0),
        hop_count: 0,
        node_class: NodeClass::Relay,
        flags: PeerFlags::PUBLIC,
        tree_state: bs_wire::TreeState::Serving,
        assigned_trees: TreeSet::first_n(3),
        live_edge: SegmentSeq(1),
    };
    h.inject(v, stranger(), Channel::Udp, Frame::ProbeResponse(f));
    assert_eq!(h.items(v).len(), outputs, "outputs of the viewer");
    assert_eq!(h.node(v).passive_len(), passive, "Passive Set size");
    assert_eq!(parents_at(&h, v, p), held, "trees that keep the parent");
}

/// A7: a GET_PEERS response arrives while the node runs no GET_PEERS round.
///
/// The node is a publisher at its start.
#[test]
fn get_peers_response_with_no_round_open_adds_no_record() {
    let params = Params::for_simulation();
    let mut node = dht_node(
        publisher_role(),
        addr(1),
        StreamId::ZERO,
        Vec::new(),
        1,
        &params,
    );
    let now = Instant::ZERO;
    node.handle(Input::Cmd(Command::Start), now);
    drain(&mut node);
    let r = GetPeersResponse {
        guardian: hostile_id(0),
        sampled: false,
        records: vec![hostile_record(1)],
        stream_record: None,
    };
    let f = Frame::GetPeers(GetPeersFrame::Response(r));
    let outs = feed_udp(&mut node, stranger(), f, now);
    assert_eq!(outs.len(), 0, "outputs of the node: {outs:?}");
    assert_eq!(node.passive_len(), 0, "Passive Set size");
    assert_eq!(node.dht_contacts(), 0, "routing table size");
}

// ---------------------------------------------------------------- A8: SHUFFLE and FORWARD_JOIN

/// A8: a stranger sends a SHUFFLE with 255 unsigned records on plain UDP.
#[test]
fn shuffle_from_a_stranger_does_not_fill_the_passive_set() {
    let mut h = Harness::new();
    let (_p, v) = pub_and_viewer(&mut h);
    let before = h.node(v).passive_len();
    let f = Shuffle {
        origin: hostile_id(0),
        ttl: 0,
        wanted_trees: TreeSet::EMPTY,
        records: (1..=255).map(hostile_record).collect(),
    };
    h.inject(v, stranger(), Channel::Udp, Frame::Shuffle(f));
    assert_eq!(h.node(v).passive_len(), before, "Passive Set size");
}

/// PROBEs a new viewer sends to the address of one unsigned record in a SHUFFLE.
///
/// The record names a leaf of no tree, so only the source record makes it a candidate.
fn probes_toward_shuffled_record(source_ingress: bool) -> usize {
    let params = Params::for_simulation();
    let publisher = identity_for(1, addr(1), &params);
    let mut run = Publisher::new(publisher.clone(), Ladder::reference(), 3).unwrap();
    let mut viewer = Node::new(NodeConfig {
        role: Role::Viewer { top_layer: 2 },
        node_class: NodeClass::Relay,
        upload_kbps: 10_000,
        addr: addr(2),
        stream_id: bs_crypto::stream_id(&bs_crypto::Signer::public_key(&publisher)),
        bootstrap: Vec::new(),
        discovery: DiscoveryMode::Oracle,
        reachability: Some(Reachability::Public),
        params: params.clone(),
        seed: 7,
    });
    let mut now = Instant::ZERO;
    viewer.handle(Input::Cmd(Command::Start), now);
    let record = PeerRecord {
        node_id: hostile_id(1),
        node_class: NodeClass::Leaf,
        assigned_trees: TreeSet::EMPTY,
        flags: PeerFlags {
            source_ingress,
            ..PeerFlags::PUBLIC
        },
        addr: WireAddr(stranger()),
    };
    let f = Shuffle {
        origin: hostile_id(0),
        ttl: 0,
        wanted_trees: TreeSet::EMPTY,
        records: vec![record],
    };
    let mut outs = feed_udp(&mut viewer, stranger(), Frame::Shuffle(f), now);
    viewer.handle(
        Input::Cmd(Command::Discovered {
            records: Vec::new(),
            stream_record: Some(run.stream_record(1, 0, 0)),
        }),
        now,
    );
    while now < Instant::ZERO + secs(3.0) {
        now += Duration::from_millis(10);
        viewer.handle(Input::Tick, now);
        outs.extend(drain(&mut viewer));
    }
    outs.iter()
        .filter(|o| matches!(o, Output::Send { to, frame, .. } if *to == stranger() && frame.frame_type() == FrameType::PROBE))
        .count()
}

/// A8: an unsigned SHUFFLE record that claims the source ingress role.
#[test]
fn unsigned_source_ingress_record_does_not_become_the_source_record() {
    assert_eq!(
        probes_toward_shuffled_record(false),
        0,
        "plain leaf record is no candidate"
    );
    assert_eq!(
        probes_toward_shuffled_record(true),
        0,
        "PROBEs toward the false ingress"
    );
}

/// A8: a SHUFFLE with the largest TTL the field holds.
#[test]
fn shuffle_ttl_is_clamped() {
    let mut h = Harness::new();
    let (p, _v) = pub_and_viewer(&mut h);
    assert!(
        h.node(p).active_set_len() >= 1,
        "publisher has a peer to forward to"
    );
    let f = Shuffle {
        origin: hostile_id(0),
        ttl: u8::MAX,
        wanted_trees: TreeSet::EMPTY,
        records: Vec::new(),
    };
    h.inject(p, stranger(), Channel::Udp, Frame::Shuffle(f));
    let max_ttl = h
        .sends(p)
        .iter()
        .filter_map(|(_, _, _, f, _)| match f {
            Frame::Shuffle(s) => Some(s.ttl),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    assert!(max_ttl <= SHUFFLE_TTL, "forwarded SHUFFLE ttl {max_ttl}");
}

/// A8: a FORWARD_JOIN with the largest TTL the field holds.
#[test]
fn forward_join_ttl_is_clamped() {
    let mut h = Harness::new();
    let (p, _v) = pub_and_viewer(&mut h);
    assert!(
        h.node(p).active_set_len() >= 1,
        "publisher has a peer to forward to"
    );
    let f = ForwardJoin {
        origin: hostile_record(1),
        ttl: u8::MAX,
        pr_gossip: 0,
    };
    h.inject(p, stranger(), Channel::Udp, Frame::ForwardJoin(f));
    let max_ttl = h
        .sends(p)
        .iter()
        .filter_map(|(_, _, _, f, _)| match f {
            Frame::ForwardJoin(fj) => Some(fj.ttl),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    assert!(
        max_ttl <= h.params.ttl_active,
        "forwarded FORWARD_JOIN ttl {max_ttl}"
    );
}

// ---------------------------------------------------------------- A15: unsolicited PONG

/// A15: two addresses the viewer never pinged send PONGs with false reflections.
#[test]
fn unsolicited_pong_does_not_rebind_or_change_the_nat_class() {
    let params = Params::for_simulation();
    let mut viewer = Node::new(NodeConfig {
        role: Role::Viewer { top_layer: 2 },
        node_class: NodeClass::Relay,
        upload_kbps: 10_000,
        addr: addr(2),
        stream_id: StreamId::ZERO,
        bootstrap: Vec::new(),
        discovery: DiscoveryMode::Oracle,
        reachability: None,
        params: params.clone(),
        seed: 7,
    });
    let now = Instant::ZERO;
    viewer.handle(Input::Cmd(Command::Start), now);
    drain(&mut viewer);
    let class = viewer.reachability();
    let mut outs = Vec::new();
    for i in 0..2u32 {
        let from = hostile_addr(i);
        let reflected = WireAddr(SocketAddr::new(victim().ip(), 9000 + i as u16));
        let id = hostile_identity(i, &params);
        let pong = Pong {
            validation: signed(&id, from, FrameType::PONG, &reflected.to_vec(), &params),
            reflected,
        };
        outs.extend(feed_udp(&mut viewer, from, Frame::Pong(pong), now));
    }
    let count = |f: fn(&Event) -> bool| {
        outs.iter()
            .filter(|o| matches!(o, Output::Event(e) if f(e)))
            .count()
    };
    let seen = (
        count(|e| matches!(e, Event::AddressRebound { .. })),
        count(|e| matches!(e, Event::ReachabilityDetected { .. })),
    );
    assert_eq!(
        seen,
        (0, 0),
        "(AddressRebound, ReachabilityDetected) events"
    );
    assert_eq!(viewer.addr(), addr(2), "bound address");
    assert_eq!(viewer.reachability(), class, "NAT class");
}

// ---------------------------------------------------------------- B: maps fed by remote input

/// B: JOINs from many source addresses that never open a session.
#[test]
fn pending_joiners_stay_bounded_under_a_join_flood() {
    let mut h = Harness::new();
    let (p, _v) = pub_and_viewer(&mut h);
    let params = h.params.clone();
    let sid = h.node(p).stream_id();
    let id = hostile_identity(0, &params);
    for i in 0..SIGNED_INPUTS {
        let from = hostile_addr(i);
        h.inject(p, from, Channel::Udp, join_frame(&id, from, sid, &params));
    }
    let n = h.node(p).pending_joiner_count();
    assert!(
        n <= MAP_BOUND,
        "{n} pending joiners after {SIGNED_INPUTS} JOINs"
    );
}

/// B: validation blocks from many identities.
#[test]
fn known_keys_stay_bounded_under_an_identity_flood() {
    let mut h = Harness::new();
    let (p, _v) = pub_and_viewer(&mut h);
    let params = h.params.clone();
    let sid = h.node(p).stream_id();
    let from = stranger();
    for i in 0..SIGNED_INPUTS {
        let id = hostile_identity(i, &params);
        h.inject(p, from, Channel::Udp, join_frame(&id, from, sid, &params));
    }
    let n = h.node(p).known_key_count();
    assert!(
        n <= MAP_BOUND,
        "{n} known keys after {SIGNED_INPUTS} identities"
    );
}

/// Send `HOSTILE_INPUTS` unsigned records to `to` in SHUFFLE frames from a stranger.
fn shuffle_flood(h: &mut Harness, to: SocketAddr) {
    for first in (0..HOSTILE_INPUTS).step_by(255) {
        let f = Shuffle {
            origin: hostile_id(0),
            ttl: 0,
            wanted_trees: TreeSet::EMPTY,
            records: (first..(first + 255).min(HOSTILE_INPUTS))
                .map(hostile_record)
                .collect(),
        };
        h.inject(to, stranger(), Channel::Udp, Frame::Shuffle(f));
    }
}

/// B: unsigned records that name an address prefix each.
#[test]
fn observed_prefixes_stay_bounded_under_a_record_flood() {
    let mut h = Harness::new();
    let (_p, v) = pub_and_viewer(&mut h);
    shuffle_flood(&mut h, v);
    let n = h.node(v).observed_prefix_count();
    assert!(
        n <= MAP_BOUND,
        "{n} prefixes after {HOSTILE_INPUTS} records"
    );
}

/// B: unsigned records that name a NodeID each.
#[test]
fn nat_referrers_stay_bounded_under_a_record_flood() {
    let mut h = Harness::new();
    let (_p, v) = pub_and_viewer(&mut h);
    shuffle_flood(&mut h, v);
    let n = h.node(v).referrer_count();
    assert!(
        n <= MAP_BOUND,
        "{n} referrers after {HOSTILE_INPUTS} records"
    );
}

/// B: BUFFER_STATE_BITFIELD frames from many source addresses.
#[test]
fn pull_bitfields_stay_bounded_under_a_bitfield_flood() {
    let mut h = Harness::new();
    let (_p, v) = pub_and_viewer(&mut h);
    let edge = h.node(v).swarm().live_edge;
    let bf = BufferStateBitfield::from_flags(edge, BlockIndex::new(0, 0).unwrap(), &[true]);
    for i in 0..HOSTILE_INPUTS {
        h.inject(
            v,
            hostile_addr(i),
            Channel::Udp,
            Frame::BufferStateBitfield(bf.clone()),
        );
    }
    let n = h.node(v).bitfield_count();
    assert!(
        n <= MAP_BOUND,
        "{n} bitfields after {HOSTILE_INPUTS} frames"
    );
}

/// B: symbols for many blocks that have no manifest.
#[test]
fn swarm_orphans_stay_bounded_under_a_symbol_flood() {
    let mut h = Harness::new();
    let (_p, v) = pub_and_viewer(&mut h);
    let edge = h.node(v).swarm().live_edge.0;
    let payload = Bytes::from(vec![0xEE; SYMBOL_SIZE]);
    for i in 0..HOSTILE_INPUTS {
        let s = RaptorQSymbol {
            segment: SegmentSeq(edge + 100 + i),
            block: BlockIndex::new(0, 0).unwrap(),
            esi: 0,
            payload: payload.clone(),
        };
        h.inject(v, stranger(), Channel::Udp, Frame::RaptorQSymbol(s));
    }
    let n = h.node(v).swarm().orphan_count();
    assert!(
        n <= MAP_BOUND,
        "{n} orphan blocks after {HOSTILE_INPUTS} symbols"
    );
}

/// B: REGISTER_PEER frames from many identities, far past the sample size `N_0`.
#[test]
fn guardian_registrations_stay_bounded_under_a_register_flood() {
    let mut params = Params::for_simulation();
    // WHY: Honest registrations stay near `N_0` because registrants sample themselves.
    //      A small `N_0` keeps the flood that exceeds the bound cheap.
    params.n0_register = 64;
    let bound = 4 * params.n0_register as usize;
    let publisher = identity_for(1, addr(1), &params);
    let sid = bs_crypto::stream_id(&bs_crypto::Signer::public_key(&publisher));
    let mut guardian = dht_node(
        Role::Viewer { top_layer: 2 },
        addr(2),
        sid,
        Vec::new(),
        7,
        &params,
    );
    let now = Instant::ZERO;
    guardian.handle(Input::Cmd(Command::Start), now);
    for i in 0..SIGNED_INPUTS {
        let id = hostile_identity(i, &params);
        let from = hostile_addr(i);
        feed_udp(
            &mut guardian,
            from,
            register_frame(&id, from, sid, &params),
            now,
        );
    }
    let n = guardian.dht_registrations();
    assert!(
        n <= bound,
        "{n} registrations after {SIGNED_INPUTS} identities, N_0 = 64"
    );
}

// ---------------------------------------------------------------- C: amplification

/// C: a FORWARD_JOIN on plain UDP names a third party as the origin.
#[test]
fn forward_join_from_a_stranger_does_not_dial_the_named_address() {
    let mut h = Harness::new();
    let (_p, v) = pub_and_viewer(&mut h);
    let origin = PeerRecord {
        addr: WireAddr(victim()),
        ..hostile_record(1)
    };
    let f = ForwardJoin {
        origin,
        ttl: 0,
        pr_gossip: 0,
    };
    h.inject(v, stranger(), Channel::Udp, Frame::ForwardJoin(f));
    h.run_for(secs(1.0));
    let dialled = h
        .items(v)
        .iter()
        .filter(|(_, i)| match i {
            TraceItem::OpenSession(a) => *a == victim(),
            TraceItem::Send { to, .. } => *to == victim(),
            _ => false,
        })
        .count();
    assert_eq!(dialled, 0, "sessions and frames toward the named address");
}

/// A DHT-mode publisher that holds a Stream Record, 30 registrations and 30 contacts.
fn populated_guardian(params: &Params) -> (Node, Instant) {
    let me = addr(1);
    let mut node = dht_node(publisher_role(), me, StreamId::ZERO, Vec::new(), 1, params);
    let now = Instant::ZERO;
    node.handle(Input::Cmd(Command::Start), now);
    let chunk = SyntheticSource::new(Ladder::reference(), 1, None)
        .next_chunk()
        .unwrap();
    node.handle(Input::Cmd(Command::PublishChunk(chunk)), now);
    drain(&mut node);
    let sid = node.stream_id();
    for i in 1..=30u8 {
        let id = hostile_identity(1000 + i as u32, params);
        let from: SocketAddr = format!("10.200.{i}.1:4000").parse().unwrap();
        let outs = feed_udp(&mut node, from, register_frame(&id, from, sid, params), now);
        let pinged = outs
            .iter()
            .any(|o| matches!(o, Output::Send { to, frame: Frame::Ping(_), .. } if *to == from));
        assert!(pinged, "guardian pings the registrant before the insert");
        let reflected = WireAddr(me);
        let pong = Pong {
            validation: signed(&id, from, FrameType::PONG, &reflected.to_vec(), params),
            reflected,
        };
        feed_udp(&mut node, from, Frame::Pong(pong), now);
    }
    assert_eq!(
        node.dht_registrations(),
        31,
        "30 registrants and the publisher"
    );
    assert_eq!(node.dht_contacts(), 30);
    (node, now)
}

/// Bytes the node sends to `from` in answer to one request from that address.
fn answer_bytes(node: &mut Node, from: SocketAddr, request: Frame, now: Instant) -> usize {
    feed_udp_blind(node, from, request, now)
        .iter()
        .map(|o| match o {
            Output::Send { to, frame, .. } if *to == from => wire_len(frame),
            _ => 0,
        })
        .sum()
}

/// C: a FIND_NODE whose source address is forged to a third party.
#[test]
fn find_node_answer_is_no_larger_than_the_request() {
    let params = Params::for_simulation();
    let (mut node, now) = populated_guardian(&params);
    let attacker = hostile_identity(0, &params);
    let target = hostile_id(7);
    let request = Frame::FindNode(FindFrame::Request(FindRequest {
        validation: signed(
            &attacker,
            victim(),
            FrameType::FIND_NODE,
            &target.0,
            &params,
        ),
        target,
    }));
    let bytes_in = wire_len(&request);
    let bytes_out = answer_bytes(&mut node, victim(), request, now);
    assert!(bytes_out > 0, "node answers FIND_NODE");
    assert!(
        bytes_out <= bytes_in,
        "{bytes_out} bytes out for {bytes_in} bytes in"
    );
}

/// C: a GET_PEERS whose source address is forged to a third party.
#[test]
fn get_peers_answer_is_no_larger_than_the_request() {
    let params = Params::for_simulation();
    let (mut node, now) = populated_guardian(&params);
    let attacker = hostile_identity(0, &params);
    let request = get_peers_request(&attacker, victim(), node.stream_id(), &params);
    let bytes_in = wire_len(&request);
    let bytes_out = answer_bytes(&mut node, victim(), request, now);
    assert!(bytes_out > 0, "node answers GET_PEERS");
    assert!(
        bytes_out <= bytes_in,
        "{bytes_out} bytes out for {bytes_in} bytes in"
    );
}

/// C: a sender that receives at its address gets the whole answer with the cookie.
#[test]
fn get_peers_with_the_cookie_is_served() {
    let params = Params::for_simulation();
    let (mut node, now) = populated_guardian(&params);
    let asker = hostile_identity(0, &params);
    let request = get_peers_request(&asker, stranger(), node.stream_id(), &params);
    let served = feed_udp(&mut node, stranger(), request, now)
        .iter()
        .any(|o| {
            matches!(
                o,
                Output::Send {
                    frame: Frame::GetPeers(GetPeersFrame::Response(_)),
                    ..
                }
            )
        });
    assert!(served, "GET_PEERS with the cookie draws the answer");
}

/// C: the cookie of one address does not serve a request from another address.
#[test]
fn cookie_of_another_address_is_refused() {
    let params = Params::for_simulation();
    let (mut node, now) = populated_guardian(&params);
    let attacker = hostile_identity(0, &params);
    let own = get_peers_request(&attacker, stranger(), node.stream_id(), &params);
    let cookie = feed_udp_blind(&mut node, stranger(), own, now)
        .into_iter()
        .find_map(|o| match o {
            Output::Send {
                frame: Frame::Cookie(c),
                ..
            } => Some(c),
            _ => None,
        })
        .expect("node sends a cookie");
    let forged = get_peers_request(&attacker, victim(), node.stream_id(), &params);
    let bytes_in = wire_len(&forged);
    let echo = Frame::CookieEcho(CookieEcho {
        cookie,
        inner: Box::new(forged),
    });
    let bytes_out = answer_bytes(&mut node, victim(), echo, now);
    assert!(
        bytes_out <= bytes_in,
        "{bytes_out} bytes out for {bytes_in} bytes in"
    );
}

/// C: a COOKIE from a peer this node sent nothing to does not draw a frame.
#[test]
fn unasked_cookie_draws_nothing() {
    let params = Params::for_simulation();
    let (mut node, now) = populated_guardian(&params);
    let outs = feed_udp_blind(&mut node, stranger(), Frame::Cookie(Cookie([7; 8])), now);
    assert!(outs.is_empty(), "outputs after an unasked COOKIE: {outs:?}");
}
