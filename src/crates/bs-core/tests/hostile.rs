//! Hostile input at the node's entry point: frames that decode cleanly and carry
//! random, out-of-range or forged fields, from addresses that hold no session.
//! The node must not panic and must not grow without bound.

mod common;
#[path = "../../bs-wire/tests/common/mod.rs"]
mod wire;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bs_core::{
    Channel, Command, DiscoveryMode, Duration, Input, Instant, Node, NodeConfig, Output, Params,
    Role,
};
use bs_crypto::pow::Difficulty;
use bs_crypto::{Identity, Signer};
use bs_media::Ladder;
use bs_wire::frames::{FindFrame, GetPeersFrame, PunchFrame, RegisterPeer};
use bs_wire::{Frame, FrameHeader, NodeClass, Reachability, StreamId, TreeId, ValidationBlock};
use common::identity_for;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{RngAlgorithm, TestRng, TestRunner};

thread_local! {
    // RULE: The initial value is a constant, so the first access in `alloc` does not allocate.
    static LIVE: Cell<isize> = const { Cell::new(0) };
}

/// Tracks the heap bytes each thread holds. Tests run on parallel threads, so a
/// process-wide counter cannot attribute the bytes to one node.
struct LiveBytes;

fn note(delta: isize) {
    let _ = LIVE.try_with(|l| l.set(l.get() + delta));
}

unsafe impl GlobalAlloc for LiveBytes {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size() as isize);
        System.alloc(layout)
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size() as isize);
        System.alloc_zeroed(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        note(-(layout.size() as isize));
        System.dealloc(ptr, layout)
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size as isize - layout.size() as isize);
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static GLOBAL: LiveBytes = LiveBytes;

fn live() -> isize {
    LIVE.with(Cell::get)
}

/// Frames fed per flood.
const FRAMES: usize = 4000;
/// Idle ticks after a flood, 100 ms apart: every timed table has time to expire.
const SETTLE_TICKS: usize = 1200;
/// Heap bytes one flood can leave in a node. The bound catches a handler that keeps
/// more than it receives; `state_left_by_a_flood_does_not_grow_with_its_length`
/// is the strict form.
const HEAP_GROWTH_MAX: isize = 4 * 1024 * 1024;
/// Frames a node can send for each frame received, over a whole flood.
const SENDS_PER_FRAME_MAX: usize = 2;

const NODE_ADDR: (u8, u16) = (1, 5001);

fn ip(last: u32) -> IpAddr {
    // Every test address is in 10.200.0.0/16.
    IpAddr::V4(Ipv4Addr::from(0x0AC8_0000 | (last & 0xFFFF)))
}

fn node(role: Role, stream_id: StreamId, params: &Params) -> Node {
    let mut n = Node::new(NodeConfig {
        role,
        node_class: NodeClass::Relay,
        upload_kbps: 20_000,
        addr: SocketAddr::new(ip(NODE_ADDR.0 as u32), NODE_ADDR.1),
        stream_id,
        params: params.clone(),
        seed: 11,
        bootstrap: Vec::new(),
        discovery: DiscoveryMode::Dht,
        reachability: Some(Reachability::Public),
    });
    n.handle(Input::Cmd(Command::Start), Instant::ZERO);
    n
}

/// Point every stream field of `frame` at the stream the node serves.
fn aim(frame: &mut Frame, sid: StreamId) {
    match frame {
        Frame::Ping(f) => f.stream_id = sid,
        Frame::Join(f) => f.stream_id = sid,
        Frame::Probe(f) => f.stream_id = sid,
        Frame::StreamEnd(f) => f.stream_id = sid,
        Frame::Manifest(f) => f.body.stream_id = sid,
        Frame::ManifestUpdate(f) => f.body.stream_id = sid,
        Frame::StreamDescriptor(f) => f.stream_id = sid,
        Frame::RegisterPeer(f) => f.stream_id = sid,
        Frame::GetPeers(GetPeersFrame::Request(f)) => f.stream_id = sid,
        Frame::PunchRequest(PunchFrame::Request(f)) => f.stream_id = sid,
        Frame::PunchRequest(PunchFrame::Forward(f)) => f.stream_id = sid,
        Frame::ProofOfUpload(f) => f.stream_key = bs_crypto::blake3_hash(sid.as_bytes()),
        _ => {}
    }
}

fn validation_mut(frame: &mut Frame) -> Option<&mut ValidationBlock> {
    Some(match frame {
        Frame::Ping(f) => &mut f.validation,
        Frame::Pong(f) => &mut f.validation,
        Frame::Join(f) => &mut f.validation,
        Frame::Probe(f) => &mut f.validation,
        Frame::RegisterPeer(f) => &mut f.validation,
        Frame::GetPeers(GetPeersFrame::Request(f)) => &mut f.validation,
        Frame::FindNode(FindFrame::Request(f)) | Frame::FindValue(FindFrame::Request(f)) => {
            &mut f.validation
        }
        Frame::StoreRecord(f) => &mut f.validation,
        Frame::PunchRequest(PunchFrame::Request(f)) => &mut f.validation,
        Frame::PunchRequest(PunchFrame::Forward(f)) => &mut f.validation,
        _ => return None,
    })
}

/// Give `frame` a validation block that verifies: the attacker owns a key, solves
/// both puzzles for its own address and signs what it sends.
fn sign(frame: &mut Frame, id: &Identity, nonce: u64, now: Instant) {
    if validation_mut(frame).is_none() {
        return;
    }
    let ts = now.as_micros();
    if let Frame::RegisterPeer(r) = frame {
        let msg = RegisterPeer::signable_bytes(
            &r.stream_id,
            &id.node_id(),
            r.port,
            r.node_class,
            r.assigned_trees,
            r.flags,
            ts,
        );
        r.signature = id.sign(&msg);
    }
    let payload = frame.to_bytes().unwrap().slice(FrameHeader::LEN..);
    let body = match frame {
        // The forward form signs the requester and the stream only.
        Frame::PunchRequest(PunchFrame::Forward(f)) => {
            [&f.requester.node_id.0[..], f.stream_id.as_bytes()].concat()
        }
        // REGISTER_PEER carries the stream key before the block.
        Frame::RegisterPeer(_) => payload[32 + ValidationBlock::LEN..].to_vec(),
        _ => payload[ValidationBlock::LEN..].to_vec(),
    };
    let vb = id.validation_block(frame.frame_type(), nonce, ts, &body);
    *validation_mut(frame).unwrap() = vb;
}

fn arb_channel() -> impl Strategy<Value = Channel> {
    prop_oneof![
        Just(Channel::Udp),
        Just(Channel::Control),
        Just(Channel::Datagram),
        Just(Channel::Pull),
        any::<u8>().prop_map(|t| Channel::Tree(TreeId(t))),
    ]
}

struct Attacker {
    addr: SocketAddr,
    id: Identity,
    nonce: u64,
}

fn attackers(count: u32, params: &Params) -> Vec<Attacker> {
    let d = Difficulty {
        c1: params.c1,
        c2_min: params.c2_min,
    };
    (0..count)
        .map(|i| {
            let addr = SocketAddr::new(ip(0x100 + i), 6000 + (i % 1000) as u16);
            let id = identity_for(1000 + i as u64, addr, params);
            // The largest difficulty a receiver asks of any class at this swarm size.
            let c2 = d
                .dynamic_required(2, NodeClass::Relay, false)
                .max(d.dynamic_required(2, NodeClass::Leaf, false));
            let nonce = id.solve_dynamic(addr.ip(), c2);
            Attacker { addr, id, nonce }
        })
        .collect()
}

/// What a flood left behind.
#[derive(Debug)]
struct Outcome {
    /// Heap bytes the node still holds after the settle ticks.
    retained: isize,
    /// Signed frames that passed validation.
    verified: usize,
    /// Sessions the node asked for with an address that sent no frame.
    sessions_elsewhere: usize,
}

/// Feed `FRAMES` hostile frames to `n` from `sources`, let the node settle, and
/// check the bounds that hold today.
fn flood(
    n: &mut Node,
    clock: &mut Instant,
    sources: &[Attacker],
    seed: u8,
    open_sessions: bool,
) -> Outcome {
    let sid = n.stream_id();
    let mut runner = TestRunner::new_with_rng(
        ProptestConfig::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    );
    let strategy = (
        wire::arb_frame(),
        arb_channel(),
        0u8..4,
        any::<prop::sample::Index>(),
    );
    let mut now = clock.checked_add(Duration::from_millis(100)).unwrap();
    if open_sessions {
        for a in sources {
            n.handle(
                Input::SessionOpened {
                    peer: a.addr,
                    node_id: a.id.node_id(),
                    session_key: [9; 32],
                },
                now,
            );
        }
    }
    while n.poll_output().is_some() {}

    let mut out = Outcome {
        retained: 0,
        verified: 0,
        sessions_elsewhere: 0,
    };
    let mut sends = 0usize;
    let mut cookies = std::collections::BTreeMap::new();
    for _ in 0..FRAMES {
        let (mut frame, channel, mode, pick) = strategy.new_tree(&mut runner).unwrap().current();
        let from = &sources[pick.index(sources.len())];
        // One frame in four stays pure noise; the others pass the cheap gates.
        if mode >= 1 {
            aim(&mut frame, sid);
        }
        let signed = mode >= 2 && validation_mut(&mut frame).is_some();
        if signed {
            sign(&mut frame, &from.id, from.nonce, now);
        }
        // WHY: A hostile peer at its own address receives the cookie of the node and
        //      sends the cookie back. The flood must reach the code behind the cookie.
        let plain = frame.frame_type().transport() == bs_wire::Transport::PreSessionUdp;
        let wrapped = matches!(frame, Frame::Cookie(_) | Frame::CookieEcho(_));
        if let (true, true, false, Some(c)) = (
            mode >= 2,
            plain && channel == Channel::Udp,
            wrapped,
            cookies.get(&from.addr),
        ) {
            frame = Frame::CookieEcho(bs_wire::CookieEcho {
                cookie: *c,
                inner: Box::new(frame),
            });
        }
        now = now.checked_add(Duration::from_millis(1)).unwrap();
        // WHY: A clone shares the payload buffers with the original, so the bytes a
        //      node keeps are invisible. A second decode owns every byte of the copy.
        let encoded = frame.to_bytes().unwrap();
        let at = live();
        let copy = Frame::from_slice(&encoded).unwrap();
        let frame_bytes = live() - at;
        let rejected = n.vb_rejected();
        let at = live();
        n.handle(
            Input::Frame {
                from: from.addr,
                channel,
                frame: copy,
            },
            now,
        );
        while let Some(o) = n.poll_output() {
            match o {
                Output::Send { to, frame, .. } => {
                    sends += 1;
                    if let Frame::Cookie(c) = frame {
                        cookies.insert(to, c);
                    }
                }
                Output::OpenSession(to) if sources.iter().all(|s| s.addr != to) => {
                    out.sessions_elsewhere += 1
                }
                _ => {}
            }
        }
        out.retained += live() - at + frame_bytes;
        if signed && n.vb_rejected() == rejected {
            out.verified += 1;
        }
    }
    for _ in 0..SETTLE_TICKS {
        now = now.checked_add(Duration::from_millis(100)).unwrap();
        let at = live();
        n.handle(Input::Tick, now);
        while n.poll_output().is_some() {}
        out.retained += live() - at;
    }
    *clock = now;

    assert!(
        out.retained <= HEAP_GROWTH_MAX,
        "{FRAMES} hostile frames left {} bytes of heap in the node",
        out.retained
    );
    assert!(
        sends <= SENDS_PER_FRAME_MAX * FRAMES,
        "{FRAMES} hostile frames made the node send {sends} frames"
    );
    let p = n.swarm();
    assert!(p.buffered_segments() <= 64, "{}", p.buffered_segments());
    assert!(n.passive_len() <= n_passive_max(n), "{}", n.passive_len());
    assert!(n.dht_contacts() <= 256 * 20, "{}", n.dht_contacts());
    // One registration per identity, and a guardian holds its own.
    assert!(
        n.dht_registrations() <= sources.len() + 1,
        "{}",
        n.dht_registrations()
    );
    for t in n.trees() {
        assert!(t.children.len() <= sources.len());
    }
    out
}

/// The Passive Set holds `c_p` records, plus the protected ones: the source and one
/// parent per tree.
fn n_passive_max(n: &Node) -> usize {
    Params::for_simulation().c_p + n.trees().len() + 1
}

fn viewer(params: &Params) -> Node {
    node(Role::Viewer { top_layer: 2 }, StreamId([0x5A; 32]), params)
}

fn publisher(params: &Params) -> Node {
    node(
        Role::Publisher {
            ladder: Ladder::reference(),
            forest_size: 3,
        },
        StreamId::ZERO,
        params,
    )
}

#[test]
fn one_address_without_a_session_cannot_break_a_viewer() {
    let params = Params::for_simulation();
    let mut n = viewer(&params);
    let out = flood(
        &mut n,
        &mut Instant::default(),
        &attackers(1, &params),
        1,
        false,
    );
    assert!(
        out.verified > 0,
        "no forged frame passed validation: {out:?}"
    );
}

#[test]
fn one_address_without_a_session_cannot_break_a_publisher() {
    let params = Params::for_simulation();
    let mut n = publisher(&params);
    let out = flood(
        &mut n,
        &mut Instant::default(),
        &attackers(1, &params),
        2,
        false,
    );
    assert!(
        out.verified > 0,
        "no forged frame passed validation: {out:?}"
    );
}

/// Plain UDP carries no proof of the source address, so each frame can name a new one.
#[test]
fn many_addresses_without_a_session_cannot_break_a_node() {
    let params = Params::for_simulation();
    let sources = attackers(512, &params);
    for (seed, mut n) in [(3, viewer(&params)), (4, publisher(&params))] {
        let out = flood(&mut n, &mut Instant::default(), &sources, seed, false);
        assert!(
            out.verified > 0,
            "no forged frame passed validation: {out:?}"
        );
    }
}

/// A session proves a key, not good intent: the same frames from peers that hold one.
#[test]
fn peers_with_a_session_cannot_break_a_node() {
    let params = Params::for_simulation();
    let sources = attackers(16, &params);
    for (seed, mut n) in [(8, viewer(&params)), (9, publisher(&params))] {
        flood(&mut n, &mut Instant::default(), &sources, seed, true);
    }
}

/// Each flood must leave no more than the one before it, and no orphan block
/// outlives the settle time.
#[test]
fn state_left_by_a_flood_does_not_grow_with_its_length() {
    let params = Params::for_simulation();
    let sources = attackers(512, &params);
    for mut n in [viewer(&params), publisher(&params)] {
        let mut clock = Instant::ZERO;
        let first = flood(&mut n, &mut clock, &sources, 5, false);
        let second = flood(&mut n, &mut clock, &sources, 6, false);
        let third = flood(&mut n, &mut clock, &sources, 7, false);
        assert_eq!(n.swarm().orphan_count(), 0);
        assert!(
            third.retained <= 64 * 1024,
            "heap grows flood after flood: {first:?} {second:?} {third:?}"
        );
    }
}

/// SECURITY: A frame from an address with no session must not make the node open a
///           session with a third address. The node is then a reflector.
#[test]
fn frames_without_a_session_open_no_session_elsewhere() {
    let params = Params::for_simulation();
    let sources = attackers(4, &params);
    for mut n in [viewer(&params), publisher(&params)] {
        let out = flood(&mut n, &mut Instant::default(), &sources, 10, false);
        assert_eq!(out.sessions_elsewhere, 0, "{out:?}");
    }
}
