//! Adversarial tests of the decoder: every byte an untrusted peer sends passes
//! through `Frame::from_slice` first. Spec: Appendix D.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeSet;

use bs_wire::frames::*;
use bs_wire::*;
use common::*;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;

thread_local! {
    // RULE: The initial value is a constant, so the first access in `alloc` does not allocate.
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

/// Counts the bytes each thread requests. Tests run on parallel threads, so a
/// process-wide counter cannot attribute a request to one decode call.
struct CountingAllocator;

fn note(bytes: usize) {
    let _ = ALLOCATED.try_with(|a| a.set(a.get().saturating_add(bytes)));
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        System.alloc(layout)
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        System.alloc_zeroed(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

/// Run `f` and return its result with the bytes the thread requested meanwhile.
fn allocated_by<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let before = ALLOCATED.with(Cell::get);
    let r = f();
    (r, ALLOCATED.with(Cell::get) - before)
}

/// Heap bytes one decode can request, for an input of `len` bytes.
///
/// SECURITY: The bound has no term for a count or length field. A decoder that
///           reserves memory from a declared count before the bytes arrive fails.
fn budget(len: usize) -> usize {
    ALLOC_FACTOR * len + ALLOC_SLACK
}
/// Nested layouts copy their body once per level, and decoded records are wider
/// in memory than on the wire.
const ALLOC_FACTOR: usize = 8;
/// One-byte counts reserve at most 255 elements before the first element is read.
const ALLOC_SLACK: usize = 32 * 1024;

fn decode_counted(bytes: &[u8]) -> Result<Frame, WireError> {
    let (r, allocated) = allocated_by(|| Frame::from_slice(bytes));
    assert!(
        allocated <= budget(bytes.len()),
        "decode of {} bytes requested {allocated} bytes of heap (type {:#04x})",
        bytes.len(),
        bytes.get(1).copied().unwrap_or(0),
    );
    r
}

/// A decoded frame encodes again, and the second encoding decodes to the same frame.
fn assert_stable(frame: &Frame, input_len: usize) {
    let bytes = frame.to_bytes().expect("a decoded frame fits a frame");
    assert!(bytes.len() <= input_len, "the encoding grew past its input");
    assert_eq!(Frame::from_slice(&bytes).as_ref(), Ok(frame));
}

fn sample<S: Strategy>(strategy: &S, runner: &mut TestRunner) -> S::Value {
    strategy.new_tree(runner).unwrap().current()
}

/// A registered header in front of `payload`, with the true payload length.
fn framed(ty: FrameType, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![PROTOCOL_VERSION, ty as u8];
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn arb_type() -> impl Strategy<Value = FrameType> {
    (0..FrameType::ALL.len()).prop_map(|i| FrameType::ALL[i])
}

/// Bytes an attacker sends: noise, a valid header over noise, and a valid frame
/// with a few bytes changed.
fn arb_wire_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        1 => prop::collection::vec(any::<u8>(), 0..512),
        4 => (arb_type(), prop::collection::vec(any::<u8>(), 0..2048))
            .prop_map(|(ty, p)| framed(ty, &p)),
        2 => (arb_type(), any::<u8>(), 0usize..2048)
            .prop_map(|(ty, fill, n)| framed(ty, &vec![fill; n])),
        4 => (
            arb_frame(),
            prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4)
        )
            .prop_map(|(f, edits)| {
                let mut b = f.to_bytes().unwrap().to_vec();
                for (at, value) in edits {
                    let i = at.index(b.len());
                    b[i] = value;
                }
                b
            }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// Appendix D: `decode(encode(f)) == f` for every frame type.
    #[test]
    fn every_frame_type_roundtrips(frame in arb_frame()) {
        let bytes = frame.to_bytes().unwrap();
        prop_assert_eq!(bytes.len(), FrameHeader::LEN + frame.payload_len());
        let back = decode_counted(&bytes).unwrap();
        prop_assert_eq!(&back, &frame);
        prop_assert_eq!(back.to_bytes().unwrap(), bytes);
    }

    /// No input makes the decoder panic or reserve memory the input does not pay for.
    #[test]
    fn arbitrary_bytes_decode_within_budget(bytes in arb_wire_bytes()) {
        if let Ok(frame) = decode_counted(&bytes) {
            assert_stable(&frame, bytes.len());
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Every strict prefix of a valid encoding is an error, and every one-byte
    /// change is an error or a frame that encodes again.
    #[test]
    fn prefixes_and_mutations_fail_cleanly(frame in arb_frame(), xor in 1u8..=255) {
        let bytes = frame.to_bytes().unwrap();
        for cut in 0..bytes.len() {
            prop_assert!(decode_counted(&bytes[..cut]).is_err(), "prefix of {cut} bytes decoded");
        }
        let mut mutated = bytes.to_vec();
        for i in 0..mutated.len() {
            for mask in [xor, 0xFF] {
                mutated[i] ^= mask;
                if let Ok(f) = decode_counted(&mutated) {
                    assert_stable(&f, mutated.len());
                }
                mutated[i] ^= mask;
            }
        }
    }
}

/// Each registered type over uniform payloads: every count and length field reads
/// the fill value, so `0xFF` declares the largest count each layout can express.
#[test]
fn hostile_counts_are_rejected_before_allocation() {
    for ty in FrameType::ALL {
        for fill in [0x00, 0x01, 0x02, 0x04, 0x7F, 0x80, 0xFF] {
            for len in 0..=600 {
                let bytes = framed(*ty, &vec![fill; len]);
                if let Ok(frame) = decode_counted(&bytes) {
                    assert_stable(&frame, bytes.len());
                }
            }
        }
    }
}

/// A 12-byte BLOCK_TRANSMISSION that declares 65535 proof hashes.
#[test]
fn block_transmission_proof_length_is_checked_against_the_payload() {
    let mut payload = vec![0u8; 6];
    payload.extend_from_slice(&u16::MAX.to_be_bytes());
    let bytes = framed(FrameType::BLOCK_TRANSMISSION, &payload);
    assert!(matches!(
        decode_counted(&bytes),
        Err(WireError::Truncated { .. })
    ));
}

/// The header length field is 16 bits, so no frame declares more than 65535 bytes.
/// A declared length past the input is `Truncated` before any copy.
#[test]
fn declared_payload_length_is_checked_before_the_copy() {
    let bytes = [PROTOCOL_VERSION, FrameType::ROSTER as u8, 0xFF, 0xFF];
    let (r, allocated) = allocated_by(|| Frame::from_slice(&bytes));
    assert!(matches!(r, Err(WireError::Truncated { needed: 65535, .. })));
    assert_eq!(allocated, 0);
}

/// The strategies reach every code of Appendix D §D.3, both directions of the
/// frames that share a code included.
#[test]
fn strategies_cover_the_registry() {
    let mut runner = TestRunner::deterministic();
    let strategy = arb_frame();
    let mut types = BTreeSet::new();
    let mut shapes = BTreeSet::new();
    for _ in 0..4000 {
        let f = sample(&strategy, &mut runner);
        types.insert(f.frame_type() as u8);
        shapes.insert(match &f {
            Frame::GetPeers(GetPeersFrame::Request(_)) => "get_peers request",
            Frame::GetPeers(GetPeersFrame::Response(_)) => "get_peers response",
            Frame::FindNode(FindFrame::Request(_)) => "find request",
            Frame::FindNode(FindFrame::Response(_)) => "find response",
            Frame::PunchRequest(PunchFrame::Request(_)) => "punch request",
            Frame::PunchRequest(PunchFrame::Forward(_)) => "punch forward",
            _ => "",
        });
    }
    let all: BTreeSet<u8> = FrameType::ALL.iter().map(|t| *t as u8).collect();
    assert_eq!(types, all);
    assert_eq!(shapes.len(), 7);
}

/// A FIND response with one IPv4 and two IPv6 contacts is `FindRequest::LEN` bytes
/// long, and the decoder tells the two directions apart by length alone.
#[test]
#[ignore = "codec ambiguity: this FIND response decodes as a request; the fix needs the direction"]
fn find_response_as_long_as_a_request() {
    let mut runner = TestRunner::deterministic();
    let record = arb_peer_record();
    let mut v4 = sample(&record, &mut runner);
    v4.addr = WireAddr("192.0.2.1:9".parse().unwrap());
    let mut v6 = sample(&record, &mut runner);
    v6.addr = WireAddr("[2001:db8::1]:9".parse().unwrap());
    let frame = Frame::FindNode(FindFrame::Response(FindResponse {
        responder: NodeId([7; 32]),
        result: FindResult::Nodes(vec![v4, v6, v6]),
    }));
    let bytes = frame.to_bytes().unwrap();
    assert_eq!(frame.payload_len(), FindRequest::LEN);
    assert_eq!(Frame::from_slice(&bytes), Ok(frame));
}
