//! Proptest strategies for every [`Frame`] variant, over the full range of values
//! each layout carries. The `bs-core` hostile-input test includes this file by path.

#![allow(dead_code)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use bs_wire::frames::*;
use bs_wire::*;
use bytes::Bytes;
use proptest::prelude::*;

pub fn arb_hash() -> impl Strategy<Value = Hash> {
    any::<[u8; 32]>().prop_map(Hash)
}
pub fn arb_node_id() -> impl Strategy<Value = NodeId> {
    any::<[u8; 32]>().prop_map(NodeId)
}
pub fn arb_stream_id() -> impl Strategy<Value = StreamId> {
    any::<[u8; 32]>().prop_map(StreamId)
}
pub fn arb_sig() -> impl Strategy<Value = SignatureBytes> {
    any::<[u8; 64]>().prop_map(SignatureBytes)
}
pub fn arb_signer() -> impl Strategy<Value = (PublicKeyBytes, u64)> {
    (any::<[u8; 32]>(), any::<u64>()).prop_map(|(k, n)| (PublicKeyBytes(k), n))
}
pub fn arb_tree() -> impl Strategy<Value = TreeId> {
    any::<u8>().prop_map(TreeId)
}
pub fn arb_segment() -> impl Strategy<Value = SegmentSeq> {
    prop_oneof![
        any::<u32>(),
        0u32..4,
        Just(u32::MAX),
        Just(u32::MAX - 1),
        Just(1 << 31)
    ]
    .prop_map(SegmentSeq)
}
pub fn arb_block() -> impl Strategy<Value = BlockIndex> {
    any::<u16>().prop_map(BlockIndex)
}
pub fn arb_class() -> impl Strategy<Value = NodeClass> {
    prop_oneof![
        Just(NodeClass::Relay),
        Just(NodeClass::Leaf),
        Just(NodeClass::LeafPrivate)
    ]
}
pub fn arb_flags() -> impl Strategy<Value = PeerFlags> {
    (0u8..3, 0u8..8).prop_map(|(reach, bits)| PeerFlags::from_byte(reach | (bits << 2)).unwrap())
}
pub fn arb_addr() -> impl Strategy<Value = WireAddr> {
    prop_oneof![
        (any::<[u8; 4]>(), any::<u16>())
            .prop_map(|(ip, p)| WireAddr(SocketAddr::new(Ipv4Addr::from(ip).into(), p))),
        (any::<[u8; 16]>(), any::<u16>())
            .prop_map(|(ip, p)| WireAddr(SocketAddr::new(Ipv6Addr::from(ip).into(), p))),
    ]
}
pub fn arb_vb() -> BoxedStrategy<ValidationBlock> {
    (
        arb_node_id(),
        any::<[u8; 32]>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        arb_sig(),
    )
        .prop_map(|(node_id, pk, s, d, t, sig)| ValidationBlock {
            node_id,
            public_key: PublicKeyBytes(pk),
            static_nonce: s,
            dynamic_nonce: d,
            timestamp_us: t,
            signature: sig,
        })
        .boxed()
}
pub fn arb_reason() -> impl Strategy<Value = DisconnectReason> {
    (1u8..=0x0C).prop_map(|c| DisconnectReason::from_code(c).unwrap())
}
pub fn arb_mapping() -> impl Strategy<Value = TreeMappingEntry> {
    (
        arb_tree(),
        any::<u8>(),
        any::<u8>(),
        any::<u8>(),
        any::<u8>(),
        any::<u16>(),
    )
        .prop_map(|(t, l, si, sc, p, b)| TreeMappingEntry {
            tree_id: t,
            layer: l,
            stripe_index: si,
            stripe_count: sc,
            priority: p,
            bitrate_kbps: b,
        })
}
pub fn arb_peer_record() -> BoxedStrategy<PeerRecord> {
    (
        arb_node_id(),
        arb_class(),
        any::<u8>(),
        arb_flags(),
        arb_addr(),
    )
        .prop_map(|(n, c, t, f, a)| PeerRecord {
            node_id: n,
            node_class: c,
            assigned_trees: TreeSet(t),
            flags: f,
            addr: a,
        })
        .boxed()
}

/// RULE: The decoder rejects a body whose layer sums pass the `BlockCount` and
///       `ChunkByteLength` fields, so each layer count stays below 1/8 of the field.
pub fn arb_manifest_body() -> BoxedStrategy<ManifestBody> {
    (
        arb_stream_id(),
        arb_segment(),
        any::<u8>(),
        any::<u8>(),
        any::<u64>(),
        arb_hash(),
        any::<u8>(),
        prop::collection::vec((0u16..8192, 0u32..(1 << 29)), 0..8),
    )
        .prop_map(|(sid, seg, ci, cc, ts, root, v, layers)| ManifestBody {
            stream_id: sid,
            segment: seg,
            chunk_index: ci,
            chunk_count: cc,
            timestamp_us: ts,
            merkle_root: root,
            slicing_matrix_version: v,
            layer_block_counts: layers.iter().map(|(n, _)| *n).collect(),
            layer_byte_lengths: layers.iter().map(|(_, b)| *b).collect(),
        })
        .boxed()
}

pub fn arb_stream_record() -> BoxedStrategy<StreamRecord> {
    (
        (
            any::<[u8; 32]>(),
            any::<u32>(),
            any::<bool>(),
            any::<u8>(),
            any::<u32>(),
            any::<u32>(),
            arb_segment(),
            arb_hash(),
        ),
        (
            any::<u64>(),
            arb_segment(),
            any::<u32>(),
            arb_hash(),
            prop::collection::vec(arb_mapping(), 0..10),
            prop::collection::vec(arb_mapping(), 0..10),
            arb_sig(),
        ),
    )
        .prop_map(
            |((pk, mv, mdc, log2, swarm, relays, edge, edge_hash), rest)| {
                let (edge_ts, effective, dv, dh, trees, trees_next, signature) = rest;
                StreamRecord {
                    publisher_pubkey: PublicKeyBytes(pk),
                    manifest_version: mv,
                    slicing_mode: if mdc {
                        SlicingMode::Mdc
                    } else {
                        SlicingMode::SvcSpatial
                    },
                    register_sample_log2: log2,
                    swarm_size: swarm,
                    relay_count: relays,
                    live_edge_segment: edge,
                    live_edge_manifest_hash: edge_hash,
                    live_edge_timestamp_us: edge_ts,
                    effective_segment: effective,
                    descriptor_version: dv,
                    descriptor_hash: dh,
                    trees,
                    trees_next,
                    signature,
                }
            },
        )
        .boxed()
}

pub fn arb_receipt() -> BoxedStrategy<ProofOfUpload> {
    (
        (
            arb_segment(),
            arb_tree(),
            0u8..4,
            any::<u8>(),
            prop::collection::vec(any::<u8>(), 0..=ProofOfUpload::MAX_BITMAP),
            any::<u16>(),
        ),
        (
            any::<u8>(),
            arb_class(),
            arb_hash(),
            arb_node_id(),
            arb_node_id(),
            any::<u64>(),
            arb_sig(),
        ),
    )
        .prop_map(
            |((segment, tree_id, rx, loss_rate, bitmap, k_avail), rest)| {
                let (assigned, node_class, stream_key, uploader, downloader, ts, signature) = rest;
                ProofOfUpload {
                    segment,
                    tree_id,
                    rx_flags: RxFlags::from_byte(rx).unwrap(),
                    loss_rate,
                    bitmap: Bytes::from(bitmap),
                    k_avail,
                    assigned_trees: TreeSet(assigned),
                    node_class,
                    stream_key,
                    uploader,
                    downloader,
                    timestamp_us: ts,
                    signature,
                }
            },
        )
        .boxed()
}

pub fn arb_rank_proof() -> BoxedStrategy<RankProof> {
    (
        any::<u32>(),
        arb_segment(),
        arb_hash(),
        arb_node_id(),
        arb_sig(),
        arb_segment(),
        any::<u8>(),
    )
        .prop_flat_map(|(count, commit, root, prover, signature, nonce, chunk)| {
            let pair = (
                arb_receipt(),
                prop::option::of(arb_receipt()),
                prop::collection::vec(arb_signer(), 0..3),
                prop::collection::vec(arb_hash(), RankProof::path_len(count)),
            )
                .prop_map(|(left, right, signers, path)| RankPair {
                    left,
                    right,
                    signers,
                    path,
                });
            prop::collection::vec(pair, 0..=consts::RANK_PROOF_PAIRS as usize).prop_map(
                move |pairs| RankProof {
                    receipt_count: count,
                    commit_segment: commit,
                    root,
                    prover,
                    signature,
                    nonce_segment: nonce,
                    nonce_chunk: chunk,
                    pairs,
                },
            )
        })
        .boxed()
}

pub fn arb_accusation() -> BoxedStrategy<Accusation> {
    (
        arb_node_id(),
        any::<bool>(),
        arb_receipt(),
        arb_receipt(),
        prop::collection::vec(arb_signer(), 0..3),
        any::<u64>(),
        arb_sig(),
    )
        .prop_map(
            |(suspect, pair, first, second, signers, ts, signature)| Accusation {
                suspect,
                evidence_type: if pair {
                    EvidenceType::SymmetricTreePair
                } else {
                    EvidenceType::Equivocation
                },
                first,
                second,
                signers,
                timestamp_us: ts,
                signature,
            },
        )
        .boxed()
}

pub fn arb_layer() -> impl Strategy<Value = LayerDescriptor> {
    (
        any::<[u8; 4]>(),
        any::<u16>(),
        any::<u16>(),
        any::<u32>(),
        any::<u16>(),
        prop::collection::vec(any::<u8>(), 0..200),
    )
        .prop_map(
            |(codec_tag, width, height, fps, kbps, init)| LayerDescriptor {
                codec_tag,
                width,
                height,
                frame_rate_milli: fps,
                bitrate_kbps: kbps,
                init_data: Bytes::from(init),
            },
        )
}

fn is_v4(r: &PeerRecord) -> bool {
    r.addr.0.is_ipv4()
}

/// RULE: A response with one IPv4 and two IPv6 records is as long as a request, and
///       the decoder then reads a request. `find_response_as_long_as_a_request`
///       covers that shape, so the strategy leaves it out.
pub fn arb_find() -> BoxedStrategy<FindFrame> {
    prop_oneof![
        (arb_vb(), arb_node_id()).prop_map(|(validation, target)| FindFrame::Request(
            FindRequest { validation, target }
        )),
        (
            arb_node_id(),
            prop::collection::vec(arb_peer_record(), 0..=consts::MAX_GET_PEERS_RECORDS)
        )
            .prop_filter("as long as a request", |(_, v)| {
                !(v.len() == 3 && v.iter().filter(|r| is_v4(r)).count() == 1)
            })
            .prop_map(|(responder, v)| FindFrame::Response(FindResponse {
                responder,
                result: FindResult::Nodes(v),
            })),
        (arb_node_id(), arb_stream_record()).prop_map(|(responder, s)| FindFrame::Response(
            FindResponse {
                responder,
                result: FindResult::Value(Box::new(s)),
            }
        )),
    ]
    .boxed()
}

fn pre_session() -> BoxedStrategy<Frame> {
    prop_oneof![
        (arb_vb(), arb_stream_id()).prop_map(|(validation, stream_id)| Frame::Ping(Ping {
            validation,
            stream_id
        })),
        (arb_vb(), arb_addr()).prop_map(|(validation, reflected)| Frame::Pong(Pong {
            validation,
            reflected
        })),
        (arb_vb(), arb_stream_id(), arb_class()).prop_map(|(validation, stream_id, node_class)| {
            Frame::Join(Join {
                validation,
                stream_id,
                node_class,
            })
        }),
        (arb_vb(), arb_stream_id(), arb_tree()).prop_map(|(validation, stream_id, tree_id)| {
            Frame::Probe(Probe {
                validation,
                stream_id,
                tree_id,
            })
        }),
        (
            arb_node_id(),
            any::<u16>(),
            any::<u16>(),
            any::<u8>(),
            arb_class(),
            arb_flags(),
            0u8..3,
            any::<u8>(),
            arb_segment()
        )
            .prop_map(
                |(sender, k_avail, reliability, hop_count, c, f, ts, at, edge)| {
                    Frame::ProbeResponse(ProbeResponse {
                        sender,
                        k_avail,
                        reliability,
                        hop_count,
                        node_class: c,
                        flags: f,
                        tree_state: match ts {
                            0 => TreeState::Serving,
                            1 => TreeState::Warming,
                            _ => TreeState::Unparented,
                        },
                        assigned_trees: TreeSet(at),
                        live_edge: edge,
                    })
                }
            ),
    ]
    .boxed()
}

fn control() -> BoxedStrategy<Frame> {
    prop_oneof![
        (
            arb_node_id(),
            any::<bool>(),
            arb_tree(),
            arb_class(),
            any::<u8>()
        )
            .prop_map(|(sender, high, tree_id, node_class, at)| Frame::Neighbor(
                Neighbor {
                    sender,
                    priority: if high { Priority::High } else { Priority::Low },
                    tree_id,
                    node_class,
                    assigned_trees: TreeSet(at),
                }
            )),
        (
            arb_node_id(),
            any::<bool>(),
            arb_tree(),
            any::<u8>(),
            any::<bool>()
        )
            .prop_map(
                |(sender, join, tree_id, hop_depth, pending)| Frame::Accepted(Accepted {
                    sender,
                    accepted_type: if join {
                        AcceptedType::Join
                    } else {
                        AcceptedType::Neighbor
                    },
                    tree_id,
                    hop_depth,
                    pending,
                })
            ),
        (arb_node_id(), arb_reason(), arb_tree()).prop_map(|(sender, reason, tree_id)| {
            Frame::Disconnect(Disconnect {
                sender,
                reason,
                tree_id,
            })
        }),
        (arb_tree(), arb_reason(), any::<bool>(), arb_segment()).prop_map(
            |(tree_id, reason, all, deadline)| Frame::DrainNotice(DrainNotice {
                tree_id,
                reason,
                scope: if all {
                    DrainScope::AllChildren
                } else {
                    DrainScope::ThisChild
                },
                deadline,
            })
        ),
        (arb_stream_id(), arb_segment(), any::<u64>(), arb_sig()).prop_map(
            |(stream_id, final_segment, timestamp_us, signature)| Frame::StreamEnd(StreamEnd {
                stream_id,
                final_segment,
                timestamp_us,
                signature,
            })
        ),
        (0u8..3).prop_map(|c| Frame::ChokeState(match c {
            0 => ChokeState::Choke,
            1 => ChokeState::Unchoke,
            _ => ChokeState::UnchokeOptimistic,
        })),
        (arb_segment(), any::<u8>()).prop_map(|(segment, c)| Frame::ManifestRequest(
            ManifestRequest {
                segment,
                selector: match c {
                    0xFF => ManifestSelector::AllChunks,
                    0xFE => ManifestSelector::PendingUpdate,
                    0xFD => ManifestSelector::Descriptor,
                    c => ManifestSelector::Chunk(c),
                },
            }
        )),
        (
            arb_segment(),
            arb_block(),
            any::<u8>(),
            any::<u16>(),
            any::<bool>()
        )
            .prop_map(|(segment, block, missing_symbols, urgency_ms, want)| {
                Frame::PullRequest(PullRequest {
                    segment,
                    block,
                    missing_symbols,
                    urgency_ms,
                    broadcast_want: want,
                })
            }),
        (arb_node_id(), any::<u16>(), arb_tree(), any::<u8>()).prop_map(
            |(target, target_port, tree_id, bind_flags)| Frame::RelayProposal(RelayProposal {
                target,
                target_port,
                tree_id,
                bind_flags,
            })
        ),
        (arb_node_id(), arb_node_id(), arb_tree(), any::<u8>()).prop_map(
            |(client_a, client_b, tree_id, bind_flags)| Frame::RelayBind(RelayBind {
                client_a,
                client_b,
                tree_id,
                bind_flags,
            })
        ),
    ]
    .boxed()
}

fn media() -> BoxedStrategy<Frame> {
    prop_oneof![
        (arb_manifest_body(), arb_sig())
            .prop_map(|(body, signature)| Frame::Manifest(Manifest { body, signature })),
        (
            arb_manifest_body(),
            arb_segment(),
            prop::collection::vec(arb_mapping(), 0..10),
            arb_sig()
        )
            .prop_map(|(body, effective_segment, trees, signature)| {
                Frame::ManifestUpdate(ManifestUpdate {
                    body,
                    effective_segment,
                    trees,
                    signature,
                })
            }),
        (
            arb_segment(),
            arb_block(),
            any::<u8>(),
            prop::collection::vec(arb_hash(), 0..20)
        )
            .prop_map(|(segment, block, sender_hop_depth, siblings)| {
                Frame::BlockProof(BlockProof {
                    segment,
                    block,
                    sender_hop_depth,
                    siblings,
                })
            }),
        (
            arb_segment(),
            arb_block(),
            any::<u16>(),
            prop::collection::vec(any::<u8>(), consts::SYMBOL_SIZE)
        )
            .prop_map(
                |(segment, block, esi, p)| Frame::RaptorQSymbol(RaptorQSymbol {
                    segment,
                    block,
                    esi,
                    payload: Bytes::from(p),
                })
            ),
        (
            arb_segment(),
            arb_block(),
            prop::collection::vec(arb_hash(), 0..20),
            prop::collection::vec(any::<u8>(), 0..1500)
        )
            .prop_map(|(segment, block, siblings, d)| {
                Frame::BlockTransmission(BlockTransmission {
                    segment,
                    block,
                    siblings,
                    data: Bytes::from(d),
                })
            }),
        (
            arb_segment(),
            arb_block(),
            prop::collection::vec(any::<u8>(), 0..600)
        )
            .prop_map(|(segment, start, bits)| {
                Frame::BufferStateBitfield(BufferStateBitfield {
                    segment,
                    start,
                    bits: Bytes::from(bits),
                })
            }),
        (
            arb_stream_id(),
            any::<u32>(),
            arb_segment(),
            0usize..4,
            0usize..4,
            prop::collection::vec(arb_layer(), 0..6),
            arb_sig()
        )
            .prop_map(
                |(stream_id, version, effective_segment, ct, lm, layers, sig)| {
                    Frame::StreamDescriptor(StreamDescriptor {
                        stream_id,
                        version,
                        effective_segment,
                        content_type: [
                            ContentType::VideoCmaf,
                            ContentType::VideoAnnexB,
                            ContentType::Audio,
                            ContentType::Opaque,
                        ][ct],
                        layer_mode: [
                            LayerMode::SvcSpatial,
                            LayerMode::SvcTemporal,
                            LayerMode::Simulcast,
                            LayerMode::Independent,
                        ][lm],
                        layers,
                        signature: sig,
                    })
                }
            ),
    ]
    .boxed()
}

fn discovery() -> BoxedStrategy<Frame> {
    prop_oneof![
        (
            arb_stream_id(),
            arb_vb(),
            any::<u16>(),
            arb_class(),
            any::<u8>(),
            arb_flags(),
            arb_sig()
        )
            .prop_map(
                |(stream_id, validation, port, node_class, at, flags, sig)| {
                    Frame::RegisterPeer(RegisterPeer {
                        stream_id,
                        validation,
                        port,
                        node_class,
                        assigned_trees: TreeSet(at),
                        flags,
                        signature: sig,
                    })
                }
            ),
        (
            arb_vb(),
            arb_stream_id(),
            any::<u8>(),
            any::<u8>(),
            any::<bool>()
        )
            .prop_map(|(validation, stream_id, starved, wanted, relay)| {
                Frame::GetPeers(GetPeersFrame::Request(GetPeers {
                    validation,
                    stream_id,
                    starved_trees: TreeSet(starved),
                    wanted_trees: TreeSet(wanted),
                    want_relay_capable: relay,
                }))
            }),
        (
            arb_node_id(),
            any::<bool>(),
            prop::collection::vec(arb_peer_record(), 0..=consts::MAX_GET_PEERS_RECORDS),
            prop::option::of(arb_stream_record())
        )
            .prop_map(|(guardian, sampled, records, stream_record)| {
                Frame::GetPeers(GetPeersFrame::Response(GetPeersResponse {
                    guardian,
                    sampled,
                    records,
                    stream_record,
                }))
            }),
        arb_find().prop_map(Frame::FindNode),
        arb_find().prop_map(Frame::FindValue),
        (arb_vb(), arb_stream_record()).prop_map(|(validation, record)| Frame::StoreRecord(
            StoreRecord {
                validation,
                record: Box::new(record),
            }
        )),
        (
            arb_node_id(),
            any::<bool>(),
            any::<u8>(),
            any::<u16>(),
            any::<u32>(),
            any::<u32>(),
            any::<[u16; ACK_TREES]>(),
            any::<[u16; ACK_TREES]>()
        )
            .prop_map(
                |(guardian, accepted, resp_flags, q, active, relays, per, starved)| {
                    Frame::StoreRecordAck(StoreRecordAck {
                        guardian,
                        accepted,
                        resp_flags,
                        query_count: q,
                        active_count: active,
                        relay_count: relays,
                        per_tree_relay: per,
                        starved,
                    })
                }
            ),
        (
            arb_vb(),
            arb_node_id(),
            arb_stream_id(),
            proptest::option::of(arb_addr())
        )
            .prop_map(|(validation, target, stream_id, local)| {
                Frame::PunchRequest(PunchFrame::Request(PunchRequest {
                    validation,
                    target,
                    stream_id,
                    local,
                }))
            }),
        (
            arb_vb(),
            arb_peer_record(),
            arb_stream_id(),
            proptest::option::of(arb_addr())
        )
            .prop_map(|(validation, requester, stream_id, local)| {
                Frame::PunchRequest(PunchFrame::Forward(PunchForward {
                    validation,
                    requester,
                    stream_id,
                    local,
                }))
            }),
    ]
    .boxed()
}

fn membership_and_incentive() -> BoxedStrategy<Frame> {
    prop_oneof![
        (arb_peer_record(), any::<u8>(), any::<u8>()).prop_map(|(origin, ttl, pr_gossip)| {
            Frame::ForwardJoin(ForwardJoin {
                origin,
                ttl,
                pr_gossip,
            })
        }),
        (
            arb_node_id(),
            any::<u8>(),
            any::<u8>(),
            prop::collection::vec(arb_peer_record(), 0..30)
        )
            .prop_map(|(origin, ttl, wanted, records)| Frame::Shuffle(Shuffle {
                origin,
                ttl,
                wanted_trees: TreeSet(wanted),
                records,
            })),
        (
            arb_node_id(),
            any::<u32>(),
            any::<u8>(),
            prop::collection::vec(arb_peer_record(), 0..30),
            arb_hash()
        )
            .prop_map(|(sender, sequence, wanted, records, hmac)| {
                Frame::GossipExchange(GossipExchange {
                    sender,
                    sequence,
                    wanted_trees: TreeSet(wanted),
                    records,
                    hmac,
                })
            }),
        arb_receipt().prop_map(Frame::ProofOfUpload),
        arb_rank_proof().prop_map(Frame::RankProof),
        (
            arb_node_id(),
            arb_signer(),
            prop::option::of(arb_rank_proof()),
            prop::collection::vec(arb_accusation(), 0..=consts::MAX_ACCUSATIONS as usize)
        )
            .prop_map(|(accuser, accuser_key, rank_proof, accusations)| {
                Frame::AuditGossip(AuditGossip {
                    accuser,
                    accuser_key,
                    rank_proof: rank_proof.map(Box::new),
                    accusations,
                })
            }),
        prop::collection::vec(any::<u8>(), 0..300).prop_map(|p| Frame::Raw {
            frame_type: FrameType::ROSTER,
            payload: Bytes::from(p),
        }),
    ]
    .boxed()
}

/// COOKIE, and COOKIE_ECHO around a plain-UDP frame.
fn cookies() -> BoxedStrategy<Frame> {
    let plain = prop_oneof![pre_session(), discovery()]
        .prop_filter("the inner frame travels on plain UDP", |f| {
            f.frame_type().transport() == Transport::PreSessionUdp
        });
    prop_oneof![
        any::<[u8; 8]>().prop_map(|c| Frame::Cookie(Cookie(c))),
        (any::<[u8; 8]>(), plain).prop_map(|(c, inner)| {
            Frame::CookieEcho(CookieEcho {
                cookie: Cookie(c),
                inner: Box::new(inner),
            })
        }),
    ]
    .boxed()
}

/// Any frame the codec can carry. Each of the six groups has equal weight.
pub fn arb_frame() -> BoxedStrategy<Frame> {
    prop_oneof![
        cookies(),
        pre_session(),
        control(),
        media(),
        discovery(),
        membership_and_incentive(),
    ]
    .boxed()
}
