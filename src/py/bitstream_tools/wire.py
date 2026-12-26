"""Independent decoder for BitStream wire frames.

Written from the byte diagrams in protocol/appendix_d_frame_registry.md and the
chapter layouts it references, NOT from the Rust code, so that the two
implementations cross-check each other against the golden vectors.

All integers are big-endian. Every frame is [Version 1][Type 1][PayloadLen 2]
followed by PayloadLen bytes. Pre-session UDP frames carry the 152-byte
validation block immediately after the header.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

PROTOCOL_VERSION = 0x01

FRAME_NAMES = {
    0x01: "PING", 0x02: "PONG", 0x03: "JOIN", 0x04: "STREAM_END", 0x05: "NEIGHBOR",
    0x06: "SHUFFLE", 0x07: "DISCONNECT", 0x08: "ACCEPTED", 0x09: "FORWARD_JOIN",
    0x0A: "REGISTER_PEER", 0x0B: "GET_PEERS", 0x0C: "FIND_NODE", 0x0D: "FIND_VALUE",
    0x0E: "PROBE", 0x0F: "PROBE_RESPONSE", 0x10: "BLOCK_TRANSMISSION", 0x11: "MANIFEST",
    0x12: "RAPTORQ_SYMBOL", 0x13: "BLOCK_PROOF", 0x14: "GOSSIP_EXCHANGE",
    0x15: "BUFFER_STATE_BITFIELD", 0x16: "PULL_REQUEST", 0x17: "MANIFEST_UPDATE",
    0x18: "ROSTER", 0x19: "RANK_PROOF", 0x1A: "STORE_RECORD", 0x1B: "STORE_RECORD_ACK",
    0x1C: "PUNCH_REQUEST", 0x1D: "MANIFEST_REQUEST", 0x1E: "DRAIN_NOTICE",
    0x1F: "STREAM_DESCRIPTOR",
    0x20: "PROOF_OF_UPLOAD", 0x21: "CHOKE_STATE", 0x22: "REPUTATION_AUDIT_GOSSIP",
    0x23: "COOKIE", 0x24: "COOKIE_ECHO",
    0x25: "FIND_NODE_RESPONSE", 0x26: "FIND_VALUE_RESPONSE",
    0x30: "RELAY_PROPOSAL", 0x31: "RELAY_BIND",
}

NODE_CLASS = {0x00: "RELAY", 0x01: "LEAF", 0x02: "LEAF_PRIVATE"}
REACHABILITY = {0b00: "PUBLIC", 0b01: "CONE", 0b10: "SYMMETRIC"}
TREE_STATE = {0b00: "SERVING", 0b01: "WARMING", 0b10: "UNPARENTED"}
DISCONNECT_REASON = {
    0x01: "CHOKE", 0x02: "QUIT", 0x03: "EVICTION", 0x04: "PREEMPTED", 0x05: "DISPLACED",
    0x06: "REASSIGNED", 0x07: "DEMOTED", 0x08: "CAPACITY", 0x09: "DEPTH",
    # ISSUE-059 implementation extension: join rejections
    0x0A: "REJECTED_SATURATED", 0x0B: "REJECTED_NOT_ASSIGNED", 0x0C: "REJECTED_DEPTH",
}
REJECTION_REASONS = {0x0A, 0x0B, 0x0C}

VALIDATION_BLOCK_LEN = 152
SYMBOL_SIZE = 1024


class WireError(ValueError):
    pass


class Cursor:
    def __init__(self, data: bytes, pos: int = 0):
        self.data = data
        self.pos = pos

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def take(self, n: int, what: str = "bytes") -> bytes:
        if self.remaining() < n:
            raise WireError(f"truncated while reading {what}: need {n}, have {self.remaining()}")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self, what="u8") -> int:
        return self.take(1, what)[0]

    def u16(self, what="u16") -> int:
        return struct.unpack(">H", self.take(2, what))[0]

    def u32(self, what="u32") -> int:
        return struct.unpack(">I", self.take(4, what))[0]

    def u64(self, what="u64") -> int:
        return struct.unpack(">Q", self.take(8, what))[0]

    def skip(self, n: int) -> None:
        self.take(n, "reserved")

    def done(self) -> None:
        if self.remaining():
            raise WireError(f"{self.remaining()} trailing bytes")


@dataclass
class Header:
    version: int
    frame_type: int
    payload_len: int

    @property
    def name(self) -> str:
        return FRAME_NAMES.get(self.frame_type, f"UNKNOWN_{self.frame_type:#04x}")


def decode_header(c: Cursor) -> Header:
    version = c.u8("version")
    if version != PROTOCOL_VERSION:
        raise WireError(f"unsupported version {version}")
    ft = c.u8("type")
    if ft not in FRAME_NAMES:
        raise WireError(f"unknown frame type {ft:#04x}")
    return Header(version, ft, c.u16("payload_len"))


@dataclass
class ValidationBlock:
    node_id: bytes
    public_key: bytes
    static_nonce: int
    dynamic_nonce: int
    timestamp_us: int
    signature: bytes


def decode_validation_block(c: Cursor) -> ValidationBlock:
    # Ch2 sec. 2.2.3: [NodeID 32][PK 32][StaticNonce 8][DynamicNonce 8][Timestamp 8][Sig 64]
    return ValidationBlock(
        node_id=c.take(32, "node_id"),
        public_key=c.take(32, "public_key"),
        static_nonce=c.u64("static_nonce"),
        dynamic_nonce=c.u64("dynamic_nonce"),
        timestamp_us=c.u64("timestamp"),
        signature=c.take(64, "signature"),
    )


def decode_addr(c: Cursor) -> tuple[str, int]:
    # [AddrFamily 1][IP 4/16][Port 2]
    fam = c.u8("addr_family")
    if fam == 0x04:
        ip = ".".join(str(b) for b in c.take(4, "ipv4"))
    elif fam == 0x06:
        raw = c.take(16, "ipv6")
        ip = ":".join(f"{struct.unpack('>H', raw[i:i+2])[0]:x}" for i in range(0, 16, 2))
    else:
        raise WireError(f"bad address family {fam}")
    return ip, c.u16("port")


def decode_peer_flags(b: int) -> dict[str, Any]:
    reach = b & 0b11
    if reach not in REACHABILITY:
        raise WireError("reserved reachability value")
    return {
        "reachability": REACHABILITY[reach],
        "relay_capable": bool(b & (1 << 2)),
        "source": bool(b & (1 << 3)),
        "source_ingress": bool(b & (1 << 4)),
    }


def tree_set(b: int) -> list[int]:
    return [m for m in range(1, 9) if b & (1 << (m - 1))]


@dataclass
class PeerRecord:
    node_id: bytes
    node_class: str
    assigned_trees: list[int]
    flags: dict[str, Any]
    ip: str
    port: int


def decode_peer_record(c: Cursor) -> PeerRecord:
    # Ch2 sec. 2.3.3: [NodeID 32][NodeClass 1][AssignedTrees 1][Flags 1][AddrFamily 1][IP][Port 2]
    node_id = c.take(32, "node_id")
    cls = NODE_CLASS[c.u8("node_class")]
    trees = tree_set(c.u8("assigned_trees"))
    flags = decode_peer_flags(c.u8("flags"))
    ip, port = decode_addr(c)
    return PeerRecord(node_id, cls, trees, flags, ip, port)


def _manifest_body(c: Cursor) -> dict[str, Any]:
    # App D sec. D.4.8
    body = {
        "stream_id": c.take(32, "stream_id"),
        "segment": c.u32("segment"),
        "chunk_index": c.u8("chunk_index"),
        "chunk_count": c.u8("chunk_count"),
    }
    c.skip(2)
    body["timestamp_us"] = c.u64("timestamp")
    body["merkle_root"] = c.take(32, "merkle_root")
    block_count = c.u16("block_count")
    chunk_byte_length = c.u32("chunk_byte_length")
    body["slicing_matrix_version"] = c.u8("matrix_version")
    layer_count = c.u8("layer_count")
    c.skip(2)
    # [LayerBlockCount 2][LayerByteLength 4] per layer, lowest first.
    body["layer_block_counts"] = []
    body["layer_byte_lengths"] = []
    for _ in range(layer_count):
        body["layer_block_counts"].append(c.u16("layer_block_count"))
        body["layer_byte_lengths"].append(c.u32("layer_byte_length"))
    if sum(body["layer_block_counts"]) != block_count:
        raise WireError("BlockCount != sum(LayerBlockCount)")
    if sum(body["layer_byte_lengths"]) != chunk_byte_length:
        raise WireError("ChunkByteLength != sum(LayerByteLength)")
    body["block_count"] = block_count
    body["chunk_byte_length"] = chunk_byte_length
    return body


def _tree_mapping_entry(c: Cursor) -> dict[str, int]:
    return {
        "tree_id": c.u8(), "layer": c.u8(), "stripe_index": c.u8(),
        "stripe_count": c.u8(), "priority": c.u8(), "bitrate_kbps": c.u16(),
    }


SLICING_MODE = {0x01: "SVC_SPATIAL", 0x02: "MDC"}
CONTENT_TYPE = {0x01: "VIDEO_CMAF", 0x02: "VIDEO_ANNEXB", 0x03: "AUDIO", 0x7F: "OPAQUE"}
LAYER_MODE = {0x01: "SVC_SPATIAL", 0x02: "SVC_TEMPORAL", 0x03: "SIMULCAST", 0x04: "INDEPENDENT"}
GET_PEERS_REQUEST_LEN = VALIDATION_BLOCK_LEN + 32 + 4
FIND_REQUEST_LEN = VALIDATION_BLOCK_LEN + 32


def decode_stream_record(c: Cursor) -> dict[str, Any]:
    # Ch2 sec. 2.3.3 canonical layout:
    # [PublisherPubKey 32][ManifestVersion 4][SlicingMode 1][NumTrees 1]
    # [RegisterSampleLog2 1][NumTreesNext 1][SwarmSize 4][RelayCount 4]
    # [LiveEdgeSegmentId 4][LiveEdgeManifestHash 32][LiveEdgeTimestamp 8][EffectiveSegmentSeq 4]
    # [DescriptorVersion 4][DescriptorHash 32]
    # [TreeMappingEntry x NumTrees][TreeMappingEntry x NumTreesNext][Signature 64]
    # Fixed part 132 bytes.
    rec: dict[str, Any] = {"publisher_pubkey": c.take(32, "publisher_pubkey")}
    rec["manifest_version"] = c.u32("manifest_version")
    mode = c.u8("slicing_mode")
    if mode not in SLICING_MODE:
        raise WireError(f"bad slicing mode {mode}")
    rec["slicing_mode"] = SLICING_MODE[mode]
    num_trees = c.u8("num_trees")
    rec["register_sample_log2"] = c.u8("register_sample_log2")
    num_trees_next = c.u8("num_trees_next")
    rec["swarm_size"] = c.u32("swarm_size")
    rec["relay_count"] = c.u32("relay_count")
    rec["live_edge_segment"] = c.u32("live_edge_segment")
    rec["live_edge_manifest_hash"] = c.take(32, "live_edge_manifest_hash")
    rec["live_edge_timestamp_us"] = c.u64("live_edge_timestamp")
    rec["effective_segment"] = c.u32("effective_segment")
    rec["descriptor_version"] = c.u32("descriptor_version")
    rec["descriptor_hash"] = c.take(32, "descriptor_hash")
    rec["trees"] = [_tree_mapping_entry(c) for _ in range(num_trees)]
    rec["trees_next"] = [_tree_mapping_entry(c) for _ in range(num_trees_next)]
    rec["signature"] = c.take(64, "signature")
    return rec


def _rank_path_len(count: int) -> int:
    n = max(count, 2)
    return max((n - 1).bit_length() - 1, 0)


def _pou(c: Cursor) -> dict[str, Any]:
    # App D sec. D.4.12: [SegmentSeq 4][TreeID 1][RxFlags 1][LossRate 1][BitmapLen 1][Bitmap L]
    # [K_avail 2][AssignedTrees 1][NodeClass 1][K_s 32][Uploader 32][Downloader 32][Timestamp 8][Sig 64]
    r: dict[str, Any] = {"segment": c.u32(), "tree_id": c.u8()}
    fl = c.u8()
    if fl & ~0x03:
        raise WireError(f"bad RxFlags {fl}")
    r["rx_flags"] = {"relayed": bool(fl & 1), "pull": bool(fl & 2)}
    r["loss_rate"] = c.u8()
    l = c.u8()
    if l > 64:
        raise WireError(f"bitmap too long {l}")
    r["bitmap"] = c.take(l)
    r["k_avail"] = c.u16()
    r["assigned_trees"] = tree_set(c.u8())
    r["node_class"] = NODE_CLASS[c.u8()]
    r["stream_key"] = c.take(32)
    r["uploader"] = c.take(32)
    r["downloader"] = c.take(32)
    r["timestamp_us"] = c.u64()
    r["signature"] = c.take(64)
    c.done()
    return r


def decode_payload(ft: int, payload: bytes) -> dict[str, Any]:
    c = Cursor(payload)
    name = FRAME_NAMES[ft]
    out: dict[str, Any] = {"frame": name}

    if name == "PING":
        out["validation"] = decode_validation_block(c)
        out["stream_id"] = c.take(32)
    elif name == "PONG":
        out["validation"] = decode_validation_block(c)
        out["reflected_ip"], out["reflected_port"] = decode_addr(c)
    elif name == "JOIN":
        out["validation"] = decode_validation_block(c)
        out["stream_id"] = c.take(32)
        out["node_class"] = NODE_CLASS[c.u8()]
        c.skip(3)
    elif name == "PROBE":
        out["validation"] = decode_validation_block(c)
        out["stream_id"] = c.take(32)
        out["tree_id"] = c.u8()
    elif name == "PROBE_RESPONSE":
        out["sender"] = c.take(32)
        out["k_avail"] = c.u16()
        out["reliability"] = c.u16() / 65535.0
        out["hop_count"] = c.u8()
        out["node_class"] = NODE_CLASS[c.u8()]
        fb = c.u8()
        out["flags"] = decode_peer_flags(fb)
        ts = (fb >> 5) & 0b11
        if ts not in TREE_STATE:
            raise WireError("reserved TreeState")
        out["tree_state"] = TREE_STATE[ts]
        out["assigned_trees"] = tree_set(c.u8())
        out["live_edge_segment"] = c.u32()
    elif name == "NEIGHBOR":
        out["sender"] = c.take(32)
        out["priority"] = {0x01: "HIGH", 0x02: "LOW"}[c.u8()]
        out["tree_id"] = c.u8()
        out["node_class"] = NODE_CLASS[c.u8()]
        out["assigned_trees"] = tree_set(c.u8())
    elif name == "ACCEPTED":
        out["sender"] = c.take(32)
        out["accepted_type"] = {0x03: "JOIN", 0x05: "NEIGHBOR"}[c.u8()]
        out["tree_id"] = c.u8()
        out["hop_depth"] = c.u8()
        out["pending"] = bool(c.u8() & 1)
    elif name == "DISCONNECT":
        # App D sec. D.4.3b: TreeID 0 = whole connection, m > 0 = only tree m.
        out["sender"] = c.take(32)
        code = c.u8()
        out["reason"] = DISCONNECT_REASON[code]
        out["is_rejection"] = code in REJECTION_REASONS
        out["tree_id"] = c.u8()
        c.skip(2)
    elif name == "DRAIN_NOTICE":
        out["tree_id"] = c.u8()
        out["reason"] = DISCONNECT_REASON[c.u8()]
        out["scope"] = {0x00: "THIS_CHILD", 0x01: "ALL_CHILDREN"}[c.u8()]
        c.skip(1)
        out["deadline_segment"] = c.u32()
    elif name == "STREAM_END":
        out["stream_id"] = c.take(32)
        out["final_segment"] = c.u32()
        out["timestamp_us"] = c.u64()
        out["signature"] = c.take(64)
    elif name == "CHOKE_STATE":
        out["state"] = {0: "CHOKE", 1: "UNCHOKE", 2: "UNCHOKE_OPTIMISTIC"}[c.u8()]
        c.skip(3)
    elif name == "MANIFEST_REQUEST":
        out["segment"] = c.u32()
        ci = c.u8()
        out["selector"] = {0xFF: "ALL_CHUNKS", 0xFE: "PENDING_UPDATE", 0xFD: "DESCRIPTOR"}.get(ci, ci)
        c.skip(3)
    elif name == "PULL_REQUEST":
        out["segment"] = c.u32()
        bi = c.u16()
        out["block_index"] = bi
        out["chunk"], out["j"] = bi >> 12, bi & 0xFFF
        out["missing_symbols"] = c.u8()
        out["urgency_ms"] = c.u16()
        out["broadcast_want"] = bool(c.u8() & 1)
        c.skip(2)
    elif name == "MANIFEST":
        out["body"] = _manifest_body(c)
        out["signature"] = c.take(64)
    elif name == "MANIFEST_UPDATE":
        out["body"] = _manifest_body(c)
        out["effective_segment"] = c.u32()
        n = c.u8()
        out["trees"] = [_tree_mapping_entry(c) for _ in range(n)]
        out["signature"] = c.take(64)
    elif name == "STREAM_DESCRIPTOR":
        # App D sec. D.4.20:
        # [StreamID 32][DescriptorVersion 4][EffectiveSegmentSeq 4][ContentType 1][LayerMode 1][LayerCount 1][Reserved 1]
        # per layer: [CodecTag 4][Width 2][Height 2][FrameRateMilli 4][BitrateKbps 2][InitLength 2][InitData]
        # [Signature 64]
        out["stream_id"] = c.take(32)
        out["version"] = c.u32("descriptor_version")
        out["effective_segment"] = c.u32("effective_segment")
        ct = c.u8("content_type")
        if ct not in CONTENT_TYPE:
            raise WireError(f"bad content type {ct}")
        out["content_type"] = CONTENT_TYPE[ct]
        lm = c.u8("layer_mode")
        if lm not in LAYER_MODE:
            raise WireError(f"bad layer mode {lm}")
        out["layer_mode"] = LAYER_MODE[lm]
        n = c.u8("layer_count")
        c.skip(1)
        layers = []
        for _ in range(n):
            layer = {
                "codec_tag": c.take(4, "codec_tag").decode("ascii", "replace"),
                "width": c.u16("width"),
                "height": c.u16("height"),
                "frame_rate_milli": c.u32("frame_rate_milli"),
                "bitrate_kbps": c.u16("bitrate_kbps"),
            }
            init_len = c.u16("init_length")
            if init_len > 4096:
                raise WireError(f"init data {init_len} > 4096")
            layer["init_data"] = c.take(init_len, "init_data")
            layers.append(layer)
        out["layers"] = layers
        out["signature"] = c.take(64)
    elif name == "FORWARD_JOIN":
        # App D sec. D.4.5: [Origin PeerRecord 42/54][TTL 1][PR_gossip 1]
        out["origin"] = decode_peer_record(c)
        out["ttl"] = c.u8("ttl")
        out["pr_gossip"] = c.u8("pr_gossip")
    elif name == "SHUFFLE":
        # Ch3 sec. 3.2.1: [Origin Sender ID 32][TTL 1][Count 1][WantedTrees 1][Reserved 1][PeerRecord x N]
        out["origin"] = c.take(32, "origin")
        out["ttl"] = c.u8("ttl")
        count = c.u8("count")
        out["wanted_trees"] = tree_set(c.u8("wanted_trees"))
        c.skip(1)
        out["records"] = [decode_peer_record(c) for _ in range(count)]
        out["direct_request"] = out["ttl"] == 0
    elif name == "GOSSIP_EXCHANGE":
        # App D sec. D.4.10: [Sender NodeID 32][SequenceNumber 4][NeighborCount 1][WantedTrees 1]
        #                    [Reserved 2][PeerRecord x N][HMAC-Blake3 32]
        out["sender"] = c.take(32, "sender")
        out["sequence"] = c.u32("sequence")
        count = c.u8("neighbor_count")
        out["wanted_trees"] = tree_set(c.u8("wanted_trees"))
        c.skip(2)
        out["records"] = [decode_peer_record(c) for _ in range(count)]
        out["hmac"] = c.take(32, "hmac")
    elif name == "BUFFER_STATE_BITFIELD":
        # Ch4 sec. 4.3.2: [SegmentSeq 4][StartingBlockIndex 2][BitfieldByteLength 2][bits N]
        # bit i (MSB first) of the data = block start + i, 1 = available.
        out["segment"] = c.u32("segment")
        start = c.u16("start_block_index")
        out["start_block_index"] = start
        out["chunk"] = start >> 12
        n = c.u16("bitfield_len")
        bits = c.take(n, "bitfield")
        out["bitfield"] = bits
        held = []
        for i in range(n * 8):
            if bits[i // 8] & (1 << (7 - (i % 8))):
                held.append(start + i)
        out["held_blocks"] = held
    elif name == "BLOCK_PROOF":
        out["segment"] = c.u32()
        bi = c.u16()
        out["block_index"] = bi
        out["chunk"], out["j"] = bi >> 12, bi & 0xFFF
        depth = c.u8()
        out["sender_hop_depth"] = c.u8()
        out["siblings"] = [c.take(32) for _ in range(depth)]
    elif name == "RAPTORQ_SYMBOL":
        out["segment"] = c.u32()
        out["sbn"] = c.u16()
        out["esi"] = c.u16()
        out["payload"] = c.take(SYMBOL_SIZE)
        out["is_source"] = out["esi"] < 16
    elif name == "BLOCK_TRANSMISSION":
        out["segment"] = c.u32()
        out["block_index"] = c.u16()
        h = c.u16()
        out["siblings"] = [c.take(32) for _ in range(h)]
        out["data"] = c.take(c.remaining())
    elif name == "REGISTER_PEER":
        # Ch2 sec. 2.3.3: [K_s 32][VB 152][Port 2][Protocol 1][NodeClass 1]
        # [AssignedTrees 1][Flags 1][Reserved 2][Signature 64]
        out["stream_id"] = c.take(32)
        out["validation"] = decode_validation_block(c)
        out["port"] = c.u16()
        proto = c.u8()
        if proto != 0x01:
            raise WireError(f"bad protocol type {proto}")
        out["protocol"] = "UDP"
        out["node_class"] = NODE_CLASS[c.u8()]
        out["assigned_trees"] = tree_set(c.u8())
        out["flags"] = decode_peer_flags(c.u8())
        c.skip(2)
        out["signature"] = c.take(64)
    elif name == "PUNCH_REQUEST":
        # App D sec. D.4.14: request [VB][Target 32][StreamID 32]; forward
        # [VB][PeerRecord][StreamID 32]. Both end with an optional local address.
        out["validation"] = decode_validation_block(c)
        # INVARIANT: No forward form has one of these lengths.
        if len(payload) - VALIDATION_BLOCK_LEN in (64, 64 + 7, 64 + 19):
            out["form"] = "request"
            out["target"] = c.take(32)
        else:
            out["form"] = "forward"
            out["requester"] = decode_peer_record(c)
        out["stream_id"] = c.take(32)
        out["local"] = decode_addr(c) if c.remaining() else None
    elif name == "RELAY_PROPOSAL":
        # Ch6 sec. 6.3.3: [Target 32][TargetPort 2][TreeID 1][BindFlags 1]
        out["target"] = c.take(32)
        out["target_port"] = c.u16()
        out["tree_id"] = c.u8()
        out["bind_flags"] = c.u8()
    elif name == "RELAY_BIND":
        # Ch6 sec. 6.3.3: [ClientA 32][ClientB 32][TreeID 1][BindFlags 1][Reserved 2]
        out["client_a"] = c.take(32)
        out["client_b"] = c.take(32)
        out["tree_id"] = c.u8()
        out["bind_flags"] = c.u8()
        c.skip(2)
    elif name == "GET_PEERS":
        if len(payload) == GET_PEERS_REQUEST_LEN:
            # App D sec. D.4.6b request: [VB 152][K_s 32][StarvedTrees 1][WantedTrees 1][ReqFlags 1][Reserved 1]
            out["direction"] = "request"
            out["validation"] = decode_validation_block(c)
            out["stream_id"] = c.take(32)
            out["starved_trees"] = tree_set(c.u8())
            out["wanted_trees"] = tree_set(c.u8())
            out["want_relay_capable"] = bool(c.u8() & 1)
            c.skip(1)
        else:
            # Response: [Guardian NodeID 32][Count 1][RespFlags 1][StreamRecordLength 2]
            # [PeerRecord x Count][Stream Record L bytes]
            out["direction"] = "response"
            out["guardian"] = c.take(32)
            count = c.u8()
            out["sampled"] = bool(c.u8() & 1)
            sr_len = c.u16()
            out["records"] = [decode_peer_record(c) for _ in range(count)]
            if sr_len:
                sub = Cursor(c.take(sr_len, "stream_record"))
                out["stream_record"] = decode_stream_record(sub)
                sub.done()
            else:
                out["stream_record"] = None
    elif name in ("FIND_NODE", "FIND_VALUE", "FIND_NODE_RESPONSE", "FIND_VALUE_RESPONSE"):
        # App D sec. D.4.6: request [VB 152][Target 32]; response
        # [Responder 32][ResultKind 1][Count 1][PeerRecord x Count | Stream Record]
        # The frame code names the direction. Length cannot: the two can be equal.
        if not name.endswith("_RESPONSE"):
            out["direction"] = "request"
            out["validation"] = decode_validation_block(c)
            out["target"] = c.take(32)
        else:
            out["direction"] = "response"
            out["responder"] = c.take(32)
            kind = c.u8()
            count = c.u8()
            if kind == 0:
                out["result_kind"] = "nodes"
                out["records"] = [decode_peer_record(c) for _ in range(count)]
            elif kind == 1:
                if count != 1:
                    raise WireError(f"value result with count {count}")
                out["result_kind"] = "value"
                out["stream_record"] = decode_stream_record(c)
            else:
                raise WireError(f"bad result kind {kind}")
    elif name == "COOKIE":
        # App D sec. D.4.21: [Cookie 8]
        out["cookie"] = c.take(8)
    elif name == "COOKIE_ECHO":
        # App D sec. D.4.21: [Cookie 8][Inner Frame: Header + Payload]
        out["cookie"] = c.take(8)
        inner = c.take(len(payload) - 8, "inner")
        header, body = decode_frame(inner)
        if FRAME_NAMES[header.frame_type] in ("COOKIE", "COOKIE_ECHO"):
            raise WireError("COOKIE_ECHO around a cookie frame")
        out["inner_type"] = header.frame_type
        out["inner"] = body
    elif name == "STORE_RECORD":
        # Ch2 sec. 2.3.3: [VB 152][Stream Record]
        out["validation"] = decode_validation_block(c)
        out["stream_record"] = decode_stream_record(c)
    elif name == "PROOF_OF_UPLOAD":
        out.update(_pou(c))
    elif name == "RANK_PROOF":
        # App D sec. D.4.17
        out["receipt_count"] = c.u32()
        out["commit_segment"] = c.u32()
        out["root"] = c.take(32)
        out["prover"] = c.take(32)
        out["signature"] = c.take(64)
        out["nonce_segment"] = c.u32()
        out["nonce_chunk"] = c.u8()
        pair_count = c.u8()
        c.skip(2)
        plen = _rank_path_len(out["receipt_count"])
        pairs = []
        for _ in range(pair_count):
            ll = c.u16()
            left = _pou(Cursor(c.take(ll, "left")))
            rl = c.u16()
            right = _pou(Cursor(c.take(rl, "right"))) if rl else None
            ns = c.u8()
            signers = [(c.take(32), c.u64()) for _ in range(ns)]
            path = [c.take(32) for _ in range(plen)]
            pairs.append({"left": left, "right": right, "signers": signers, "path": path})
        out["pairs"] = pairs
    elif name == "REPUTATION_AUDIT_GOSSIP":
        # App D sec. D.4.18
        out["accuser"] = c.take(32)
        out["accuser_key"] = (c.take(32), c.u64())
        count = c.u8()
        if count > 2:
            raise WireError(f"too many accusations {count}")
        c.skip(1)
        plen = c.u16()
        out["rank_proof"] = decode_payload(0x19, c.take(plen, "rank_proof")) if plen else None
        accs = []
        for _ in range(count):
            a: dict[str, Any] = {"suspect": c.take(32)}
            et = c.u8()
            a["evidence_type"] = {1: "SYMMETRIC_TREE_PAIR", 2: "EQUIVOCATION"}[et]
            c.skip(1)
            elen = c.u16()
            ev = Cursor(c.take(elen, "evidence"))
            l1 = ev.u16(); a["first"] = _pou(Cursor(ev.take(l1, "first")))
            l2 = ev.u16(); a["second"] = _pou(Cursor(ev.take(l2, "second")))
            a["signers"] = [(ev.take(32), ev.u64()) for _ in range(ev.u8())]
            ev.done()
            a["timestamp_us"] = c.u64()
            a["signature"] = c.take(64)
            accs.append(a)
        out["accusations"] = accs
    elif name == "STORE_RECORD_ACK":
        # Ch2 sec. 2.3.3: [Guardian 32][Accepted 1][RespFlags 1][QueryCount 2]
        # [ActiveCount 4][RelayCount 4][PerTreeRelayCount 6x2][StarvedCount 6x2]
        out["guardian"] = c.take(32)
        acc = c.u8()
        if acc not in (0, 1):
            raise WireError(f"bad Accepted {acc}")
        out["accepted"] = bool(acc)
        out["resp_flags"] = c.u8()
        out["query_count"] = c.u16()
        out["active_count"] = c.u32()
        out["relay_count"] = c.u32()
        out["per_tree_relay"] = [c.u16() for _ in range(6)]
        out["starved"] = [c.u16() for _ in range(6)]
    else:
        out["raw"] = payload
        return out
    c.done()
    return out


def decode_frame(data: bytes) -> tuple[Header, dict[str, Any]]:
    """Decode exactly one frame from `data`; trailing bytes are an error."""
    c = Cursor(data)
    h = decode_header(c)
    payload = c.take(h.payload_len, "payload")
    c.done()
    return h, decode_payload(h.frame_type, payload)
