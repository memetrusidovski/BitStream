//! The real-network driver: runs one `bs_core::Node` over UDP + QUIC (quinn).
//!
//! Everything the node emits as [`Output`] is translated here; everything the
//! network delivers becomes an [`Input`]. Time is the tokio clock, expressed to
//! the node as microseconds since the driver started.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, Context};
use bs_core::{
    Channel, Command, Event, Input, Instant, Lifecycle, Node, NodeConfig, Output, Params, Role,
};
use bs_crypto::pow::Difficulty;
use bs_media::source::Source;
use bs_media::{FileSource, Ladder, LayeredChunk, SyntheticSource};
use bs_player_api::Status;
use bs_wire::{Frame, FrameType, NodeClass, NodeId, StreamId};
use bytes::{Buf, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::tls;
use crate::transport::{DemuxSocket, PlainDatagram};
use quinn::AsyncUdpSocket as _;

/// How the node gets its media (publisher) or where it puts it (viewer).
#[derive(Debug, Clone)]
pub enum Media {
    /// Publisher: stream this file as opaque bytes at the ladder rate.
    File {
        /// Path.
        path: PathBuf,
        /// Loop when exhausted.
        repeat: bool,
        /// Only the first `n` bytes.
        max_bytes: Option<usize>,
    },
    /// Publisher: synthetic bytes.
    Synthetic {
        /// Seed.
        seed: u64,
    },
    /// Viewer: write reassembled layers here (concatenated in order).
    Output {
        /// Path, or `None` to only hash.
        path: Option<PathBuf>,
        /// Expected Blake3 of the whole stream, hex.
        expect_hash: Option<String>,
    },
    /// Publisher: live simulcast renditions from ffmpeg (layer `l` = rendition `l`).
    Ffmpeg {
        /// Input file or URL.
        input: PathBuf,
        /// Renditions, e.g. `["480p:1500", "720p:3000"]`.
        renditions: Vec<String>,
        /// Frame rate (`None` = probe a file, 30 for a live input).
        fps: Option<u32>,
        /// ffmpeg arguments placed before `-i`: `-f avfoundation` for a camera,
        /// `-listen 1` for an RTMP listener.
        input_args: Vec<String>,
        /// The input produces frames in real time (a camera, a screen, a network feed).
        live: bool,
    },
    /// Viewer: serve the player API (and optionally also write/hash the output).
    Play {
        /// Player API bind address.
        addr: SocketAddr,
        /// Optional output file.
        path: Option<PathBuf>,
        /// Expected hash of the whole stream, hex.
        expect_hash: Option<String>,
    },
}

/// Runtime configuration.
#[derive(Debug, Clone)]
pub struct RunConfig {
    /// Publisher or viewer.
    pub role: Role,
    /// Class.
    pub node_class: NodeClass,
    /// NAT reachability if known; `None` lets the node decide it from PONGs.
    pub reachability: Option<bs_wire::Reachability>,
    /// Bind address.
    pub listen: SocketAddr,
    /// External IP to advertise / bind PoW to (`None` = detect).
    pub advertise_ip: Option<std::net::IpAddr>,
    /// First DHT bootstrap contact (viewers). The advertised address is detected
    /// from the route to it.
    pub bootstrap: Option<SocketAddr>,
    /// Further bootstrap contacts. The node asks every contact, so one that is
    /// gone does not keep the node out.
    pub more_bootstrap: Vec<SocketAddr>,
    /// Stream to join (viewers). Publishers derive it.
    pub stream_id: Option<StreamId>,
    /// Upload capacity.
    pub upload_kbps: u32,
    /// Ladder (publisher).
    pub ladder: Ladder,
    /// Media.
    pub media: Media,
    /// Protocol parameters.
    pub params: Params,
    /// Seed of the node's random choices, and of its keypair when `identity` is `None`.
    pub seed: u64,
    /// Secret seed of the node's keypair. `None` derives the keypair from `seed` and
    /// the port: the same for every such node, so for tests and fleets only.
    pub identity: Option<[u8; 32]>,
    /// Stop after this many seconds (`None` = until stream end).
    pub duration_s: Option<f64>,
    /// Publisher: wait this long before the first chunk so early viewers attach.
    pub start_delay_s: f64,
    /// Where to write result.json.
    pub result_path: Option<PathBuf>,
    /// Serve the player page / status API here (either role).
    pub player: Option<SocketAddr>,
}

impl RunConfig {
    /// A publisher with the `bsnode publish` defaults: UDP port `PUBLISH_PORT` on every
    /// interface, public reachability, forest size 3, specification PoW difficulty.
    ///
    /// `ladder` must match what `media` produces. The caller overrides fields after.
    pub fn publisher(media: Media, ladder: Ladder) -> Self {
        Self {
            role: Role::Publisher {
                ladder: ladder.clone(),
                forest_size: 3,
            },
            node_class: NodeClass::Relay,
            reachability: Some(bs_wire::Reachability::Public),
            listen: SocketAddr::from(([0, 0, 0, 0], PUBLISH_PORT)),
            advertise_ip: None,
            bootstrap: None,
            more_bootstrap: Vec::new(),
            stream_id: None,
            upload_kbps: 100_000,
            ladder,
            media,
            // SECURITY: Spec difficulty on the real network. Simulation PoW mints an
            //           identity in 16 hashes, so a Sybil attacker floods the swarm.
            params: Params::default(),
            seed: 1,
            identity: None,
            duration_s: None,
            start_delay_s: 3.0,
            result_path: None,
            player: None,
        }
    }

    /// A relay-class viewer with the `bsnode watch` defaults: any UDP port, reachability
    /// decided from PONGs, every layer wanted, specification PoW difficulty, no output
    /// file. Set `player` to serve the web player.
    pub fn viewer(bootstrap: SocketAddr, stream_id: StreamId) -> Self {
        Self {
            role: Role::Viewer { top_layer: u8::MAX },
            node_class: NodeClass::Relay,
            reachability: None,
            listen: SocketAddr::from(([0, 0, 0, 0], 0)),
            advertise_ip: None,
            bootstrap: Some(bootstrap),
            more_bootstrap: Vec::new(),
            stream_id: Some(stream_id),
            upload_kbps: 20_000,
            ladder: Ladder::reference(),
            media: Media::Output {
                path: None,
                expect_hash: None,
            },
            // SECURITY: Must match the publisher. The TLS handshake rejects the
            //           cheaper puzzle with `identity pow`.
            params: Params::default(),
            seed: 2,
            identity: None,
            duration_s: None,
            start_delay_s: 0.0,
            result_path: None,
            player: None,
        }
    }
}

/// UDP port `RunConfig::publisher` binds.
pub const PUBLISH_PORT: u16 = 4000;

/// What a node did in one tree over a run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TreeReport {
    /// Tree number, from 1.
    pub tree: u8,
    /// The node relays the tree.
    pub assigned: bool,
    /// The node relays the tree under a coverage or balance grant.
    pub granted: bool,
    /// Bitrate of the tree, kbps.
    pub bitrate_kbps: u32,
    /// Depth at the end (255 = no parent).
    pub depth: u8,
    /// Child slots at the end.
    pub slots: u16,
    /// Most children held at one time.
    pub children_peak: usize,
    /// Highest parity, symbols per block, sent to one child.
    pub parity_peak: u16,
}

/// What a run produced.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    /// "publisher" or "viewer".
    pub role: String,
    /// NodeID.
    pub node_id: String,
    /// Stream id.
    pub stream_id: String,
    /// Bound address.
    pub listen: String,
    /// Final lifecycle state.
    pub state: String,
    /// The last error the node reported, if it still stood at the end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Seconds run.
    pub seconds: f64,
    /// Chunks published (publisher).
    pub chunks_published: u64,
    /// Chunks played (viewer).
    pub chunks_played: u64,
    /// Chunks with the base layer complete.
    pub chunks_ok: u64,
    /// Chunks with every subscribed layer complete.
    pub chunks_full: u64,
    /// Steady-state starved.
    pub steady_starved: u64,
    /// Steady-state played.
    pub steady_played: u64,
    /// Time to first ok chunk.
    pub first_chunk_s: Option<f64>,
    /// First segment delivered fully. For a publisher, the first segment published.
    pub first_segment: Option<u32>,
    /// Bytes written to the output.
    pub bytes_out: u64,
    /// Blake3 of the output.
    pub output_hash: Option<String>,
    /// Expected hash, if given.
    pub expected_hash: Option<String>,
    /// Whether they match.
    pub hash_match: Option<bool>,
    /// Blake3 of the source (publisher).
    pub source_hash: Option<String>,
    /// Frames sent by type.
    pub sent: HashMap<String, u64>,
    /// One entry per tree of the forest.
    #[serde(default)]
    pub trees: Vec<TreeReport>,
    /// Registrations this node holds as a DHT guardian.
    pub guardian_peers: Option<usize>,
    /// Parent losses.
    pub parent_lost: u64,
    /// Repairs.
    pub repairs: u64,
    /// Sessions accepted/opened.
    pub sessions: u64,
    /// Per-connection QUIC path statistics at exit (congestion, loss, MTU).
    pub connections: Vec<ConnStats>,
    /// QUIC datagrams the endpoint refused to queue (`send_datagram` errors).
    pub datagram_send_errors: u64,
    /// Plain (pre-session) datagrams received on the socket.
    #[serde(default)]
    pub plain_frames_in: u64,
    /// Plain sends held because the socket buffer was full.
    #[serde(default)]
    pub plain_sends_held: u64,
    /// Held plain datagrams dropped when the hold queue overflowed.
    #[serde(default)]
    pub plain_sends_dropped: u64,
    /// Media datagrams dropped because the node's uplink budget was too far behind.
    #[serde(default)]
    pub datagrams_paced_out: u64,
    /// Plain datagrams refused by the per-source budgets.
    #[serde(default)]
    pub plain_rate_limited: u64,
    /// Plain datagrams dropped because the driver's queue was full.
    #[serde(default)]
    pub plain_queue_dropped: u64,
    /// Plain frames received, per frame type.
    #[serde(default)]
    pub received_plain: std::collections::BTreeMap<String, u64>,
    /// DHT RPCs this node answered.
    #[serde(default)]
    pub dht_rpc_served: u64,
    /// Validation blocks rejected (proof of work, address binding or signature).
    #[serde(default)]
    pub vb_rejected: u64,
    /// Local paths confirmed with peers behind the same NAT (Ch6 §6.2.3).
    #[serde(default)]
    pub local_paths_bound: u64,
    /// Incentive counters (Ch5): receipts issued / accepted / rejected by reason,
    /// deadline misses by our children, children evicted for missed receipts,
    /// choke-state changes toward peers, PULL_REQUESTs refused as choked.
    pub incentives: IncentiveCounters,
}

/// One QUIC connection's path statistics (quinn `ConnectionStats`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnStats {
    /// Remote address.
    pub peer: String,
    /// Smoothed RTT, ms.
    pub rtt_ms: f64,
    /// Congestion window, bytes.
    pub cwnd: u64,
    /// Congestion events.
    pub congestion_events: u64,
    /// Packets sent / lost.
    pub sent_packets: u64,
    /// Packets lost.
    pub lost_packets: u64,
    /// Current path MTU.
    pub mtu: u16,
    /// DATAGRAM frames sent / received.
    pub datagrams_tx: u64,
    /// DATAGRAM frames received.
    pub datagrams_rx: u64,
}

/// Incentive-layer counters in the run report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IncentiveCounters {
    /// PROOF_OF_UPLOAD receipts we signed.
    pub receipts_issued: u64,
    /// Receipts accepted into our ledger.
    pub receipts_accepted: u64,
    /// Receipts rejected, by reason.
    pub receipts_rejected: HashMap<String, u64>,
    /// Receipt deadlines our children missed.
    pub receipts_missed: u64,
    /// Children evicted for three missed receipts.
    pub deadline_evictions: u64,
    /// Choke-state changes toward peers, by new state.
    pub choke_changes: HashMap<String, u64>,
    /// PULL_REQUESTs refused because the requester was choked.
    pub pulls_choked: u64,
    /// Receipts held as uploader at exit, and the rank they give.
    pub receipts_held: usize,
    /// Θ^rate / B at exit.
    pub rank: f64,
}

#[derive(Debug)]
enum Ev {
    /// A paced datagram could not be queued.
    DatagramSendError,
    /// The ffmpeg ingest did not start.
    IngestFailed(String),
    Connected {
        /// Whether this node dialed.
        outbound: bool,
        peer: SocketAddr,
        node_id: NodeId,
        conn: quinn::Connection,
    },
    ConnectFailed {
        peer: SocketAddr,
        err: String,
    },
    StreamFrame {
        peer: SocketAddr,
        channel: Channel,
        frame: Frame,
    },
    Datagram {
        peer: SocketAddr,
        frame: Frame,
    },
    Closed {
        peer: SocketAddr,
        /// `quinn::Connection::stable_id` of the connection that closed.
        id: usize,
        /// The peer closed the connection as the loser of a simultaneous open.
        duplicate: bool,
    },
    /// The wait for the winner of a simultaneous open is over.
    DuplicateSettled {
        peer: SocketAddr,
    },
}

struct Conn {
    conn: quinn::Connection,
    #[allow(dead_code)]
    node_id: NodeId,
    /// Whether this node dialed the connection.
    outbound: bool,
    writers: HashMap<u8, mpsc::UnboundedSender<Bytes>>,
}

fn channel_tag(c: Channel) -> u8 {
    match c {
        Channel::Control => 0,
        Channel::Tree(t) => t.0,
        Channel::Pull => 0xF0,
        _ => 0xFF,
    }
}
fn tag_channel(t: u8) -> Channel {
    match t {
        0 => Channel::Control,
        0xF0 => Channel::Pull,
        t => Channel::Tree(bs_wire::TreeId(t)),
    }
}

/// Senders into the player API: deliveries and descriptor. Status has its own channel
/// because the node publishes status with or without a player.
type PlayerHandles = (
    tokio::sync::broadcast::Sender<bs_player_api::Delivered>,
    tokio::sync::watch::Sender<Option<bs_player_api::DescriptorInfo>>,
);

/// A running node's handle.
pub struct Handle {
    /// Bound address.
    pub local_addr: SocketAddr,
    /// The address peers are told to reach the node at: the advertised or detected
    /// IP with the bound port.
    pub advertise_addr: SocketAddr,
    /// Where the player page and API listen, if `RunConfig::player` or
    /// `Media::Play` asked for one.
    pub player_addr: Option<SocketAddr>,
    /// Stream id.
    pub stream_id: StreamId,
    /// NodeID.
    pub node_id: NodeId,
    /// Live counters and state, updated on every lifecycle, tree and chunk event.
    pub status: tokio::sync::watch::Receiver<Status>,
    /// Completion.
    pub done: tokio::task::JoinHandle<anyhow::Result<RunReport>>,
    /// Ask the node to stop.
    pub stop: tokio::sync::watch::Sender<bool>,
}

/// Start a node. Returns once the socket is bound.
pub async fn start(cfg: RunConfig) -> anyhow::Result<Handle> {
    let (sock, plain_rx) = DemuxSocket::bind(cfg.listen).context("bind")?;
    let local_addr = sock.local_addr()?;
    let advertise_ip = match cfg.advertise_ip {
        Some(ip) => ip,
        None => detect_ip(cfg.bootstrap, local_addr).await,
    };
    let addr = SocketAddr::new(advertise_ip, local_addr.port());

    let stream_id = cfg.stream_id.unwrap_or(StreamId::ZERO);
    let identity_seed = cfg.identity.unwrap_or_else(|| node_seed(&cfg, addr));
    let node = Node::with_identity(
        NodeConfig {
            role: cfg.role.clone(),
            node_class: cfg.node_class,
            upload_kbps: cfg.upload_kbps,
            addr,
            stream_id,
            bootstrap: cfg
                .bootstrap
                .into_iter()
                .chain(cfg.more_bootstrap.iter().copied())
                .collect(),
            discovery: bs_core::DiscoveryMode::Dht,
            reachability: cfg.reachability,
            params: cfg.params.clone(),
            seed: cfg.seed,
        },
        identity_seed,
    );
    let stream_id = node.stream_id();
    let node_id = node.node_id();
    let identity = bs_crypto::Identity::from_seed(
        identity_seed,
        Difficulty {
            c1: cfg.params.c1,
            c2_min: cfg.params.c2_min,
        },
    );
    debug_assert_eq!(identity.node_id(), node_id);

    let difficulty = Difficulty {
        c1: cfg.params.c1,
        c2_min: cfg.params.c2_min,
    };
    let (client_cfg, server_cfg) = tls::quic_configs(&identity, difficulty)?;
    // The plain-frame demux relies on the QUIC fixed bit (0x40); RFC 9287 greasing
    // would clear it, so it is disabled here (and, by not advertising it, on peers).
    let mut endpoint_cfg = quinn::EndpointConfig::default();
    endpoint_cfg.grease_quic_bit(false);
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        endpoint_cfg,
        Some(server_cfg),
        sock.clone(),
        Arc::new(quinn::TokioRuntime),
    )
    .context("endpoint")?;
    let mut endpoint = endpoint;
    endpoint.set_default_client_config(client_cfg);

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (status_tx, status_rx) = tokio::sync::watch::channel(Status {
        role: if matches!(cfg.role, Role::Publisher { .. }) {
            "publisher".into()
        } else {
            "viewer".into()
        },
        node_id: node_id.to_string(),
        state: format!("{:?}", node.state()),
        layers: node
            .matrix()
            .map(|m| m.layer_count)
            .unwrap_or(cfg.ladder.len() as u8),
        ..Status::default()
    });
    // The player API binds before the node task starts, so the handle can report
    // the port the OS picked.
    let player_addr = cfg.player.or(match &cfg.media {
        Media::Play { addr, .. } => Some(*addr),
        _ => None,
    });
    let mut player = None;
    let mut player_bound = None;
    let mut player_task = None;
    if let Some(addr) = player_addr {
        let (state, dtx, xtx) = bs_player_api::PlayerState::with_status(status_rx.clone());
        let (bound, task) = bs_player_api::serve(addr, state).await?;
        info!("player: open http://{bound}/");
        player = Some((dtx, xtx));
        player_bound = Some(bound);
        player_task = Some(task);
    }
    let driver = Driver::new(
        cfg, node, identity, sock, endpoint, plain_rx, local_addr, stop_rx, status_tx, player,
    )?;
    let done = tokio::spawn(async move {
        let report = driver.run().await;
        // WHY: A dropped JoinHandle detaches the server. An application that starts
        //      and stops nodes then keeps one listening socket per node it ran.
        if let Some(task) = player_task {
            task.abort();
        }
        report
    });
    Ok(Handle {
        local_addr,
        advertise_addr: addr,
        player_addr: player_bound,
        stream_id,
        node_id,
        status: status_rx,
        done,
        stop: stop_tx,
    })
}

/// Mirror of `Node::new`'s seed derivation, for a node with no identity seed.
fn node_seed(cfg: &RunConfig, addr: SocketAddr) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&cfg.seed.to_le_bytes());
    seed[8..16].copy_from_slice(&addr.port().to_le_bytes()[..].repeat(4)[..8]);
    seed
}

/// The IP peers will see us from: the bind IP if explicit, else the source IP the
/// OS picks toward the bootstrap (viewers) or toward a public address (publisher).
/// `connect` on a UDP socket sends nothing; it only resolves the route.
///
/// Behind a NAT the result is the LAN address, so a publisher that wants a
/// public link must set `RunConfig::advertise_ip` or forward the port.
pub async fn detect_ip(bootstrap: Option<SocketAddr>, local: SocketAddr) -> std::net::IpAddr {
    if !local.ip().is_unspecified() {
        return local.ip();
    }
    let target = bootstrap.unwrap_or_else(|| "1.1.1.1:53".parse().unwrap());
    if let Ok(s) = tokio::net::UdpSocket::bind("0.0.0.0:0").await {
        if s.connect(target).await.is_ok() {
            if let Ok(a) = s.local_addr() {
                if !a.ip().is_unspecified() {
                    return a.ip();
                }
            }
        }
    }
    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
}

struct Sink {
    file: Option<std::fs::File>,
    hasher: blake3::Hasher,
    bytes: u64,
    started: bool,
    first_segment: Option<u32>,
}

struct Driver {
    cfg: RunConfig,
    /// Senders already warned about for a rejected validation block.
    rejected_peers: std::collections::HashSet<SocketAddr>,
    node: Node,
    sock: Arc<DemuxSocket>,
    endpoint: quinn::Endpoint,
    plain_rx: mpsc::Receiver<PlainDatagram>,
    ev_tx: mpsc::UnboundedSender<Ev>,
    ev_rx: mpsc::UnboundedReceiver<Ev>,
    conns: HashMap<SocketAddr, Conn>,
    /// Peers with an outbound connect in flight.
    dialing: std::collections::HashSet<SocketAddr>,
    epoch: tokio::time::Instant,
    /// Unix time at `epoch`, microseconds.
    unix_epoch_us: u64,
    source: Option<Box<dyn Source + Send>>,
    source_hash: Option<bs_wire::Hash>,
    sink: Sink,
    stop_rx: tokio::sync::watch::Receiver<bool>,
    local_addr: SocketAddr,
    // stats
    sent: HashMap<FrameType, u64>,
    received_plain: HashMap<FrameType, u64>,
    chunks_published: u64,
    played: u64,
    ok: u64,
    full: u64,
    steady_played: u64,
    steady_starved: u64,
    first_chunk: Option<f64>,
    parent_lost: u64,
    repairs: u64,
    sessions: u64,
    incentives: IncentiveCounters,
    datagram_send_errors: u64,
    ended: bool,
    checkpoints: std::collections::VecDeque<bs_player_api::Checkpoint>,
    descriptor_version: u32,
    blocks_rejected: u64,
    pub_hasher: blake3::Hasher,
    pub_bytes: u64,
    end_at: Option<tokio::time::Instant>,
    /// Live chunks from ffmpeg (publisher, `Media::Ffmpeg`).
    live_rx: Option<mpsc::Receiver<LayeredChunk>>,
    /// Player API senders (deliveries, descriptor).
    player: Option<PlayerHandles>,
    /// Live status for `Handle::status` and the player page.
    status_tx: tokio::sync::watch::Sender<Status>,
    /// See `Status::last_error`.
    last_error: Option<String>,
    /// When the last chunk with media reached the sink (viewers).
    last_media_at: Option<tokio::time::Instant>,
    /// When the last chunk starved.
    last_starved_at: Option<tokio::time::Instant>,
    /// Driver clock, µs, at which the uplink budget is free for the next datagram.
    uplink_free_at: u64,
    /// Media datagrams dropped because the uplink budget was too far behind.
    datagrams_paced_out: u64,
    /// Peaks per tree, sampled at each housekeeping tick.
    tree_peaks: Vec<TreeReport>,
    /// Layers subscribed at the last played chunk.
    layers_subscribed_last: u8,
    /// Whether any frame ever arrived from the bootstrap contact.
    bootstrap_answered: bool,
    layers_complete_last: u8,
}

/// A viewer whose bootstrap stayed silent this long reports the address as the
/// problem. Longer than one DHT round trip plus a retry, short enough to read as
/// an answer to "is the link right?".
/// Close reason of the connection that lost a simultaneous open.
const DUPLICATE: &[u8] = b"duplicate";
const BOOTSTRAP_SILENCE: std::time::Duration = std::time::Duration::from_secs(5);
/// Share of the declared upload that media datagrams can use, percent. The rest
/// carries control streams, PULL answers, DHT frames and QUIC acknowledgements.
const UPLINK_MEDIA_PERCENT: u64 = 90;
/// A datagram that must wait longer than this for the uplink is dropped, µs. The
/// value is two chunk periods: after that the chunk is in the PULL zone anyway.
const MAX_PACING_DELAY_US: u64 = 500_000;
/// QUIC, UDP and IPv4 header bytes around one media datagram.
const DATAGRAM_OVERHEAD_BYTES: u64 = 60;
/// Peers remembered so that a rejected validation block is logged once per peer.
const REJECTED_PEERS_MAX: usize = 4096;
/// How long a closed session's connection stays open so queued frames are written.
const CLOSE_GRACE: std::time::Duration = std::time::Duration::from_millis(250);
/// Time the winner of a simultaneous open has to arrive after the loser closed.
const DUPLICATE_SETTLE: std::time::Duration = std::time::Duration::from_secs(1);
/// How long a node that stops keeps running so its last frames leave.
const QUIT_GRACE: std::time::Duration = std::time::Duration::from_millis(400);
/// A viewer that played and then gets no media for this long reports the stream dead.
const STREAM_SILENCE: std::time::Duration = std::time::Duration::from_secs(10);
/// First words of the error a silent stream sets; a new chunk clears that error.
const STREAM_SILENCE_ERROR: &str = "no media";

impl Driver {
    #[allow(clippy::too_many_arguments)]
    fn new(
        cfg: RunConfig,
        node: Node,
        identity: bs_crypto::Identity,
        sock: Arc<DemuxSocket>,
        endpoint: quinn::Endpoint,
        plain_rx: mpsc::Receiver<PlainDatagram>,
        local_addr: SocketAddr,
        stop_rx: tokio::sync::watch::Receiver<bool>,
        status_tx: tokio::sync::watch::Sender<Status>,
        player: Option<PlayerHandles>,
    ) -> anyhow::Result<Self> {
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let unix_epoch_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        let mut node = node;
        node.set_wall_offset(unix_epoch_us);
        let difficulty = Difficulty {
            c1: cfg.params.c1,
            c2_min: cfg.params.c2_min,
        };
        let is_pub = matches!(cfg.role, Role::Publisher { .. });
        let (source, source_hash): (Option<Box<dyn Source + Send>>, Option<bs_wire::Hash>) =
            match &cfg.media {
                Media::File {
                    path,
                    repeat,
                    max_bytes,
                } if is_pub => {
                    let mut data = std::fs::read(path)
                        .with_context(|| format!("reading {}", path.display()))?;
                    if let Some(n) = max_bytes {
                        data.truncate(*n);
                    }
                    let fs = FileSource::new(cfg.ladder.clone(), Bytes::from(data));
                    if *repeat {
                        // A looped stream has no end, so no viewer can check a file hash.
                        (Some(Box::new(fs.looped())), None)
                    } else {
                        let h = fs.file_hash();
                        (Some(Box::new(fs)), Some(h))
                    }
                }
                Media::Synthetic { seed } if is_pub => (
                    Some(Box::new(SyntheticSource::new(
                        cfg.ladder.clone(),
                        *seed,
                        None,
                    ))),
                    None,
                ),
                _ => (None, None),
            };
        let sink = match &cfg.media {
            Media::Output { path: Some(p), .. } | Media::Play { path: Some(p), .. } => Sink {
                file: Some(
                    std::fs::File::create(p)
                        .with_context(|| format!("creating {}", p.display()))?,
                ),
                hasher: blake3::Hasher::new(),
                bytes: 0,
                started: false,
                first_segment: None,
            },
            _ => Sink {
                file: None,
                hasher: blake3::Hasher::new(),
                bytes: 0,
                started: false,
                first_segment: None,
            },
        };
        let _ = (difficulty, identity);
        Ok(Self {
            cfg,
            rejected_peers: std::collections::HashSet::new(),
            node,
            sock,
            endpoint,
            plain_rx,
            ev_tx,
            ev_rx,
            conns: HashMap::new(),
            dialing: std::collections::HashSet::new(),
            epoch: tokio::time::Instant::now(),
            unix_epoch_us,
            source,
            source_hash,
            sink,
            stop_rx,
            local_addr,
            sent: HashMap::new(),
            received_plain: HashMap::new(),
            chunks_published: 0,
            played: 0,
            ok: 0,
            full: 0,
            steady_played: 0,
            steady_starved: 0,
            first_chunk: None,
            parent_lost: 0,
            incentives: IncentiveCounters::default(),
            datagram_send_errors: 0,
            repairs: 0,
            sessions: 0,
            ended: false,
            checkpoints: std::collections::VecDeque::new(),
            descriptor_version: 0,
            blocks_rejected: 0,
            pub_hasher: blake3::Hasher::new(),
            pub_bytes: 0,
            end_at: None,
            live_rx: None,
            player,
            status_tx,
            last_error: None,
            last_media_at: None,
            last_starved_at: None,
            uplink_free_at: 0,
            datagrams_paced_out: 0,
            tree_peaks: Vec::new(),
            layers_subscribed_last: 0,
            bootstrap_answered: false,
            layers_complete_last: 0,
        })
    }

    fn now(&self) -> Instant {
        Instant(self.epoch.elapsed().as_micros() as u64)
    }

    async fn run(mut self) -> anyhow::Result<RunReport> {
        // Accept loop.
        let ep = self.endpoint.clone();
        let tx = self.ev_tx.clone();
        let c1 = self.cfg.params.c1;
        let handshakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                use std::sync::atomic::Ordering;
                // SECURITY: An Initial needs no valid source address. Under load a
                //           Retry makes the sender prove the address before the
                //           node spends a certificate check on the handshake.
                if !incoming.remote_address_validated()
                    && handshakes.load(Ordering::Relaxed) >= tls::RETRY_ABOVE
                {
                    let _ = incoming.retry();
                    continue;
                }
                let tx = tx.clone();
                let handshakes = Arc::clone(&handshakes);
                handshakes.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let r = incoming.await;
                    handshakes.fetch_sub(1, Ordering::Relaxed);
                    match r {
                        Ok(conn) => match tls::connection_peer(&conn, c1) {
                            Ok(pid) => {
                                let _ = tx.send(Ev::Connected {
                                    outbound: false,
                                    peer: conn.remote_address(),
                                    node_id: pid.node_id,
                                    conn,
                                });
                            }
                            Err(e) => warn!("rejecting peer: {e}"),
                        },
                        Err(e) => debug!("incoming handshake failed: {e}"),
                    }
                });
            }
        });

        let is_pub = matches!(self.cfg.role, Role::Publisher { .. });
        self.publish_status();
        self.setup_ingest()?;
        let live = self.live_rx.is_some();
        self.feed(Input::Cmd(Command::Start));
        let mut publish = tokio::time::interval(std::time::Duration::from_micros(
            self.cfg.params.chunk_period.as_micros(),
        ));
        publish.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let start_media_at =
            self.epoch + std::time::Duration::from_secs_f64(self.cfg.start_delay_s);
        let deadline = self
            .cfg
            .duration_s
            .map(|d| self.epoch + std::time::Duration::from_secs_f64(d));
        let mut housekeeping = tokio::time::interval(std::time::Duration::from_secs(1));
        let mut quitting = false;
        loop {
            let next_timer = self
                .node
                .next_timer()
                .map(|t| self.epoch + std::time::Duration::from_micros(t.0));
            let timer = async {
                match next_timer {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending::<()>().await,
                }
            };
            let end = async {
                match self.end_at.or(deadline) {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                Some(p) = self.plain_rx.recv() => self.on_plain(p),
                Some(ev) = self.ev_rx.recv() => self.on_ev(ev),
                _ = timer => self.feed(Input::Tick),
                _ = housekeeping.tick() => {
                    self.check_bootstrap_silence();
                    self.check_stream_silence();
                    // The health word depends on elapsed time, not on events alone.
                    self.publish_status();
                    self.feed_rtt_samples();
                    self.sync_peer_budget();
                    self.sample_trees();
                }
                _ = publish.tick(), if is_pub && !self.ended && !live => {
                    if tokio::time::Instant::now() >= start_media_at {
                        self.publish_tick();
                    }
                }
                c = async { self.live_rx.as_mut().unwrap().recv().await }, if is_pub && live && !self.ended => {
                    match c {
                        Some(mut c) => {
                            self.rebase(&mut c);
                            self.chunks_published += 1;
                            self.note_published(&c);
                            self.feed(Input::Cmd(Command::PublishChunk(c)));
                        }
                        None => {
                            info!("ffmpeg ingest ended after {} chunks; sending STREAM_END", self.chunks_published);
                            self.ended = true;
                            self.feed(Input::Cmd(Command::EndStream));
                        }
                    }
                }
                _ = self.stop_rx.changed(), if !quitting => {
                    quitting = true;
                    self.begin_quit();
                }
                _ = end => {
                    if quitting {
                        break;
                    }
                    quitting = true;
                    self.begin_quit();
                }
            }
            if self.node.state() == Lifecycle::Terminated && self.end_at.is_none() {
                // Give in-flight frames a moment to leave.
                self.end_at =
                    Some(tokio::time::Instant::now() + std::time::Duration::from_millis(500));
            }
        }
        let report = self.report().await;
        self.endpoint.close(0u32.into(), b"bye");
        if let Some(p) = &self.cfg.result_path {
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            std::fs::write(p, serde_json::to_string_pretty(&report)?)?;
        }
        Ok(report)
    }

    /// Tell the peers this node leaves, and keep the loop alive for `QUIT_GRACE` so
    /// the DISCONNECT frames and the last receipts are written.
    fn begin_quit(&mut self) {
        self.feed(Input::Cmd(Command::Quit));
        self.end_at = Some(tokio::time::Instant::now() + QUIT_GRACE);
    }

    /// Start ffmpeg ingest (publisher, after `start_delay_s`).
    fn setup_ingest(&mut self) -> anyhow::Result<()> {
        match self.cfg.media.clone() {
            Media::Ffmpeg {
                input,
                renditions,
                fps,
                input_args,
                live,
            } if matches!(self.cfg.role, Role::Publisher { .. }) => {
                let options = bs_ingest::InputOptions {
                    args: input_args,
                    live,
                };
                let specs = bs_ingest::RenditionSpec::parse_list(&renditions.join(","))?;
                let (tx, rx) = mpsc::channel::<LayeredChunk>(16);
                let delay = std::time::Duration::from_secs_f64(self.cfg.start_delay_s);
                let ev_tx = self.ev_tx.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let spawned =
                        bs_ingest::FfmpegSource::spawn_with(input, specs, fps, options).await;
                    let mut src = match spawned {
                        Ok(s) => s,
                        Err(e) => {
                            warn!("ffmpeg ingest failed to start: {e:#}");
                            let _ = ev_tx.send(Ev::IngestFailed(format!("{e:#}")));
                            return;
                        }
                    };
                    while let Some(c) = src.next_chunk().await {
                        if tx.send(c).await.is_err() {
                            return;
                        }
                    }
                    // WHY: An encoder that crashed and an input that ended both stop
                    //      the chunks. Only the exit status tells them apart.
                    if let Some(err) = src.failure().await {
                        warn!("ffmpeg ingest failed: {err}");
                        let _ = ev_tx.send(Ev::IngestFailed(err));
                    }
                });
                self.live_rx = Some(rx);
            }
            _ => {}
        }
        Ok(())
    }

    /// Status refresh scheduled from an event (the counters update below, so refresh
    /// after `on_event` finishes by deferring to the next `deliver`/tick is enough
    /// for state and topology changes here).
    fn publish_status_after(&mut self, _e: &Event) {
        self.publish_status();
    }

    /// Record a per-chunk integrity checkpoint (bounded history).
    fn checkpoint(&mut self, segment: u32, chunk: u8, layers: &[Bytes]) {
        let layer_hashes = layers
            .iter()
            .map(|l| hex::encode(&blake3::hash(l).as_bytes()[..8]))
            .collect();
        self.checkpoints.push_back(bs_player_api::Checkpoint {
            segment,
            chunk,
            layer_hashes,
        });
        while self.checkpoints.len() > 96 {
            self.checkpoints.pop_front();
        }
    }

    fn publish_status(&mut self) {
        let depth: Vec<u8> = self.node.trees().iter().map(|t| t.depth).collect();
        let is_pub = matches!(self.cfg.role, Role::Publisher { .. });
        let (bytes, hash_so_far) = if is_pub {
            (
                self.pub_bytes,
                if self.pub_bytes > 0 {
                    Some(hex::encode(self.pub_hasher.finalize().as_bytes()))
                } else {
                    None
                },
            )
        } else {
            (
                self.sink.bytes,
                if self.sink.started {
                    Some(hex::encode(self.sink.hasher.finalize().as_bytes()))
                } else {
                    None
                },
            )
        };
        let (health, health_reason) = bs_player_api::health(&bs_player_api::HealthInputs {
            publisher: is_pub,
            terminated: self.node.state() == Lifecycle::Terminated,
            started: self.first_chunk.is_some(),
            last_error: self.last_error.as_deref(),
            media_age_s: self.last_media_at.map(|t| t.elapsed().as_secs_f64()),
            starved_age_s: self.last_starved_at.map(|t| t.elapsed().as_secs_f64()),
            layers_complete: self.layers_complete_last,
            layers_wanted: self.layers_subscribed_last,
        });
        let st = bs_player_api::Status {
            health: health.to_string(),
            health_reason,
            role: if is_pub {
                "publisher".into()
            } else {
                "viewer".into()
            },
            node_id: self.node.node_id().to_string(),
            chunks_ok: self.ok,
            blocks_rejected: self.blocks_rejected,
            parent_lost: self.parent_lost,
            bytes,
            hash_so_far,
            source_hash: self.source_hash.map(|h| h.to_string()),
            descriptor_version: self.descriptor_version,
            checkpoints: self.checkpoints.iter().cloned().collect(),
            state: format!("{:?}", self.node.state()),
            layers: self
                .node
                .matrix()
                .map(|m| m.layer_count)
                .unwrap_or(self.cfg.ladder.len() as u8),
            layers_complete_last: self.layers_complete_last,
            depth,
            played: self.played,
            starved: self.steady_starved,
            chunks_full: self.full,
            first_chunk_s: self.first_chunk,
            last_error: self.last_error.clone(),
        };
        let _ = self.status_tx.send(st);
    }

    fn feed(&mut self, input: Input) {
        let now = self.now();
        self.node.handle(input, now);
        while let Some(out) = self.node.poll_output() {
            self.on_output(out);
        }
    }

    /// Hand a descriptor to the player page (init segments ride kind-1 frames).
    fn publish_descriptor(&mut self, d: &bs_wire::frames::StreamDescriptor) {
        let Some((_, xtx)) = self.player.as_ref() else {
            return;
        };
        let info = bs_player_api::DescriptorInfo {
            version: d.version,
            content_type: format!("{:?}", d.content_type),
            layer_mode: format!("{:?}", d.layer_mode),
            layers: d
                .layers
                .iter()
                .map(|l| bs_player_api::DescriptorLayer {
                    codec: String::from_utf8_lossy(&l.codec_tag).into_owned(),
                    width: l.width,
                    height: l.height,
                    fps: l.frame_rate_milli as f64 / 1000.0,
                    kbps: l.bitrate_kbps,
                    has_init: !l.init_data.is_empty(),
                    init: l.init_data.clone(),
                })
                .collect(),
        };
        let _ = xtx.send(Some(info));
    }

    /// Build the STREAM_DESCRIPTOR (App D §D.4.20) from the first chunk: ffmpeg
    /// renditions carry their fMP4 initialisation segment as an INIT record in the
    /// container; opaque sources describe themselves as OPAQUE / `data`.
    fn build_descriptor(&self, c: &LayeredChunk) -> bs_wire::frames::StreamDescriptor {
        use bs_wire::frames::{ContentType, LayerDescriptor, LayerMode, StreamDescriptor};
        let ladder = &self.cfg.ladder;
        let (content_type, layer_mode) = match &self.cfg.media {
            Media::Ffmpeg { .. } => (ContentType::VideoCmaf, LayerMode::Simulcast),
            _ => (ContentType::Opaque, LayerMode::Independent),
        };
        let (specs, fps) = match &self.cfg.media {
            Media::Ffmpeg {
                renditions, fps, ..
            } => (
                bs_ingest::RenditionSpec::parse_list(&renditions.join(",")).unwrap_or_default(),
                fps.unwrap_or(0) as f64,
            ),
            _ => (Vec::new(), 0.0),
        };
        let layers = c
            .layers
            .iter()
            .enumerate()
            .map(|(l, payload)| {
                // The first chunk of an ffmpeg rendition carries its INIT segment and a
                // META record `{"fps":..,"height":..}` written by the ingest.
                let (init, meta) = if content_type == ContentType::VideoCmaf {
                    let recs = bs_ingest::container::decode(payload);
                    let init = recs
                        .iter()
                        .find(|r| r.kind == bs_ingest::container::RecordType::Init)
                        .map(|r| r.data.clone())
                        .filter(|b| b.len() <= LayerDescriptor::MAX_INIT)
                        .unwrap_or_default();
                    let meta = recs
                        .iter()
                        .find(|r| r.kind == bs_ingest::container::RecordType::Meta)
                        .and_then(|r| serde_json::from_slice::<serde_json::Value>(&r.data).ok());
                    (init, meta)
                } else {
                    (Bytes::new(), None)
                };
                let spec = specs.get(l);
                let meta_fps = meta.as_ref().and_then(|m| m["fps"].as_f64()).unwrap_or(fps);
                let height = meta
                    .as_ref()
                    .and_then(|m| m["height"].as_u64())
                    .map(|h| h as u16)
                    .or(spec.map(|s| s.height as u16))
                    .unwrap_or(0);
                LayerDescriptor {
                    codec_tag: if content_type == ContentType::VideoCmaf {
                        *b"avc1"
                    } else {
                        *b"data"
                    },
                    width: (height as u32 * 16 / 9) as u16,
                    height,
                    frame_rate_milli: (meta_fps * 1000.0) as u32,
                    bitrate_kbps: ladder
                        .layers
                        .get(l)
                        .map(|x| x.bitrate_kbps.min(u16::MAX as u32) as u16)
                        .unwrap_or(0),
                    init_data: init,
                }
            })
            .collect();
        StreamDescriptor {
            stream_id: self.node.stream_id(),
            version: 1,
            effective_segment: c.segment,
            content_type,
            layer_mode,
            layers,
            signature: bs_wire::SignatureBytes::ZERO,
        }
    }

    /// Move a chunk of the source onto the clock of the stream.
    ///
    /// RULE: Segment numbers must not restart between runs of one stream key. A
    ///       viewer tells the frames of an earlier run by their lower numbers.
    fn rebase(&self, c: &mut LayeredChunk) {
        let unix_s = u32::try_from(self.unix_epoch_us / 1_000_000).unwrap_or(u32::MAX);
        c.segment.0 = c.segment.0.saturating_add(unix_s);
        c.timestamp_us = c.timestamp_us.saturating_add(self.unix_epoch_us);
    }

    /// Publisher-side integrity bookkeeping for a chunk about to be published.
    fn note_published(&mut self, c: &LayeredChunk) {
        self.sink.first_segment.get_or_insert(c.segment.0);
        if self.descriptor_version == 0 {
            let d = self.build_descriptor(c);
            self.descriptor_version = d.version;
            self.publish_descriptor(&d);
            self.feed(Input::Cmd(Command::SetDescriptor(d)));
        }
        for l in &c.layers {
            self.pub_hasher.update(l);
            self.pub_bytes += l.len() as u64;
        }
        self.checkpoint(c.segment.0, c.chunk_index, &c.layers);
        self.publish_status();
    }

    fn publish_tick(&mut self) {
        let chunk = self.source.as_mut().and_then(|s| s.next_chunk());
        match chunk {
            Some(mut c) => {
                self.rebase(&mut c);
                self.chunks_published += 1;
                self.note_published(&c);
                self.feed(Input::Cmd(Command::PublishChunk(c)));
            }
            None => {
                info!(
                    "source exhausted after {} chunks; sending STREAM_END",
                    self.chunks_published
                );
                self.ended = true;
                self.feed(Input::Cmd(Command::EndStream));
            }
        }
    }

    /// Discovery runs over plain UDP, so a bootstrap that is down or behind a
    /// firewall fails without an error. Silence past `BOOTSTRAP_SILENCE` is the
    /// signal, and the first frame from the contact clears the report.
    /// Tell the socket which source addresses have an open session. Their plain
    /// frames draw on the peer budget, all others on the first-contact budget.
    /// Record the state of each tree and keep the peaks for the run report.
    fn sample_trees(&mut self) {
        let granted = self.node.granted_tree();
        let trees = self.node.trees();
        self.tree_peaks.resize(trees.len(), TreeReport::default());
        for (peak, t) in self.tree_peaks.iter_mut().zip(trees) {
            let parity = t.children.values().map(|c| c.parity).max().unwrap_or(0);
            peak.tree = t.id.0;
            peak.assigned = t.assigned;
            peak.granted = granted == Some(t.id);
            peak.bitrate_kbps = self
                .node
                .matrix()
                .and_then(|m| m.tree(t.id))
                .map_or(0, |i| u32::from(i.bitrate_kbps));
            peak.depth = t.depth;
            peak.slots = t.k_v;
            peak.children_peak = peak.children_peak.max(t.children.len());
            peak.parity_peak = peak.parity_peak.max(parity);
        }
    }

    fn sync_peer_budget(&self) {
        self.sock
            .set_peers(self.conns.keys().map(|peer| peer.ip()).collect());
    }

    /// Hand the core the QUIC round trip of every open connection.
    ///
    /// WHY: The core seeds a parent's estimator from one PROBE answer and updates
    ///      it on a PONG only. With steady media no PING goes out, so the eviction
    ///      deadline never follows a path that changed.
    fn feed_rtt_samples(&mut self) {
        let samples: Vec<(SocketAddr, std::time::Duration)> = self
            .conns
            .iter()
            .map(|(peer, c)| (*peer, c.conn.stats().path.rtt))
            .collect();
        for (peer, rtt) in samples {
            let rtt = bs_core::Duration(rtt.as_micros() as u64);
            self.feed(Input::RttSample { peer, rtt });
        }
    }

    fn check_bootstrap_silence(&mut self) {
        let Some(bootstrap) = self.cfg.bootstrap else {
            return;
        };
        if self.bootstrap_answered || self.epoch.elapsed() < BOOTSTRAP_SILENCE {
            return;
        }
        let msg = match self.cfg.more_bootstrap.len() {
            0 => format!(
                "bootstrap {bootstrap}: no answer in {} s",
                self.epoch.elapsed().as_secs()
            ),
            n => format!(
                "bootstrap {bootstrap} and {n} more: no answer in {} s",
                self.epoch.elapsed().as_secs()
            ),
        };
        if self.last_error.as_deref() != Some(&msg) {
            self.last_error = Some(msg);
            self.publish_status();
        }
    }

    /// Report a stream that stopped without a STREAM_END.
    ///
    /// WHY: A publisher that crashed or lost its network sends no STREAM_END. The
    ///      viewer stays Active with a frozen picture and no reason on screen.
    fn check_stream_silence(&mut self) {
        let Some(last) = self.last_media_at else {
            return;
        };
        if self.node.state() == Lifecycle::Terminated || last.elapsed() < STREAM_SILENCE {
            return;
        }
        let msg = format!(
            "{STREAM_SILENCE_ERROR} for over {} s: the publisher is gone or unreachable",
            STREAM_SILENCE.as_secs()
        );
        if self.last_error.as_deref() != Some(&msg) {
            warn!("{msg}");
            self.last_error = Some(msg);
            self.publish_status();
        }
    }

    fn note_bootstrap_answered(&mut self, from: SocketAddr) {
        let contact = self.cfg.bootstrap == Some(from) || self.cfg.more_bootstrap.contains(&from);
        if self.bootstrap_answered || !contact {
            return;
        }
        self.bootstrap_answered = true;
        if self
            .last_error
            .as_deref()
            .is_some_and(|e| e.starts_with("bootstrap "))
        {
            self.last_error = None;
            self.publish_status();
        }
    }

    fn on_plain(&mut self, p: PlainDatagram) {
        let frame = match Frame::from_slice(&p.data) {
            Ok(f) => f,
            Err(e) => {
                debug!("bad plain frame from {}: {e}", p.from);
                return;
            }
        };
        self.note_bootstrap_answered(p.from);
        *self.received_plain.entry(frame.frame_type()).or_insert(0) += 1;
        // Every plain frame, DHT RPCs included, is the core's (Ch2 lives in bs-core).
        self.feed(Input::Frame {
            from: p.from,
            channel: Channel::Udp,
            frame,
        });
    }

    fn on_ev(&mut self, ev: Ev) {
        match ev {
            Ev::DatagramSendError => self.datagram_send_errors += 1,
            Ev::IngestFailed(err) => {
                self.last_error = Some(format!("ingest: {err}"));
                self.publish_status();
            }
            Ev::Connected {
                outbound,
                peer,
                node_id,
                conn,
            } => {
                if outbound {
                    self.dialing.remove(&peer);
                }
                // RULE: Two peers that dial each other at once keep one connection:
                //       the one that the lower NodeID dialed. Both ends apply the
                //       rule, so both keep the same connection.
                if let Some(old) = self.conns.get(&peer) {
                    let lower_dialed = |out: bool| out == (self.node.node_id() < node_id);
                    if old.outbound != outbound && lower_dialed(old.outbound) {
                        conn.close(0u32.into(), DUPLICATE);
                        return;
                    }
                    old.conn.close(0u32.into(), DUPLICATE);
                }
                self.sessions += 1;
                self.note_bootstrap_answered(peer);
                // Gossip HMAC key (Ch3 §3.2.2) from the TLS exporter: identical on both ends.
                let mut session_key = [0u8; 32];
                if conn
                    .export_keying_material(&mut session_key, b"bitstream gossip v1", &[])
                    .is_err()
                {
                    warn!("keying material export failed for {peer}");
                }
                self.spawn_readers(peer, conn.clone());
                self.conns.insert(
                    peer,
                    Conn {
                        conn,
                        node_id,
                        outbound,
                        writers: HashMap::new(),
                    },
                );
                self.sync_peer_budget();
                self.feed(Input::SessionOpened {
                    peer,
                    node_id,
                    session_key,
                });
            }
            Ev::ConnectFailed { peer, err } => {
                self.dialing.remove(&peer);
                debug!("connect to {peer} failed: {err}");
                // A bootstrap that answers DHT lookups but rejects the session is
                // most often a parameter mismatch (proof-of-work difficulty).
                if self.cfg.bootstrap == Some(peer) {
                    self.last_error = Some(format!("bootstrap {peer}: {err}"));
                    self.publish_status();
                }
                self.feed(Input::SessionClosed { peer });
            }
            Ev::StreamFrame {
                peer,
                channel,
                frame,
            } => self.feed(Input::Frame {
                from: peer,
                channel,
                frame,
            }),
            Ev::Datagram { peer, frame } => self.feed(Input::Frame {
                from: peer,
                channel: Channel::Datagram,
                frame,
            }),
            Ev::Closed {
                peer,
                id,
                duplicate,
            } => {
                // RULE: Only the live connection ends the session. A duplicate that
                //       lost the simultaneous open closes while the session is open.
                if self.conns.get(&peer).map(|c| c.conn.stable_id()) != Some(id) {
                    return;
                }
                self.conns.remove(&peer);
                self.sync_peer_budget();
                // RULE: The peer can close the duplicate before this node sees the
                //       connection that won. The session then continues on the
                //       winner. An end of session here would drop the tree links
                //       that the peer keeps.
                if duplicate {
                    let tx = self.ev_tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(DUPLICATE_SETTLE).await;
                        let _ = tx.send(Ev::DuplicateSettled { peer });
                    });
                    return;
                }
                self.feed(Input::SessionClosed { peer });
            }
            Ev::DuplicateSettled { peer } => {
                // The connection that won never arrived: the session is over.
                if !self.conns.contains_key(&peer) {
                    self.feed(Input::SessionClosed { peer });
                }
            }
        }
    }

    fn spawn_readers(&self, peer: SocketAddr, conn: quinn::Connection) {
        // Streams.
        let tx = self.ev_tx.clone();
        let c = conn.clone();
        tokio::spawn(async move {
            while let Ok((_send, mut recv)) = c.accept_bi().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut tag = [0u8; 1];
                    if recv.read_exact(&mut tag).await.is_err() {
                        return;
                    }
                    let channel = tag_channel(tag[0]);
                    let mut buf = BytesMut::with_capacity(64 * 1024);
                    loop {
                        let mut cur = &buf[..];
                        match Frame::decode(&mut cur) {
                            Ok(frame) => {
                                let consumed = buf.len() - cur.len();
                                buf.advance(consumed);
                                if tx
                                    .send(Ev::StreamFrame {
                                        peer,
                                        channel,
                                        frame,
                                    })
                                    .is_err()
                                {
                                    return;
                                }
                                continue;
                            }
                            Err(bs_wire::WireError::Truncated { .. }) => {}
                            Err(e) => {
                                debug!("stream decode error from {peer}: {e}");
                                return;
                            }
                        }
                        match recv.read_buf(&mut buf).await {
                            Ok(0) => return,
                            Ok(_) => {}
                            Err(_) => return,
                        }
                    }
                });
            }
        });
        // Datagrams.
        let tx = self.ev_tx.clone();
        let c = conn.clone();
        tokio::spawn(async move {
            while let Ok(d) = c.read_datagram().await {
                match Frame::from_slice(&d) {
                    Ok(frame) => {
                        if tx.send(Ev::Datagram { peer, frame }).is_err() {
                            return;
                        }
                    }
                    Err(e) => debug!("datagram decode error from {peer}: {e}"),
                }
            }
        });
        // Close.
        let tx = self.ev_tx.clone();
        tokio::spawn(async move {
            let id = conn.stable_id();
            let duplicate = matches!(
                conn.closed().await,
                quinn::ConnectionError::ApplicationClosed(ref c) if c.reason.as_ref() == DUPLICATE
            );
            let _ = tx.send(Ev::Closed {
                peer,
                id,
                duplicate,
            });
        });
    }

    fn on_output(&mut self, out: Output) {
        match out {
            Output::Send {
                to,
                channel,
                frame,
                not_before,
            } => {
                *self.sent.entry(frame.frame_type()).or_insert(0) += 1;
                let delay = not_before
                    .map(|t| t.0.saturating_sub(self.now().0))
                    .unwrap_or(0);
                match channel {
                    Channel::Udp => self.send_plain(to, frame),
                    Channel::Datagram => {
                        let Some(c) = self.conns.get(&to) else { return };
                        let conn = c.conn.clone();
                        let bytes = match frame.to_bytes() {
                            Ok(b) => b,
                            Err(_) => return,
                        };
                        let Some(delay) = self.pace_uplink(delay, bytes.len()) else {
                            self.datagrams_paced_out += 1;
                            return;
                        };
                        if delay == 0 {
                            if conn.send_datagram(bytes).is_err() {
                                self.datagram_send_errors += 1;
                            }
                        } else {
                            let tx = self.ev_tx.clone();
                            tokio::spawn(async move {
                                tokio::time::sleep(std::time::Duration::from_micros(delay)).await;
                                if conn.send_datagram(bytes).is_err() {
                                    let _ = tx.send(Ev::DatagramSendError);
                                }
                            });
                        }
                    }
                    Channel::Control | Channel::Tree(_) | Channel::Pull => {
                        let bytes = match frame.to_bytes() {
                            Ok(b) => b,
                            Err(_) => return,
                        };
                        let Some(w) = self.writer(to, channel) else {
                            return;
                        };
                        if delay == 0 {
                            let _ = w.send(bytes);
                        } else {
                            tokio::spawn(async move {
                                tokio::time::sleep(std::time::Duration::from_micros(delay)).await;
                                let _ = w.send(bytes);
                            });
                        }
                    }
                }
            }
            Output::OpenSession(peer) => {
                // RULE: One connect per peer at a time. The two ends do not agree on
                //       a winner between two connections that one side dialed. Each
                //       end can then close the connection the other end keeps.
                if self.conns.contains_key(&peer) || !self.dialing.insert(peer) {
                    return;
                }
                let ep = self.endpoint.clone();
                let tx = self.ev_tx.clone();
                let c1 = self.cfg.params.c1;
                tokio::spawn(async move {
                    let r: anyhow::Result<quinn::Connection> = async {
                        let conn = ep.connect(peer, tls::SERVER_NAME)?.await?;
                        Ok(conn)
                    }
                    .await;
                    match r {
                        Ok(conn) => match tls::connection_peer(&conn, c1) {
                            Ok(pid) => {
                                let _ = tx.send(Ev::Connected {
                                    outbound: true,
                                    peer,
                                    node_id: pid.node_id,
                                    conn,
                                });
                            }
                            Err(e) => {
                                let _ = tx.send(Ev::ConnectFailed {
                                    peer,
                                    err: e.to_string(),
                                });
                            }
                        },
                        Err(e) => {
                            let _ = tx.send(Ev::ConnectFailed {
                                peer,
                                err: e.to_string(),
                            });
                        }
                    }
                });
            }
            Output::CloseSession(peer) => {
                if let Some(c) = self.conns.remove(&peer) {
                    // WHY: The core queues a DISCONNECT and its last receipts right
                    //      before it closes a session. Dropping the writers lets
                    //      their tasks write what is queued. An immediate close
                    //      cuts the connection under those frames.
                    let Conn { conn, writers, .. } = c;
                    drop(writers);
                    tokio::spawn(async move {
                        tokio::time::sleep(CLOSE_GRACE).await;
                        conn.close(0u32.into(), b"");
                    });
                    self.sync_peer_budget();
                }
            }
            Output::Discover { .. } | Output::Register(_) | Output::StoreRecord(_) => {
                // Oracle-mode outputs; the node runs the DHT in the core.
            }
            Output::Deliver {
                chunk,
                layers_complete,
                layers_subscribed,
            } => self.deliver(chunk, layers_complete, layers_subscribed),
            Output::Event(e) => self.on_event(e),
            Output::Descriptor(d) => {
                self.descriptor_version = d.version;
                self.publish_descriptor(&d);
                info!(
                    "stream descriptor v{} ({:?}, {:?}, {} layers)",
                    d.version,
                    d.content_type,
                    d.layer_mode,
                    d.layers.len()
                );
            }
        }
    }

    /// Fit one media datagram into the node's uplink budget.
    ///
    /// WHY: Each QUIC connection paces itself, and nothing limits their sum. A node
    ///      with several children sends them one chunk at the same instant. On an
    ///      uplink near its capacity the burst queues, round trips stretch to
    ///      seconds, and every timer of the protocol fires.
    ///
    /// Args:
    ///     delay_us: Microseconds from now at which the core wants the datagram sent.
    ///     len: Datagram size, bytes.
    ///
    /// Returns:
    ///     Microseconds from now at which to send. `None` if the uplink is so far
    ///     behind that the datagram would arrive too late.
    fn pace_uplink(&mut self, delay_us: u64, len: usize) -> Option<u64> {
        let now = self.now().0;
        let rate_bps = self.cfg.upload_kbps as u64 * 1000 * UPLINK_MEDIA_PERCENT / 100;
        if rate_bps == 0 {
            return Some(delay_us);
        }
        let start = (now + delay_us).max(self.uplink_free_at);
        if start - now > MAX_PACING_DELAY_US {
            return None;
        }
        // Wire size: the datagram plus QUIC, UDP and IP headers.
        let wire_bits = (len as u64 + DATAGRAM_OVERHEAD_BYTES) * 8;
        self.uplink_free_at = start + wire_bits * 1_000_000 / rate_bps;
        Some(start - now)
    }

    fn writer(&mut self, to: SocketAddr, channel: Channel) -> Option<mpsc::UnboundedSender<Bytes>> {
        let tag = channel_tag(channel);
        let c = self.conns.get_mut(&to)?;
        if let Some(w) = c.writers.get(&tag) {
            return Some(w.clone());
        }
        let (tx, mut rx) = mpsc::unbounded_channel::<Bytes>();
        let conn = c.conn.clone();
        tokio::spawn(async move {
            let Ok((mut send, _recv)) = conn.open_bi().await else {
                return;
            };
            if send.write_all(&[tag]).await.is_err() {
                return;
            }
            while let Some(b) = rx.recv().await {
                if send.write_all(&b).await.is_err() {
                    return;
                }
            }
            let _ = send.finish();
        });
        c.writers.insert(tag, tx.clone());
        Some(tx)
    }

    fn send_plain(&mut self, to: SocketAddr, frame: Frame) {
        match frame.to_bytes() {
            Ok(b) => {
                if let Err(e) = self.sock.send_plain(to, &b) {
                    debug!("udp send to {to} failed: {e}");
                }
            }
            Err(e) => warn!("encode failed: {e}"),
        }
    }

    fn deliver(&mut self, chunk: LayeredChunk, layers_complete: u8, layers_subscribed: u8) {
        self.layers_complete_last = layers_complete;
        if layers_complete >= 1 {
            self.last_media_at = Some(tokio::time::Instant::now());
            if self
                .last_error
                .as_deref()
                .is_some_and(|e| e.starts_with(STREAM_SILENCE_ERROR))
            {
                self.last_error = None;
            }
            let complete: Vec<Bytes> = chunk
                .layers
                .iter()
                .take(layers_complete as usize)
                .cloned()
                .collect();
            self.checkpoint(chunk.segment.0, chunk.chunk_index, &complete);
        }
        if let Some((tx, _)) = self.player.as_ref() {
            if layers_complete >= 1 {
                let _ = tx.send(bs_player_api::Delivered {
                    segment: chunk.segment.0,
                    chunk_index: chunk.chunk_index,
                    layers: chunk
                        .layers
                        .iter()
                        .take(layers_complete as usize)
                        .cloned()
                        .collect(),
                });
            }
        }
        self.publish_status();
        let full = layers_complete >= layers_subscribed.max(1);
        if !self.sink.started {
            if !full {
                return; // pre-anchor partials
            }
            self.sink.started = true;
            self.sink.first_segment = Some(chunk.segment.0);
        }
        // RULE: `chunks_full` counts chunks with every layer the viewer asked for. A
        //       viewer that shed a layer plays shorter chunks, and its output is
        //       not the source byte for byte.
        // The delivered chunk carries its complete layers only, so the layer count
        // comes from the stream's layout.
        let layers_total = self
            .node
            .matrix()
            .map(|m| m.layer_count as usize)
            .unwrap_or(self.cfg.ladder.len());
        let wanted = match self.cfg.role {
            Role::Viewer { top_layer } => (top_layer as usize).saturating_add(1).min(layers_total),
            Role::Publisher { .. } => layers_total,
        };
        if layers_complete as usize >= wanted.max(1) {
            self.full += 1;
        }
        for l in chunk.layers.iter().take(layers_complete as usize) {
            self.sink.hasher.update(l);
            self.sink.bytes += l.len() as u64;
            if let Some(f) = self.sink.file.as_mut() {
                // Writes are small (≤ 190 KB per chunk); a brief blocking write is
                // cheaper than a spawn at this rate.
                use std::io::Write;
                if let Err(e) = f.write_all(l) {
                    warn!("output write failed: {e}");
                }
            }
        }
    }

    fn on_event(&mut self, e: Event) {
        if matches!(
            e,
            Event::State { .. }
                | Event::ParentAttached { .. }
                | Event::ParentLost { .. }
                | Event::ChunkPlayed { .. }
        ) {
            self.publish_status_after(&e);
        }
        match &e {
            Event::State { from, to } => info!("state {from:?} -> {to:?}"),
            Event::ParentAttached {
                tree,
                depth,
                repair,
                ..
            } => info!("tree {tree}: parent attached at depth {depth} (repair={repair})"),
            Event::ParentLost { tree, reason, .. } => {
                self.parent_lost += 1;
                warn!("tree {tree}: parent lost ({reason})");
            }
            Event::RepairDone { tree, duration_us } => {
                self.repairs += 1;
                info!("tree {tree}: repaired in {:.3}s", *duration_us as f64 / 1e6);
            }
            Event::ChunkPlayed {
                segment,
                chunk,
                ok,
                layers_complete,
                layers_subscribed,
                ..
            } => {
                self.played += 1;
                if *ok {
                    self.ok += 1;
                }
                self.layers_subscribed_last = *layers_subscribed;
                if self.first_chunk.is_some() {
                    self.steady_played += 1;
                    if !ok {
                        self.last_starved_at = Some(tokio::time::Instant::now());
                        self.steady_starved += 1;
                        warn!("starved: segment {segment} chunk {chunk} ({layers_complete}/{layers_subscribed} layers)");
                    }
                }
            }
            Event::FirstChunk { segment, chunk } => {
                self.first_chunk = Some(self.epoch.elapsed().as_secs_f64());
                info!(
                    "first chunk: segment {segment} chunk {chunk} at {:.2}s",
                    self.first_chunk.unwrap()
                );
            }
            Event::ChildAdmitted {
                tree,
                child,
                children,
                k_v,
            } => info!(
                "tree {tree}: child {} admitted ({children}/{k_v})",
                child.short()
            ),
            Event::LayerShed { top_layer } => warn!("shed to layer {top_layer}"),
            Event::LinkShed {
                top_layer,
                loss_permille,
                link_kbps,
            } => warn!(
                "download link of {link_kbps} kbps lost {loss_permille} of 1000 symbols, shed to layer {top_layer}"
            ),
            Event::JoinRoundFailed {
                tree,
                failed_rounds,
                candidates,
            } => debug!(
                "tree {tree}: join round failed ({failed_rounds} in a row, {candidates} candidates)"
            ),
            Event::ChildRejected {
                tree,
                child,
                reason,
            } => {
                debug!("tree {tree}: rejected {} ({reason})", child.short());
            }
            Event::AddressRebound { addr } => {
                info!("address rebound to {addr}: peers observe this node there");
            }
            Event::ValidationRejected { from, error } => {
                // WHY: One line per peer. A peer bound to one address (loopback) that
                //      sends from another (LAN) fails every block. A flood of warnings
                //      hides the cause.
                // A flood of spoofed sources must not grow the set without bound.
                if self.rejected_peers.len() >= REJECTED_PEERS_MAX {
                    self.rejected_peers.clear();
                }
                if self.rejected_peers.insert(*from) {
                    warn!(
                        "validation block from {from} rejected: {error}. Peers must reach \
                         each other by the addresses they advertise; a node that \
                         bootstraps via 127.0.0.1 binds its identity to 127.0.0.1"
                    );
                }
            }
            Event::ReceiptIssued { .. } => self.incentives.receipts_issued += 1,
            Event::ReceiptAccepted { .. } => self.incentives.receipts_accepted += 1,
            Event::ReceiptRejected { reason } => {
                *self
                    .incentives
                    .receipts_rejected
                    .entry(reason.to_string())
                    .or_default() += 1;
            }
            Event::ReceiptMissed {
                tree, consecutive, ..
            } => {
                self.incentives.receipts_missed += 1;
                warn!("tree {tree}: child missed a receipt deadline ({consecutive} in a row)");
            }
            Event::ChokeChanged { state, .. } => {
                *self
                    .incentives
                    .choke_changes
                    .entry(state.to_string())
                    .or_default() += 1;
            }
            Event::PullChoked => self.incentives.pulls_choked += 1,
            Event::ChildRemoved { tree, reason, .. } => {
                info!("tree {tree}: child removed ({reason})");
            }
            Event::BlockRejected {
                tree,
                segment,
                block,
                ..
            } => warn!("rejected block {block} of segment {segment} in tree {tree}"),
            Event::ManifestRejected {
                segment,
                chunk,
                reason,
            } => debug!("manifest {segment}/{chunk} rejected: {reason}"),
            _ => {}
        }
    }

    async fn report(&mut self) -> RunReport {
        if let Some(f) = self.sink.file.as_mut() {
            use std::io::Write;
            let _ = f.flush();
        }
        let output_hash = if self.sink.started {
            Some(hex::encode(self.sink.hasher.finalize().as_bytes()))
        } else {
            None
        };
        let expected = match &self.cfg.media {
            Media::Output {
                expect_hash: Some(h),
                ..
            }
            | Media::Play {
                expect_hash: Some(h),
                ..
            } if !h.is_empty() => Some(h.to_lowercase()),
            _ => None,
        };
        let hash_match = match (&output_hash, &expected) {
            (Some(o), Some(e)) => Some(o == e),
            _ => None,
        };
        RunReport {
            role: if matches!(self.cfg.role, Role::Publisher { .. }) {
                "publisher".into()
            } else {
                "viewer".into()
            },
            node_id: self.node.node_id().to_string(),
            stream_id: self.node.stream_id().to_string(),
            listen: self.local_addr.to_string(),
            state: format!("{:?}", self.node.state()),
            last_error: self.last_error.clone(),
            seconds: self.epoch.elapsed().as_secs_f64(),
            chunks_published: self.chunks_published,
            chunks_played: self.played,
            chunks_ok: self.ok,
            chunks_full: self.full,
            steady_starved: self.steady_starved,
            steady_played: self.steady_played,
            first_chunk_s: self.first_chunk,
            first_segment: self.sink.first_segment,
            bytes_out: self.sink.bytes,
            output_hash,
            expected_hash: expected,
            hash_match,
            source_hash: self.source_hash.map(|h| h.to_string()),
            sent: self
                .sent
                .iter()
                .map(|(k, v)| (k.name().to_string(), *v))
                .collect(),
            trees: self.tree_peaks.clone(),
            guardian_peers: Some(self.node.dht_registrations()),
            parent_lost: self.parent_lost,
            repairs: self.repairs,
            sessions: self.sessions,
            connections: self
                .conns
                .iter()
                .map(|(peer, c)| {
                    let st = c.conn.stats();
                    ConnStats {
                        peer: peer.to_string(),
                        rtt_ms: st.path.rtt.as_secs_f64() * 1000.0,
                        cwnd: st.path.cwnd,
                        congestion_events: st.path.congestion_events,
                        sent_packets: st.path.sent_packets,
                        lost_packets: st.path.lost_packets,
                        mtu: st.path.current_mtu,
                        datagrams_tx: st.frame_tx.datagram,
                        datagrams_rx: st.frame_rx.datagram,
                    }
                })
                .collect(),
            datagram_send_errors: self.datagram_send_errors,
            plain_frames_in: self
                .sock
                .plain_in
                .load(std::sync::atomic::Ordering::Relaxed),
            plain_sends_held: self
                .sock
                .plain_held
                .load(std::sync::atomic::Ordering::Relaxed),
            plain_sends_dropped: self
                .sock
                .plain_dropped
                .load(std::sync::atomic::Ordering::Relaxed),
            datagrams_paced_out: self.datagrams_paced_out,
            plain_rate_limited: self
                .sock
                .plain_rate_limited
                .load(std::sync::atomic::Ordering::Relaxed),
            plain_queue_dropped: self
                .sock
                .plain_queue_dropped
                .load(std::sync::atomic::Ordering::Relaxed),
            received_plain: self
                .received_plain
                .iter()
                .map(|(k, v)| (format!("{k:?}"), *v))
                .collect(),
            dht_rpc_served: self.node.dht_rpc_served(),
            vb_rejected: self.node.vb_rejected(),
            local_paths_bound: self.node.local_paths_bound(),
            incentives: {
                let mut i = self.incentives.clone();
                i.deadline_evictions = self.node.deadline_evictions();
                i.receipts_held = self.node.receipt_count();
                i.rank = self.node.rank();
                i
            },
        }
    }
}

/// Blake3 of a file, hex — the value `watch --expect-hash` wants.
pub fn file_hash(path: &std::path::Path, max_bytes: Option<usize>) -> anyhow::Result<String> {
    let mut data = std::fs::read(path)?;
    if let Some(n) = max_bytes {
        data.truncate(n);
    }
    Ok(hex::encode(blake3::hash(&data).as_bytes()))
}

impl Sink {
    #[allow(dead_code)]
    fn bytes(&self) -> u64 {
        self.bytes
    }
}

#[allow(dead_code)]
fn _unused(_: anyhow::Error) -> anyhow::Error {
    anyhow!("")
}
