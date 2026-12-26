//! Local paths between peers behind one NAT (Ch6 §6.2.3). The pump in this file
//! is the NAT: it translates addresses and does not hairpin.

mod common;

use std::net::SocketAddr;

use bs_core::{
    Channel, Command, DiscoveryMode, Duration, Event, Input, Instant, Node, NodeConfig, Output,
    Params, Role,
};
use bs_crypto::Difficulty;
use bs_media::Ladder;
use bs_wire::frames::*;
use bs_wire::{
    CookieEcho, Encode, Frame, FrameType, NodeClass, NodeId, PeerFlags, PeerRecord, StreamId,
    TreeSet, WireAddr,
};
use common::identity_for;

const SEED_NODE: usize = 0;
const A: usize = 1;
const B: usize = 2;

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// One frame or session request that the pump saw.
#[derive(Debug, Clone)]
struct Sent {
    from: usize,
    to: SocketAddr,
    /// `None` for a session request.
    frame: Option<Frame>,
    delivered: bool,
}

/// A public seed and viewers behind one NAT.
struct Lan {
    params: Params,
    now: Instant,
    nodes: Vec<Node>,
    /// Address of each node on its own network.
    local: Vec<SocketAddr>,
    /// Address the seed observes for each node.
    public: Vec<SocketAddr>,
    sent: Vec<Sent>,
    events: Vec<(usize, Event)>,
    /// PONGs between viewers that the network still loses.
    lose_pongs: usize,
}

impl Lan {
    fn new(viewers: usize) -> Self {
        Self::with_lost_pongs(viewers, 0)
    }

    /// A network that loses the first `lose_pongs` PONGs between viewers.
    fn with_lost_pongs(viewers: usize, lose_pongs: usize) -> Self {
        let params = Params::for_simulation();
        let s = sa("198.51.100.1:4000");
        let seed = Node::new(NodeConfig {
            role: Role::Publisher {
                ladder: Ladder::reference(),
                forest_size: 3,
            },
            node_class: NodeClass::Relay,
            upload_kbps: 100_000,
            addr: s,
            stream_id: StreamId::ZERO,
            bootstrap: Vec::new(),
            discovery: DiscoveryMode::Dht,
            reachability: Some(bs_wire::Reachability::Public),
            params: params.clone(),
            seed: 1,
        });
        let mut lan = Lan {
            params: params.clone(),
            now: Instant::ZERO,
            local: vec![s],
            public: vec![s],
            sent: Vec::new(),
            events: Vec::new(),
            lose_pongs,
            nodes: vec![seed],
        };
        for i in 0..viewers {
            let local = sa(&format!("192.168.1.{}:5000", 11 + i));
            let public = sa(&format!("203.0.113.9:{}", 40_001 + i));
            let node = Node::new(NodeConfig {
                role: Role::Viewer { top_layer: 2 },
                node_class: NodeClass::Relay,
                upload_kbps: 10_000,
                addr: local,
                stream_id: lan.nodes[SEED_NODE].stream_id(),
                bootstrap: vec![s],
                discovery: DiscoveryMode::Dht,
                reachability: None,
                params: params.clone(),
                seed: 7 + i as u64,
            });
            lan.nodes.push(node);
            lan.local.push(local);
            lan.public.push(public);
        }
        for i in 0..lan.nodes.len() {
            lan.feed(i, Input::Cmd(Command::Start));
        }
        lan
    }

    /// Where a packet from node `from` to `to` lands, and the source address the
    /// receiver observes.
    fn route(&self, from: usize, to: SocketAddr) -> Option<(usize, SocketAddr)> {
        if from == SEED_NODE {
            let j = (1..self.nodes.len()).find(|j| self.public[*j] == to)?;
            return Some((j, self.public[SEED_NODE]));
        }
        if to == self.public[SEED_NODE] {
            return Some((SEED_NODE, self.public[from]));
        }
        // The NAT does not hairpin: a viewer reaches a viewer at its local address only.
        let j = (1..self.nodes.len()).find(|j| *j != from && self.local[*j] == to)?;
        Some((j, self.local[from]))
    }

    fn feed(&mut self, i: usize, input: Input) {
        let now = self.now;
        self.nodes[i].handle(input, now);
        let mut outs = Vec::new();
        while let Some(o) = self.nodes[i].poll_output() {
            outs.push(o);
        }
        for o in outs {
            self.output(i, o);
        }
    }

    fn output(&mut self, i: usize, o: Output) {
        match o {
            Output::Send {
                to, channel, frame, ..
            } => {
                let mut hop = self.route(i, to);
                let between_viewers = i != SEED_NODE && hop.is_some_and(|(j, _)| j != SEED_NODE);
                let pong = frame.request().frame_type() == FrameType::PONG;
                if between_viewers && pong && self.lose_pongs > 0 {
                    self.lose_pongs -= 1;
                    hop = None;
                }
                self.sent.push(Sent {
                    from: i,
                    to,
                    frame: Some(frame.clone()),
                    delivered: hop.is_some(),
                });
                if let Some((j, from)) = hop {
                    self.feed(
                        j,
                        Input::Frame {
                            from,
                            channel,
                            frame,
                        },
                    );
                }
            }
            Output::OpenSession(to) => {
                let hop = self.route(i, to);
                self.sent.push(Sent {
                    from: i,
                    to,
                    frame: None,
                    delivered: hop.is_some(),
                });
                if let Some((j, from)) = hop {
                    let (a, b) = (self.nodes[i].node_id(), self.nodes[j].node_id());
                    self.feed(
                        j,
                        Input::SessionOpened {
                            peer: from,
                            node_id: a,
                            session_key: [7; 32],
                        },
                    );
                    self.feed(
                        i,
                        Input::SessionOpened {
                            peer: to,
                            node_id: b,
                            session_key: [7; 32],
                        },
                    );
                }
            }
            Output::CloseSession(to) => {
                if let Some((j, from)) = self.route(i, to) {
                    self.feed(j, Input::SessionClosed { peer: from });
                }
            }
            Output::Event(e) => self.events.push((i, e)),
            _ => {}
        }
    }

    fn run_for(&mut self, d: Duration) {
        let end = self.now + d;
        while self.now < end {
            self.now += Duration::from_millis(10);
            for i in 0..self.nodes.len() {
                self.feed(i, Input::Tick);
            }
        }
    }

    fn bound(&self, i: usize) -> Vec<(SocketAddr, SocketAddr)> {
        self.events
            .iter()
            .filter_map(|(n, e)| match e {
                Event::LocalPathBound { peer, local } if *n == i => Some((*peer, *local)),
                _ => None,
            })
            .collect()
    }

    /// PINGs that node `i` sent from index `from` of the log on, by destination.
    fn pings(&self, i: usize, from: usize) -> Vec<SocketAddr> {
        self.sent[from..]
            .iter()
            .filter(|s| s.from == i)
            .filter(|s| {
                s.frame
                    .as_ref()
                    .is_some_and(|f| f.request().frame_type() == FrameType::PING)
            })
            .map(|s| s.to)
            .collect()
    }

    /// A forward signed by the seed, as node `B` receives it.
    fn forward(&self, requester: NodeId, addr: SocketAddr, local: Option<SocketAddr>) -> Frame {
        let seed = identity_for(1, self.public[SEED_NODE], &self.params);
        let d = Difficulty {
            c1: self.params.c1,
            c2_min: self.params.c2_min,
        };
        let stream_id = self.nodes[B].stream_id();
        let local = local.map(WireAddr);
        let mut body = Vec::new();
        body.extend_from_slice(&requester.0);
        body.extend_from_slice(stream_id.as_bytes());
        if let Some(l) = local {
            body.extend_from_slice(&l.to_vec());
        }
        let nonce = seed.solve_dynamic(
            self.public[SEED_NODE].ip(),
            d.dynamic_required(2, NodeClass::Relay, false),
        );
        Frame::PunchRequest(PunchFrame::Forward(PunchForward {
            validation: seed.validation_block(
                FrameType::PUNCH_REQUEST,
                nonce,
                self.now.as_micros(),
                &body,
            ),
            requester: PeerRecord {
                node_id: requester,
                node_class: NodeClass::Relay,
                assigned_trees: TreeSet::EMPTY,
                flags: PeerFlags::PUBLIC,
                addr: WireAddr(addr),
            },
            stream_id,
            local,
        }))
    }
}

/// Ch6 §6.2.3 rules 1 to 6: two viewers behind one NAT bind a local path, and
/// their sessions run over the local addresses.
#[test]
fn viewers_behind_one_nat_bind_a_local_path() {
    let mut lan = Lan::new(2);
    lan.run_for(Duration::from_secs(6));

    assert_eq!(
        lan.bound(A),
        vec![(lan.public[B], lan.local[B])],
        "A binds the public address of B to its local address"
    );
    assert_eq!(
        lan.bound(B),
        vec![(lan.public[A], lan.local[A])],
        "B binds the public address of A to its local address"
    );
    let session = lan.sent.iter().any(|s| {
        s.frame.is_none() && s.delivered && (s.to == lan.local[A] || s.to == lan.local[B])
    });
    assert!(session, "a session opened over a local address");
    // The seed forwards the local address: both viewers share one public IP.
    let forwarded = lan.sent.iter().any(|s| {
        s.from == SEED_NODE
            && matches!(
                s.frame.as_ref().map(|f| f.request()),
                Some(Frame::PunchRequest(PunchFrame::Forward(f))) if f.local.is_some()
            )
    });
    assert!(forwarded, "the referrer forwarded a local address");
    // Rule 8: a frame for the other viewer waits for the path. None goes to the
    // public address, where the NAT drops it.
    let lost = lan
        .sent
        .iter()
        .filter(|s| !s.delivered && (s.to == lan.public[A] || s.to == lan.public[B]))
        .count();
    assert_eq!(lost, 0, "no frame went to a public address behind the NAT");
}

/// Ch6 §6.2.3: both viewers still bind their paths when the network loses the
/// first PONG between them.
#[test]
fn a_lost_pong_does_not_break_the_path() {
    let mut lan = Lan::with_lost_pongs(2, 1);
    lan.run_for(Duration::from_secs(6));
    assert_eq!(lan.lose_pongs, 0, "the network lost one PONG");
    assert_eq!(lan.bound(A), vec![(lan.public[B], lan.local[B])]);
    assert_eq!(lan.bound(B), vec![(lan.public[A], lan.local[A])]);
}

/// Ch6 §6.2.3 rule 3: the target uses a local address only for a requester
/// behind its own public IP. The local address must be private.
#[test]
fn target_uses_a_local_address_only_behind_its_own_nat() {
    let mut lan = Lan::new(2);
    lan.run_for(Duration::from_secs(2));
    let seed = lan.public[SEED_NODE];

    // Same public IP, private local address: the PING goes to the local address.
    let near = sa("203.0.113.9:40777");
    let near_local = sa("192.168.1.77:5000");
    let mark = lan.sent.len();
    let f = lan.forward(NodeId([0x41; 32]), near, Some(near_local));
    lan.feed(
        B,
        Input::Frame {
            from: seed,
            channel: Channel::Udp,
            frame: f,
        },
    );
    assert_eq!(lan.pings(B, mark), vec![near_local]);
    // Rule 5: no frame of the requester confirmed the path, so the PING goes again.
    lan.run_for(Duration::from_millis(1200));
    assert_eq!(lan.pings(B, mark), vec![near_local, near_local]);

    // Another public IP: the local address is not used.
    let far = sa("198.51.100.7:4000");
    let mark = lan.sent.len();
    let f = lan.forward(NodeId([0x42; 32]), far, Some(sa("192.168.1.78:5000")));
    lan.feed(
        B,
        Input::Frame {
            from: seed,
            channel: Channel::Udp,
            frame: f,
        },
    );
    assert_eq!(lan.pings(B, mark), vec![far]);

    // Same public IP, public "local" address: the forward cannot aim the PING at it.
    let near2 = sa("203.0.113.9:40778");
    let mark = lan.sent.len();
    let f = lan.forward(NodeId([0x43; 32]), near2, Some(sa("198.51.100.9:53")));
    lan.feed(
        B,
        Input::Frame {
            from: seed,
            channel: Channel::Udp,
            frame: f,
        },
    );
    assert_eq!(lan.pings(B, mark), vec![near2]);

    // No frame of the requester confirmed the first path: it ends after 2 s.
    lan.run_for(Duration::from_millis(2500));
    assert!(
        lan.bound(B).iter().all(|(peer, _)| *peer != near),
        "an unconfirmed path is never reported as bound"
    );
    let mark = lan.sent.len();
    let f = lan.forward(NodeId([0x44; 32]), near, None);
    lan.feed(
        B,
        Input::Frame {
            from: seed,
            channel: Channel::Udp,
            frame: f,
        },
    );
    assert_eq!(
        lan.pings(B, mark),
        vec![near],
        "the expired path no longer diverts traffic"
    );
}

/// Ch6 §6.2.3 rule 4: a signed PING from a private address binds a path only if
/// the node punched its signer.
#[test]
fn an_unsolicited_ping_binds_no_path() {
    let mut lan = Lan::new(1);
    lan.run_for(Duration::from_secs(2));
    let stranger_addr = sa("192.168.1.99:5000");
    let stranger = identity_for(99, stranger_addr, &lan.params);
    let d = Difficulty {
        c1: lan.params.c1,
        c2_min: lan.params.c2_min,
    };
    let stream_id = lan.nodes[A].stream_id();
    let nonce = stranger.solve_dynamic(
        stranger_addr.ip(),
        d.dynamic_required(2, NodeClass::Relay, false),
    );
    let ping = Frame::Ping(Ping {
        validation: stranger.validation_block(
            FrameType::PING,
            nonce,
            lan.now.as_micros(),
            stream_id.as_bytes(),
        ),
        stream_id,
    });
    let mark = lan.sent.len();
    lan.feed(
        A,
        Input::Frame {
            from: stranger_addr,
            channel: Channel::Udp,
            frame: ping,
        },
    );
    assert!(
        lan.bound(A).is_empty(),
        "no path for a peer A did not punch"
    );
    let pong = lan.sent[mark..].iter().any(|s| {
        s.to == stranger_addr && matches!(&s.frame, Some(f) if f.frame_type() == FrameType::PONG)
    });
    assert!(pong, "the PING is still answered at its source address");
}

/// Ch6 §6.2.3 rule 2: the referrer drops the local address when the requester and
/// the target have different public IPs.
#[test]
fn referrer_keeps_the_local_address_from_a_target_elsewhere() {
    let mut lan = Lan::new(2);
    lan.run_for(Duration::from_secs(2));
    let outsider_addr = sa("198.51.100.20:4000");
    let outsider = identity_for(50, outsider_addr, &lan.params);
    let d = Difficulty {
        c1: lan.params.c1,
        c2_min: lan.params.c2_min,
    };
    let target = lan.nodes[B].node_id();
    let stream_id = lan.nodes[B].stream_id();
    let local = WireAddr(sa("192.168.5.5:5000"));
    let mut body = Vec::new();
    body.extend_from_slice(&target.0);
    body.extend_from_slice(stream_id.as_bytes());
    body.extend_from_slice(&local.to_vec());
    let nonce = outsider.solve_dynamic(
        outsider_addr.ip(),
        d.dynamic_required(2, NodeClass::Relay, false),
    );
    let request = Frame::PunchRequest(PunchFrame::Request(PunchRequest {
        validation: outsider.validation_block(
            FrameType::PUNCH_REQUEST,
            nonce,
            lan.now.as_micros(),
            &body,
        ),
        target,
        stream_id,
        local: Some(local),
    }));

    // The seed asks for a cookie first (Ch2 §2.2.4). The pump has no route to the
    // outsider, so the cookie is read from the log.
    let mark = lan.sent.len();
    lan.feed(
        SEED_NODE,
        Input::Frame {
            from: outsider_addr,
            channel: Channel::Udp,
            frame: request.clone(),
        },
    );
    let cookie = lan.sent[mark..]
        .iter()
        .find_map(|s| match &s.frame {
            Some(Frame::Cookie(c)) if s.to == outsider_addr => Some(*c),
            _ => None,
        })
        .expect("the seed issued a cookie");
    let mark = lan.sent.len();
    lan.feed(
        SEED_NODE,
        Input::Frame {
            from: outsider_addr,
            channel: Channel::Udp,
            frame: Frame::CookieEcho(CookieEcho {
                cookie,
                inner: Box::new(request),
            }),
        },
    );
    let forwards: Vec<&PunchForward> = lan.sent[mark..]
        .iter()
        .filter(|s| s.from == SEED_NODE && s.to == lan.public[B])
        .filter_map(|s| match s.frame.as_ref().map(|f| f.request()) {
            Some(Frame::PunchRequest(PunchFrame::Forward(f))) => Some(f),
            _ => None,
        })
        .collect();
    assert_eq!(forwards.len(), 1, "the seed forwarded the request");
    assert_eq!(forwards[0].requester.addr.0, outsider_addr);
    assert_eq!(
        forwards[0].local, None,
        "no local address for a target behind another public IP"
    );
}
