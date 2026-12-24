//! Address cookies for plain-UDP requests (Ch2 §2.2.4).
//!
//! SECURITY: A plain-UDP source address proves nothing. A request that draws a
//!           larger answer or leaves state must come with a cookie that this node
//!           sent to that address.

use std::collections::BTreeMap;

use bs_wire::frames::{FindFrame, FindResult, GetPeersFrame};
use bs_wire::{Cookie, CookieEcho, Frame, FrameHeader};

use super::Node;
use crate::io::{Channel, Output, PeerAddr};
use crate::time::{Duration, Instant};

/// Lifetime of one cookie secret. A cookie stays valid for one to two lifetimes.
const COOKIE_EPOCH: Duration = Duration::from_secs(30);
/// A COOKIE counts only this long after a plain request went to its sender.
const ASKED_TTL: Duration = Duration::from_secs(5);
/// Peers with a plain request sent in the last `ASKED_TTL`.
const ASKED_MAX: usize = 1024;
/// Requests kept per peer for one repeat with a cookie.
const PENDING_PER_PEER: usize = 4;
/// Cookies held, one per peer.
const HELD_MAX: usize = 1024;

/// What the node sent to one peer on plain UDP and can repeat.
#[derive(Debug)]
struct Asked {
    at: Instant,
    pending: Vec<Frame>,
}

/// Cookie state of one node.
#[derive(Debug)]
pub(super) struct CookieState {
    /// Key of the cookies this node issues.
    secret: [u8; 32],
    /// Cookies peers issued to this node.
    held: BTreeMap<PeerAddr, (Cookie, Instant)>,
    asked: BTreeMap<PeerAddr, Asked>,
    /// Sender of the FIND_NODE in hand that has no proven address, and the bytes
    /// its answer can take on the wire.
    short_answer: Option<(PeerAddr, usize)>,
}

impl CookieState {
    pub(super) fn new(secret: [u8; 32]) -> Self {
        Self {
            secret,
            held: BTreeMap::new(),
            asked: BTreeMap::new(),
            short_answer: None,
        }
    }
}

/// Whether `frame` is a request that needs a proven source address.
///
/// PING and PROBE need none: the answer is smaller than the request and leaves
/// no state.
pub(super) fn needs_cookie(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::Join(_)
            | Frame::RegisterPeer(_)
            | Frame::StoreRecord(_)
            | Frame::PunchRequest(_)
            | Frame::GetPeers(GetPeersFrame::Request(_))
            | Frame::FindNode(FindFrame::Request(_))
            | Frame::FindValue(FindFrame::Request(_))
    )
}

impl Node {
    fn cookie_at(&self, addr: PeerAddr, epoch: u64) -> Cookie {
        let mut m = Vec::with_capacity(32 + 8 + 18);
        m.extend_from_slice(&self.cookies.secret);
        m.extend_from_slice(&epoch.to_be_bytes());
        match addr.ip() {
            std::net::IpAddr::V4(ip) => m.extend_from_slice(&ip.to_ipv6_mapped().octets()),
            std::net::IpAddr::V6(ip) => m.extend_from_slice(&ip.octets()),
        }
        m.extend_from_slice(&addr.port().to_be_bytes());
        let h = bs_crypto::blake3_hash(&m);
        let mut c = [0u8; Cookie::LEN];
        c.copy_from_slice(&h.0[..Cookie::LEN]);
        Cookie(c)
    }

    fn cookie_epoch(&self) -> u64 {
        self.now.as_micros() / COOKIE_EPOCH.as_micros()
    }

    /// Whether this node issued `cookie` to `addr` in the current or the last epoch.
    fn cookie_valid(&self, addr: PeerAddr, cookie: Cookie) -> bool {
        let e = self.cookie_epoch();
        cookie == self.cookie_at(addr, e) || (e > 0 && cookie == self.cookie_at(addr, e - 1))
    }

    /// Send `to` the cookie of its address. The frame is smaller than any request.
    pub(super) fn send_cookie(&mut self, to: PeerAddr) {
        let c = self.cookie_at(to, self.cookie_epoch());
        self.out.push_back(Output::Send {
            to,
            channel: Channel::Udp,
            frame: Frame::Cookie(c),
            not_before: None,
        });
    }

    /// Open a plain-UDP frame.
    ///
    /// Returns:
    ///     The frame to handle, or `None` if the frame ends here.
    pub(super) fn cookie_intake(&mut self, from: PeerAddr, frame: Frame) -> Option<Frame> {
        self.cookies.short_answer = None;
        let (frame, proven) = match frame {
            Frame::Cookie(c) => {
                self.on_cookie(from, c);
                return None;
            }
            Frame::CookieEcho(CookieEcho { cookie, inner }) => {
                if !self.cookie_valid(from, cookie) {
                    self.send_cookie(from);
                    return None;
                }
                (*inner, true)
            }
            f => (f, false),
        };
        // A session proves the address as well: the QUIC handshake ran with it.
        let session = self.sessions.get(&from).is_some_and(|s| s.open);
        if needs_cookie(&frame) && !proven && !session {
            self.send_cookie(from);
            // WHY: A lookup asks a new contact at every step. A short answer lets
            //      the lookup go on without the round trip for the cookie.
            // SECURITY: The short answer and the COOKIE together are no larger than
            //           the request. FIND_NODE leaves no state for its sender.
            let Frame::FindNode(FindFrame::Request(_)) = &frame else {
                return None;
            };
            let request = FrameHeader::LEN + frame.payload_len();
            let cookie = FrameHeader::LEN + Cookie::LEN;
            self.cookies.short_answer = Some((from, request.saturating_sub(cookie)));
        }
        Some(frame)
    }

    /// Prepare a plain-UDP frame for `to`: attach the held cookie and remember the
    /// request for one repeat.
    pub(super) fn cookie_outgoing(&mut self, to: PeerAddr, frame: Frame) -> Frame {
        // SECURITY: Only a request opens the way for a COOKIE. An answer goes to an
        //           unproven address, and a flood of forged requests must not fill
        //           the table.
        if !needs_cookie(&frame) && !matches!(frame, Frame::Ping(_) | Frame::Probe(_)) {
            return self.shorten(to, frame);
        }
        let now = self.now;
        if !self.cookies.asked.contains_key(&to) && self.cookies.asked.len() >= ASKED_MAX {
            self.cookies
                .asked
                .retain(|_, a| now.duration_since(a.at) < ASKED_TTL);
            if self.cookies.asked.len() >= ASKED_MAX {
                self.cookies.asked.pop_first();
            }
        }
        let asked = self.cookies.asked.entry(to).or_insert(Asked {
            at: now,
            pending: Vec::new(),
        });
        if now.duration_since(asked.at) >= ASKED_TTL {
            asked.pending.clear();
        }
        asked.at = now;
        if !needs_cookie(&frame) {
            return frame;
        }
        if asked.pending.len() >= PENDING_PER_PEER {
            asked.pending.remove(0);
        }
        asked.pending.push(frame.clone());
        match self.cookies.held.get(&to) {
            Some((cookie, _)) => Frame::CookieEcho(CookieEcho {
                cookie: *cookie,
                inner: Box::new(frame),
            }),
            None => frame,
        }
    }

    /// Cut the answer to a FIND_NODE from an unproven address down to its budget.
    fn shorten(&self, to: PeerAddr, frame: Frame) -> Frame {
        let Some((peer, budget)) = self.cookies.short_answer else {
            return frame;
        };
        let Frame::FindNode(FindFrame::Response(mut r)) = frame else {
            return frame;
        };
        if peer != to {
            return Frame::FindNode(FindFrame::Response(r));
        }
        // The records are in order of distance: the nearest stay.
        loop {
            let f = Frame::FindNode(FindFrame::Response(r.clone()));
            if FrameHeader::LEN + f.payload_len() <= budget {
                return f;
            }
            match &mut r.result {
                FindResult::Nodes(nodes) if !nodes.is_empty() => {
                    nodes.pop();
                }
                _ => return f,
            }
        }
    }

    fn on_cookie(&mut self, from: PeerAddr, cookie: Cookie) {
        let now = self.now;
        // SECURITY: Only a peer this node sent a request to lately can set a cookie.
        let Some(asked) = self.cookies.asked.get_mut(&from) else {
            return;
        };
        if now.duration_since(asked.at) >= ASKED_TTL {
            return;
        }
        // RULE: Each request repeats once. A second COOKIE finds nothing to repeat.
        let pending = std::mem::take(&mut asked.pending);
        if !self.cookies.held.contains_key(&from) && self.cookies.held.len() >= HELD_MAX {
            let oldest = self
                .cookies
                .held
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(a, _)| *a);
            if let Some(a) = oldest {
                self.cookies.held.remove(&a);
            }
        }
        self.cookies.held.insert(from, (cookie, now));
        for inner in pending {
            self.out.push_back(Output::Send {
                to: from,
                channel: Channel::Udp,
                frame: Frame::CookieEcho(CookieEcho {
                    cookie,
                    inner: Box::new(inner),
                }),
                not_before: None,
            });
        }
    }
}
