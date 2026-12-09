//! Just enough PPP for a Fortinet SSL VPN: LCP and IPCP (RFC 1661, RFC 1332, RFC 1877 for the
//! DNS options). Frames are what the tunnel carries: `[protocol u16 BE][payload]`, with no
//! HDLC and no `FF 03` address/control bytes. No authentication (the gateway already did it over
//! HTTP, and pppd runs `noauth` here), no address/protocol compression.
//!
//! The engine is sans-IO: feed it received frames and ticks, send the frames it returns.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const PROTO_IP: u16 = 0x0021;
const PROTO_LCP: u16 = 0xC021;
const PROTO_IPCP: u16 = 0x8021;

const CONF_REQ: u8 = 1;
const CONF_ACK: u8 = 2;
const CONF_NAK: u8 = 3;
const CONF_REJ: u8 = 4;
const TERM_REQ: u8 = 5;
const TERM_ACK: u8 = 6;
const CODE_REJ: u8 = 7;
const PROTO_REJ: u8 = 8;
const ECHO_REQ: u8 = 9;
const ECHO_REP: u8 = 10;
const DISCARD_REQ: u8 = 11;

const LCP_MRU: u8 = 1;
const LCP_ASYNCMAP: u8 = 2;
const LCP_MAGIC: u8 = 5;
const IPCP_ADDR: u8 = 3;
const IPCP_DNS1: u8 = 0x81;
const IPCP_DNS2: u8 = 0x83;

const RETRY_EVERY: Duration = Duration::from_secs(3);
const MAX_RETRIES: u32 = 10;

/// What the gateway assigned us.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub peer: Ipv4Addr,
    pub dns: [Option<Ipv4Addr>; 2],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// LCP and IPCP are both open: the address is ours.
    Up(Lease),
    /// The peer ended the link, or negotiation never finished.
    Down,
}

#[derive(Default, Debug)]
pub struct Output {
    /// Frames to send to the gateway, in order.
    pub frames: Vec<Vec<u8>>,
    pub event: Option<Event>,
}

/// A frame carrying one IP packet.
pub fn ip_frame(packet: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(2 + packet.len());
    f.extend_from_slice(&PROTO_IP.to_be_bytes());
    f.extend_from_slice(packet);
    f
}

/// The IP packet inside a frame, if it is one.
pub fn ip_packet(frame: &[u8]) -> Option<&[u8]> {
    (frame.len() > 2 && frame[..2] == PROTO_IP.to_be_bytes()).then(|| &frame[2..])
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Opt {
    kind: u8,
    data: Vec<u8>,
}

fn parse_opts(mut b: &[u8]) -> Option<Vec<Opt>> {
    let mut v = Vec::new();
    while !b.is_empty() {
        let len = usize::from(*b.get(1)?);
        if len < 2 || len > b.len() {
            return None;
        }
        v.push(Opt {
            kind: b[0],
            data: b[2..len].to_vec(),
        });
        b = &b[len..];
    }
    Some(v)
}

fn write_opts(opts: &[Opt]) -> Vec<u8> {
    opts.iter()
        .flat_map(|o| {
            [o.kind, (o.data.len() + 2) as u8]
                .into_iter()
                .chain(o.data.iter().copied())
        })
        .collect()
}

fn packet(proto: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(6 + data.len());
    f.extend_from_slice(&proto.to_be_bytes());
    f.push(code);
    f.push(id);
    f.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
    f.extend_from_slice(data);
    f
}

fn ip_of(o: &Opt) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(o.data.as_slice())
        .ok()
        .map(Ipv4Addr::from)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Lcp,
    Ipcp,
}

/// One option negotiation automaton (the LCP and the IPCP one differ only in options).
struct Fsm {
    kind: Kind,
    ours: Vec<Opt>,
    id: u8,
    sent: Option<(Vec<u8>, Instant)>,
    retries: u32,
    acked_ours: bool,
    acked_peer: bool,
    peer_addr: Option<Ipv4Addr>,
}

impl Fsm {
    fn new(kind: Kind, ours: Vec<Opt>) -> Self {
        Fsm {
            kind,
            ours,
            id: 0,
            sent: None,
            retries: 0,
            acked_ours: false,
            acked_peer: false,
            peer_addr: None,
        }
    }

    fn proto(&self) -> u16 {
        match self.kind {
            Kind::Lcp => PROTO_LCP,
            Kind::Ipcp => PROTO_IPCP,
        }
    }

    fn opened(&self) -> bool {
        self.acked_ours && self.acked_peer
    }

    fn request(&mut self) -> Vec<u8> {
        self.id = self.id.wrapping_add(1);
        self.acked_ours = false;
        let f = packet(self.proto(), CONF_REQ, self.id, &write_opts(&self.ours));
        self.sent = Some((f.clone(), Instant::now()));
        f
    }

    fn opt_mut(&mut self, kind: u8) -> Option<&mut Opt> {
        self.ours.iter_mut().find(|o| o.kind == kind)
    }

    /// Splits the peer's request into what we cannot accept.
    fn rejected(&self, peer: &[Opt]) -> Vec<Opt> {
        peer.iter()
            .filter(|o| match self.kind {
                Kind::Lcp => !matches!(o.kind, LCP_MRU | LCP_ASYNCMAP | LCP_MAGIC),
                Kind::Ipcp => o.kind != IPCP_ADDR,
            })
            .cloned()
            .collect()
    }

    /// A packet of this protocol: `code`, `id`, `data` (after the 4-byte header).
    fn on_packet(&mut self, code: u8, id: u8, data: &[u8], out: &mut Vec<Vec<u8>>) {
        match code {
            CONF_REQ => {
                let Some(peer) = parse_opts(data) else { return };
                let rej = self.rejected(&peer);
                if rej.is_empty() {
                    if let Some(a) = peer
                        .iter()
                        .find(|o| o.kind == IPCP_ADDR && self.kind == Kind::Ipcp)
                    {
                        self.peer_addr = ip_of(a);
                    }
                    out.push(packet(self.proto(), CONF_ACK, id, data));
                    let was_open = self.opened();
                    self.acked_peer = true;
                    // The peer restarted: negotiate our side again too.
                    if was_open {
                        out.push(self.request());
                    }
                } else {
                    self.acked_peer = false;
                    out.push(packet(self.proto(), CONF_REJ, id, &write_opts(&rej)));
                }
            }
            CONF_ACK if id == self.id => {
                self.acked_ours = true;
                self.sent = None;
                self.retries = 0;
            }
            CONF_NAK if id == self.id => {
                for o in parse_opts(data).unwrap_or_default() {
                    if let Some(mine) = self.opt_mut(o.kind) {
                        mine.data = o.data;
                    }
                }
                out.push(self.request());
            }
            CONF_REJ if id == self.id => {
                let rej = parse_opts(data).unwrap_or_default();
                self.ours.retain(|o| !rej.iter().any(|r| r.kind == o.kind));
                out.push(self.request());
            }
            _ => {}
        }
    }

    fn tick(&mut self, out: &mut Vec<Vec<u8>>) -> bool {
        if let Some((f, at)) = &mut self.sent
            && at.elapsed() >= RETRY_EVERY
        {
            if self.retries >= MAX_RETRIES {
                return false;
            }
            self.retries += 1;
            *at = Instant::now();
            out.push(f.clone());
        }
        true
    }
}

pub struct Engine {
    magic: u32,
    lcp: Fsm,
    ipcp: Fsm,
    ipcp_started: bool,
    up: bool,
}

impl Engine {
    /// `want_dns`: also ask for the gateway's DNS servers (pppd's `usepeerdns`).
    pub fn new(magic: u32, mru: u16, want_dns: bool) -> Self {
        let lcp = vec![
            Opt {
                kind: LCP_MRU,
                data: mru.to_be_bytes().to_vec(),
            },
            Opt {
                kind: LCP_MAGIC,
                data: magic.to_be_bytes().to_vec(),
            },
        ];
        let zero = vec![0; 4];
        let mut ipcp = vec![Opt {
            kind: IPCP_ADDR,
            data: zero.clone(),
        }];
        if want_dns {
            ipcp.push(Opt {
                kind: IPCP_DNS1,
                data: zero.clone(),
            });
            ipcp.push(Opt {
                kind: IPCP_DNS2,
                data: zero,
            });
        }
        Engine {
            magic,
            lcp: Fsm::new(Kind::Lcp, lcp),
            ipcp: Fsm::new(Kind::Ipcp, ipcp),
            ipcp_started: false,
            up: false,
        }
    }

    /// The first frames to send. The gateway usually speaks first, but asking is harmless.
    pub fn start(&mut self) -> Output {
        Output {
            frames: vec![self.lcp.request()],
            event: None,
        }
    }

    pub fn on_frame(&mut self, frame: &[u8]) -> Output {
        let mut out = Output::default();
        let Some((proto, body)) = frame
            .split_first_chunk::<2>()
            .map(|(p, b)| (u16::from_be_bytes(*p), b))
        else {
            return out;
        };
        match proto {
            PROTO_LCP | PROTO_IPCP => {
                let Some((&code, rest)) = body.split_first() else {
                    return out;
                };
                let Some((&id, rest)) = rest.split_first() else {
                    return out;
                };
                let Some((len, data)) = rest.split_first_chunk::<2>() else {
                    return out;
                };
                let len = usize::from(u16::from_be_bytes(*len));
                let data = &data[..data.len().min(len.saturating_sub(4))];
                if proto == PROTO_LCP {
                    self.on_lcp(code, id, data, frame, &mut out);
                } else if self.lcp.opened() {
                    self.ipcp.on_packet(code, id, data, &mut out.frames);
                } // IPCP before LCP is open is dropped (RFC 1661 section 3.4).
            }
            PROTO_IP => {}
            // An unknown protocol gets an LCP Protocol-Reject carrying the offender.
            _ if self.lcp.opened() => {
                self.lcp.id = self.lcp.id.wrapping_add(1);
                out.frames
                    .push(packet(PROTO_LCP, PROTO_REJ, self.lcp.id, frame));
            }
            _ => {}
        }
        self.advance(&mut out);
        out
    }

    fn on_lcp(&mut self, code: u8, id: u8, data: &[u8], frame: &[u8], out: &mut Output) {
        match code {
            ECHO_REQ => {
                // The reply carries our magic number then the request's payload after its magic.
                let tail = data.get(4..).unwrap_or_default();
                let mut d = self.magic.to_be_bytes().to_vec();
                d.extend_from_slice(tail);
                out.frames.push(packet(PROTO_LCP, ECHO_REP, id, &d));
            }
            TERM_REQ => {
                out.frames.push(packet(PROTO_LCP, TERM_ACK, id, &[]));
                self.reset();
                out.event = Some(Event::Down);
            }
            TERM_ACK => {
                self.reset();
                out.event = Some(Event::Down);
            }
            DISCARD_REQ | ECHO_REP | PROTO_REJ => {}
            CONF_REQ | CONF_ACK | CONF_NAK | CONF_REJ => {
                let was_open = self.lcp.opened();
                self.lcp.on_packet(code, id, data, &mut out.frames);
                if was_open && !self.lcp.opened() {
                    self.ipcp_started = false;
                    self.up = false;
                }
            }
            _ => {
                // Unknown code: Code-Reject with the offending packet (without the protocol field).
                self.lcp.id = self.lcp.id.wrapping_add(1);
                out.frames
                    .push(packet(PROTO_LCP, CODE_REJ, self.lcp.id, &frame[2..]));
            }
        }
    }

    fn reset(&mut self) {
        let magic = self.magic;
        let (l, i) = (self.lcp.ours.clone(), self.ipcp.ours.clone());
        self.lcp = Fsm::new(Kind::Lcp, l);
        self.ipcp = Fsm::new(Kind::Ipcp, i);
        self.magic = magic;
        self.ipcp_started = false;
        self.up = false;
    }

    /// Starts IPCP once LCP is open and reports the lease once IPCP is open.
    fn advance(&mut self, out: &mut Output) {
        if self.lcp.opened() && !self.ipcp_started {
            self.ipcp_started = true;
            out.frames.push(self.ipcp.request());
        }
        if self.ipcp_started && self.ipcp.opened() && !self.up {
            let get = |k: u8| self.ipcp.ours.iter().find(|o| o.kind == k).and_then(ip_of);
            if let (Some(ip), Some(peer)) = (get(IPCP_ADDR), self.ipcp.peer_addr) {
                self.up = true;
                out.event = Some(Event::Up(Lease {
                    ip,
                    peer,
                    dns: [get(IPCP_DNS1), get(IPCP_DNS2)],
                }));
            }
        }
    }

    /// Call about once a second: resends unanswered requests, gives up after ten tries.
    pub fn tick(&mut self) -> Output {
        let mut out = Output::default();
        let ok = self.lcp.tick(&mut out.frames) && self.ipcp.tick(&mut out.frames);
        if !ok {
            out.event = Some(Event::Down);
        }
        out
    }

    /// A Terminate-Request to send before closing the tunnel.
    pub fn terminate(&mut self) -> Output {
        self.lcp.id = self.lcp.id.wrapping_add(1);
        Output {
            frames: vec![packet(PROTO_LCP, TERM_REQ, self.lcp.id, &[])],
            event: None,
        }
    }
}

#[cfg(test)]
mod tests;
