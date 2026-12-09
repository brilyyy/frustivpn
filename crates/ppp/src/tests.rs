use super::*;

/// What the gateway sends, built by hand so the bytes are visible.
fn gw(proto: u16, code: u8, id: u8, opts: &[Opt]) -> Vec<u8> {
    packet(proto, code, id, &write_opts(opts))
}

fn o(kind: u8, data: &[u8]) -> Opt {
    Opt {
        kind,
        data: data.to_vec(),
    }
}

/// Splits a frame we produced into (proto, code, id, options).
fn parse(f: &[u8]) -> (u16, u8, u8, Vec<Opt>) {
    let proto = u16::from_be_bytes([f[0], f[1]]);
    let len = usize::from(u16::from_be_bytes([f[4], f[5]]));
    (
        proto,
        f[2],
        f[3],
        parse_opts(&f[6..2 + len]).unwrap_or_default(),
    )
}

fn one(out: &Output) -> (u16, u8, u8, Vec<Opt>) {
    assert_eq!(out.frames.len(), 1, "{:?}", out.frames);
    parse(&out.frames[0])
}

const MAGIC: u32 = 0xAABBCCDD;

fn open_lcp(e: &mut Engine) -> u8 {
    let ours = parse(&e.start().frames[0]);
    assert_eq!(ours.0, PROTO_LCP);
    assert_eq!(ours.1, CONF_REQ);
    assert_eq!(ours.3[0], o(LCP_MRU, &1354u16.to_be_bytes()));
    // The gateway acks ours and sends its own (MRU, magic).
    assert!(
        e.on_frame(&gw(PROTO_LCP, CONF_ACK, ours.2, &ours.3))
            .frames
            .is_empty()
    );
    let peer = [
        o(LCP_MRU, &1500u16.to_be_bytes()),
        o(LCP_MAGIC, &[1, 2, 3, 4]),
    ];
    let out = e.on_frame(&gw(PROTO_LCP, CONF_REQ, 7, &peer));
    // Ack of the peer's request, then our IPCP request.
    assert_eq!(out.frames.len(), 2);
    assert_eq!(parse(&out.frames[0]).1, CONF_ACK);
    assert_eq!(parse(&out.frames[0]).3, peer);
    let ipcp = parse(&out.frames[1]);
    assert_eq!((ipcp.0, ipcp.1), (PROTO_IPCP, CONF_REQ));
    ipcp.2
}

#[test]
fn negotiates_an_address_and_dns() {
    let mut e = Engine::new(MAGIC, 1354, true);
    let id = open_lcp(&mut e);

    // We asked for 0.0.0.0 and two DNS servers; the gateway Naks with the real values.
    let nak = [
        o(IPCP_ADDR, &[10, 212, 134, 200]),
        o(IPCP_DNS1, &[10, 1, 1, 1]),
        o(IPCP_DNS2, &[10, 1, 1, 2]),
    ];
    let out = e.on_frame(&gw(PROTO_IPCP, CONF_NAK, id, &nak));
    let again = one(&out);
    assert_eq!((again.0, again.1), (PROTO_IPCP, CONF_REQ));
    assert_eq!(again.3, nak);

    // It acks the new request, then states its own address.
    assert!(
        e.on_frame(&gw(PROTO_IPCP, CONF_ACK, again.2, &again.3))
            .event
            .is_none()
    );
    let out = e.on_frame(&gw(
        PROTO_IPCP,
        CONF_REQ,
        9,
        &[o(IPCP_ADDR, &[169, 254, 2, 1])],
    ));
    assert_eq!(one(&out).1, CONF_ACK);
    assert_eq!(
        out.event,
        Some(Event::Up(Lease {
            ip: Ipv4Addr::new(10, 212, 134, 200),
            peer: Ipv4Addr::new(169, 254, 2, 1),
            dns: [
                Some(Ipv4Addr::new(10, 1, 1, 1)),
                Some(Ipv4Addr::new(10, 1, 1, 2))
            ],
        }))
    );
}

#[test]
fn rejects_what_we_do_not_do() {
    let mut e = Engine::new(MAGIC, 1354, false);
    e.start();
    // Authentication (3) and the two compressions (7, 8) are refused; MRU stays out of the Reject.
    let peer = [
        o(LCP_MRU, &[5, 0x4a]),
        o(3, &[0xc0, 0x23]),
        o(7, &[]),
        o(8, &[]),
    ];
    let out = e.on_frame(&gw(PROTO_LCP, CONF_REQ, 3, &peer));
    let (proto, code, id, opts) = one(&out);
    assert_eq!((proto, code, id), (PROTO_LCP, CONF_REJ, 3));
    assert_eq!(opts, [o(3, &[0xc0, 0x23]), o(7, &[]), o(8, &[])]);
}

#[test]
fn a_reject_of_dns_drops_the_option() {
    let mut e = Engine::new(MAGIC, 1354, true);
    let id = open_lcp(&mut e);
    let out = e.on_frame(&gw(
        PROTO_IPCP,
        CONF_REJ,
        id,
        &[o(IPCP_DNS1, &[0; 4]), o(IPCP_DNS2, &[0; 4])],
    ));
    let (_, code, _, opts) = one(&out);
    assert_eq!(code, CONF_REQ);
    assert_eq!(opts, [o(IPCP_ADDR, &[0; 4])]);
}

#[test]
fn answers_echo_and_unknown_protocols_and_terminate() {
    let mut e = Engine::new(MAGIC, 1354, false);
    open_lcp(&mut e);

    let echo = packet(PROTO_LCP, ECHO_REQ, 5, &[9, 9, 9, 9, 0xde, 0xad]);
    let (proto, code, id, _) = one(&e.on_frame(&echo));
    assert_eq!((proto, code, id), (PROTO_LCP, ECHO_REP, 5));
    assert_eq!(
        &e.on_frame(&echo).frames[0][6..],
        [0xAA, 0xBB, 0xCC, 0xDD, 0xde, 0xad]
    );

    let unknown = [0x80, 0x57, 1, 2, 3];
    let rej = e.on_frame(&unknown);
    let f = &rej.frames[0];
    assert_eq!((f[2], &f[6..]), (PROTO_REJ, &unknown[..]));

    let out = e.on_frame(&packet(PROTO_LCP, TERM_REQ, 8, &[]));
    assert_eq!(parse(&out.frames[0]).1, TERM_ACK);
    assert_eq!(out.event, Some(Event::Down));
}

#[test]
fn ipcp_waits_for_lcp_and_ip_frames_pass_through() {
    let mut e = Engine::new(MAGIC, 1354, false);
    let out = e.on_frame(&gw(PROTO_IPCP, CONF_REQ, 1, &[o(IPCP_ADDR, &[1, 1, 1, 1])]));
    assert!(out.frames.is_empty());
    let f = ip_frame(&[0x45, 0, 0, 20]);
    assert_eq!(ip_packet(&f), Some(&[0x45, 0, 0, 20][..]));
    assert!(e.on_frame(&f).frames.is_empty());
    assert_eq!(ip_packet(&[0xc0, 0x21, 1]), None);
}

#[test]
fn garbage_is_ignored() {
    let mut e = Engine::new(MAGIC, 1354, false);
    for f in [
        &[][..],
        &[0xc0],
        &[0xc0, 0x21],
        &[0xc0, 0x21, 1, 1, 0],
        &[0xc0, 0x21, 1, 1, 0, 9, 5, 200],
    ] {
        let _ = e.on_frame(f);
    }
}
