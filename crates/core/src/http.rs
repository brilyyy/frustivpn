//! http.c: gateway authentication and the tunnel configuration. The protocol logic (request
//! building, response parsing, login/OTP/2FA, XML config) is `openfrustivpn_http`, gated against the
//! C; this module supplies its `Gateway` (the TLS stream, prompts, sleep, log) and applies the
//! parsed configuration to the tunnel.

use openfrustivpn_http::{self as hp, AuthConfig, Gateway, Level, Session};

use crate::config::Config;
use crate::ipv4;
use crate::log::{self, B};
use crate::tunnel::{self, TlsErr, Tunnel, lock};
use crate::userinput::Ui;

pub use openfrustivpn_http::{
    ERR_HTTP_BAD_RES_CODE, ERR_HTTP_INVALID, ERR_HTTP_NO_COOKIE, ERR_HTTP_NO_MEM,
    ERR_HTTP_PERMISSION, ERR_HTTP_TLS, ERR_HTTP_TOO_LONG, HTTP_BUFFER_SIZE, err_http_str,
};

/// `Gateway` over the tunnel's TLS stream.
struct Gw<'a> {
    t: &'a mut Tunnel,
    ui: &'a dyn Ui,
    /// The last TLS error, for `err_ssl_str` of `ERR_TLS_SEE_ERRNO`/`ERR_TLS_SEE_TLSERR`.
    last: Option<TlsErr>,
    // shortcut: works around http-rs masking at every level; remove once http-rs masks by log level.
    /// At DEBUG_ALL the C logs the request unmasked (it masks only at `loglevel <=
    /// OFV_LOG_DEBUG_DETAILS`); http-rs masks at every level, so its line is replaced here.
    unmasked_request: bool,
}

impl<'a> Gw<'a> {
    fn new(t: &'a mut Tunnel, ui: &'a dyn Ui) -> Self {
        Gw {
            t,
            ui,
            last: None,
            unmasked_request: false,
        }
    }

    fn io(&mut self, f: impl FnOnce(&mut tunnel::TlsStream) -> Result<usize, TlsErr>) -> i32 {
        let r = match lock(&self.t.ssl).as_mut() {
            Some(s) => f(s),
            None => return tunnel::ERR_TLS_CLOSED,
        };
        match r {
            Ok(n) => n as i32,
            Err(e) => {
                let c = e.code;
                self.last = Some(e);
                c
            }
        }
    }
}

impl Gateway for Gw<'_> {
    fn write(&mut self, data: &[u8]) -> i32 {
        if std::mem::take(&mut self.unmasked_request) {
            crate::log_debug_details!("http_send:\n{}\n", B(tunnel::cut_nul(data)));
        }
        self.io(|s| tunnel::safe_ssl_write(s, data))
    }

    fn read(&mut self, buf: &mut [u8]) -> i32 {
        self.io(|s| tunnel::safe_ssl_read(s, buf))
    }

    fn reconnect(&mut self) {
        tunnel::ssl_connect(self.t, self.ui);
    }

    fn read_password(
        &mut self,
        pinentry: Option<&[u8]>,
        hint: &[u8],
        prompt: &[u8],
        max_len: usize,
    ) -> Vec<u8> {
        self.ui.read_password(pinentry, Some(hint), prompt, max_len)
    }

    fn sleep(&mut self, secs: u32) {
        // In 100 ms steps so that a cancel ends the OTP delay too.
        let end = std::time::Instant::now() + std::time::Duration::from_secs(u64::from(secs));
        while !self.t.ctl.cancelled() {
            let left = end.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(std::time::Duration::from_millis(100)));
        }
    }

    fn log(&mut self, level: Level, msg: &[u8]) {
        if level == Level::DebugDetails
            && msg.starts_with(b"http_send:\n")
            && log::loglevel() >= log::OFV_LOG_DEBUG_ALL
        {
            // The masked copy; `write` logs the request as the C does at this level.
            self.unmasked_request = true;
            return;
        }
        LogSink.log(level, msg);
    }

    fn wants_details(&self) -> bool {
        log::loglevel() >= log::OFV_LOG_DEBUG_DETAILS
    }

    fn err_ssl_str(&self, code: i32) -> String {
        match &self.last {
            Some(e) if e.code == code => tunnel::err_ssl_str(e),
            _ => hp::err_ssl_str_static(code).to_string(),
        }
    }
}

/// The config fields http.c uses, plus the tunnel's cookie.
fn session(t: &Tunnel) -> Session {
    let c: &Config = &t.config;
    Session {
        cfg: AuthConfig {
            gateway_host: c.gateway_host.clone(),
            gateway_port: c.gateway_port,
            username: c.username.clone(),
            password: c.password.clone(),
            otp: c.otp.clone(),
            otp_prompt: c.otp_prompt.clone(),
            otp_delay: c.otp_delay,
            no_ftm_push: c.no_ftm_push,
            pinentry: c.pinentry.clone(),
            realm: c.realm.clone(),
            saml_session_id: c.saml_session_id.clone(),
            user_agent: c.user_agent.clone(),
            hostcheck: c.hostcheck.clone(),
            check_virtual_desktop: c.check_virtual_desktop.clone(),
        },
        cookie: t.cookie.clone(),
    }
}

/// `http_send` of an already formatted request (the tunnel start).
pub fn http_send(t: &mut Tunnel, ui: &dyn Ui, request: &[u8]) -> i32 {
    if request.len() >= HTTP_BUFFER_SIZE {
        return ERR_HTTP_TOO_LONG;
    }
    let s = session(t);
    hp::http_send(&mut Gw::new(t, ui), &s.cfg, request)
}

/// `auth_set_cookie` (also used for `--cookie`).
pub fn auth_set_cookie(t: &mut Tunnel, line: Option<&[u8]>) -> i32 {
    struct LogOnly;
    impl Gateway for LogOnly {
        fn write(&mut self, _: &[u8]) -> i32 {
            tunnel::ERR_TLS_CLOSED
        }
        fn read(&mut self, _: &mut [u8]) -> i32 {
            tunnel::ERR_TLS_CLOSED
        }
        fn reconnect(&mut self) {}
        fn read_password(&mut self, _: Option<&[u8]>, _: &[u8], _: &[u8], _: usize) -> Vec<u8> {
            Vec::new()
        }
        fn sleep(&mut self, _: u32) {}
        fn log(&mut self, level: Level, msg: &[u8]) {
            if level == Level::Error {
                crate::log_error!("{}", B(msg));
            } else {
                crate::log_debug!("{}", B(msg));
            }
        }
    }
    hp::auth_set_cookie(&mut LogOnly, &mut t.cookie, line)
}

/// `auth_log_in`: password, OTP, 2FA or SAML login; sets the cookie.
pub fn auth_log_in(t: &mut Tunnel, ui: &dyn Ui) -> i32 {
    let mut s = session(t);
    let ret = hp::auth_log_in(&mut Gw::new(t, ui), &mut s);
    t.cookie = s.cookie;
    t.config.otp = s.cfg.otp;
    ret
}

pub fn auth_log_out(t: &mut Tunnel, ui: &dyn Ui) -> i32 {
    let s = session(t);
    hp::auth_log_out(&mut Gw::new(t, ui), &s)
}

pub fn auth_request_vpn_allocation(t: &mut Tunnel, ui: &dyn Ui) -> i32 {
    let s = session(t);
    hp::auth_request_vpn_allocation(&mut Gw::new(t, ui), &s)
}

/// `auth_get_config`: fetch the XML configuration; DNS and split routes go into the tunnel.
pub fn auth_get_config(t: &mut Tunnel, ui: &dyn Ui) -> i32 {
    let s = session(t);
    let buffer = match hp::http_request(
        &mut Gw::new(t, ui),
        &s,
        b"GET",
        b"/remote/fortisslvpn_xml",
        b"",
    ) {
        Ok(b) => b,
        Err(c) => return c,
    };
    apply_xml_config(t, &buffer)
}

/// What the split-tunnel part of `parse_xml_config` does, in order.
enum XmlEvent {
    Log(Level, Vec<u8>),
    Route(Vec<u8>, Vec<u8>),
}

fn xml_find(t: u8, needle: &[u8], buf: Option<&[u8]>, nest: i32) -> Option<usize> {
    openfrustivpn_xml::xml_find(t as std::ffi::c_char, Some(needle), buf, nest)
}

/// xml.c `xml_get`: the quoted value at `buf`, or `None` with the C's warning.
fn xml_get(buf: Option<&[u8]>, ev: &mut Vec<XmlEvent>) -> Option<Vec<u8>> {
    let buf = tunnel::cut_nul(buf?);
    let warn = |ev: &mut Vec<XmlEvent>, m: &[u8]| ev.push(XmlEvent::Log(Level::Warn, m.to_vec()));
    let Some(&quote) = buf.first() else {
        warn(ev, b"Short read while getting value in config XML\n");
        return None;
    };
    let mut val = Vec::new();
    let mut i = 1;
    while i < buf.len() {
        if buf[i] == quote {
            break;
        }
        if !log::printable_char(buf[i]) {
            warn(ev, b"Unexpected character in a value in config XML\n");
            return None;
        }
        if i == ipv4::MAX_DOMAIN_LENGTH {
            warn(ev, b"Value too long in config XML\n");
            break;
        }
        val.push(buf[i]);
        i += 1;
    }
    if buf.get(i) != Some(&quote) {
        warn(ev, b"Could not read out an attribute value in config XML\n");
        return None;
    }
    Some(val)
}

// shortcut: duplicates http-rs's split-tunnel loop and xml_get to interleave warnings with route
// registrations; remove (with XmlEvent and the debug assertions) once http-rs emits them in order.
/// The `<split-tunnel-info>` loop of `parse_xml_config`, in C order. http-rs returns its
/// warnings and its routes separately; the C registers each route (and logs "Registering
/// route") between them.
fn split_tunnel_events(buffer: &[u8]) -> Vec<XmlEvent> {
    let b = tunnel::cut_nul(buffer);
    let body = b.windows(4).position(|w| w == b"\r\n\r\n").map(|p| &b[p..]);
    let mut ev = Vec::new();
    let Some(mut val) = xml_find(b'<', b"split-tunnel-info", body, 1) else {
        return ev;
    };
    while let Some(v) = xml_find(b'<', b"addr", body.map(|b| &b[val..]), 2).map(|o| o + val) {
        val = v;
        let cur = body.map(|b| &b[v..]);
        let at = |needle: &[u8]| xml_find(b' ', needle, cur, 1).and_then(|d| cur.map(|c| &c[d..]));
        let Some(dest) = xml_get(at(b"ip="), &mut ev) else {
            ev.push(XmlEvent::Log(
                Level::Warn,
                b"No ip address for a route\n".to_vec(),
            ));
            continue;
        };
        let Some(mask) = xml_get(at(b"mask="), &mut ev) else {
            ev.push(XmlEvent::Log(
                Level::Warn,
                b"No mask for a route\n".to_vec(),
            ));
            continue;
        };
        ev.push(XmlEvent::Route(dest, mask));
    }
    ev
}

/// `parse_xml_config` applied to the tunnel.
pub(crate) fn apply_xml_config(t: &mut Tunnel, buffer: &[u8]) -> i32 {
    let net = t.net.get_mut().unwrap_or_else(|e| e.into_inner());
    let mut x = hp::XmlConfig {
        dns_suffix: net.ipv4.dns_suffix.clone(),
        ns1_addr: net.ipv4.ns1_addr,
        ns2_addr: net.ipv4.ns2_addr,
        ..Default::default()
    };
    let ret = hp::parse_xml_config(buffer, &mut x);
    if ret != 1 {
        for (level, msg) in &x.logs {
            LogSink.log(*level, msg);
        }
        return ret;
    }
    // The split-tunnel section is parsed last, so its warnings are the tail of `x.logs`.
    let ev = split_tunnel_events(buffer);
    let ev_logs: Vec<(Level, &[u8])> = ev
        .iter()
        .filter_map(|e| match e {
            XmlEvent::Log(l, m) => Some((*l, m.as_slice())),
            XmlEvent::Route(..) => None,
        })
        .collect();
    let head = x.logs.len().saturating_sub(ev_logs.len());
    debug_assert!(
        x.logs[head..]
            .iter()
            .map(|(l, m)| (*l, m.as_slice()))
            .eq(ev_logs.iter().copied()),
        "http-rs and the C-order split-tunnel replay disagree on warnings"
    );
    debug_assert_eq!(
        x.routes.len(),
        ev.iter()
            .filter(|e| matches!(e, XmlEvent::Route(..)))
            .count()
    );
    for (level, msg) in &x.logs[..head] {
        LogSink.log(*level, msg);
    }
    net.ipv4.dns_suffix = x.dns_suffix;
    net.ipv4.ns1_addr = x.ns1_addr;
    net.ipv4.ns2_addr = x.ns2_addr;
    for e in ev {
        match e {
            XmlEvent::Log(level, msg) => LogSink.log(level, &msg),
            XmlEvent::Route(dest, mask) => {
                ipv4::ipv4_add_split_vpn_route(
                    &mut t.config,
                    &net.ppp_iface,
                    &mut net.ipv4,
                    &dest,
                    &mask,
                    x.gateway.as_deref(),
                );
            }
        }
    }
    1
}

/// Logs a gateway-independent message at its level.
struct LogSink;
impl LogSink {
    fn log(&mut self, level: Level, msg: &[u8]) {
        let lvl = match level {
            Level::Error => log::OFV_LOG_ERROR,
            Level::Warn => log::OFV_LOG_WARN,
            Level::Info => log::OFV_LOG_INFO,
            Level::Debug => log::OFV_LOG_DEBUG,
            Level::DebugDetails => log::OFV_LOG_DEBUG_DETAILS,
        };
        crate::log_level!(lvl, "{}", B(msg));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tunnel::{Handle, cert_digest, ssl_connect, ssl_disconnect};
    use openssl::asn1::Asn1Time;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::ssl::{SslAcceptor, SslMethod};
    use openssl::x509::{X509, X509NameBuilder};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// A self-signed certificate for `localhost`.
    pub(crate) fn cert() -> (X509, PKey<openssl::pkey::Private>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        (b.build(), key)
    }

    type Requests = Arc<Mutex<Vec<String>>>;

    /// A TLS gateway on 127.0.0.1 answering each request with `reply(request_line, body)`.
    fn gateway(reply: fn(&str, &str) -> String) -> (u16, X509, Requests) {
        let (c, k) = cert();
        let mut acc = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acc.set_certificate(&c).unwrap();
        acc.set_private_key(&k).unwrap();
        let acc = acc.build();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let reqs: Requests = Arc::default();
        let r2 = reqs.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = acc.accept(s.unwrap()) else {
                    continue;
                };
                loop {
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1];
                    while !buf.ends_with(b"\r\n\r\n") {
                        match s.read(&mut b) {
                            Ok(1) => buf.push(b[0]),
                            _ => break,
                        }
                    }
                    if !buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let len = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; len];
                    s.read_exact(&mut body).unwrap();
                    let body = String::from_utf8_lossy(&body).into_owned();
                    let line = head.lines().next().unwrap_or("").to_string();
                    r2.lock().unwrap().push(format!("{line}\n{body}"));
                    let resp = reply(&line, &body);
                    if s.write_all(resp.as_bytes()).is_err() {
                        break;
                    }
                }
            }
        });
        (port, c, reqs)
    }

    fn ok(body: &str, extra: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    struct FixedUi(Mutex<Vec<String>>, &'static [u8]);
    impl Ui for FixedUi {
        fn read_password(
            &self,
            _: Option<&[u8]>,
            _: Option<&[u8]>,
            prompt: &[u8],
            _: usize,
        ) -> Vec<u8> {
            self.0
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(prompt).into_owned());
            self.1.to_vec()
        }
    }

    fn proxied() -> bool {
        ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
            .iter()
            .any(|v| std::env::var_os(v).is_some())
    }

    fn tunnel(port: u16, trusted: Option<&X509>) -> Tunnel {
        let mut c = Config::with_defaults();
        c.gateway_host = b"localhost".to_vec();
        c.gateway_ip = std::net::Ipv4Addr::LOCALHOST;
        c.gateway_port = port;
        c.username = b"user".to_vec();
        c.password = b"p@ss".to_vec();
        c.user_agent = Some(b"Mozilla/5.0 SV1".to_vec());
        if let Some(t) = trusted {
            c.cert_whitelist.push(cert_digest(t).unwrap().into_bytes());
        }
        Tunnel::new(c, Handle::new())
    }

    fn password_login(line: &str, _: &str) -> String {
        match line.split(' ').nth(1).unwrap_or("") {
            "/remote/logincheck" => ok(
                "ret=1,redir=/remote/index",
                "Set-Cookie: SVPNCOOKIE=abc123; path=/\r\n",
            ),
            "/remote/fortisslvpn_xml" => ok(
                "<?xml version='1.0'?><sslvpn-tunnel><ipv4><dns ip='10.0.0.53' /><dns ip='10.0.0.54' />\
<dns domain='corp.example' /><assigned-addr ipv4='10.0.0.7' />\
<split-tunnel-info><addr ip='10.1.0.0' mask='255.255.0.0' /></split-tunnel-info></ipv4></sslvpn-tunnel>",
                "",
            ),
            _ => ok("", ""),
        }
    }

    #[test]
    fn untrusted_certificate_is_refused() {
        if proxied() {
            return;
        }
        let (port, _, _) = gateway(password_login);
        let ui = FixedUi(Mutex::default(), b"");
        let mut t = tunnel(port, None);
        assert_eq!(ssl_connect(&mut t, &ui), 1);
        assert!(lock(&t.ssl).is_none());
    }

    #[test]
    fn password_login_allocation_config_logout() {
        if proxied() {
            return;
        }
        let (port, c, reqs) = gateway(password_login);
        let ui = FixedUi(Mutex::default(), b"");
        let mut t = tunnel(port, Some(&c));
        assert_eq!(ssl_connect(&mut t, &ui), 0);
        assert_eq!(auth_log_in(&mut t, &ui), 1);
        assert_eq!(t.cookie, b"SVPNCOOKIE=abc123");
        assert_eq!(auth_request_vpn_allocation(&mut t, &ui), 1);
        assert_eq!(auth_get_config(&mut t, &ui), 1);
        {
            let net = lock(&t.net);
            assert_eq!(crate::tunnel::c::inet_ntoa(net.ipv4.ns1_addr), "10.0.0.53");
            assert_eq!(crate::tunnel::c::inet_ntoa(net.ipv4.ns2_addr), "10.0.0.54");
            assert_eq!(net.ipv4.dns_suffix.as_deref(), Some(&b"corp.example"[..]));
            assert_eq!(net.ipv4.split_rt.len(), 1);
        }
        assert_eq!(auth_log_out(&mut t, &ui), 1);
        ssl_disconnect(&t);
        let r = reqs.lock().unwrap().clone();
        assert_eq!(
            r[0],
            "POST /remote/logincheck HTTP/1.1\nusername=user&credential=p%40ss&realm=&ajax=1"
        );
        assert!(r[1].starts_with("GET /remote/index "));
        assert!(r[2].starts_with("GET /remote/fortisslvpn "));
        assert!(r[3].starts_with("GET /remote/fortisslvpn_xml "));
        assert!(r[4].starts_with("GET /remote/logout "));
        assert!(ui.0.lock().unwrap().is_empty());
    }

    fn two_factor(line: &str, body: &str) -> String {
        if body.contains("code=") {
            ok("ret=1", "Set-Cookie: SVPNCOOKIE=tok2fa\r\n")
        } else if line.contains("/remote/logincheck") {
            ok(
                "ret=1,tokeninfo=,reqid=42,polid=1-2,grp=g,portal=p,magic=1-xyz,peer=pp",
                "",
            )
        } else {
            ok("", "")
        }
    }

    #[test]
    fn two_factor_token_from_ui() {
        if proxied() {
            return;
        }
        let (port, c, reqs) = gateway(two_factor);
        let ui = FixedUi(Mutex::default(), b"123456");
        let mut t = tunnel(port, Some(&c));
        assert_eq!(ssl_connect(&mut t, &ui), 0);
        assert_eq!(auth_log_in(&mut t, &ui), 1);
        assert_eq!(t.cookie, b"SVPNCOOKIE=tok2fa");
        assert_eq!(
            ui.0.lock().unwrap().as_slice(),
            ["Two-factor authentication token: "]
        );
        let r = reqs.lock().unwrap().clone();
        assert_eq!(
            r[1],
            "POST /remote/logincheck HTTP/1.1\nusername=user&realm=&reqid=42&polid=1-2&grp=g&portal=p&peer=pp&code=123456&code2=&magic=1-xyz"
        );
    }

    #[test]
    fn permission_denied_and_bad_status() {
        if proxied() {
            return;
        }
        fn deny(_: &str, _: &str) -> String {
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".into()
        }
        let (port, c, _) = gateway(deny);
        let ui = FixedUi(Mutex::default(), b"");
        let mut t = tunnel(port, Some(&c));
        assert_eq!(ssl_connect(&mut t, &ui), 0);
        assert_eq!(auth_log_in(&mut t, &ui), 403);
        assert_eq!(err_http_str(403), "HTTP status code");
        assert_eq!(
            auth_set_cookie(&mut t, Some(b"SVPNCOOKIE=; x")),
            ERR_HTTP_NO_COOKIE
        );
        assert_eq!(auth_set_cookie(&mut t, Some(b"SVPNCOOKIE=zz\r\n")), 1);
        assert_eq!(t.cookie, b"SVPNCOOKIE=zz");
    }

    #[test]
    fn split_tunnel_events_keep_c_order() {
        let buf = b"HTTP/1.1 200 OK\r\n\r\n<sslvpn-tunnel><split-tunnel-info>\
<addr ip='10.1.0.0' mask='255.255.0.0' /><addr mask='255.0.0.0' />\
<addr ip='10.3.0.0' mask='255.255.0.0' /></split-tunnel-info></sslvpn-tunnel>";
        let ev = split_tunnel_events(buf);
        let kinds: Vec<String> = ev
            .iter()
            .map(|e| match e {
                XmlEvent::Log(_, m) => String::from_utf8_lossy(m).into_owned(),
                XmlEvent::Route(d, _) => String::from_utf8_lossy(d).into_owned(),
            })
            .collect();
        assert_eq!(
            kinds,
            ["10.1.0.0", "No ip address for a route\n", "10.3.0.0"]
        );
        // and http-rs agrees (the debug assertions in apply_xml_config check the same)
        let mut t = Tunnel::new(Config::with_defaults(), crate::tunnel::Handle::new());
        assert_eq!(apply_xml_config(&mut t, buf), 1);
        assert_eq!(lock(&t.net).ipv4.split_rt.len(), 2);
    }

    #[test]
    fn request_log_is_unmasked_only_at_debug_all() {
        let ui = FixedUi(Mutex::default(), b"");
        let mut t = Tunnel::new(Config::with_defaults(), crate::tunnel::Handle::new());
        crate::log::init_logging();
        crate::log::increase_verbosity();
        crate::log::increase_verbosity(); // DEBUG_DETAILS: http-rs's masked line is kept
        let mut g = Gw::new(&mut t, &ui);
        g.log(Level::DebugDetails, b"http_send:\nx=****\n");
        assert!(!g.unmasked_request);
        crate::log::increase_verbosity(); // DEBUG_ALL: replaced by the unmasked request
        g.log(Level::DebugDetails, b"http_send:\nx=****\n");
        assert!(g.unmasked_request);
        g.write(b"x=secret");
        assert!(!g.unmasked_request);
    }
}
