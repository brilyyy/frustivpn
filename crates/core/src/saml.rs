//! Port of `openfortivpn src/http_server.c`: the local listener that waits for the SAML redirect
//! (`GET /?id=...`). Request parsing and the browser response come from the gated `saml-rs`
//! unit; this module owns the socket, the log lines and the cancel check.
//!
//! `Config` and the tunnel `Handle` are other modules' types, so the function is generic over
//! two one-method views of them (`SamlConfig`, `Cancel`) and a log sink; implement them for
//! `Config`, `tunnel::Handle` (`is_cancelled()`) and `log` where those exist.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// The settings the listener reads from `struct vpn_config`.
pub trait SamlConfig {
    fn saml_port(&self) -> u16;
    fn gateway_host(&self) -> &[u8];
    fn gateway_port(&self) -> u16;
    fn realm(&self) -> &[u8];
}

/// Cooperative cancel, e.g. `tunnel::Handle::is_cancelled`.
pub trait Cancel {
    fn is_cancelled(&self) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SamlError {
    /// socket/bind/listen failed (already logged, as the C does); C returns -1.
    Setup,
    /// "Finally failed to retrieve SAML authentication token"; C returns -1.
    NoToken,
    /// The handle was cancelled while waiting.
    Cancelled,
}

const POLL: Duration = Duration::from_millis(50);

/// strerror-like text: Rust appends " (os error N)" to OS errors.
fn errstr(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

/// `url_encode` of http.c (kept here so this module has no dependency on `http`).
fn url_encode(s: &[u8]) -> String {
    let mut out = String::new();
    for &b in s {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The line `print_url` logs. Host bytes that are not UTF-8 travel as `log::encode` text, which
/// the `log_*!` macros turn back into the original bytes.
pub fn auth_url<C: SamlConfig>(cfg: &C) -> String {
    let realm = if cfg.realm().is_empty() {
        String::new()
    } else {
        format!("&realm={}", url_encode(cfg.realm()))
    };
    format!(
        "Authenticate at 'https://{}:{}/remote/saml/start?redirect=1{}'",
        crate::log::encode(cfg.gateway_host()),
        cfg.gateway_port(),
        realm
    )
}

/// `process_request` for a connected socket. Returns its result and updates `session_id`.
fn process_request<H: Cancel>(
    s: &mut TcpStream,
    session_id: &mut Vec<u8>,
    handle: &H,
    log: &mut dyn FnMut(Level, &str),
) -> Result<i32, SamlError> {
    log(Level::Info, "Processing HTTP SAML request");
    if let Err(e) = s.set_nodelay(true) {
        log(
            Level::Error,
            &format!("Failed to set socket options: {}", errstr(&e)),
        );
        return Ok(-1);
    }
    // The C `read` blocks until the browser sends something; here it also watches the handle.
    s.set_read_timeout(Some(POLL)).ok();
    let mut buf = [0u8; 1023];
    let n = loop {
        match s.read(&mut buf) {
            Ok(n) => break n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if handle.is_cancelled() {
                    return Err(SamlError::Cancelled);
                }
            }
            Err(e) => {
                log(Level::Error, &format!("Bad request: {}", errstr(&e)));
                let r = openfrustivpn_saml::status_response(
                    "Invalid redirect response from Fortinet server. VPN could not be established.",
                );
                write_response(s, &r, log);
                return Ok(-1);
            }
        }
    };
    let p = openfrustivpn_saml::process_request(&buf[..n]);
    if let Some(e) = p.error {
        log(Level::Error, e);
    }
    if !p.id.is_empty() {
        *session_id = p.id;
    }
    write_response(s, &p.response, log);
    Ok(p.result)
}

/// The C writes the header and the body separately; a failed write only warns.
fn write_response(s: &mut TcpStream, resp: &[u8], log: &mut dyn FnMut(Level, &str)) {
    let at = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(0, |i| i + 4);
    for part in [&resp[..at], &resp[at..]] {
        if let Err(e) = s.write_all(part) {
            log(Level::Warn, &format!("Failed to write: {}", errstr(&e)));
        }
    }
}

/// `wait_for_http_request`: listen on 127.0.0.1:`saml_port` and return the session id.
/// Like the C it tries up to 5 times with a 10 s wait each; a rejected id stays in the result
/// (so an id with a bad character can be returned `Ok` if no later request replaces it), and
/// a failed wait returns `Ok` with whatever id there is (possibly empty).
pub fn wait_for_http_request<C: SamlConfig, H: Cancel>(
    cfg: &C,
    handle: &H,
    log: &mut dyn FnMut(Level, &str),
) -> Result<Vec<u8>, SamlError> {
    run(cfg, handle, log, Duration::from_secs(10))
}

fn run<C: SamlConfig, H: Cancel>(
    cfg: &C,
    handle: &H,
    log: &mut dyn FnMut(Level, &str),
    wait: Duration,
) -> Result<Vec<u8>, SamlError> {
    let port = cfg.saml_port();
    // std sets SO_REUSEADDR on Unix; its backlog is larger than the C's 3.
    let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(l) => l,
        Err(_) => {
            log(
                Level::Error,
                &format!("Failed to bind socket to port {port}"),
            );
            return Err(SamlError::Setup);
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        log(
            Level::Error,
            &format!("Failed to listen on socket: {}", errstr(&e)),
        );
        return Err(SamlError::Setup);
    }
    let mut max_tries = 5;
    let mut session_id: Vec<u8> = vec![];
    log(
        Level::Info,
        &format!("Listening for SAML login on port {port}"),
    );
    log(Level::Info, &auth_url(cfg));

    'tries: while max_tries > 0 {
        max_tries -= 1;
        let deadline = Instant::now() + wait;
        let mut stream = loop {
            if handle.is_cancelled() {
                return Err(SamlError::Cancelled);
            }
            match listener.accept() {
                Ok((s, _)) => {
                    log(Level::Debug, "Incoming HTTP connection");
                    break s;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        log(
                            Level::Debug,
                            "Timeout listening for incoming HTTP connection reached",
                        );
                        continue 'tries;
                    }
                    sleep(POLL);
                }
                Err(e) => {
                    log(
                        Level::Error,
                        &format!("Failed to accept connection: {}", errstr(&e)),
                    );
                    continue 'tries;
                }
            }
        };
        stream.set_nonblocking(false).ok();
        let result = process_request(&mut stream, &mut session_id, handle, log)?;
        drop(stream);
        if result == 0 {
            break;
        }
        log(Level::Warn, "Failed to process request");
    }

    if max_tries == 0 && session_id.is_empty() {
        log(
            Level::Error,
            "Finally failed to retrieve SAML authentication token",
        );
        return Err(SamlError::NoToken);
    }
    Ok(session_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Cfg(u16);
    impl SamlConfig for Cfg {
        fn saml_port(&self) -> u16 {
            self.0
        }
        fn gateway_host(&self) -> &[u8] {
            b"gw.example.com"
        }
        fn gateway_port(&self) -> u16 {
            443
        }
        fn realm(&self) -> &[u8] {
            b"my realm"
        }
    }
    struct H(AtomicBool);
    impl Cancel for H {
        fn is_cancelled(&self) -> bool {
            self.0.load(Ordering::Relaxed)
        }
    }

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn get(port: u16, req: &str) -> String {
        let mut c = loop {
            if let Ok(c) = TcpStream::connect(("127.0.0.1", port)) {
                break c;
            }
            sleep(Duration::from_millis(20));
        };
        c.write_all(req.as_bytes()).unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        s
    }

    #[test]
    fn bad_request_then_good() {
        let port = free_port();
        let t = std::thread::spawn(move || {
            let mut lines = vec![];
            let r = run(
                &Cfg(port),
                &H(AtomicBool::new(false)),
                &mut |l, m| lines.push((l, m.to_string())),
                Duration::from_secs(10),
            );
            (r, lines)
        });
        let bad = get(port, "GET /nope HTTP/1.1\r\n\r\n");
        assert!(
            bad.starts_with("HTTP/1.1 200 OK\r\n") && bad.contains("Invalid redirect response")
        );
        let good = get(port, "GET /?id=abc-123&x=1 HTTP/1.1\r\n\r\n");
        assert!(good.contains("You may close this browser tab now."));
        let (r, lines) = t.join().unwrap();
        assert_eq!(r, Ok(b"abc-123".to_vec()));
        let msgs: Vec<&str> = lines.iter().map(|l| l.1.as_str()).collect();
        assert_eq!(
            msgs[0],
            "Listening for SAML login on port ".to_string() + &port.to_string()
        );
        assert_eq!(
            msgs[1],
            "Authenticate at 'https://gw.example.com:443/remote/saml/start?redirect=1&realm=my%20realm'"
        );
        assert!(msgs.contains(&"Bad request") && msgs.contains(&"Failed to process request"));
    }

    #[test]
    fn cancel_and_busy_port() {
        let port = free_port();
        let h = std::sync::Arc::new(H(AtomicBool::new(false)));
        let h2 = h.clone();
        let t = std::thread::spawn(move || {
            run(&Cfg(port), &*h2, &mut |_, _| {}, Duration::from_secs(10))
        });
        sleep(Duration::from_millis(200));
        h.0.store(true, Ordering::Relaxed);
        assert_eq!(t.join().unwrap(), Err(SamlError::Cancelled));

        let busy = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut lines = vec![];
        let r = run(
            &Cfg(busy.local_addr().unwrap().port()),
            &H(AtomicBool::new(false)),
            &mut |_, m| lines.push(m.to_string()),
            Duration::from_secs(1),
        );
        assert_eq!(r, Err(SamlError::Setup));
        assert!(lines[0].starts_with("Failed to bind socket to port "));
    }

    #[test]
    fn five_timeouts_fail() {
        let mut lines = vec![];
        let r = run(
            &Cfg(free_port()),
            &H(AtomicBool::new(false)),
            &mut |_, m| lines.push(m.to_string()),
            Duration::from_millis(50),
        );
        assert_eq!(r, Err(SamlError::NoToken));
        assert_eq!(lines.iter().filter(|m| m.starts_with("Timeout")).count(), 5);
    }
}
