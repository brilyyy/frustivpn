//! The Rust port of `reference/src/http.c` (via `shim_http.c`): safe Rust; `lib.rs` exports the
//! `shim_*` functions under their C names.
//!
//! The real code (`url_encode`, `find_header`, `http_send` request building, `http_receive`,
//! `auth_set_cookie`, `auth_log_in`, `parse_xml_config`, ...) is generic over [`Gateway`], the
//! TLS socket plus the few services the C code reaches for (password prompt, sleep, log). The
//! tunnel code in `fortivpn-core` implements `Gateway`; the shim functions at the bottom
//! implement it over scripted bytes so the recording can pin every behavior.

#![forbid(unsafe_code)]

use std::ffi::c_int;

pub const ERR_HTTP_INVALID: i32 = -1;
pub const ERR_HTTP_TOO_LONG: i32 = -2;
pub const ERR_HTTP_NO_MEM: i32 = -3;
pub const ERR_HTTP_TLS: i32 = -4;
pub const ERR_HTTP_BAD_RES_CODE: i32 = -5;
pub const ERR_HTTP_PERMISSION: i32 = -6;
pub const ERR_HTTP_NO_COOKIE: i32 = -7;

pub const ERR_TLS_AGAIN: i32 = 0;
pub const ERR_TLS_CLOSED: i32 = -1;
pub const ERR_TLS_CERT: i32 = -2;
pub const ERR_TLS_EOF: i32 = -3;
pub const ERR_TLS_PROTOCOL: i32 = -4;

pub const HTTP_BUFFER_SIZE: usize = 0x10000;
pub const HTTP_MAX_RESPONSE_SIZE: usize = 8 * 1024 * 1024;
pub const COOKIE_SIZE: usize = 4096;
pub const USERNAME_SIZE: usize = 64;
pub const PASSWORD_SIZE: usize = 256;
pub const OTP_SIZE: usize = 64;
pub const REALM_SIZE: usize = 63;
pub const GATEWAY_HOST_SIZE: usize = 253;
pub const MAX_SAML_SESSION_ID_LENGTH: usize = 1024;
const AUTH_RET_SIZE: usize = 3;
/// `sizeof(data)` in `auth_log_in`.
const LOGIN_DATA_SIZE: usize =
    10 + 3 * USERNAME_SIZE + 7 + 3 * REALM_SIZE + 12 + 3 * PASSWORD_SIZE + 7;

/// `err_ssl_str` for the codes that do not depend on errno or the OpenSSL error queue.
pub fn err_ssl_str_static(code: i32) -> &'static str {
    match code {
        ERR_TLS_AGAIN => "Try again",
        ERR_TLS_CLOSED => "Connection closed",
        ERR_TLS_CERT => "Want X509 lookup",
        ERR_TLS_EOF => "Protocol violation with EOF",
        ERR_TLS_PROTOCOL => "Protocol error",
        _ => "unknown",
    }
}

/// `err_http_str`.
pub fn err_http_str(code: i32) -> &'static str {
    match code {
        c if c > 0 => "HTTP status code",
        ERR_HTTP_INVALID => "Invalid input",
        ERR_HTTP_TOO_LONG => "Request too long",
        ERR_HTTP_NO_MEM => "Not enough memory",
        ERR_HTTP_TLS => "TLS error",
        ERR_HTTP_BAD_RES_CODE => "Bad HTTP response code",
        ERR_HTTP_PERMISSION => "Permission denied",
        ERR_HTTP_NO_COOKIE => "No cookie given",
        _ => "unknown",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    DebugDetails,
}

/// What the C code takes from the rest of the program.
pub trait Gateway {
    /// `safe_ssl_write`: bytes written (> 0), 0 to retry, or a negative `ERR_TLS_*`.
    fn write(&mut self, data: &[u8]) -> i32;
    /// `safe_ssl_read`: bytes read (> 0), `ERR_TLS_AGAIN` (0) to retry, or a negative `ERR_TLS_*`.
    fn read(&mut self, buf: &mut [u8]) -> i32;
    /// `ssl_connect`: reconnect after a TLS error (its result is ignored by the C code).
    fn reconnect(&mut self);
    /// `read_password` (`cfg->pinentry`, hint, prompt); at most `max_len` bytes are kept.
    fn read_password(
        &mut self,
        pinentry: Option<&[u8]>,
        hint: &[u8],
        prompt: &[u8],
        max_len: usize,
    ) -> Vec<u8>;
    /// `sleep(secs)`.
    fn sleep(&mut self, secs: u32);
    /// `log_error` .. `log_debug_details`; `msg` ends with the newline the C format has.
    fn log(&mut self, level: Level, msg: &[u8]);
    /// Whether `Level::DebugDetails` is printed (the request dump is only built then).
    fn wants_details(&self) -> bool {
        false
    }
    /// `err_ssl_str`; override for `ERR_TLS_SEE_ERRNO` and `ERR_TLS_SEE_TLSERR`.
    fn err_ssl_str(&self, code: i32) -> String {
        err_ssl_str_static(code).to_string()
    }
}

/// The fields of `struct vpn_config` that `http.c` reads or writes.
#[derive(Clone, Debug, Default)]
pub struct AuthConfig {
    pub gateway_host: Vec<u8>,
    pub gateway_port: u16,
    pub username: Vec<u8>,
    pub password: Vec<u8>,
    pub otp: Vec<u8>,
    pub otp_prompt: Option<Vec<u8>>,
    pub otp_delay: u32,
    pub no_ftm_push: i32,
    pub pinentry: Option<Vec<u8>>,
    pub realm: Vec<u8>,
    pub saml_session_id: Vec<u8>,
    pub user_agent: Option<Vec<u8>>,
    pub hostcheck: Option<Vec<u8>>,
    pub check_virtual_desktop: Option<Vec<u8>>,
}

/// The config plus `tunnel->cookie`.
#[derive(Clone, Debug, Default)]
pub struct Session {
    pub cfg: AuthConfig,
    pub cookie: Vec<u8>,
}

fn log_str(g: &mut dyn Gateway, level: Level, msg: String) {
    g.log(level, msg.as_bytes());
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// The bytes of the C string: everything before the first NUL.
fn cstr(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(n) => &b[..n],
        None => b,
    }
}

fn find_sub(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > hay.len() {
        return None;
    }
    if needle.is_empty() {
        return Some(from);
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn find_sub_nocase(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > hay.len() {
        return None;
    }
    if needle.is_empty() {
        return Some(from);
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|p| p + from)
}

fn find_byte(hay: &[u8], b: u8, from: usize) -> Option<usize> {
    hay.get(from..)?
        .iter()
        .position(|&c| c == b)
        .map(|p| p + from)
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `strtol(s, NULL, 10)` (and `strtoimax`): saturating.
fn strtol10(s: &[u8]) -> i64 {
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut v: i64 = 0;
    let mut over = false;
    while i < s.len() && s[i].is_ascii_digit() {
        let d = i64::from(s[i] - b'0');
        match v.checked_mul(10).and_then(|x| {
            if neg {
                x.checked_sub(d)
            } else {
                x.checked_add(d)
            }
        }) {
            Some(x) => v = x,
            None => over = true,
        }
        i += 1;
    }
    if over {
        return if neg { i64::MIN } else { i64::MAX };
    }
    v
}

/// `sscanf(s, "%16s %d", word, &n) == 2`: the integer, or `None` for fewer than two conversions.
fn scan_word_int(s: &[u8]) -> Option<i32> {
    let s = cstr(s);
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    let start = i;
    while i < s.len() && !is_space(s[i]) && i - start < 16 {
        i += 1;
    }
    if i == start {
        return None;
    }
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    let mut j = i;
    if j < s.len() && (s[j] == b'+' || s[j] == b'-') {
        j += 1;
    }
    if !s.get(j).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some(strtol10(&s[i..]) as i32)
}

/// What `url_encode` writes: `[A-Za-z0-9-_.~]` kept, every other byte as `%XX`.
/// `s` is the bytes of the C string (cut at the first NUL).
pub fn url_encode(s: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(s.len() * 3);
    for &c in cstr(s) {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
            out.push(c);
        } else {
            out.extend_from_slice(&[b'%', HEX[usize::from(c >> 4)], HEX[usize::from(c & 15)]]);
        }
    }
    out
}

/// `find_header`: the offset just after `header` on the first header line that starts with it
/// (ASCII case-insensitive), searching the header lines of `res` up to the empty line.
/// Where the C code would read past the buffer (no CRLF found) this returns `None`.
pub fn find_header(res: &[u8], header: &[u8]) -> Option<usize> {
    let header = cstr(header);
    let mut line = 0usize;
    // memcmp(line, "\r\n", 2): bytes past the end read as NUL here
    while !(res.get(line) == Some(&b'\r') && res.get(line + 1) == Some(&b'\n')) {
        if line > res.len() {
            return None;
        }
        // An empty header matches the current line before the C looks for its end (head_len 0).
        if header.is_empty() {
            return Some(line);
        }
        let eol = find_sub(res, b"\r\n", line)?;
        let line_len = eol - line;
        if line_len >= header.len() && res[line..line + header.len()].eq_ignore_ascii_case(header) {
            return Some(line + header.len());
        }
        line += line_len + 2;
    }
    None
}

/// Result of `strtok_r`-style splitting.
struct Tok<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> Tok<'a> {
    fn next(&mut self, delims: &[u8]) -> Option<&'a [u8]> {
        let s = self.s;
        let mut i = self.pos;
        while i < s.len() && delims.contains(&s[i]) {
            i += 1;
        }
        if i >= s.len() {
            self.pos = s.len();
            return None;
        }
        let start = i;
        while i < s.len() && !delims.contains(&s[i]) {
            i += 1;
        }
        self.pos = if i < s.len() { i + 1 } else { i };
        Some(&s[start..i])
    }
}

/// `get_value_from_response`: the value of `key` (which includes its `=`) in
/// `"key1=value1&key2=value2"` (separators `& , CR LF`). `Err(-1)` not found, `Err(-2)` value
/// longer than `retbuflen - 1`.
pub fn get_value_from_response(buf: &[u8], key: &[u8], retbuflen: usize) -> Result<Vec<u8>, i32> {
    let (buf, key) = (cstr(buf), cstr(key));
    let mut t = Tok { s: buf, pos: 0 };
    while let Some(kv) = t.next(b"&,\r\n") {
        if kv.starts_with(key) {
            let val = &kv[key.len()..];
            return if val.len() > retbuflen.wrapping_sub(1) {
                Err(-2)
            } else {
                Ok(val.to_vec())
            };
        }
    }
    Err(-1)
}

/// `get_action_url`: the quoted value after `key` (e.g. `action=`). Errors as above.
pub fn get_action_url(buf: &[u8], key: &[u8], retbuflen: usize) -> Result<Vec<u8>, i32> {
    let (buf, key) = (cstr(buf), cstr(key));
    let mut t = Tok { s: buf, pos: 0 };
    while let Some(kv) = t.next(b" \"\r\n") {
        if kv.starts_with(key) {
            let Some(val) = t.next(b"\"\r\n") else {
                return Err(-1);
            };
            return if val.len() > retbuflen.wrapping_sub(1) {
                Err(-2)
            } else {
                Ok(val.to_vec())
            };
        }
    }
    Err(-1)
}

/// `auth_set_cookie`: look for `SVPNCOOKIE=` in `line` (the text after `Set-Cookie: `), store it
/// in `cookie`. Returns 1, or `ERR_HTTP_NO_COOKIE`. `cookie` is only written when a cookie of an
/// acceptable size was found, as in C (an empty `SVPNCOOKIE=` is stored and still an error).
pub fn auth_set_cookie(g: &mut dyn Gateway, cookie: &mut Vec<u8>, line: Option<&[u8]>) -> i32 {
    let mut ret = ERR_HTTP_NO_COOKIE;
    let Some(line) = line else { return ret };
    let line = cstr(line);
    match find_sub(line, b"SVPNCOOKIE=", 0) {
        Some(start) => {
            let rest = &line[start..];
            let len = rest
                .iter()
                .position(|c| matches!(c, b'\r' | b'\n' | b';'))
                .unwrap_or(rest.len());
            if len > COOKIE_SIZE {
                log_str(
                    g,
                    Level::Error,
                    format!("Cookie larger than expected: {len} > {COOKIE_SIZE}\n"),
                );
            } else {
                *cookie = rest[..len].to_vec();
                if cookie.len() <= 11 {
                    g.log(Level::Debug, b"Empty cookie.\n");
                } else {
                    let mut m = b"Cookie: ".to_vec();
                    m.extend_from_slice(cookie);
                    m.push(b'\n');
                    g.log(Level::Debug, &m);
                    ret = 1;
                }
            }
        }
        None => g.log(Level::Debug, b"No cookie found\n"),
    }
    ret
}

/// The request `do_http_request` formats; `Err(ERR_HTTP_TOO_LONG)` when it does not fit the
/// 64 KiB send buffer.
pub fn build_request(
    method: &[u8],
    uri: &[u8],
    cfg: &AuthConfig,
    cookie: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, i32> {
    let mut r: Vec<u8> = Vec::new();
    let null = b"(null)";
    let parts: [&[u8]; 3] = [method, b" ", uri];
    for p in parts {
        r.extend_from_slice(cstr(p));
    }
    r.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    r.extend_from_slice(cstr(&cfg.gateway_host));
    r.extend_from_slice(format!(":{}\r\nUser-Agent: ", cfg.gateway_port).as_bytes());
    r.extend_from_slice(cstr(cfg.user_agent.as_deref().unwrap_or(null)));
    r.extend_from_slice(
        b"\r\nAccept: */*\r\nAccept-Encoding: identity\r\nPragma: no-cache\r\n\
Cache-Control: no-store, no-cache, must-revalidate\r\n\
If-Modified-Since: Sat, 1 Jan 2000 00:00:00 GMT\r\n\
Content-Type: application/x-www-form-urlencoded\r\nCookie: ",
    );
    r.extend_from_slice(cstr(cookie));
    r.extend_from_slice(format!("\r\nContent-Length: {}\r\n\r\n", cstr(data).len()).as_bytes());
    r.extend_from_slice(cstr(data));
    if r.len() >= HTTP_BUFFER_SIZE {
        return Err(ERR_HTTP_TOO_LONG);
    }
    Ok(r)
}

/// `http_send` for an already built request: 1, or `ERR_HTTP_TLS`. With `Level::DebugDetails`
/// on, the request is logged with the URL-encoded password masked.
pub fn http_send(g: &mut dyn Gateway, cfg: &AuthConfig, request: &[u8]) -> i32 {
    if g.wants_details() {
        let mut shown = request.to_vec();
        if !cfg.password.is_empty() {
            let pw = url_encode(&cfg.password);
            let mut at = 0;
            while let Some(p) = find_sub(&shown, &pw, at) {
                for b in &mut shown[p..p + pw.len()] {
                    *b = b'*';
                }
                // C restarts the search at 0; masked text cannot match again
                at = p + pw.len();
            }
        }
        let mut m = b"http_send:\n".to_vec();
        m.extend_from_slice(cstr(&shown));
        m.push(b'\n');
        g.log(Level::DebugDetails, &m);
    }
    let mut n = 0;
    while n == 0 {
        n = g.write(request);
    }
    if n < 0 {
        let msg = format!("Error writing to TLS connection ({}).\n", g.err_ssl_str(n));
        log_str(g, Level::Debug, msg);
        return ERR_HTTP_TLS;
    }
    1
}

fn memmem(hay: &[u8], needle: &[u8]) -> bool {
    find_sub(hay, needle, 0).is_some()
}

/// `http_receive`: read one response from the gateway. `Ok` is the response (without the C
/// string's terminator, so `response_size` in C is `len + 1`); `Err` is `ERR_HTTP_*`.
pub fn http_receive(g: &mut dyn Gateway) -> Result<Vec<u8>, i32> {
    let mut capacity = HTTP_BUFFER_SIZE;
    let mut buffer = vec![0u8; capacity + 1];
    let mut bytes_read = 0usize;
    let mut header_size = 0usize;
    let mut content_size = 0u32;
    let mut chunked = false;

    loop {
        let n = loop {
            let n = g.read(&mut buffer[bytes_read..capacity]);
            if n != ERR_TLS_AGAIN {
                break n;
            }
        };
        if n < 0 {
            let msg = format!(
                "Error reading from TLS connection ({}).\n",
                g.err_ssl_str(n)
            );
            log_str(g, Level::Debug, msg);
            return Err(ERR_HTTP_TLS);
        }
        bytes_read += n as usize;
        buffer[bytes_read] = 0;

        if g.wants_details() {
            let mut m = b"http_receive:\n".to_vec();
            m.extend_from_slice(cstr(&buffer[..bytes_read]));
            m.push(b'\n');
            g.log(Level::DebugDetails, &m);
        }

        if header_size == 0
            && let Some(eoh) = find_sub(&buffer[..bytes_read], b"\r\n\r\n", 0)
        {
            header_size = eoh + 4;
            let hdr = &buffer[..header_size];
            if let Some(v) = find_header(hdr, b"Content-Length: ") {
                // strtol into a uint32_t: the long is truncated
                content_size = strtol10(cstr(&buffer[v..])) as u32;
            }
            if find_header(hdr, b"Transfer-Encoding: chunked").is_some() {
                chunked = true;
            }
        }

        if header_size != 0 {
            if chunked {
                const EOB: &[u8; 7] = b"\r\n0\r\n\r\n";
                if bytes_read >= EOB.len() && &buffer[bytes_read - EOB.len()..bytes_read] == EOB {
                    break;
                }
            } else if bytes_read as u64
                >= u64::from((header_size as u32).wrapping_add(content_size))
            {
                break;
            }
        }

        if bytes_read == capacity {
            if capacity >= HTTP_MAX_RESPONSE_SIZE {
                log_str(
                    g,
                    Level::Error,
                    format!(
                        "Response from the gateway is larger than {HTTP_MAX_RESPONSE_SIZE} bytes.\n"
                    ),
                );
                return Err(ERR_HTTP_TOO_LONG);
            }
            capacity *= 2;
            buffer.resize(capacity + 1, 0);
        }
    }

    let body = &buffer[header_size..bytes_read];
    if memmem(
        body,
        b"<!--sslvpnerrmsgkey=sslvpn_login_permission_denied-->",
    ) || memmem(&buffer[..header_size], b"permission_denied denied")
        || memmem(&buffer[..header_size], b"Permission denied")
    {
        return Err(ERR_HTTP_PERMISSION);
    }
    buffer.truncate(bytes_read);
    Ok(buffer)
}

/// `do_http_request`: format, send, receive.
fn do_http_request(
    g: &mut dyn Gateway,
    s: &Session,
    method: &[u8],
    uri: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, i32> {
    let req = build_request(method, uri, &s.cfg, &s.cookie, data)?;
    let ret = http_send(g, &s.cfg, &req);
    if ret != 1 {
        return Err(ret);
    }
    http_receive(g)
}

/// `http_request`: one request, retried once after reconnecting when the TLS connection failed.
pub fn http_request(
    g: &mut dyn Gateway,
    s: &Session,
    method: &[u8],
    uri: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, i32> {
    let mut r = do_http_request(g, s, method, uri, data);
    if r == Err(ERR_HTTP_TLS) {
        g.reconnect();
        r = do_http_request(g, s, method, uri, data);
    }
    if r.is_err() {
        log_str(
            g,
            Level::Debug,
            format!("Error issuing {} request\n", lossy(uri)),
        );
    }
    r
}

fn delay_otp(g: &mut dyn Gateway, cfg: &AuthConfig) {
    if cfg.otp_delay > 0 {
        log_str(
            g,
            Level::Info,
            format!("Delaying OTP by {} seconds...\n", cfg.otp_delay),
        );
        g.sleep(cfg.otp_delay);
    }
}

/// `printable_char`.
fn printable(c: u8) -> bool {
    (b' '..=b'~').contains(&c)
}

fn hint(cfg: &AuthConfig, suffix: &str) -> Vec<u8> {
    let mut h = cstr(&cfg.username).to_vec();
    h.push(b'_');
    h.extend_from_slice(cstr(&cfg.realm));
    h.push(b'_');
    h.extend_from_slice(cstr(&cfg.gateway_host));
    h.extend_from_slice(suffix.as_bytes());
    h
}

/// Ask the user for a secret into `cfg.otp` (at most `OTP_SIZE` bytes, up to a NUL).
fn ask_otp(g: &mut dyn Gateway, cfg: &mut AuthConfig, hint: &[u8], prompt: &[u8]) {
    let v = g.read_password(cfg.pinentry.as_deref(), hint, prompt, OTP_SIZE);
    let v = cstr(&v);
    cfg.otp = v[..v.len().min(OTP_SIZE)].to_vec();
}

/// `try_otp_auth`: answer the HTML one-time-password form in `buffer`. Returns the C int
/// (1 success, 0 no OTP given, -1 unparsable form, or an `ERR_HTTP_*`) and the new response.
fn try_otp_auth(g: &mut dyn Gateway, s: &mut Session, buffer: &[u8]) -> (i32, Option<Vec<u8>>) {
    const DATA_SIZE: usize = 256;
    let buf = cstr(buffer);
    let mut data: Vec<u8> = Vec::new();
    let space = |data: &Vec<u8>, sz: usize| DATA_SIZE - data.len() >= sz;

    // form action
    let Some(f) = find_sub_nocase(buf, b"<FORM", 0) else {
        return (-1, None);
    };
    let Some(a) = find_sub_nocase(buf, b"ACTION=\"", f + 5) else {
        return (-1, None);
    };
    let mut s_pos = a + 8;
    let Some(e) = find_byte(buf, b'"', s_pos) else {
        return (-1, None);
    };
    if e - s_pos + 1 > 40 {
        return (-1, None);
    }
    let path = buf[s_pos..e].to_vec();

    // prompt
    let mut p: Option<usize> = find_sub(buf, b"Please", s_pos);
    if let Some(op) = s.cfg.otp_prompt.as_deref() {
        p = find_sub(buf, cstr(op), s_pos);
    }
    let mut prompt: Option<Vec<u8>> = None;
    if let Some(pp) = p
        && let Some(e) = find_byte(buf, b'<', pp)
        && e - pp + 1 < 80
    {
        prompt = Some(
            buf[pp..e]
                .iter()
                .map(|&c| if printable(c) { c } else { b' ' })
                .collect(),
        );
    }
    let prompt = prompt.unwrap_or_else(|| b"Please enter one-time password: ".to_vec());

    let (mut t, mut n, mut v): (Option<usize>, Option<usize>, Option<usize>) = (None, None, None);
    while let Some(i) = find_sub_nocase(buf, b"<INPUT", s_pos) {
        s_pos = i + 6;
        if t.is_some_and(|x| s_pos < x)
            || n.is_some_and(|x| s_pos < x)
            || v.is_some_and(|x| s_pos < x)
        {
            return (-1, None);
        }
        t = find_sub_nocase(buf, b"TYPE=\"", s_pos);
        n = find_sub_nocase(buf, b"NAME=\"", s_pos);
        v = find_sub_nocase(buf, b"VALUE=\"", s_pos);
        let Some(tt) = t else { return (-1, None) };
        let Some(nn) = n else { continue };
        n = Some(nn + 6);
        let nn = nn + 6;
        let tt = tt + 6;
        t = Some(tt);
        let hidden = buf[tt..].starts_with(b"hidden");
        let password = buf[tt..].starts_with(b"password");
        if hidden || password {
            if !data.is_empty() {
                if !space(&data, 1) {
                    return (-1, None);
                }
                data.push(b'&');
            }
            let Some(e) = find_byte(buf, b'"', nn) else {
                return (-1, None);
            };
            if e - nn + 1 > 40 || !space(&data, 3 * (e - nn) + 1) {
                return (-1, None);
            }
            data.extend(url_encode(&buf[nn..e]));
            if !space(&data, 1) {
                return (-1, None);
            }
            data.push(b'=');
        }
        if hidden {
            let Some(vv) = v else { return (-1, None) };
            let vv = vv + 7;
            v = Some(vv);
            let Some(e) = find_byte(buf, b'"', vv) else {
                return (-1, None);
            };
            if e - vv + 1 > 40 || !space(&data, 3 * (e - vv) + 1) {
                return (-1, None);
            }
            data.extend(url_encode(&buf[vv..e]));
        } else if password {
            v = None;
            if s.cfg.otp.is_empty() {
                let h = hint(&s.cfg, "_otp");
                ask_otp(g, &mut s.cfg, &h, &prompt);
                if s.cfg.otp.is_empty() {
                    g.log(Level::Error, b"No OTP specified\n");
                    return (0, None);
                }
            }
            let l = cstr(&s.cfg.otp).len();
            if !space(&data, 3 * l + 1) {
                return (-1, None);
            }
            data.extend(url_encode(&s.cfg.otp));
            if !s.cfg.realm.is_empty() {
                let l = cstr(&s.cfg.realm).len();
                if !space(&data, 3 * l + 8) {
                    return (-1, None);
                }
                data.extend_from_slice(b"&realm=");
                data.extend(url_encode(&s.cfg.realm));
            }
        } else if buf[tt..].starts_with(b"submit") {
            n = None;
            v = None;
        }
    }
    if !space(&data, 1) {
        return (-1, None);
    }
    let r = http_request(g, s, b"POST", &path, &data);
    s.cfg.otp.clear(); // clear OTP for next run
    match r {
        Ok(res) => (1, Some(res)),
        Err(c) => (c, None),
    }
}

fn is_200(res: &[u8]) -> bool {
    res.starts_with(b"HTTP/1.1 200 OK\r\n")
}

/// `auth_get_cookie`: the `Set-Cookie: ` header of `res`, into `s.cookie`.
fn auth_get_cookie(g: &mut dyn Gateway, s: &mut Session, res: &[u8]) -> i32 {
    // response_size is bytes_read + 1 (the terminator is part of what find_header scans)
    let mut with_nul = res.to_vec();
    with_nul.push(0);
    let line = find_header(&with_nul, b"Set-Cookie: ").map(|o| cstr(&with_nul[o..]).to_vec());
    auth_set_cookie(g, &mut s.cookie, line.as_deref())
}

fn bad_status(res: &[u8]) -> i32 {
    scan_word_int(res).unwrap_or(ERR_HTTP_BAD_RES_CODE)
}

fn snprintf_cut(mut v: Vec<u8>, size: usize) -> Vec<u8> {
    v.truncate(size - 1);
    v
}

/// `auth_log_in`: authenticate to the gateway with username and password (or a SAML session
/// id), answering OTP and two-factor challenges. Returns 1 on success, else <= 0 (`ERR_HTTP_*`,
/// an HTTP status, or 0 when no OTP was given). The cookie is left in `s.cookie`.
pub fn auth_log_in(g: &mut dyn Gateway, s: &mut Session) -> i32 {
    let username = url_encode(&s.cfg.username);
    let realm = url_encode(&s.cfg.realm);
    s.cookie.clear();
    let mut data: Vec<u8>;

    let r: Result<Vec<u8>, i32> = if !cstr(&s.cfg.saml_session_id).is_empty() {
        let mut uri = b"/remote/saml/auth_id?id=".to_vec();
        uri.extend_from_slice(cstr(&s.cfg.saml_session_id));
        let mut m = b"Using SAML authentication URL ".to_vec();
        m.extend_from_slice(&uri);
        m.push(b'\n');
        g.log(Level::Debug, &m);
        http_request(g, s, b"GET", &uri, b"")
    } else if username.is_empty() && cstr(&s.cfg.password).is_empty() {
        http_request(g, s, b"GET", b"/remote/login", b"")
    } else {
        if cstr(&s.cfg.password).is_empty() {
            data = [
                &b"username="[..],
                &username,
                b"&realm=",
                &realm,
                b"&ajax=1&redir=%2Fremote%2Findex&just_logged_in=1",
            ]
            .concat();
        } else {
            let password = url_encode(&s.cfg.password);
            data = [
                &b"username="[..],
                &username,
                b"&credential=",
                &password,
                b"&realm=",
                &realm,
                b"&ajax=1",
            ]
            .concat();
        }
        data = snprintf_cut(data, LOGIN_DATA_SIZE);
        http_request(g, s, b"POST", b"/remote/logincheck", &data)
    };
    let mut res = match r {
        Ok(r) => r,
        Err(c) => return c,
    };

    if let Ok(t) = get_value_from_response(&res, b"ret=", AUTH_RET_SIZE + 1) {
        let auth_ret = strtol10(&t) as i32;
        match auth_ret {
            0 => {
                g.log(Level::Error, b"Authentication failed\n");
                return ERR_HTTP_PERMISSION;
            }
            1 => g.log(Level::Debug, b"Authentication succeeded\n"),
            6 => {
                g.log(
                    Level::Error,
                    b"Gateway replied to authentication with an unsupported challenge\n",
                );
                return ERR_HTTP_PERMISSION;
            }
            n => log_str(
                g,
                Level::Warn,
                format!("Unknown authentication result: {n}\n"),
            ),
        }
    }

    // Probably one-time password required
    if cstr(&res).starts_with(b"HTTP/1.1 401 Authorization Required\r\n") {
        delay_otp(g, &s.cfg);
        let (ret, new) = try_otp_auth(g, s, &res.clone());
        if ret != 1 {
            return ret;
        }
        res = new.unwrap_or_default();
    }

    if !is_200(cstr(&res)) {
        return bad_status(&res);
    }
    let mut ret = auth_get_cookie(g, s, &res);
    if ret == ERR_HTTP_NO_COOKIE {
        // two-factor authentication: no SVPNCOOKIE yet, but a tokeninfo= parameter
        let Ok(token) = get_value_from_response(&res, b"tokeninfo=", 128) else {
            return ERR_HTTP_NO_COOKIE;
        };
        let get = |key: &[u8], n: usize| get_value_from_response(&res, key, n).unwrap_or_default();
        let group = get(b"grp=", 128);
        let reqid = get(b"reqid=", 32);
        let polid = get(b"polid=", 32);
        let portal = get(b"portal=", 64);
        let magic = get(b"magic=", 32);
        let peer = get(b"peer=", 32);

        let tokenparams: Vec<u8> =
            if s.cfg.otp.is_empty() && token.starts_with(b"ftm_push") && s.cfg.no_ftm_push == 0 {
                b"ftmpush=1".to_vec()
            } else {
                if s.cfg.otp.is_empty() {
                    let h = hint(&s.cfg, "_2fa");
                    ask_otp(g, &mut s.cfg, &h, b"Two-factor authentication token: ");
                    if s.cfg.otp.is_empty() {
                        g.log(Level::Error, b"No token specified\n");
                        return 0;
                    }
                }
                snprintf_cut(
                    [
                        &b"code="[..],
                        &url_encode(&s.cfg.otp),
                        b"&code2=&magic=",
                        &magic,
                    ]
                    .concat(),
                    320,
                )
            };

        data = snprintf_cut(
            [
                &b"username="[..],
                &username,
                b"&realm=",
                &realm,
                b"&reqid=",
                &reqid,
                b"&polid=",
                &polid,
                b"&grp=",
                &group,
                b"&portal=",
                &portal,
                b"&peer=",
                &peer,
                b"&",
                &tokenparams,
            ]
            .concat(),
            LOGIN_DATA_SIZE,
        );

        delay_otp(g, &s.cfg);
        res = match http_request(g, s, b"POST", b"/remote/logincheck", &data) {
            Ok(r) => r,
            Err(c) => return c,
        };
        if !is_200(cstr(&res)) {
            return bad_status(&res);
        }
        ret = auth_get_cookie(g, s, &res);
    }

    // If hostchecking is enabled, get the action url
    let action = get_action_url(&res, b"action=", 1024).unwrap_or_default();
    if !action.is_empty() {
        let show = |o: &Option<Vec<u8>>| o.clone().unwrap_or_else(|| b"(null)".to_vec());
        data = snprintf_cut(
            [
                &b"hostcheck="[..],
                &show(&s.cfg.hostcheck),
                b"&check_virtual_desktop=",
                &show(&s.cfg.check_virtual_desktop),
            ]
            .concat(),
            LOGIN_DATA_SIZE,
        );
        ret = match http_request(g, s, b"POST", &action, &data) {
            Ok(_) => 1,
            Err(c) => c,
        };
    }
    ret
}

/// `auth_log_out`: 1 or an error code.
pub fn auth_log_out(g: &mut dyn Gateway, s: &Session) -> i32 {
    http_request(g, s, b"GET", b"/remote/logout", b"").map_or_else(|c| c, |_| 1)
}

/// `auth_request_vpn_allocation`: 1 or an error code.
pub fn auth_request_vpn_allocation(g: &mut dyn Gateway, s: &Session) -> i32 {
    if let Err(c) = http_request(g, s, b"GET", b"/remote/index", b"") {
        return c;
    }
    http_request(g, s, b"GET", b"/remote/fortisslvpn", b"").map_or_else(|c| c, |_| 1)
}

/// `inet_addr` (BSD libc): the address in network byte order as `s_addr` holds it; 0xffffffff
/// (`INADDR_NONE`) for a malformed string.
pub fn inet_addr(s: &[u8]) -> u32 {
    inet_aton(cstr(s)).map_or(0xffff_ffff, |v| u32::from_ne_bytes(v.to_be_bytes()))
}

/// BSD `inet_aton` (the 4.4BSD algorithm: first byte must be a digit, octal and hex parts,
/// `u_long` arithmetic that wraps, trailing whitespace allowed).
fn inet_aton(s: &[u8]) -> Option<u32> {
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let mut parts = [0u64; 3];
    let mut np = 0usize;
    let mut i = 0usize;
    let mut val: u64;
    let mut digit;
    loop {
        let mut c = at(i);
        if !c.is_ascii_digit() {
            return None;
        }
        val = 0;
        let mut base = 10u64;
        digit = false;
        if c == b'0' {
            i += 1;
            c = at(i);
            if c == b'x' || c == b'X' {
                base = 16;
                i += 1;
                c = at(i);
            } else {
                base = 8;
                digit = true;
            }
        }
        loop {
            if c.is_ascii_digit() {
                if base == 8 && (c == b'8' || c == b'9') {
                    return None;
                }
                val = val.wrapping_mul(base).wrapping_add(u64::from(c - b'0'));
            } else if base == 16 && c.is_ascii_hexdigit() {
                let d = if c.is_ascii_lowercase() {
                    c + 10 - b'a'
                } else {
                    c + 10 - b'A'
                };
                val = (val << 4) | u64::from(d);
            } else {
                break;
            }
            digit = true;
            i += 1;
            c = at(i);
        }
        if c == b'.' {
            if np >= 3 || val > 0xff {
                return None;
            }
            parts[np] = val;
            np += 1;
            i += 1;
        } else {
            let end = c;
            if end != 0 && !is_space(end) {
                return None;
            }
            break;
        }
    }
    if !digit {
        return None;
    }
    let v = match np {
        0 => val,
        1 => {
            if val > 0xff_ffff {
                return None;
            }
            val | (parts[0] << 24)
        }
        2 => {
            if val > 0xffff {
                return None;
            }
            val | (parts[0] << 24) | (parts[1] << 16)
        }
        _ => {
            if val > 0xff {
                return None;
            }
            val | (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8)
        }
    };
    Some(v as u32)
}

/// One route of the `<split-tunnel-info>` list, as the C code hands it to
/// `ipv4_add_split_vpn_route(tunnel, dest, mask, gateway)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitRoute {
    pub dest: Vec<u8>,
    pub mask: Vec<u8>,
}

/// What `parse_xml_config` leaves in `tunnel->ipv4` plus the routes it adds.
#[derive(Clone, Debug, Default)]
pub struct XmlConfig {
    pub dns_suffix: Option<Vec<u8>>,
    /// `s_addr` as stored (network byte order in native memory), 0 = unset.
    pub ns1_addr: u32,
    pub ns2_addr: u32,
    /// `assigned-addr ipv4=`; passed as the gateway of every route.
    pub gateway: Option<Vec<u8>>,
    pub routes: Vec<SplitRoute>,
    /// log lines the C code printed, in order.
    pub logs: Vec<(Level, Vec<u8>)>,
}

fn xml_find(t: u8, needle: &[u8], buf: Option<&[u8]>, nest: i32) -> Option<usize> {
    xml_rs::port::xml_find(t as std::ffi::c_char, Some(needle), buf, nest)
}

/// `xml_get(xml_find(...))`: the quoted value at the start of `buf`.
fn xml_get(buf: Option<&[u8]>, logs: &mut Vec<(Level, Vec<u8>)>) -> Option<Vec<u8>> {
    let buf = cstr(buf?);
    let Some(&quote) = buf.first() else {
        logs.push((
            Level::Warn,
            b"Short read while getting value in config XML\n".to_vec(),
        ));
        return None;
    };
    let mut val: Vec<u8> = Vec::new();
    let mut i = 1;
    while i < buf.len() {
        if buf[i] == quote {
            break;
        }
        if !printable(buf[i]) {
            logs.push((
                Level::Warn,
                b"Unexpected character in a value in config XML\n".to_vec(),
            ));
            return None;
        }
        if i == 256 {
            logs.push((Level::Warn, b"Value too long in config XML\n".to_vec()));
            break;
        }
        val.push(buf[i]);
        i += 1;
    }
    if buf.get(i) != Some(&quote) {
        logs.push((
            Level::Warn,
            b"Could not read out an attribute value in config XML\n".to_vec(),
        ));
        return None;
    }
    Some(val)
}

/// `parse_xml_config`: returns 1 on success, or the HTTP status / `ERR_HTTP_BAD_RES_CODE` when
/// the response is not `200 OK`. `out` carries the tunnel's current DNS state in and out.
pub fn parse_xml_config(buffer: &[u8], out: &mut XmlConfig) -> i32 {
    let buffer = cstr(buffer);
    if !buffer.starts_with(b"HTTP/1.1 200 OK\r\n") {
        return bad_status(buffer);
    }
    // Skip the HTTP header (the match itself stays, as in C)
    let body: Option<&[u8]> = find_sub(buffer, b"\r\n\r\n", 0).map(|p| &buffer[p..]);
    let sub = |o: Option<usize>| o.and_then(|o| body.map(|b| &b[o..]));

    let val = xml_find(b'<', b"assigned-addr", body, 1);
    let ip = xml_find(b' ', b"ipv4=", sub(val), 1);
    let gateway = xml_get(sub(val).and_then(|v| ip.map(|i| &v[i..])), &mut out.logs);
    if gateway.is_none() {
        out.logs.push((
            Level::Warn,
            b"No gateway address, using interface for routing\n".to_vec(),
        ));
    }

    // The dns search string
    let mut val = Some(0usize);
    while let Some(v) =
        val.and_then(|v| xml_find(b'<', b"dns", body.map(|b| &b[v..]), 2).map(|o| o + v))
    {
        val = Some(v);
        let cur = body.map(|b| &b[v..]);
        if let Some(d) = xml_find(b' ', b"domain=", cur, 1) {
            out.dns_suffix = xml_get(cur.map(|c| &c[d..]), &mut out.logs);
            if let Some(sfx) = &out.dns_suffix {
                let mut m = b"Found dns suffix ".to_vec();
                m.extend_from_slice(sfx);
                m.extend_from_slice(b" in xml config\n");
                out.logs.push((Level::Debug, m));
            }
            break;
        }
    }

    // The dns servers
    let mut val = 0usize;
    while let Some(v) = xml_find(b'<', b"dns", body.map(|b| &b[val..]), 2).map(|o| o + val) {
        val = v;
        let cur = body.map(|b| &b[v..]);
        if let Some(d) = xml_find(b' ', b"ip=", cur, 1) {
            let Some(dns) = xml_get(cur.map(|c| &c[d..]), &mut out.logs) else {
                continue;
            };
            let mut m = b"Found dns server ".to_vec();
            m.extend_from_slice(&dns);
            m.extend_from_slice(b" in xml config\n");
            out.logs.push((Level::Debug, m));
            if out.ns1_addr == 0 {
                out.ns1_addr = inet_addr(&dns);
            } else if out.ns2_addr == 0 {
                out.ns2_addr = inet_addr(&dns);
            }
        }
    }

    // Routes the tunnel wants to push
    if let Some(st) = xml_find(b'<', b"split-tunnel-info", body, 1) {
        let mut val = st;
        while let Some(v) = xml_find(b'<', b"addr", body.map(|b| &b[val..]), 2).map(|o| o + val) {
            val = v;
            let cur = body.map(|b| &b[v..]);
            let dest = xml_get(
                xml_find(b' ', b"ip=", cur, 1).and_then(|d| cur.map(|c| &c[d..])),
                &mut out.logs,
            );
            let Some(dest) = dest else {
                out.logs
                    .push((Level::Warn, b"No ip address for a route\n".to_vec()));
                continue;
            };
            let mask = xml_get(
                xml_find(b' ', b"mask=", cur, 1).and_then(|d| cur.map(|c| &c[d..])),
                &mut out.logs,
            );
            let Some(mask) = mask else {
                out.logs
                    .push((Level::Warn, b"No mask for a route\n".to_vec()));
                continue;
            };
            out.routes.push(SplitRoute { dest, mask });
        }
    }
    out.gateway = gateway;
    1
}

// ---------------------------------------------------------------------------------------------
// Shim functions (reference/src/shim_http.c): the fakes the C shim installs, over `Gateway`.
// ---------------------------------------------------------------------------------------------

/// The shim's fake TLS peer: scripted bytes, optionally split at NULs, captured writes.
struct Fake<'a> {
    data: &'a [u8],
    pos: usize,
    chunk: usize,
    nul_split: bool,
    written: Vec<u8>,
    prompt: Vec<u8>,
    otp_reply: Vec<u8>,
}

impl<'a> Fake<'a> {
    fn new(data: &'a [u8], chunk: usize, nul_split: bool) -> Self {
        Fake {
            data,
            pos: 0,
            chunk,
            nul_split,
            written: Vec::new(),
            prompt: Vec::new(),
            otp_reply: Vec::new(),
        }
    }
}

impl Gateway for Fake<'_> {
    fn write(&mut self, data: &[u8]) -> i32 {
        if self.written.len() + data.len() < 131_072 {
            self.written.extend_from_slice(data);
            self.written.push(0);
        }
        data.len() as i32
    }
    fn read(&mut self, buf: &mut [u8]) -> i32 {
        if self.pos >= self.data.len() {
            return ERR_TLS_CLOSED;
        }
        let mut avail = self.data.len() - self.pos;
        if self.nul_split {
            match self.data[self.pos..].iter().position(|&c| c == 0) {
                Some(0) => {
                    self.pos += 1;
                    return ERR_TLS_CLOSED;
                }
                Some(z) => avail = z,
                None => {}
            }
        }
        let mut m = avail.min(buf.len());
        if self.chunk != 0 {
            m = m.min(self.chunk);
        }
        buf[..m].copy_from_slice(&self.data[self.pos..self.pos + m]);
        self.pos += m;
        m as i32
    }
    fn reconnect(&mut self) {}
    fn read_password(
        &mut self,
        _: Option<&[u8]>,
        _: &[u8],
        prompt: &[u8],
        max_len: usize,
    ) -> Vec<u8> {
        self.prompt = cstr(prompt)[..cstr(prompt).len().min(255)].to_vec();
        self.otp_reply[..self.otp_reply.len().min(max_len)].to_vec()
    }
    fn sleep(&mut self, _: u32) {}
    fn log(&mut self, _: Level, _: &[u8]) {}
}

/// Copy `src` (a C string's bytes) into `out`, as the shim's `copy_out` does.
fn copy_out(src: &[u8], out: &mut [u8]) {
    let n = cstr(src).len().min(out.len());
    out[..n].copy_from_slice(&src[..n]);
}

/// The shim's `snprintf(dst, size, "%s", s)`: at most `size - 1` bytes of `s`.
fn trunc(s: Option<&[u8]>, size: usize) -> Vec<u8> {
    let s = cstr(s.unwrap_or(b""));
    s[..s.len().min(size - 1)].to_vec()
}

/// Port of `int shim_url_encode(const char *s, unsigned char *out, size_t out_len)`.
///
/// Returns the encoded length; `out` gets the first `out.len()` bytes.
pub fn shim_url_encode(s: Option<&[u8]>, out: &mut [u8]) -> c_int {
    let Some(s) = s else { return -1 };
    let e = url_encode(s);
    copy_out(&e, out);
    e.len() as c_int
}

/// Port of `int shim_find_header(const unsigned char *res, size_t res_len, const char *header)`.
///
/// The offset after the header's name, or -1.
pub fn shim_find_header(res: &[u8], header: Option<&[u8]>) -> c_int {
    let Some(h) = header else { return -1 };
    find_header(res, h).map_or(-1, |o| o as c_int)
}

/// Port of `int shim_get_value_from_response(const char *buf, const char *key, unsigned char *out, size_t out_len)`.
pub fn shim_get_value_from_response(
    buf: Option<&[u8]>,
    key: Option<&[u8]>,
    out: &mut [u8],
) -> c_int {
    let (Some(buf), Some(key)) = (buf, key) else {
        return -1;
    };
    match get_value_from_response(buf, key, out.len()) {
        Ok(v) => {
            copy_out(&v, out);
            1
        }
        Err(c) => c,
    }
}

/// Port of `int shim_get_action_url(const char *buf, const char *key, unsigned char *out, size_t out_len)`.
pub fn shim_get_action_url(buf: Option<&[u8]>, key: Option<&[u8]>, out: &mut [u8]) -> c_int {
    let (Some(buf), Some(key)) = (buf, key) else {
        return -1;
    };
    match get_action_url(buf, key, out.len()) {
        Ok(v) => {
            copy_out(&v, out);
            1
        }
        Err(c) => c,
    }
}

/// Port of `int shim_auth_set_cookie(const char *line, unsigned char *out, size_t out_len)`.
pub fn shim_auth_set_cookie(line: Option<&[u8]>, out: &mut [u8]) -> c_int {
    let mut cookie = Vec::new();
    let mut g = Fake::new(&[], 0, false);
    let r = auth_set_cookie(&mut g, &mut cookie, line);
    copy_out(&cookie, out);
    r
}

/// Port of `int shim_http_receive(const unsigned char *data, size_t data_len, size_t chunk, unsigned char *out, size_t out_len, int *resp_size)`.
pub fn shim_http_receive(
    data: &[u8],
    chunk: usize,
    out: &mut [u8],
    resp_size: Option<&mut c_int>,
) -> c_int {
    let Some(resp_size) = resp_size else {
        return -1000;
    };
    *resp_size = -1;
    let mut g = Fake::new(data, chunk, false);
    match http_receive(&mut g) {
        Ok(r) => {
            *resp_size = (r.len() + 1) as c_int;
            copy_out(&r, out);
            1
        }
        Err(c) => c,
    }
}

/// Port of `int shim_auth_log_in(...)`: `auth_log_in` against scripted responses.
#[allow(clippy::too_many_arguments)]
pub fn shim_auth_log_in(
    username: Option<&[u8]>,
    password: Option<&[u8]>,
    realm: Option<&[u8]>,
    otp: Option<&[u8]>,
    otp_prompt: Option<&[u8]>,
    saml_id: Option<&[u8]>,
    hostcheck: Option<&[u8]>,
    check_vd: Option<&[u8]>,
    no_ftm_push: c_int,
    otp_reply: Option<&[u8]>,
    responses: &[u8],
    out_req: &mut [u8],
    out_prompt: &mut [u8],
    out_cookie: &mut [u8],
) -> c_int {
    let mut s = Session {
        cfg: AuthConfig {
            gateway_host: b"gw.example.com".to_vec(),
            gateway_port: 443,
            username: trunc(username, USERNAME_SIZE + 1),
            password: trunc(password, PASSWORD_SIZE + 1),
            realm: trunc(realm, REALM_SIZE + 1),
            otp: trunc(otp, OTP_SIZE + 1),
            otp_prompt: otp_prompt
                .map(cstr)
                .filter(|p| !p.is_empty())
                .map(<[u8]>::to_vec),
            saml_session_id: trunc(saml_id, MAX_SAML_SESSION_ID_LENGTH + 1),
            user_agent: Some(b"Mozilla/5.0 SV1".to_vec()),
            hostcheck: hostcheck.map(|h| cstr(h).to_vec()),
            check_virtual_desktop: check_vd.map(|h| cstr(h).to_vec()),
            no_ftm_push,
            ..AuthConfig::default()
        },
        cookie: Vec::new(),
    };
    let mut g = Fake::new(responses, 0, true);
    g.otp_reply = trunc(otp_reply, 128);
    let ret = auth_log_in(&mut g, &mut s);
    let n = g.written.len().min(out_req.len());
    out_req[..n].copy_from_slice(&g.written[..n]);
    copy_out(&g.prompt, out_prompt);
    copy_out(&s.cookie, out_cookie);
    ret
}

/// Port of `int shim_parse_xml_config(const char *buffer, unsigned char *out, size_t out_len)`.
///
/// `out` = `dns_suffix \n ns1 \n ns2 \n routes` (`dest/mask/gateway` per line), as the shim formats it.
pub fn shim_parse_xml_config(buffer: Option<&[u8]>, out: &mut [u8]) -> c_int {
    let Some(buffer) = buffer else { return -1000 };
    let mut x = XmlConfig::default();
    let ret = parse_xml_config(buffer, &mut x);
    let mut routes: Vec<u8> = Vec::new();
    for r in &x.routes {
        let mut line = [
            &r.dest[..],
            b"/",
            &r.mask,
            b"/",
            x.gateway.as_deref().unwrap_or(b"(null)"),
            b"\n",
        ]
        .concat();
        // the shim's snprintf into the 8192-byte route log
        let room = 8191 - routes.len().min(8191);
        line.truncate(room);
        routes.extend_from_slice(&line);
    }
    let mut tmp: Vec<u8> = x.dns_suffix.clone().unwrap_or_else(|| b"(null)".to_vec());
    tmp.extend_from_slice(format!("\n{}\n{}\n", x.ns1_addr, x.ns2_addr).as_bytes());
    tmp.extend_from_slice(&routes);
    tmp.truncate(8999);
    copy_out(&tmp, out);
    ret
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_encode_escapes() {
        assert_eq!(url_encode(b"a b&c~"), b"a%20b%26c~");
    }

    #[test]
    fn inet_addr_forms() {
        let ne = |a: u8, b: u8, c: u8, d: u8| u32::from_ne_bytes([a, b, c, d]);
        assert_eq!(inet_addr(b"10.1.2.3"), ne(10, 1, 2, 3));
        assert_eq!(inet_addr(b"1.2"), ne(1, 0, 0, 2));
        assert_eq!(inet_addr(b"::1"), 0xffff_ffff);
        assert_eq!(inet_addr(b""), 0xffff_ffff);
    }

    #[test]
    fn cookie() {
        let mut g = Fake::new(&[], 0, false);
        let mut c = Vec::new();
        assert_eq!(
            auth_set_cookie(&mut g, &mut c, Some(b"SVPNCOOKIE=abc; path=/")),
            1
        );
        assert_eq!(c, b"SVPNCOOKIE=abc");
        assert_eq!(
            auth_set_cookie(&mut g, &mut c, Some(b"SVPNCOOKIE=;")),
            ERR_HTTP_NO_COOKIE
        );
    }

    #[test]
    fn receive_content_length() {
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        let mut g = Fake::new(r, 5, false);
        assert_eq!(http_receive(&mut g).unwrap(), r);
    }

    fn login(user: &str, resp: &[&[u8]]) -> (i32, Vec<u8>, Vec<u8>) {
        let mut s = Session {
            cfg: AuthConfig {
                gateway_host: b"gw".to_vec(),
                gateway_port: 443,
                username: user.into(),
                password: b"pw".to_vec(),
                user_agent: Some(b"UA".to_vec()),
                ..AuthConfig::default()
            },
            cookie: Vec::new(),
        };
        let data = resp.join(&0u8);
        let mut g = Fake::new(&data, 0, true);
        let r = auth_log_in(&mut g, &mut s);
        (r, g.written, s.cookie)
    }

    #[test]
    fn login_success_sets_cookie_and_posts_credentials() {
        let ok = b"HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=abcdef; path=/\r\nContent-Length: 5\r\n\r\nret=1";
        let (r, req, cookie) = login("jdoe", &[ok]);
        assert_eq!(r, 1);
        assert_eq!(cookie, b"SVPNCOOKIE=abcdef");
        assert!(req.starts_with(b"POST /remote/logincheck HTTP/1.1\r\n"));
        assert!(req.ends_with(b"username=jdoe&credential=pw&realm=&ajax=1\0"));
    }

    #[test]
    fn login_rejected_is_permission_error() {
        let bad = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nret=0";
        assert_eq!(login("jdoe", &[bad]).0, ERR_HTTP_PERMISSION);
    }

    #[test]
    fn xml_config_dns_and_routes() {
        let x = b"HTTP/1.1 200 OK\r\n\r\n<ipv4><dns ip=\"10.1.1.1\" domain=\"a.b\"/><assigned-addr ipv4=\"10.2.2.2\"/><split-tunnel-info><addr ip=\"10.0.0.0\" mask=\"255.0.0.0\"/></split-tunnel-info></ipv4>";
        let mut c = XmlConfig::default();
        assert_eq!(parse_xml_config(x, &mut c), 1);
        assert_eq!(c.dns_suffix.as_deref(), Some(&b"a.b"[..]));
        assert_eq!(c.ns1_addr, u32::from_ne_bytes([10, 1, 1, 1]));
        assert_eq!(c.routes.len(), 1);
        assert_eq!(c.gateway.as_deref(), Some(&b"10.2.2.2"[..]));
        assert_eq!(
            parse_xml_config(b"HTTP/1.1 403 Forbidden\r\n\r\n", &mut c),
            403
        );
    }

    #[test]
    fn action_url() {
        assert_eq!(
            get_action_url(b"<form action=\"/x/y\" m=1>", b"action=", 64).unwrap(),
            b"/x/y"
        );
    }
}
