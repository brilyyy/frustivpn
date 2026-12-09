//! The Rust port of `reference/src/shim_userinput.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Replace each `unimplemented!` with the port of the C function. C has no error channel:
//! return what the C code returns, and never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

/// The bytes of a C string: everything before the first NUL.
fn cstr(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

/// `uri_escape`: `None` where C returns NULL (empty input).
fn uri_escape(s: &[u8]) -> Option<Vec<u8>> {
    if s.is_empty() {
        return None;
    }
    let mut e = Vec::with_capacity(s.len() * 3);
    for &c in s {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
            e.push(c);
        } else {
            e.extend_from_slice(format!("%{c:02X}").as_bytes());
        }
    }
    Some(e)
}

/// `uri_unescape`, then `strlen` of the result: it stops at a decoded NUL (`%00`).
fn uri_unescape(s: &[u8]) -> Vec<u8> {
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' && at(i + 1).is_ascii_hexdigit() && at(i + 2).is_ascii_hexdigit() {
            let h = |c: u8| (c as char).to_digit(16).unwrap() as u8;
            out.push(h(at(i + 1)) << 4 | h(at(i + 2)));
            i += 3;
        } else if s[i] == b'%' && at(i + 1) == b'%' {
            out.push(b'%');
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    cstr(&out).to_vec()
}

/// `strtol(s, NULL, 10)` assigned to an `int` (saturates to `long`, then truncates).
fn strtol_int(s: &[u8]) -> i32 {
    let mut i = 0;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let neg = i < s.len() && s[i] == b'-';
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        i += 1;
    }
    let mut v: i64 = 0;
    let mut over = false;
    while i < s.len() && s[i].is_ascii_digit() {
        let d = (s[i] - b'0') as i64;
        match v.checked_mul(10).and_then(|x| x.checked_add(d)) {
            Some(x) if !over => v = x,
            _ => over = true,
        }
        i += 1;
    }
    let long = if over {
        if neg { i64::MIN } else { i64::MAX }
    } else if neg {
        -v
    } else {
        v
    };
    long as i32
}

/// `pinentry_read` fed `line` + `\n` through a pipe: (code, payload).
fn pinentry_parse(line: &[u8]) -> (i32, Option<Vec<u8>>) {
    let mut data = line.to_vec();
    data.push(b'\n');
    // read() takes 64-byte chunks and stops early when a chunk ends on a newline
    let total = data.len();
    let mut len = total;
    let mut k = 64;
    while k < total {
        if data[k - 1] == b'\n' {
            len = k;
            break;
        }
        k += 64;
    }
    let buf = cstr(&data[..len - 1]);
    let space = |from: usize| {
        buf.get(from..)
            .and_then(|t| t.iter().position(|&c| c == b' ').map(|p| from + p))
    };
    if buf == b"OK" || buf.starts_with(b"OK ") || buf.starts_with(b"D ") {
        let Some(p) = space(0) else { return (0, None) };
        // strtok_r(.., "\n"): the token runs from the space to the next newline
        let end = buf[p..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(buf.len(), |q| p + q);
        return (0, Some(uri_unescape(&buf[p + 1..end])));
    }
    if buf.starts_with(b"ERR ") || buf.starts_with(b"S ERROR") {
        let mut code = strtol_int(&buf[4..]);
        if code == 0 {
            code = -1;
        }
        return (code, space(4).map(|p| uri_unescape(&buf[p + 1..])));
    }
    (-1, Some(b"pinentry protocol error".to_vec()))
}

fn put(out: &mut [u8], v: &[u8]) {
    let n = v.len().min(out.len());
    out[..n].copy_from_slice(&v[..n]);
}

/// Port of `int shim_uri_escape(const char *s, unsigned char *out, size_t out_len)` (`reference/src/shim_userinput.c`).
///
/// `s`: the bytes of the C string, without its NUL; `None` for `NULL`.
///
/// `out`: the buffer the C code writes, as long as its size parameter says (a negative size is empty).
pub fn shim_uri_escape(s: Option<&[u8]>, out: &mut [u8]) -> std::ffi::c_int {
    // NULL crashes in C
    let Some(s) = s else { return -1 };
    match uri_escape(cstr(s)) {
        None => -1,
        Some(e) => {
            put(out, &e);
            e.len() as std::ffi::c_int
        }
    }
}

/// Port of `int shim_uri_unescape(const char *s, unsigned char *out, size_t out_len)`.
///
/// `s`: the bytes of the C string, without its NUL; `None` for `NULL`.
///
/// `out`: the buffer the C code writes, as long as its size parameter says (a negative size is empty).
pub fn shim_uri_unescape(s: Option<&[u8]>, out: &mut [u8]) -> std::ffi::c_int {
    let Some(s) = s else { return -1 };
    let u = uri_unescape(cstr(s));
    put(out, &u);
    u.len() as std::ffi::c_int
}

/// Port of `int shim_pinentry_parse(const unsigned char *line, size_t line_len, unsigned char *out, size_t out_len, int *str_len)`.
///
/// `line`: the bytes the C code reads, as long as its length parameter says.
///
/// `out`: the buffer the C code writes, as long as its size parameter says (a negative size is empty).
///
/// `str_len`: the value behind the pointer; `None` for `NULL`.
pub fn shim_pinentry_parse(
    line: &[u8],
    out: &mut [u8],
    str_len: Option<&mut std::ffi::c_int>,
) -> std::ffi::c_int {
    // NULL str_len crashes in C
    let Some(str_len) = str_len else { return -1000 };
    *str_len = -1;
    if line.len() > 4000 {
        return -1000;
    }
    let (code, payload) = pinentry_parse(line);
    if let Some(p) = payload {
        *str_len = p.len() as std::ffi::c_int;
        put(out, &p);
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(l: &str) -> (i32, Option<String>) {
        let (c, p) = pinentry_parse(l.as_bytes());
        (c, p.map(|v| String::from_utf8_lossy(&v).into_owned()))
    }

    #[test]
    fn escape() {
        assert_eq!(uri_escape(b""), None);
        assert_eq!(uri_escape(b"a-b c%\xc3").unwrap(), b"a-b%20c%25%C3");
    }

    #[test]
    fn unescape() {
        assert_eq!(uri_unescape(b"foo%20bar"), b"foo bar");
        assert_eq!(uri_unescape(b"%%41"), b"%41");
        assert_eq!(uri_unescape(b"a%00b"), b"a");
        assert_eq!(uri_unescape(b"100%"), b"100%");
        assert_eq!(uri_unescape(b"%4g"), b"%4g");
    }

    #[test]
    fn responses() {
        assert_eq!(parse("OK"), (0, None));
        assert_eq!(parse("OK foo%20bar"), (0, Some("foo bar".into())));
        assert_eq!(parse("D secret%25x"), (0, Some("secret%x".into())));
        assert_eq!(
            parse("ERR 83886179 Operation cancelled"),
            (83886179, Some("Operation cancelled".into()))
        );
        assert_eq!(parse("S ERROR"), (-1, None));
        assert_eq!(parse("junk"), (-1, Some("pinentry protocol error".into())));
        assert_eq!(parse("ERR 99999999999 big").0, 1215752191);
    }
}
