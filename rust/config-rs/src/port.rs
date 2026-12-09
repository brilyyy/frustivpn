//! The Rust port of `reference/src/config.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Replace each `unimplemented!` with the port of the C function. C has no error channel:
//! return what the C code returns, and never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

/// Port of `int strtob(const char *str)` (`reference/src/config.c:130`).
///
/// `str`: the bytes of the C string, without its NUL; `None` for `NULL` (a crash in C, so any result).
pub fn strtob(str: Option<&[u8]>) -> std::ffi::c_int {
    let Some(s) = str else { return -1 };
    if s.is_empty() {
        return 0;
    }
    if s.eq_ignore_ascii_case(b"true") {
        return 1;
    }
    if s.eq_ignore_ascii_case(b"false") {
        return 0;
    }
    if !s[0].is_ascii_digit() {
        return -1;
    }
    // strtol(str, NULL, 0): s[0] is a digit, so no space or sign. Only "<= 1" matters, so saturate.
    let (radix, digits) = match s {
        [b'0', b'x' | b'X', rest @ ..] if rest.first().is_some_and(u8::is_ascii_hexdigit) => {
            (16, rest)
        }
        [b'0', ..] => (8, s),
        _ => (10, s),
    };
    let mut v: u64 = 0;
    for d in digits.iter().map_while(|&c| (c as char).to_digit(radix)) {
        v = v
            .saturating_mul(u64::from(radix))
            .saturating_add(u64::from(d));
    }
    if v > 1 { -1 } else { v as std::ffi::c_int }
}

/// Port of `int parse_min_tls(const char *str)` (`reference/src/config.c:154`).
///
/// `str`: the bytes of the C string, without its NUL; `None` for `NULL`.
pub fn parse_min_tls(str: Option<&[u8]>) -> std::ffi::c_int {
    // TLS1_VERSION .. TLS1_3_VERSION from openssl/tls1.h
    match str {
        Some([b'1', b'.', b'0']) => 0x0301,
        Some([b'1', b'.', b'1']) => 0x0302,
        Some([b'1', b'.', b'2']) => 0x0303,
        Some([b'1', b'.', b'3']) => 0x0304,
        _ => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strtob_cases() {
        let t = |s: &str| strtob(Some(s.as_bytes()));
        assert_eq!(t(""), 0);
        assert_eq!(t("TrUe"), 1);
        assert_eq!(t("false"), 0);
        assert_eq!(t("yes"), -1);
        assert_eq!(t("1"), 1);
        assert_eq!(t("0"), 0);
        assert_eq!(t("2"), -1);
        assert_eq!(t("-1"), -1);
        assert_eq!(t("0x1"), 1);
        assert_eq!(t("0x"), 0);
        assert_eq!(t("01"), 1);
        assert_eq!(t("08"), 0);
        assert_eq!(t("1abc"), 1);
        assert_eq!(t("99999999999999999999999"), -1);
    }

    #[test]
    fn min_tls_cases() {
        let t = |s: &str| parse_min_tls(Some(s.as_bytes()));
        assert_eq!(t("1.0"), 0x301);
        assert_eq!(t("1.3"), 0x304);
        assert_eq!(t("1.4"), -1);
        assert_eq!(t("1.20"), -1);
        assert_eq!(t("1."), -1);
        assert_eq!(t(""), -1);
    }
}
