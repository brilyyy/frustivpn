//! The Rust port of `reference/src/xml.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Replace each `unimplemented!` with the port of the C function. C has no error channel:
//! return what the C code returns, and never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

use std::ffi::{c_char, c_int};

/// The bytes of a C string: everything before its first NUL.
fn c_str_bytes(s: &[u8]) -> &[u8] {
    match s.iter().position(|&b| b == 0) {
        Some(n) => &s[..n],
        None => s,
    }
}

/// Port of `const char *xml_find(char t, const char *needle, const char *buf, int nest)` (`reference/src/xml.c:39`).
///
/// `needle`: the bytes of the C string, without its NUL; `None` for `NULL`.
///
/// `buf`: the bytes of the C string, without its NUL; `None` for `NULL`.
///
/// Returns the offset into `buf` that the C function's pointer points to (the C pointer is always
/// into `buf`, never into `needle`); `None` for `NULL`.
///
/// The C function accepts a match only where `needle` first occurs at `i + 1` (the `strstr` from
/// `i` must return `&buf[i + 1]`), which is the same as: `needle` starts at `i + 1` and not at `i`.
/// Signed overflow of `nest` is undefined in C; it wraps here so that the port never panics.
pub fn xml_find(
    t: c_char,
    needle: Option<&[u8]>,
    buf: Option<&[u8]>,
    nest: c_int,
) -> Option<usize> {
    let buf = c_str_bytes(buf?);
    let needle = c_str_bytes(needle?);
    let mut nest = nest;
    for i in 0..buf.len() {
        if buf[i] == b'<' && buf.get(i + 1) != Some(&b'/') {
            nest = nest.wrapping_add(1);
        }
        if buf[i] == b'/' {
            nest = nest.wrapping_sub(1);
        }
        if nest == 0 {
            return None;
        }
        if buf[i] as c_char == t
            && buf[i + 1..].starts_with(needle)
            && !buf[i..].starts_with(needle)
        {
            return Some(i + 1 + needle.len());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::xml_find;

    fn find(t: u8, needle: &str, buf: &str, nest: i32) -> Option<usize> {
        xml_find(t as _, Some(needle.as_bytes()), Some(buf.as_bytes()), nest)
    }

    #[test]
    fn null_buffer_or_needle_is_null() {
        assert_eq!(xml_find(b'<' as _, Some(b"dns"), None, 1), None);
        assert_eq!(xml_find(b'<' as _, None, Some(b"<dns>"), 1), None);
    }

    #[test]
    fn finds_a_child_tag_and_returns_the_offset_after_the_needle() {
        let buf = "<a><dns ip=\"1\"/></a>";
        // "<" at 3, "dns" at 4..7, so the pointer is at 7.
        assert_eq!(find(b'<', "dns", buf, 1), Some(7));
    }

    #[test]
    fn attribute_needle_needs_the_space_marker() {
        let buf = "<dns ip=\"1.1.1.1\"/>";
        // ' ' at 4, "ip=" at 5..8, so the pointer is at 8.
        assert_eq!(find(b' ', "ip=", buf, 1), Some(8));
        assert_eq!(find(b'<', "ip=", buf, 1), None);
    }

    #[test]
    fn nest_zero_stops_at_once() {
        // The leading '<' of "<dns/>" would raise nest to 1 and match, so start with text.
        assert_eq!(find(b'<', "dns", "dns/>", 0), None);
    }

    #[test]
    fn leaving_the_nest_stops_the_search() {
        // "</a>" closes the element at nest 1: the '/' drops nest to 0 before "<dns" is reached.
        assert_eq!(find(b'<', "dns", "</a><dns/>", 1), None);
        // With one more level of nesting, the same "<dns" is found at offset 8.
        assert_eq!(find(b'<', "dns", "</a><dns/>", 2), Some(8));
    }

    #[test]
    fn needle_at_i_plus_one_only_when_first_occurrence() {
        // "aa" occurs at 0, so the match at 1 is not the first occurrence from 0.
        assert_eq!(find(b'a', "aa", "aaa", 5), None);
    }

    #[test]
    fn empty_needle_never_matches() {
        assert_eq!(find(b'<', "", "<a>", 1), None);
    }

    #[test]
    fn stops_at_the_first_nul_in_the_buffer() {
        let buf = b"<a>\0<dns/>";
        assert_eq!(xml_find(b'<' as _, Some(b"dns"), Some(buf), 2), None);
    }
}
