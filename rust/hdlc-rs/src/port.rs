//! The Rust port of `reference/src/hdlc.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! C has no error channel: return what the C code returns, and never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};

const ERR_HDLC_BUFFER_TOO_SMALL: isize = -1;
const ERR_HDLC_INVALID_FRAME: isize = -3;
const ERR_HDLC_BAD_CHECKSUM: isize = -4;

fn in_sending_accm(byte: u8) -> bool {
    byte < 0x20 || (byte & 0x7f) == 0x7d || (byte & 0x7f) == 0x7e
}

fn in_receiving_accm(byte: u8) -> bool {
    byte < 0x20
}

/// RFC 1662 FCS-16 lookup table (the C file lists the same 256 values literally).
const FCS_TAB: [u16; 256] = {
    let mut tab = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut v = i as u16;
        let mut k = 0;
        while k < 8 {
            v = if v & 1 != 0 {
                (v >> 1) ^ 0x8408
            } else {
                v >> 1
            };
            k += 1;
        }
        tab[i] = v;
        i += 1;
    }
    tab
};

fn frame_checksum_16bit(mut sum: u16, seq: &[u8]) -> u16 {
    for &b in seq {
        sum = (sum >> 8) ^ FCS_TAB[((sum ^ u16::from(b)) & 0xff) as usize];
    }
    sum
}

/// FCS of the Address and Control fields, `frame_checksum_16bit(0xffff, {0xff, 0x03}, 2)`.
const ADDRESS_CONTROL_CHECKSUM: u16 = 0x3de3;

/// C's `static int need_flag_sequence`: zero until `init_hdlc` runs.
static NEED_FLAG_SEQUENCE: AtomicBool = AtomicBool::new(false);

/// What `init_hdlc` does to the state `hdlc_encode` reads. `init_hdlc` itself stays in C (it returns
/// nothing), so nothing calls this yet; the fortivpn-core crate will.
pub fn set_need_flag_sequence(need: bool) {
    NEED_FLAG_SEQUENCE.store(need, Ordering::Relaxed);
}

/// Output cursor that counts like the C `written` but drops bytes past the buffer end: the C code
/// can write up to two bytes (FCS escapes plus the closing flag) past `frmsize`, because it only
/// checks for 3 free bytes before writing up to 5. Rust cannot write there; the count stays equal.
struct Out<'a> {
    buf: &'a mut [u8],
    written: usize,
}

impl Out<'_> {
    fn put(&mut self, b: u8) {
        if let Some(slot) = self.buf.get_mut(self.written) {
            *slot = b;
        }
        self.written += 1;
    }

    fn put_escaped(&mut self, b: u8) {
        if in_sending_accm(b) {
            self.put(0x7d);
            self.put(b ^ 0x20);
        } else {
            self.put(b);
        }
    }
}

/// Port of `ssize_t hdlc_encode(uint8_t *frame, size_t frmsize, const uint8_t *packet, size_t pktsize)` (`reference/src/hdlc.c:123`).
///
/// `frame`: the buffer the C code writes, as long as its size parameter says (a negative size is empty).
///
/// `packet`: the bytes the C code reads, as long as its length parameter says.
pub fn hdlc_encode(frame: &mut [u8], packet: &[u8]) -> isize {
    let frmsize = frame.len();
    if frmsize < 7 {
        return ERR_HDLC_BUFFER_TOO_SMALL;
    }

    let mut out = Out {
        buf: frame,
        written: 0,
    };

    if NEED_FLAG_SEQUENCE.load(Ordering::Relaxed) {
        out.put(0x7e);
    }
    out.put(0xff);
    out.put(0x7d);
    out.put(0x03 ^ 0x20);

    for &byte in packet {
        if frmsize < out.written + 2 {
            return ERR_HDLC_BUFFER_TOO_SMALL;
        }
        out.put_escaped(byte);
    }

    if frmsize < out.written + 3 {
        return ERR_HDLC_BUFFER_TOO_SMALL;
    }

    let checksum = frame_checksum_16bit(ADDRESS_CONTROL_CHECKSUM, packet) ^ 0xffff;
    out.put_escaped((checksum & 0xff) as u8);
    out.put_escaped((checksum >> 8) as u8);

    out.put(0x7e);
    NEED_FLAG_SEQUENCE.store(false, Ordering::Relaxed);

    out.written as isize
}

/// Port of `ssize_t hdlc_decode(const uint8_t *frame, size_t frmsize, uint8_t *packet, size_t pktsize)` (`reference/src/hdlc.c:241`).
///
/// `frame`: the bytes the C code reads, as long as its length parameter says.
///
/// `packet`: the buffer the C code writes, as long as its size parameter says (a negative size is empty).
pub fn hdlc_decode(frame: &[u8], packet: &mut [u8]) -> isize {
    if frame.len() < 5 {
        return ERR_HDLC_INVALID_FRAME;
    }

    let mut start = 0;
    let mut has_address_control_fields = false;
    if frame[0] == 0xff && frame[1] == 0x7d && frame[2] == (0x03 ^ 0x20) {
        start = 3;
        has_address_control_fields = true;
    }

    let mut written = 0;
    let mut in_escape = false;
    for &raw in &frame[start..] {
        let mut byte = raw;
        if byte == 0x7d {
            if in_escape {
                return ERR_HDLC_INVALID_FRAME;
            }
            in_escape = true;
            continue;
        } else if in_escape {
            byte ^= 0x20;
            in_escape = false;
        } else if in_receiving_accm(byte) {
            continue;
        }
        let Some(slot) = packet.get_mut(written) else {
            return ERR_HDLC_BUFFER_TOO_SMALL;
        };
        *slot = byte;
        written += 1;
    }
    if in_escape || written < 3 {
        return ERR_HDLC_INVALID_FRAME;
    }

    let init = if has_address_control_fields {
        ADDRESS_CONTROL_CHECKSUM
    } else {
        0xffff
    };
    if frame_checksum_16bit(init, &packet[..written]) != 0xf0b8 {
        return ERR_HDLC_BAD_CHECKSUM;
    }

    (written - 2) as isize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_matches_rfc1662() {
        assert_eq!(&FCS_TAB[..4], &[0x0000, 0x1189, 0x2312, 0x329b]);
        assert_eq!(FCS_TAB[255], 0x0f78);
        assert_eq!(
            frame_checksum_16bit(0xffff, &[0xff, 0x03]),
            ADDRESS_CONTROL_CHECKSUM
        );
    }

    // Tests share the process-wide flag, so each test uses its own sequence and the flag-sensitive
    // ones run in one test.
    #[test]
    fn encode_decode_round_trip_with_escapes() {
        set_need_flag_sequence(true);
        let pkt = [0x00, 0x21, 0x7d, 0x7e, 0x1f, 0x20, 0xfd, 0xfe];
        let mut f = [0u8; 64];
        let n = hdlc_encode(&mut f, &pkt) as usize;
        assert_eq!(&f[..4], &[0x7e, 0xff, 0x7d, 0x23]);
        assert_eq!(f[n - 1], 0x7e);
        // second frame omits the leading flag
        let n2 = hdlc_encode(&mut f, &pkt) as usize;
        assert_eq!(&f[..3], &[0xff, 0x7d, 0x23]);
        let mut out = [0u8; 64];
        let m = hdlc_decode(&f[..n2 - 1], &mut out);
        assert_eq!(&out[..m as usize], &pkt);
        set_need_flag_sequence(false);
    }

    #[test]
    fn encode_small_buffers() {
        assert_eq!(hdlc_encode(&mut [0; 6], &[1]), -1);
        assert_eq!(hdlc_encode(&mut [0; 7], &[1, 2, 3, 4]), -1);
        // FCS of an empty packet is 0xc21c: the 0x1c byte is escaped, so 7 bytes without a flag
        set_need_flag_sequence(false);
        assert_eq!(hdlc_encode(&mut [0; 7], &[]), 7);
    }

    #[test]
    fn decode_errors() {
        let mut out = [0u8; 16];
        assert_eq!(hdlc_decode(&[1, 2, 3, 4], &mut out), -3);
        assert_eq!(hdlc_decode(&[0xff, 0x7d, 0x23, 0x7d, 0x7d], &mut out), -3);
        assert_eq!(hdlc_decode(&[0x41, 0x42, 0x43, 0x44, 0x7d], &mut out), -3);
        assert_eq!(hdlc_decode(&[0x41, 0x42, 0x43, 0x44, 0x45], &mut out), -4);
        assert_eq!(
            hdlc_decode(&[0x41, 0x42, 0x43, 0x44, 0x45], &mut out[..2]),
            -1
        );
    }
}
