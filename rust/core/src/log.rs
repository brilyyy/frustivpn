//! log.c: level prefixes and colours, syslog, verbosity, packet hex dump (ADR-015: no unit crate;
//! the printed bytes are proven by `app replay`). Safe to call from any thread.

use std::ffi::CString;
use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::Relaxed};

pub const OFV_LOG_MUTE: i32 = 0;
pub const OFV_LOG_ERROR: i32 = 1;
pub const OFV_LOG_WARN: i32 = 2;
pub const OFV_LOG_INFO: i32 = 3;
pub const OFV_LOG_DEBUG: i32 = 4;
pub const OFV_LOG_DEBUG_DETAILS: i32 = 5;
pub const OFV_LOG_DEBUG_ALL: i32 = 6;

static LOGLEVEL: AtomicI32 = AtomicI32::new(OFV_LOG_INFO);
static DO_SYSLOG: AtomicBool = AtomicBool::new(false);
static IS_A_TTY: AtomicBool = AtomicBool::new(false);

/// (prefix, colour, syslog priority), indexed by verbosity.
const PARAMS: [(&str, &str, i32); 7] = [
    ("        ", "", libc::LOG_ERR),
    ("ERROR:  ", "\x1b[0;31m", libc::LOG_ERR),
    ("WARN:   ", "\x1b[0;33m", libc::LOG_WARNING),
    ("INFO:   ", "", libc::LOG_INFO),
    ("DEBUG:  ", "\x1b[0;90m", libc::LOG_DEBUG),
    ("DEBUG:  ", "\x1b[0;90m", libc::LOG_DEBUG),
    ("DEBUG:  ", "\x1b[0;90m", libc::LOG_DEBUG),
];

pub fn init_logging() {
    LOGLEVEL.store(OFV_LOG_INFO, Relaxed);
    // SAFETY: isatty only inspects the descriptor.
    IS_A_TTY.store(unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1, Relaxed);
}

pub fn loglevel() -> i32 {
    LOGLEVEL.load(Relaxed)
}

pub fn set_syslog(use_syslog: bool) {
    if !use_syslog {
        return;
    }
    DO_SYSLOG.store(true, Relaxed);
    // SAFETY: the ident is a 'static NUL-terminated string, which openlog keeps a pointer to.
    unsafe { libc::openlog(c"openfortivpn".as_ptr(), libc::LOG_PID, libc::LOG_DAEMON) };
}

pub fn increase_verbosity() {
    if loglevel() < OFV_LOG_DEBUG_ALL {
        LOGLEVEL.fetch_add(1, Relaxed);
    }
}

pub fn decrease_verbosity() {
    if loglevel() > OFV_LOG_MUTE {
        LOGLEVEL.fetch_sub(1, Relaxed);
    }
}

/// Raw bytes inside formatted text: bytes that are not UTF-8 travel as private-use characters
/// U+10F880..U+10F8FF (plane 16) and `decode` turns them back, so no byte is ever replaced.
const RAW_BASE: u32 = 0x10F800;

pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.push_str(s);
                break;
            }
            Err(e) => {
                let (ok, bad) = rest.split_at(e.valid_up_to());
                // INFALLIBLE: `ok` was validated by from_utf8.
                out.push_str(std::str::from_utf8(ok).unwrap());
                let n = e.error_len().unwrap_or(bad.len());
                out.extend(
                    bad[..n]
                        .iter()
                        .map(|&b| char::from_u32(RAW_BASE + u32::from(b)).unwrap_or('?')),
                );
                rest = &bad[n..];
            }
        }
    }
    out
}

pub fn decode(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        match c as u32 {
            u @ 0x10F880..=0x10F8FF => out.push((u - RAW_BASE) as u8),
            _ => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out
}

/// Display for bytes that may not be UTF-8: `log_*!("{}", B(&bytes))` prints them unchanged.
pub struct B<'a>(pub &'a [u8]);

impl fmt::Display for B<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode(self.0))
    }
}

fn syslog(prio: i32, msg: &[u8]) {
    // vsyslog stops at a NUL, so does this.
    let end = msg.iter().position(|&b| b == 0).unwrap_or(msg.len());
    let c = CString::new(&msg[..end]).unwrap_or_default();
    // SAFETY: both pointers are valid NUL-terminated strings; the message goes through "%s".
    unsafe { libc::syslog(prio, c"%s".as_ptr(), c.as_ptr()) };
}

/// `do_log`: one write sequence under the stdout lock, so lines from threads never interleave.
pub fn do_log(verbosity: i32, args: fmt::Arguments) {
    let verbosity = if (0..=OFV_LOG_DEBUG_ALL).contains(&verbosity) {
        verbosity
    } else {
        OFV_LOG_MUTE
    };
    let (prefix, color, prio) = PARAMS[verbosity as usize];
    if DO_SYSLOG.load(Relaxed) {
        syslog(prio, &decode(&fmt::format(args)));
        return;
    }
    let tty = IS_A_TTY.load(Relaxed);
    let mut out = std::io::stdout().lock();
    // A closed stdout is ignored, as printf ignores it in C.
    let _ = write!(out, "{}{prefix}", if tty { color } else { "" });
    let _ = out.write_all(&decode(&fmt::format(args)));
    if tty {
        let _ = out.write_all(b"\x1b[0;0m");
    }
    let _ = out.flush();
}

/// `printf("%s")` to stdout: no level prefix, no syslog (debug_bad_packet's raw line).
pub fn print_raw(b: &[u8]) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(b);
    let _ = out.flush();
}

/// The text `do_log_packet` builds: prefix, "xx " per byte, the last space replaced by a newline.
/// With an empty packet that replaces the last character of the prefix (as the C does).
pub fn format_packet(prefix: &str, packet: &[u8]) -> String {
    let mut s = String::with_capacity(prefix.len() + 3 * packet.len() + 1);
    s.push_str(prefix);
    for b in packet {
        s.push_str(&format!("{b:02x} "));
    }
    s.pop();
    s.push('\n');
    s
}

pub fn do_log_packet(prefix: &str, packet: &[u8]) {
    let s = format_packet(prefix, packet);
    if DO_SYSLOG.load(Relaxed) {
        syslog(libc::LOG_DEBUG, s.as_bytes());
    } else {
        // puts: the text plus one more newline.
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(s.as_bytes());
        let _ = out.write_all(b"\n");
    }
}

#[macro_export]
macro_rules! log_level {
    ($lvl:expr, $($arg:tt)*) => {
        if $crate::log::loglevel() >= $lvl {
            $crate::log::do_log($lvl, format_args!($($arg)*))
        }
    };
}
#[macro_export]
macro_rules! log_error { ($($arg:tt)*) => { $crate::log_level!($crate::log::OFV_LOG_ERROR, $($arg)*) }; }
#[macro_export]
macro_rules! log_warn { ($($arg:tt)*) => { $crate::log_level!($crate::log::OFV_LOG_WARN, $($arg)*) }; }
#[macro_export]
macro_rules! log_info { ($($arg:tt)*) => { $crate::log_level!($crate::log::OFV_LOG_INFO, $($arg)*) }; }
#[macro_export]
macro_rules! log_debug { ($($arg:tt)*) => { $crate::log_level!($crate::log::OFV_LOG_DEBUG, $($arg)*) }; }
#[macro_export]
macro_rules! log_debug_details { ($($arg:tt)*) => { $crate::log_level!($crate::log::OFV_LOG_DEBUG_DETAILS, $($arg)*) }; }
#[macro_export]
macro_rules! log_debug_all { ($($arg:tt)*) => { $crate::log_level!($crate::log::OFV_LOG_DEBUG_ALL, $($arg)*) }; }
#[macro_export]
macro_rules! log_packet {
    ($prefix:expr, $packet:expr) => {
        if $crate::log::loglevel() >= $crate::log::OFV_LOG_DEBUG_DETAILS {
            $crate::log::do_log_packet($prefix, $packet)
        }
    };
}

// Also reachable as `fortivpn_core::log::log_error!` and so on.
pub use crate::{
    log_debug, log_debug_all, log_debug_details, log_error, log_info, log_level, log_packet,
    log_warn,
};

/// `printable_char` from log.h.
pub fn printable_char(c: u8) -> bool {
    (b' '..=b'~').contains(&c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_dump() {
        assert_eq!(format_packet("-> ", &[0x7e, 0, 0xff]), "-> 7e 00 ff\n");
        assert_eq!(format_packet("ab", &[]), "a\n");
    }

    #[test]
    fn verbosity_bounds() {
        LOGLEVEL.store(OFV_LOG_DEBUG_ALL, Relaxed);
        increase_verbosity();
        assert_eq!(loglevel(), OFV_LOG_DEBUG_ALL);
        LOGLEVEL.store(OFV_LOG_MUTE, Relaxed);
        decrease_verbosity();
        assert_eq!(loglevel(), OFV_LOG_MUTE);
        LOGLEVEL.store(OFV_LOG_INFO, Relaxed);
    }
}
