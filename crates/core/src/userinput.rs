//! userinput.c I/O: password prompt (terminal or pinentry/Assuan) and the cookie read from stdin.
//! The pure helpers (uri escape/unescape, response parsing) are `openfrustivpn_userinput`.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};

use crate::config::strerror;
use crate::log::encode;
use crate::log_error;
use openfrustivpn_userinput::{shim_pinentry_parse, shim_uri_escape};

/// How the library asks the user for a secret; a GUI implements its own.
pub trait Ui: Send + Sync {
    /// `read_password`: at most `len` bytes. `pinentry` is the configured program, `hint` the key
    /// info pinentry shows. An empty answer is what the C leaves in the buffer on failure.
    fn read_password(
        &self,
        pinentry: Option<&[u8]>,
        hint: Option<&[u8]>,
        prompt: &[u8],
        len: usize,
    ) -> Vec<u8>;
}

/// The terminal: echo off through termios, reading standard input; pinentry when configured.
pub struct TerminalUi;

impl Ui for TerminalUi {
    fn read_password(
        &self,
        pinentry: Option<&[u8]>,
        hint: Option<&[u8]>,
        prompt: &[u8],
        len: usize,
    ) -> Vec<u8> {
        match pinentry {
            Some(p) if !p.is_empty() => pinentry_read_password(p, hint.unwrap_or(b""), prompt, len),
            _ => terminal_read_password(prompt, len),
        }
    }
}

fn terminal_read_password(prompt: &[u8], len: usize) -> Vec<u8> {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(prompt);
    let _ = out.flush();

    // Try to hide user input.
    // SAFETY: termios is plain data; tcgetattr fills it and both calls only use fd 0.
    let oldt = unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        (libc::tcgetattr(libc::STDIN_FILENO, &mut t) == 0).then_some(t)
    };
    if let Some(mut newt) = oldt {
        newt.c_lflag &= !libc::ECHO;
        // SAFETY: `newt` is a valid termios.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &newt) };
    }

    let mut pass = Vec::new();
    let stdin = std::io::stdin();
    let mut stdin = stdin.lock();
    while pass.len() < len {
        let mut c = [0u8; 1];
        if !matches!(stdin.read(&mut c), Ok(1)) || c[0] == b'\n' {
            break;
        }
        pass.push(c[0]);
    }

    if let Some(oldt) = oldt {
        // SAFETY: `oldt` came from tcgetattr.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &oldt) };
    }
    let _ = writeln!(out);
    pass
}

/// `read_from_stdin`: one `read(2)` of up to `count` bytes, as a C string (cut at the first NUL).
pub fn read_from_stdin(count: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; count];
    // SAFETY: `buf` has `count` writable bytes.
    let n = unsafe { libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast(), count) };
    if n < 0 {
        return None;
    }
    buf.truncate(n as usize);
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    buf.truncate(end);
    Some(buf)
}

/// `pinentry_read`: (code, text); reads in the C's growing chunks until a read ends on a newline.
fn pinentry_read(from: &mut impl Read) -> (i32, Option<Vec<u8>>) {
    let (mut buf, mut bufsiz): (Vec<u8>, usize) = (Vec::new(), 0);
    loop {
        if bufsiz - buf.len() < 64 {
            bufsiz += 64;
        }
        let mut chunk = vec![0u8; bufsiz - buf.len()];
        match from.read(&mut chunk) {
            Err(e) => {
                return (
                    -1,
                    Some(strerror(e.raw_os_error().unwrap_or(libc::EIO)).into_bytes()),
                );
            }
            Ok(0) => return (-1, Some(b"Short read".to_vec())),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.last() == Some(&b'\n') {
            break;
        }
    }
    buf.pop();
    let mut out = vec![0u8; buf.len() + 1];
    let mut str_len = -1;
    let code = shim_pinentry_parse(&buf, &mut out, Some(&mut str_len));
    let text = usize::try_from(str_len)
        .ok()
        .map(|n| out[..n.min(out.len())].to_vec());
    (code, text)
}

/// `pinentry_exchange`: only a write of zero bytes counts as failing (as in the C).
fn pinentry_exchange(
    to: &mut impl Write,
    from: &mut impl Read,
    cmd: &[u8],
) -> (i32, Option<Vec<u8>>) {
    let _ = to.write_all(cmd);
    pinentry_read(from)
}

/// printf("%s", NULL) prints "(null)"; the text goes to the logger as encoded bytes.
fn null(m: Option<Vec<u8>>) -> String {
    m.map_or_else(|| "(null)".into(), |v| encode(&v))
}

fn uri_escape(s: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 3 * s.len() + 1];
    match usize::try_from(shim_uri_escape(Some(s), &mut out)) {
        Ok(n) => out[..n].to_vec(),
        Err(_) => b"(null)".to_vec(), // the C passes NULL to printf for an empty string
    }
}

fn pinentry_read_password(pinentry: &[u8], hint: &[u8], prompt: &[u8], len: usize) -> Vec<u8> {
    let child = Command::new(OsStr::from_bytes(pinentry))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            // What the forked child's execlp/perror does, then the parent sees EOF.
            let mut msg = pinentry.to_vec();
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(strerror(e.raw_os_error().unwrap_or(libc::EIO)).as_bytes());
            msg.push(b'\n');
            let _ = std::io::stderr().write_all(&msg);
            log_error!("Error: Short read\n");
            return Vec::new();
        }
    };
    // INFALLIBLE: both pipes were requested above.
    let (mut to, mut from) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let pass = pinentry_dialog(&mut to, &mut from, hint, prompt, len);
    drop((to, from));
    if let Err(e) = child.wait() {
        eprintln!(
            "waitpid: {}",
            strerror(e.raw_os_error().unwrap_or(libc::EIO))
        );
    }
    pass
}

fn pinentry_dialog(
    to: &mut impl Write,
    from: &mut impl Read,
    hint: &[u8],
    prompt: &[u8],
    len: usize,
) -> Vec<u8> {
    let cmd = |name: &str, arg: &[u8]| [name.as_bytes(), b" ", arg, b"\n"].concat();
    let (ret, msg) = pinentry_read(from);
    if ret != 0 {
        log_error!("Error: {}\n", null(msg));
        return Vec::new();
    }
    let (ret, msg) = pinentry_exchange(to, from, b"SETTITLE VPN Password\n");
    if ret != 0 {
        log_error!("Failed to set title: {}\n", null(msg));
        return Vec::new();
    }
    let (ret, msg) = pinentry_exchange(to, from, b"SETDESC VPN Requires a Password\n");
    if ret != 0 {
        log_error!("Failed to set description: {}\n", null(msg));
        return Vec::new();
    }
    let (ret, _) = pinentry_exchange(to, from, &cmd("SETKEYINFO", &uri_escape(hint)));
    if ret != 0 {
        log_error!("Failed to set keyinfo\n");
        return Vec::new();
    }
    let (ret, msg) = pinentry_exchange(to, from, &cmd("SETPROMPT", &uri_escape(prompt)));
    if ret != 0 {
        log_error!("Failed to set prompt: {}\n", null(msg));
        return Vec::new();
    }
    let (ret, msg) = pinentry_exchange(to, from, b"GETPIN\n");
    if ret != 0 {
        log_error!("Failed to get PIN: {}\n", null(msg));
        return Vec::new();
    }
    match msg {
        Some(p) => crate::config::cap(&p, len),
        None => {
            log_error!("No password given\n");
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hands out one line per read, like a pipe fed by pinentry.
    struct OneLine(Vec<&'static [u8]>);
    impl Read for OneLine {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let l = self.0.pop().unwrap_or(b"");
            buf[..l.len()].copy_from_slice(l);
            Ok(l.len())
        }
    }

    #[test]
    fn dialog_follows_assuan() {
        let mut to = Vec::new();
        let mut from = OneLine(vec![
            &b"D s%25cret\n"[..],
            b"OK\n",
            b"OK\n",
            b"OK\n",
            b"OK\n",
            b"OK ready\n",
        ]);
        let pass = pinentry_dialog(
            &mut to,
            &mut from,
            b"u_r_h_password",
            b"VPN account password: ",
            256,
        );
        assert_eq!(pass, b"s%cret");
        assert_eq!(
            String::from_utf8(to).unwrap(),
            "SETTITLE VPN Password\nSETDESC VPN Requires a Password\nSETKEYINFO u_r_h_password\n\
             SETPROMPT VPN%20account%20password%3A%20\nGETPIN\n"
        );
    }

    #[test]
    fn short_read_is_error() {
        let mut from: &[u8] = b"";
        assert_eq!(pinentry_read(&mut from), (-1, Some("Short read".into())));
    }
}
