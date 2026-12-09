//! userinput.c I/O: password prompt (terminal or pinentry/Assuan) and the cookie read from stdin.
//! The pure helpers (uri escape/unescape, response parsing) are `userinput_rs::port`.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use crate::config::strerror;
use crate::log_error;
use userinput_rs::port::{shim_pinentry_parse, shim_uri_escape};

/// How the library asks the user for a secret; a GUI implements its own.
pub trait Ui: Send + Sync {
    /// `read_password`: at most `len` bytes. `pinentry` is the configured program, `hint` the key
    /// info pinentry shows. An empty answer is what the C leaves in the buffer on failure.
    fn read_password(
        &self,
        pinentry: Option<&str>,
        hint: Option<&str>,
        prompt: &str,
        len: usize,
    ) -> String;
}

/// The terminal: echo off through termios, reading standard input; pinentry when configured.
pub struct TerminalUi;

impl Ui for TerminalUi {
    fn read_password(
        &self,
        pinentry: Option<&str>,
        hint: Option<&str>,
        prompt: &str,
        len: usize,
    ) -> String {
        match pinentry {
            Some(p) if !p.is_empty() => pinentry_read_password(p, hint.unwrap_or(""), prompt, len),
            _ => terminal_read_password(prompt, len),
        }
    }
}

fn terminal_read_password(prompt: &str, len: usize) -> String {
    let mut out = std::io::stdout().lock();
    let _ = write!(out, "{prompt}");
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
    String::from_utf8_lossy(&pass).into_owned()
}

/// `read_from_stdin`: one `read(2)` of up to `count` bytes, as a C string (cut at the first NUL).
pub fn read_from_stdin(count: usize) -> Option<String> {
    let mut buf = vec![0u8; count];
    // SAFETY: `buf` has `count` writable bytes.
    let n = unsafe { libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast(), count) };
    if n < 0 {
        return None;
    }
    buf.truncate(n as usize);
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

/// `pinentry_read`: (code, text); reads in the C's growing chunks until a read ends on a newline.
fn pinentry_read(from: &mut impl Read) -> (i32, Option<String>) {
    let (mut buf, mut bufsiz): (Vec<u8>, usize) = (Vec::new(), 0);
    loop {
        if bufsiz - buf.len() < 64 {
            bufsiz += 64;
        }
        let mut chunk = vec![0u8; bufsiz - buf.len()];
        match from.read(&mut chunk) {
            Err(e) => return (-1, Some(strerror(e.raw_os_error().unwrap_or(libc::EIO)))),
            Ok(0) => return (-1, Some("Short read".into())),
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
        .map(|n| String::from_utf8_lossy(&out[..n.min(out.len())]).into_owned());
    (code, text)
}

/// `pinentry_exchange`: only a write of zero bytes counts as failing (as in the C).
fn pinentry_exchange(
    to: &mut impl Write,
    from: &mut impl Read,
    cmd: &str,
) -> (i32, Option<String>) {
    let _ = to.write_all(cmd.as_bytes());
    pinentry_read(from)
}

/// printf("%s", NULL) prints "(null)".
fn null(m: Option<String>) -> String {
    m.unwrap_or_else(|| "(null)".into())
}

fn uri_escape(s: &str) -> String {
    let mut out = vec![0u8; 3 * s.len() + 1];
    match usize::try_from(shim_uri_escape(Some(s.as_bytes()), &mut out)) {
        Ok(n) => String::from_utf8_lossy(&out[..n]).into_owned(),
        Err(_) => "(null)".into(), // the C passes NULL to printf for an empty string
    }
}

fn pinentry_read_password(pinentry: &str, hint: &str, prompt: &str, len: usize) -> String {
    let child = Command::new(pinentry)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            // What the forked child's execlp/perror does, then the parent sees EOF.
            eprintln!(
                "{pinentry}: {}",
                strerror(e.raw_os_error().unwrap_or(libc::EIO))
            );
            log_error!("Error: Short read\n");
            return String::new();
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
    hint: &str,
    prompt: &str,
    len: usize,
) -> String {
    let (ret, msg) = pinentry_read(from);
    if ret != 0 {
        log_error!("Error: {}\n", null(msg));
        return String::new();
    }
    let (ret, msg) = pinentry_exchange(to, from, "SETTITLE VPN Password\n");
    if ret != 0 {
        log_error!("Failed to set title: {}\n", null(msg));
        return String::new();
    }
    let (ret, msg) = pinentry_exchange(to, from, "SETDESC VPN Requires a Password\n");
    if ret != 0 {
        log_error!("Failed to set description: {}\n", null(msg));
        return String::new();
    }
    let (ret, _) = pinentry_exchange(to, from, &format!("SETKEYINFO {}\n", uri_escape(hint)));
    if ret != 0 {
        log_error!("Failed to set keyinfo\n");
        return String::new();
    }
    let (ret, msg) = pinentry_exchange(to, from, &format!("SETPROMPT {}\n", uri_escape(prompt)));
    if ret != 0 {
        log_error!("Failed to set prompt: {}\n", null(msg));
        return String::new();
    }
    let (ret, msg) = pinentry_exchange(to, from, "GETPIN\n");
    if ret != 0 {
        log_error!("Failed to get PIN: {}\n", null(msg));
        return String::new();
    }
    match msg {
        Some(p) => crate::config::cap(p.as_bytes(), len),
        None => {
            log_error!("No password given\n");
            String::new()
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
            "u_r_h_password",
            "VPN account password: ",
            256,
        );
        assert_eq!(pass, "s%cret");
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
