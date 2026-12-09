//! The few platform differences the portable modules need: byte strings as OS strings, error
//! numbers, and echo-less terminal input.

use std::ffi::OsString;

/// `EIO` and `EINVAL` are 5 and 22 on every platform we build for (Windows' CRT included).
pub const EIO: i32 = 5;
pub const EINVAL: i32 = 22;

/// A file name or program given as bytes. Unix keeps them exactly; Windows names are Unicode,
/// so invalid UTF-8 is replaced there.
pub fn os_string(b: &[u8]) -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(b.to_vec())
    }
    #[cfg(windows)]
    {
        OsString::from(String::from_utf8_lossy(b).into_owned())
    }
}

/// An OS error number as text: `strerror` on unix, the system message on Windows.
pub fn strerror(errno: i32) -> String {
    #[cfg(unix)]
    {
        // SAFETY: strerror returns a valid NUL-terminated string; it is copied at once.
        unsafe { std::ffi::CStr::from_ptr(libc::strerror(errno)) }
            .to_string_lossy()
            .into_owned()
    }
    #[cfg(windows)]
    {
        std::io::Error::from_raw_os_error(errno).to_string()
    }
}

/// Is standard input a terminal?
pub fn stdin_is_tty() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdin())
}

/// Turns echo off on standard input; dropping the guard turns it back on. `None` when stdin
/// is not a terminal that can do it.
pub struct EchoOff(#[cfg(unix)] libc::termios, #[cfg(windows)] u32);

#[cfg(unix)]
impl EchoOff {
    pub fn new() -> Option<Self> {
        // SAFETY: termios is plain data; tcgetattr fills it and both calls only use fd 0.
        let old = unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            (libc::tcgetattr(libc::STDIN_FILENO, &mut t) == 0).then_some(t)
        }?;
        let mut new = old;
        new.c_lflag &= !libc::ECHO;
        // SAFETY: `new` is a valid termios.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &new) };
        Some(EchoOff(old))
    }
}

#[cfg(unix)]
impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from tcgetattr.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0) };
    }
}

#[cfg(windows)]
impl EchoOff {
    pub fn new() -> Option<Self> {
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        };
        let mut mode = 0;
        // SAFETY: the handle is the process's stdin and `mode` is a valid out-pointer.
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            (GetConsoleMode(h, &mut mode) != 0).then_some(())?;
            SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT);
        }
        Some(EchoOff(mode))
    }
}

#[cfg(windows)]
impl Drop for EchoOff {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode};
        // SAFETY: restores the mode read in `new`.
        unsafe { SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), self.0) };
    }
}

/// The bytes of an OS string (lossy on Windows).
pub fn os_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        s.as_bytes().to_vec()
    }
    #[cfg(windows)]
    {
        s.to_string_lossy().into_owned().into_bytes()
    }
}

/// A socket as the poll calls see it.
#[cfg(unix)]
pub type RawSock = std::os::fd::RawFd;
#[cfg(windows)]
pub type RawSock = std::os::windows::io::RawSocket;

#[cfg(unix)]
pub const POLL_IN: i16 = libc::POLLIN;
#[cfg(unix)]
pub const POLL_OUT: i16 = libc::POLLOUT;
#[cfg(windows)]
pub const POLL_IN: i16 = windows_sys::Win32::Networking::WinSock::POLLRDNORM;
#[cfg(windows)]
pub const POLL_OUT: i16 = windows_sys::Win32::Networking::WinSock::POLLWRNORM;

/// Waits up to `timeout_ms` (-1: forever) for `events` on one socket. `Ok(true)` when ready
/// (or in an error state, which the next read or write reports).
pub fn poll_one(sock: RawSock, events: i16, timeout_ms: i32) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        let mut p = [libc::pollfd {
            fd: sock,
            events,
            revents: 0,
        }];
        // SAFETY: one valid pollfd.
        let n = unsafe { libc::poll(p.as_mut_ptr(), 1, timeout_ms) };
        if n < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(n > 0)
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{WSAPOLLFD, WSAPoll};
        let mut p = WSAPOLLFD {
            fd: sock as usize,
            events,
            revents: 0,
        };
        // SAFETY: one valid WSAPOLLFD.
        let n = unsafe { WSAPoll(&mut p, 1, timeout_ms) };
        if n < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(n > 0)
        }
    }
}

/// Root on unix, an elevated Administrator on Windows.
pub fn is_elevated() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        // SAFETY: IsUserAnAdmin has no preconditions.
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
    }
}

/// Calls `handler(2)` on Ctrl+C and `handler(15)` on termination (SIGINT/SIGTERM on unix; the
/// console's Ctrl+C, Ctrl+Break and close events on Windows). The handler must be signal safe.
pub fn on_interrupt(handler: extern "C" fn(i32)) {
    #[cfg(unix)]
    for signo in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: the caller's handler is async-signal-safe (it only stores to an atomic).
        unsafe { libc::signal(signo, handler as *const () as libc::sighandler_t) };
    }
    #[cfg(windows)]
    {
        use std::sync::OnceLock;
        use windows_sys::Win32::System::Console::{CTRL_C_EVENT, SetConsoleCtrlHandler};
        static HANDLER: OnceLock<extern "C" fn(i32)> = OnceLock::new();
        unsafe extern "system" fn ctrl(kind: u32) -> i32 {
            if let Some(h) = HANDLER.get() {
                h(if kind == CTRL_C_EVENT { 2 } else { 15 });
            }
            1
        }
        let _ = HANDLER.set(handler);
        // SAFETY: `ctrl` has the PHANDLER_ROUTINE signature.
        unsafe { SetConsoleCtrlHandler(Some(ctrl), 1) };
    }
}

/// Ends the process as the signal `signo` would have (unix), or with its conventional status.
pub fn die_from(signo: i32) -> ! {
    #[cfg(unix)]
    {
        // SAFETY: restoring the default action and re-raising ends the process.
        unsafe {
            libc::signal(signo, libc::SIG_DFL);
            libc::raise(signo);
        }
    }
    std::process::exit(128 + signo)
}
