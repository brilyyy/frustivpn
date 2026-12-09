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
