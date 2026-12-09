//! Overwrites a secret in the process's own argv so `ps` cannot show it (main.c does this for -p).
//! Unsafe is confined here.

#[cfg(unix)]
use std::ffi::c_char;
#[cfg(target_os = "macos")]
use std::ffi::c_int;

#[cfg(target_os = "macos")]
// SAFETY: matches the libSystem prototype of _NSGetArgv.
unsafe extern "C" {
    fn _NSGetArgv() -> *mut *mut *mut c_char;
    fn _NSGetArgc() -> *mut c_int;
}

/// Linux: glibc passes (argc, argv, envp) to `.init_array` functions; remember them.
#[cfg(target_os = "linux")]
mod captured {
    use std::ffi::{c_char, c_int};
    use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering::Relaxed};

    pub static ARGC: AtomicUsize = AtomicUsize::new(0);
    pub static ARGV: AtomicPtr<*mut c_char> = AtomicPtr::new(std::ptr::null_mut());

    extern "C" fn capture(argc: c_int, argv: *mut *mut c_char, _envp: *mut *mut c_char) {
        ARGC.store(argc.max(0) as usize, Relaxed);
        ARGV.store(argv, Relaxed);
    }

    #[used]
    #[unsafe(link_section = ".init_array")]
    static INIT: extern "C" fn(c_int, *mut *mut c_char, *mut *mut c_char) = capture;
}

#[cfg(windows)]
/// The command line of a Windows process is not rewritten: the password warning covers it.
pub fn scrub(_idx: usize, _offset: usize, _len: usize) {}

#[cfg(unix)]
fn argv() -> (usize, *mut *mut c_char) {
    #[cfg(target_os = "macos")]
    // SAFETY: both functions return pointers to the process's own argc/argv, valid for its life.
    unsafe {
        (*_NSGetArgc() as usize, *_NSGetArgv())
    }
    #[cfg(target_os = "linux")]
    {
        use std::sync::atomic::Ordering::Relaxed;
        (captured::ARGC.load(Relaxed), captured::ARGV.load(Relaxed))
    }
}

#[cfg(unix)]
/// Replaces `len` bytes of argv[`idx`] from byte `offset` with '*'. Out-of-range requests do nothing.
pub fn scrub(idx: usize, offset: usize, len: usize) {
    let (argc, argv) = argv();
    if argv.is_null() || idx >= argc {
        return;
    }
    // SAFETY: idx < argc, so argv[idx] is a valid NUL-terminated string owned by this process;
    // the range written is checked against its length and stays inside it.
    unsafe {
        let arg = *argv.add(idx);
        if arg.is_null() || offset.saturating_add(len) > libc::strlen(arg) {
            return;
        }
        std::ptr::write_bytes(arg.add(offset), b'*', len);
    }
}
