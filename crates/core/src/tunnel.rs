//! tunnel.c + ssl.h: the TLS connection to the gateway (connect, certificate check), the pppd
//! process (spawn over a pty, exit status), the interface up/down hooks and `run_tunnel`.
//!
//! Cancellation: no signal handlers here. The front end turns SIGINT/SIGTERM (or a
//! GUI button) into [`Handle::signal`] / [`Handle::cancel`], which wakes the I/O loop the way
//! the C `sig_handler` posts `sem_stop_io`.
// Casts here look trivial on macOS but not on Linux (c_char, tcflag_t, ... differ per platform).
#![allow(
    trivial_numeric_casts,
    reason = "c_char/tcflag_t widths differ per platform"
)]

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::net::{Ipv4Addr, TcpStream};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::ssl::{
    self, ErrorCode, HandshakeError, ShutdownState, Ssl, SslContext, SslFiletype, SslMethod,
    SslMode, SslStream,
};
use openssl::x509::{X509, X509NameRef, X509VerifyResult};

use crate::config::{Config, PEM_PASSPHRASE_SIZE, strerror};
use crate::ipv4::{self, Ipv4Config};
use crate::log::{B, spinner_set};
use crate::userinput::Ui;
use crate::{http, io, log_debug, log_debug_details, log_error, log_info, log_warn};

/// The TLS connection to the gateway.
pub type TlsStream = SslStream<Sock>;

/// `PPP_DAEMON` (pppd on Linux and macOS; the in-process PPP on Windows).
#[cfg(unix)]
pub const PPP_DAEMON: &str = "pppd";
#[cfg(windows)]
pub const PPP_DAEMON: &str = "ppp";
#[cfg(unix)]
const PPP_PATH: &str = "/usr/sbin/pppd";
#[cfg(unix)]
const PPP_PATH_C: &CStr = c"/usr/sbin/pppd";
pub const ROUTE_IFACE_LEN: usize = 32;

// ------------------------------------------------------------------------------------ Handle

/// Cancels a running [`run_tunnel`] from another thread (GUI button, signal watcher).
/// Cloning shares the same cancel state.
#[derive(Clone, Default)]
pub struct Handle(Arc<HandleInner>);

#[derive(Default)]
struct HandleInner {
    /// `sig_received` of io.c.
    sig: AtomicI32,
    /// Write end of the stop pipe of the running `io_loop`, if any.
    #[cfg(unix)]
    waker: Mutex<Option<RawFd>>,
}

impl Handle {
    pub fn new() -> Self {
        Handle::default()
    }

    /// Asks the running tunnel to stop, as Ctrl+C does (pppd's exit code 16 then counts as success).
    pub fn cancel(&self) {
        self.signal(libc::SIGTERM);
    }

    /// What `sig_handler` does for `signo`: remember it, and stop the I/O loop on SIGINT/SIGTERM.
    pub fn signal(&self, signo: i32) {
        self.0.sig.store(signo, Relaxed);
        #[cfg(unix)]
        if (signo == libc::SIGINT || signo == libc::SIGTERM)
            && let Some(fd) = *lock(&self.0.waker)
        {
            wake(fd);
        }
    }

    /// `get_sig_received()`: the last signal passed to [`Handle::signal`], 0 if none.
    pub fn sig_received(&self) -> i32 {
        self.0.sig.load(Relaxed)
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        matches!(self.sig_received(), libc::SIGINT | libc::SIGTERM)
    }

    /// Registers (or clears) the stop pipe of the running I/O loop.
    #[cfg(unix)]
    pub(crate) fn set_waker(&self, fd: Option<RawFd>) {
        *lock(&self.0.waker) = fd;
    }
}

#[cfg(unix)]
/// Writes one byte to a stop pipe; a full pipe already wakes its reader.
pub(crate) fn wake(fd: RawFd) {
    // SAFETY: writes one byte from a valid local buffer; fd errors are ignored on purpose.
    unsafe { libc::write(fd, [1u8].as_ptr().cast(), 1) };
}

/// A poisoned lock means a thread panicked; the data is still what C would use.
pub(crate) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What [`run_tunnel`] returns on failure: the C return value (1, a pppd exit status, or -1),
/// or `cancelled` when [`Handle::cancel`] stopped it before the tunnel was up (where the C
/// process would have died from the signal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelError {
    pub code: i32,
    pub cancelled: bool,
}

impl std::fmt::Display for TunnelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.cancelled {
            write!(f, "tunnel cancelled")
        } else {
            write!(f, "tunnel failed ({})", self.code)
        }
    }
}

/// `run` result for a cancel before the I/O loop.
const CANCELLED: i32 = i32::MIN;

// ------------------------------------------------------------------------- the gateway socket

/// Run-wide socket state: the cancel handle and whether the I/O loop owns the socket.
pub struct SockCtl {
    pub handle: Handle,
    /// Cancel applies until the I/O loop starts. Before it the C dies on Ctrl+C; from it on, the
    /// C's handler is installed and the teardown and logout still run.
    armed: AtomicBool,
    /// Inside `io_loop`: `WouldBlock` is passed to OpenSSL (WANT_READ/WANT_WRITE) so the TLS
    /// lock is released while waiting; outside it, reads and writes block until ready or cancel.
    pub(crate) io_mode: AtomicBool,
}

impl SockCtl {
    /// A cancel that must end the run now.
    pub fn cancelled(&self) -> bool {
        self.armed.load(Relaxed) && self.handle.is_cancelled()
    }

    pub(crate) fn disarm(&self) {
        self.armed.store(false, Relaxed);
    }
}

/// The gateway TCP socket: non-blocking for the OS, blocking-with-cancel for OpenSSL.
pub struct Sock {
    tcp: TcpStream,
    ctl: Arc<SockCtl>,
}

fn cancelled_error() -> std::io::Error {
    std::io::Error::other("cancelled")
}

/// Waits until `fd` is ready for `events`; `Err` when the run is cancelled first.
fn wait_ready(fd: crate::plat::RawSock, events: i16, ctl: &SockCtl) -> Result<(), ()> {
    loop {
        if ctl.cancelled() {
            return Err(());
        }
        // A 100 ms tick re-checks the cancel.
        if matches!(crate::plat::poll_one(fd, events, 100), Ok(true)) {
            return Ok(());
        }
    }
}

impl Sock {
    fn io<R>(
        &mut self,
        events: i16,
        mut f: impl FnMut(&mut TcpStream) -> std::io::Result<R>,
    ) -> std::io::Result<R> {
        loop {
            match f(&mut self.tcp) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && !self.ctl.io_mode.load(Relaxed) =>
                {
                    wait_ready(self.raw(), events, &self.ctl).map_err(|()| cancelled_error())?;
                }
                r => return r,
            }
        }
    }
}

impl std::io::Read for Sock {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.io(crate::plat::POLL_IN, |s| s.read(buf))
    }
}

impl std::io::Write for Sock {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.io(crate::plat::POLL_OUT, |s| s.write(buf))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Sock {
    pub fn raw(&self) -> crate::plat::RawSock {
        #[cfg(unix)]
        {
            self.tcp.as_raw_fd()
        }
        #[cfg(windows)]
        {
            std::os::windows::io::AsRawSocket::as_raw_socket(&self.tcp)
        }
    }

    pub fn set_nodelay(&self) {
        let _ = self.tcp.set_nodelay(true);
    }
}

impl std::error::Error for TunnelError {}

// ------------------------------------------------------------------------------------ Tunnel

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Down = 0,
    Connecting = 1,
    Up = 2,
    Disconnecting = 3,
}

/// The mutable network state the I/O threads share: `tunnel->ppp_iface` and `tunnel->ipv4`.
#[derive(Default)]
pub struct Net {
    pub ppp_iface: Vec<u8>,
    pub ipv4: Ipv4Config,
}

/// `struct tunnel`. `config` is the caller's config for the run, given back by [`run_tunnel`]
/// with the C's mutations (cipher list, cached PEM pass phrase, cleared OTP, grown
/// `pppd-ipparam`), which persistent mode carries into the next run.
pub struct Tunnel {
    pub config: Config,
    state: AtomicU8,
    pub cookie: Vec<u8>,
    #[cfg(unix)]
    pub pppd_pid: libc::pid_t,
    #[cfg(unix)]
    pub pppd_pty: RawFd,
    #[cfg(windows)]
    pub win: Option<Arc<crate::winppp::WinPpp>>,
    pub ssl: Mutex<Option<TlsStream>>,
    pub net: Mutex<Net>,
    pub handle: Handle,
    pub ctl: Arc<SockCtl>,
}

impl Tunnel {
    pub fn new(config: Config, handle: Handle) -> Self {
        Tunnel {
            config,
            state: AtomicU8::new(State::Down as u8),
            cookie: Vec::new(),
            #[cfg(unix)]
            pppd_pid: 0,
            #[cfg(unix)]
            pppd_pty: -1,
            #[cfg(windows)]
            win: None,
            ssl: Mutex::new(None),
            net: Mutex::new(Net::default()),
            ctl: Arc::new(SockCtl {
                handle: handle.clone(),
                armed: AtomicBool::new(true),
                io_mode: AtomicBool::new(false),
            }),
            handle,
        }
    }

    pub fn state(&self) -> State {
        match self.state.load(Relaxed) {
            1 => State::Connecting,
            2 => State::Up,
            3 => State::Disconnecting,
            _ => State::Down,
        }
    }

    pub fn set_state(&self, s: State) {
        self.state.store(s as u8, Relaxed);
    }
}

// ------------------------------------------------------------------------------- C helpers

/// Small libc-compatible helpers shared by the tunnel modules.
pub(crate) mod c {
    /// `inet_ntoa` of an `in_addr.s_addr` (network byte order in memory).
    pub fn inet_ntoa(s_addr: u32) -> String {
        std::net::Ipv4Addr::from(s_addr.to_ne_bytes()).to_string()
    }

    /// `setenv(name, value, 0)`.
    #[cfg(windows)]
    pub fn setenv_keep(name: &str, value: &[u8]) {
        if std::env::var_os(name).is_none() {
            let v = String::from_utf8_lossy(super::cut_nul(value)).into_owned();
            // SAFETY: called before the I/O threads start, as the C does.
            unsafe { std::env::set_var(name, v) };
        }
    }

    #[cfg(unix)]
    pub fn setenv_keep(name: &str, value: &[u8]) {
        let (Ok(n), Ok(v)) = (
            std::ffi::CString::new(name),
            std::ffi::CString::new(super::cut_nul(value)),
        ) else {
            return;
        };
        // SAFETY: both are valid C strings. setenv races with getenv in other threads; the C
        // calls it at the same points (before the I/O threads start).
        unsafe { libc::setenv(n.as_ptr(), v.as_ptr(), 0) };
    }

    pub fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }
}

/// The bytes of a C string: everything before the first NUL.
pub(crate) fn cut_nul(b: &[u8]) -> &[u8] {
    b.iter().position(|&c| c == 0).map_or(b, |n| &b[..n])
}

fn cstring(s: &[u8]) -> CString {
    CString::new(cut_nul(s)).unwrap_or_default()
}

/// A config path (bytes, cut at a NUL as C would see it).
fn path(b: &[u8]) -> PathBuf {
    PathBuf::from(crate::plat::os_string(cut_nul(b)))
}

/// Text for OpenSSL calls that take `&str` (cipher list, SNI).
fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(cut_nul(b)).into_owned()
}

/// `printf("%s", s)` of an optional string.
fn opt_bytes(s: &Option<Vec<u8>>) -> &[u8] {
    s.as_deref().unwrap_or(b"(null)")
}

// ---------------------------------------------------------------------------------- ssl.h

pub const ERR_TLS_AGAIN: i32 = 0;
pub const ERR_TLS_CLOSED: i32 = -1;
pub const ERR_TLS_CERT: i32 = -2;
pub const ERR_TLS_EOF: i32 = -3;
pub const ERR_TLS_PROTOCOL: i32 = -4;
pub const ERR_TLS_SEE_ERRNO: i32 = -5;
pub const ERR_TLS_SEE_TLSERR: i32 = -6;
pub const ERR_TLS_UNKNOWN: i32 = -7;

/// A failed `SSL_read`/`SSL_write`, mapped as `handle_ssl_error` does.
#[derive(Debug, Clone)]
pub struct TlsErr {
    pub code: i32,
    /// For `ERR_TLS_AGAIN`: the socket must become readable (else writable).
    pub want_read: bool,
    /// `strerror(errno)` or the OpenSSL reason, for `err_ssl_str`.
    detail: String,
}

impl TlsErr {
    pub(crate) fn new(code: i32) -> Self {
        TlsErr {
            code,
            want_read: false,
            detail: String::new(),
        }
    }
}

/// `err_ssl_str`.
pub fn err_ssl_str(e: &TlsErr) -> String {
    match e.code {
        ERR_TLS_SEE_ERRNO | ERR_TLS_SEE_TLSERR => e.detail.clone(),
        c => frustivpn_http::err_ssl_str_static(c).to_string(),
    }
}

/// `handle_ssl_error`.
fn handle_ssl_error(s: &mut TlsStream, e: &ssl::Error) -> TlsErr {
    if s.get_shutdown().contains(ShutdownState::RECEIVED) {
        return TlsErr::new(ERR_TLS_CLOSED);
    }
    let code = e.code();
    if code == ErrorCode::WANT_READ || code == ErrorCode::WANT_WRITE {
        let mut t = TlsErr::new(ERR_TLS_AGAIN);
        t.want_read = code == ErrorCode::WANT_READ;
        return t;
    }
    if code == ErrorCode::ZERO_RETURN {
        return TlsErr::new(ERR_TLS_CLOSED);
    }
    if code.as_raw() == openssl_sys::SSL_ERROR_WANT_X509_LOOKUP {
        return TlsErr::new(ERR_TLS_CERT);
    }
    if code == ErrorCode::SYSCALL {
        if let Some(stack) = e.ssl_error().filter(|s| !s.errors().is_empty()) {
            let mut t = TlsErr::new(ERR_TLS_SEE_TLSERR);
            t.detail = stack
                .errors()
                .last()
                .and_then(|x| x.reason())
                .unwrap_or("(null)")
                .to_string();
            return t;
        }
        let Some(io) = e.io_error() else {
            return TlsErr::new(ERR_TLS_EOF);
        };
        let errno = io.raw_os_error().unwrap_or(0);
        if matches!(
            io.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        ) {
            return TlsErr::new(ERR_TLS_AGAIN);
        }
        if errno == libc::EPIPE {
            return TlsErr::new(ERR_TLS_CLOSED);
        }
        let mut t = TlsErr::new(ERR_TLS_SEE_ERRNO);
        t.detail = strerror(errno);
        return t;
    }
    if code == ErrorCode::SSL {
        return TlsErr::new(ERR_TLS_PROTOCOL);
    }
    TlsErr::new(ERR_TLS_UNKNOWN)
}

/// `safe_ssl_read`: `Ok(n > 0)`, or the error (`code == ERR_TLS_AGAIN` to retry).
pub fn safe_ssl_read(s: &mut TlsStream, buf: &mut [u8]) -> Result<usize, TlsErr> {
    match s.ssl_read(buf) {
        Ok(n) if n > 0 => Ok(n),
        Ok(_) => Err(TlsErr::new(ERR_TLS_CLOSED)),
        Err(e) => Err(handle_ssl_error(s, &e)),
    }
}

/// `safe_ssl_write`: all-or-nothing (partial writes are not enabled).
pub fn safe_ssl_write(s: &mut TlsStream, buf: &[u8]) -> Result<usize, TlsErr> {
    match s.ssl_write(buf) {
        Ok(n) => Ok(n),
        Err(e) => Err(handle_ssl_error(s, &e)),
    }
}

// --------------------------------------------------------------------------- OpenSSL FFI

// SAFETY: type alias only; the callback is invoked by OpenSSL with valid buf/size.
type PemPasswordCb = unsafe extern "C" fn(*mut c_char, c_int, c_int, *mut c_void) -> c_int;

// SAFETY: these declarations match the OpenSSL prototypes; callers uphold each call's pointer validity.
unsafe extern "C" {
    fn SSL_CTX_set_default_passwd_cb(ctx: *mut openssl_sys::SSL_CTX, cb: Option<PemPasswordCb>);
    fn SSL_CTX_set_default_passwd_cb_userdata(ctx: *mut openssl_sys::SSL_CTX, u: *mut c_void);
    fn X509_NAME_oneline(
        a: *const openssl_sys::X509_NAME,
        buf: *mut c_char,
        size: c_int,
    ) -> *mut c_char;
    fn ERR_error_string_n(e: std::ffi::c_ulong, buf: *mut c_char, len: usize);
    fn OSSL_STORE_open(
        uri: *const c_char,
        ui_method: *const c_void,
        ui_data: *mut c_void,
        post_process: *mut c_void,
        post_process_data: *mut c_void,
    ) -> *mut c_void;
    fn OSSL_STORE_load(ctx: *mut c_void) -> *mut c_void;
    fn OSSL_STORE_close(ctx: *mut c_void) -> c_int;
    fn OSSL_STORE_INFO_get_type(info: *const c_void) -> c_int;
    fn OSSL_STORE_INFO_get1_CERT(info: *const c_void) -> *mut openssl_sys::X509;
    fn OSSL_STORE_INFO_get1_PKEY(info: *const c_void) -> *mut openssl_sys::EVP_PKEY;
    fn OSSL_STORE_INFO_free(info: *mut c_void);
}

const OSSL_STORE_INFO_PKEY: c_int = 4;
const OSSL_STORE_INFO_CERT: c_int = 5;

/// `ERR_error_string(code, NULL)`.
fn err_error_string(code: std::ffi::c_ulong) -> String {
    let mut buf = [0 as c_char; 256];
    // SAFETY: ERR_error_string_n writes at most `len` bytes, NUL included, into `buf`.
    unsafe {
        ERR_error_string_n(code, buf.as_mut_ptr(), buf.len());
        CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned()
    }
}

/// `ERR_error_string(ERR_peek_last_error(), NULL)` for a failed call: its newest error.
fn err_string(stack: &ErrorStack) -> String {
    err_error_string(stack.errors().last().map_or(0, |e| e.code()))
}

// --------------------------------------------------------------- the gateway TCP connection

/// `get_gateway_host_ip`: resolve the gateway (IPv4), export `VPN_GATEWAY`.
fn get_gateway_host_ip(cfg: &mut Config) -> i32 {
    match resolve_ipv4(&cfg.gateway_host) {
        Ok(ip) => {
            cfg.gateway_ip = ip;
            c::setenv_keep("VPN_GATEWAY", ip.to_string().as_bytes());
            0
        }
        Err(msg) => {
            log_error!("getaddrinfo: {}\n", msg);
            1
        }
    }
}

#[cfg(windows)]
fn resolve_ipv4(host: &[u8]) -> Result<Ipv4Addr, String> {
    use std::net::{IpAddr, ToSocketAddrs};
    let h = String::from_utf8_lossy(cut_nul(host)).into_owned();
    (h.as_str(), 0)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .find_map(|a| match a.ip() {
            IpAddr::V4(v) => Some(v),
            IpAddr::V6(_) => None,
        })
        .ok_or_else(|| "no IPv4 address".to_owned())
}

/// `getaddrinfo(host, NULL, {.ai_family = AF_INET})`: the first address, or the C's error text.
#[cfg(unix)]
fn resolve_ipv4(host: &[u8]) -> Result<Ipv4Addr, String> {
    let h = cstring(host);
    // SAFETY: zeroed addrinfo is the C's `{ .ai_family = AF_INET }` hints with the rest 0.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = libc::AF_INET;
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: valid C string, hints and out pointer; the result is freed below.
    let ret = unsafe { libc::getaddrinfo(h.as_ptr(), std::ptr::null(), &hints, &mut res) };
    if ret != 0 {
        return Err(if ret == libc::EAI_SYSTEM {
            strerror(c::errno())
        } else {
            // SAFETY: gai_strerror returns a static string.
            unsafe { CStr::from_ptr(libc::gai_strerror(ret)) }
                .to_string_lossy()
                .into_owned()
        });
    }
    // SAFETY: on success res points to at least one AF_INET entry whose ai_addr is a sockaddr_in.
    let ip = unsafe {
        let sin = (*res).ai_addr as *const libc::sockaddr_in;
        let s_addr = (*sin).sin_addr.s_addr;
        libc::freeaddrinfo(res);
        s_addr
    };
    Ok(Ipv4Addr::from(ip.to_ne_bytes()))
}

/// `strtoul(s, NULL, 10)`, as far as a port needs it.
fn strtoul10(s: &str) -> u64 {
    let t = s.trim_start();
    let t = t.strip_prefix('+').unwrap_or(t);
    let digits: String = t.chars().take_while(char::is_ascii_digit).collect();
    digits
        .parse::<u64>()
        .unwrap_or(if digits.is_empty() { 0 } else { u64::MAX })
}

const INADDR_NONE: u32 = 0xFFFF_FFFF;

/// `inet_addr` (shorthand and octal/hex forms included).
fn inet_addr(s: &[u8]) -> u32 {
    frustivpn_http::inet_addr(s)
}

/// Closes the fd on drop unless taken.
#[cfg(unix)]
struct Fd(RawFd);
#[cfg(unix)]
impl Drop for Fd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: we own this descriptor.
            unsafe { libc::close(self.0) };
        }
    }
}

/// Binds the socket to `iface` (`--ifname`).
#[cfg(target_os = "linux")]
fn bind_iface(fd: RawFd, iface: &[u8]) -> Result<(), ()> {
    // SAFETY: valid fd and a buffer of the given length.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            iface.as_ptr().cast(),
            iface.len() as libc::socklen_t,
        )
    };
    if ret != 0 {
        log_error!(
            "socket: setting interface name failed with error: {}\n",
            c::errno()
        );
        return Err(());
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn bind_iface(fd: RawFd, iface: &[u8]) -> Result<(), ()> {
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        addr: libc::sockaddr,
        _rest: [u8; 16],
    }
    // _IOWR('i', 33, struct ifreq) on macOS.
    const SIOCGIFADDR: libc::c_ulong = 0xc020_6921;
    // SAFETY: an all-zero ifreq is valid.
    let mut ifr: IfReq = unsafe { std::mem::zeroed() };
    if iface.len() >= 16 {
        log_error!("interface name too long\n");
        return Err(());
    }
    ifr.name[..iface.len()].copy_from_slice(iface);
    ifr.addr.sa_family = libc::AF_INET as libc::sa_family_t;
    // SAFETY: SIOCGIFADDR reads and writes a struct ifreq, which IfReq covers (32+ bytes).
    if unsafe { libc::ioctl(fd, SIOCGIFADDR, &mut ifr) } == -1 {
        log_error!("ioctl({},SIOCGIFADDR,\"{}\") failed\n", fd, B(iface));
        return Err(());
    }
    // SAFETY: binds the address the kernel just filled in, with its own sa_len.
    let ret = unsafe { libc::bind(fd, &ifr.addr, libc::socklen_t::from(ifr.addr.sa_len)) };
    if ret != 0 {
        log_error!(
            "socket: setting interface name failed with error: {}\n",
            c::errno()
        );
        return Err(());
    }
    Ok(())
}

/// `tcp_connect`: a plain TCP connection to the gateway, through an HTTPS proxy if the
/// environment names one.
fn tcp_connect(cfg: &Config, ctl: &Arc<SockCtl>) -> Option<Sock> {
    if ctl.cancelled() {
        return None;
    }
    let iface = cut_nul(&cfg.iface_name);
    if iface.len() >= crate::config::IF_NAMESIZE {
        log_error!("socket: Too long iface name\n");
        return None;
    }

    let env_proxy = ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
        .iter()
        .find_map(std::env::var_os)
        .map(|v| crate::plat::os_bytes(&v));
    let gw_ip = u32::from_ne_bytes(cfg.gateway_ip.octets());
    let (addr, port) = match &env_proxy {
        Some(p) => {
            let mut p = cut_nul(p);
            if let Some(s) = p.strip_suffix(b"/") {
                p = s;
            }
            let mut host = find(p, b"://").map_or(p, |i| &p[i + 3..]);
            let (port, port_text): (u16, &[u8]) = match host.iter().position(|&c| c == b':') {
                Some(i) => {
                    let pt = &host[i + 1..];
                    host = &host[..i];
                    (strtoul10(&String::from_utf8_lossy(pt)) as u16, pt)
                }
                None => (cfg.gateway_port, b"(null)"),
            };
            if let Some(s) = host.strip_suffix(b"/") {
                host = s;
            }
            log_debug!("proxy_host: {}\n", B(host));
            log_debug!("proxy_port: {}\n", B(port_text));
            let mut a = inet_addr(host);
            if a == INADDR_NONE {
                match resolve_ipv4(host) {
                    Ok(ip) => a = u32::from_ne_bytes(ip.octets()),
                    Err(m) => {
                        log_error!("getaddrinfo: {}\n", m);
                        return None;
                    }
                }
            }
            (a, port)
        }
        None => (gw_ip, cfg.gateway_port),
    };

    log_debug!("server_addr: {}\n", c::inet_ntoa(addr));
    log_debug!("server_port: {}\n", port);
    log_debug!("gateway_ip: {}\n", cfg.gateway_ip);
    log_debug!("gateway_port: {}\n", cfg.gateway_port);

    let mut stream = connect_socket(iface, addr, port, ctl)?;
    if env_proxy.is_some() {
        proxy_connect(&mut stream, cfg).ok()?;
    }
    Some(stream)
}

#[cfg(unix)]
fn connect_socket(iface: &[u8], addr: u32, port: u16, ctl: &Arc<SockCtl>) -> Option<Sock> {
    // SAFETY: plain socket(2) call.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if raw == -1 {
        log_error!("socket: {}\n", strerror(c::errno()));
        return None;
    }
    let fd = Fd(raw);
    // pppd must not inherit the TLS socket (the C closes it in the child). Non-blocking so that
    // every wait can be cancelled (see `Sock`).
    // SAFETY: fcntl on our own descriptor.
    unsafe {
        libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(
            raw,
            libc::F_SETFL,
            libc::fcntl(raw, libc::F_GETFL) | libc::O_NONBLOCK,
        );
    }

    if !iface.is_empty() {
        bind_iface(raw, iface).ok()?;
    }

    // SAFETY: an all-zero sockaddr_in is valid; the fields set below complete it.
    let mut server: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    server.sin_family = libc::AF_INET as libc::sa_family_t;
    server.sin_port = port.to_be();
    server.sin_addr.s_addr = addr;
    // SAFETY: connect with a sockaddr_in of the right size.
    let ret = unsafe {
        libc::connect(
            raw,
            (&server as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let mut err = if ret != 0 { c::errno() } else { 0 };
    if err == libc::EINPROGRESS || err == libc::EINTR {
        wait_ready(raw, libc::POLLOUT, ctl).ok()?;
        let mut len = std::mem::size_of::<c_int>() as libc::socklen_t;
        // SAFETY: SO_ERROR into an int of the given size.
        unsafe {
            libc::getsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut err as *mut c_int).cast(),
                &mut len,
            )
        };
    }
    if err != 0 {
        log_error!("connect: {}\n", strerror(err));
        return None;
    }
    std::mem::forget(fd);
    let stream = Sock {
        // SAFETY: we own `raw` (the guard was forgotten), a connected TCP socket.
        tcp: unsafe { TcpStream::from_raw_fd(raw) },
        ctl: ctl.clone(),
    };

    Some(stream)
}

#[cfg(windows)]
fn connect_socket(iface: &[u8], addr: u32, port: u16, ctl: &Arc<SockCtl>) -> Option<Sock> {
    if !iface.is_empty() {
        log_warn!("Binding to an interface is not supported on Windows; ignoring --ifname.\n");
    }
    let sa = std::net::SocketAddr::from((Ipv4Addr::from(addr.to_ne_bytes()), port));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(TcpStream::connect(sa));
    });
    // The connect blocks in the OS; poll for a cancel while it runs.
    loop {
        if ctl.cancelled() {
            return None;
        }
        match rx.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nonblocking(true);
                return Some(Sock {
                    tcp,
                    ctl: ctl.clone(),
                });
            }
            Ok(Err(e)) => {
                log_error!("connect: {}\n", e);
                return None;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return None,
        }
    }
}

/// The `CONNECT` exchange with the proxy: wait for a `200` status line and the header end.
fn proxy_connect(stream: &mut Sock, cfg: &Config) -> Result<(), ()> {
    use std::io::{Read, Write};
    let request = format!(
        "CONNECT {ip}:{port} HTTP/1.1\r\nHost: {ip}:{port}\r\n\r\n",
        ip = cfg.gateway_ip,
        port = cfg.gateway_port
    );
    match stream.write(request.as_bytes()) {
        Ok(n) if n == request.len() => {}
        _ if stream.ctl.cancelled() => return Err(()),
        _ => {
            log_error!(
                "write error while talking to proxy: {}\n",
                strerror(c::errno())
            );
            return Err(());
        }
    }
    let mut buf = [0u8; 4096];
    let mut j = 0usize;
    loop {
        if j >= buf.len() - 1 {
            log_error!(
                "Proxy response is unexpectedly large ({} bytes) and cannot fit in the {}-bytes buffer.\n",
                j,
                buf.len()
            );
            return Err(());
        }
        let n = stream.read(&mut buf[j..=j]).unwrap_or(0);
        if stream.ctl.cancelled() {
            return Err(());
        }
        if n < 1 {
            log_error!("Proxy response does not contain \"200\" as expected.\n");
            return Err(());
        }
        j += 1;
        // The buffer is a C string: a NUL from the proxy ends it.
        let text = cut_nul(&buf[..j]);
        if let Some(p) = find(text, b"200") {
            let rest = &text[p..];
            if find(rest, b"\r\n\r\n").is_some() || find(rest, b"\n\n").is_some() {
                return Ok(());
            }
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------- TLS connect, verify

/// `ssl_disconnect`.
pub fn ssl_disconnect(t: &Tunnel) {
    if let Some(mut s) = lock(&t.ssl).take() {
        let _ = s.shutdown();
    }
}

/// The state `pem_passphrase_cb` reads through its user data pointer.
struct PemState<'a> {
    ui: &'a dyn Ui,
    passphrase: Vec<u8>,
    set: bool,
}

/// `pem_passphrase_cb`: prompt once, then reuse the cached pass phrase.
// SAFETY: OpenSSL passes a `buf` of `size` bytes and the `u` we registered via set_default_passwd_cb_userdata.
unsafe extern "C" fn pem_passphrase_cb(
    buf: *mut c_char,
    size: c_int,
    rwflag: c_int,
    u: *mut c_void,
) -> c_int {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `u` is the PemState that ssl_connect keeps alive while the callback is set.
        let st = unsafe { &mut *(u as *mut PemState) };
        pem_passphrase(st, size, rwflag)
    }));
    match r {
        Ok(Some(p)) if size > 0 => {
            let n = p.len().min(size as usize - 1);
            // SAFETY: OpenSSL gives a buffer of `size` bytes; n + 1 <= size.
            unsafe {
                std::ptr::copy_nonoverlapping(p.as_ptr(), buf.cast::<u8>(), n);
                *buf.add(n) = 0;
            }
            n as c_int
        }
        _ => -1,
    }
}

fn pem_passphrase(st: &mut PemState, size: c_int, rwflag: c_int) -> Option<Vec<u8>> {
    if rwflag == 0 {
        if !st.set {
            if size > PEM_PASSPHRASE_SIZE as c_int {
                let p = st.ui.read_password(
                    None,
                    None,
                    b"Enter PEM pass phrase: ",
                    PEM_PASSPHRASE_SIZE + 1,
                );
                st.passphrase = crate::config::cap(cut_nul(&p), PEM_PASSPHRASE_SIZE);
                st.set = true;
            } else {
                log_error!("Buffer too small for PEM pass phrase: {}.\n", size);
            }
        }
        if st.set {
            return Some(st.passphrase.clone());
        }
    } else {
        log_error!("We refuse to write PEM pass phrases!\n");
    }
    None
}

/// The default cipher list the C stores back into the config.
pub fn default_cipher_list(cfg: &mut Config) {
    if cfg.cipher_list.is_some() {
        return;
    }
    if cfg.insecure_ssl == 0 {
        cfg.cipher_list = Some(if cfg.seclevel_1 != 0 {
            b"HIGH:!aNULL:!kRSA:!PSK:!SRP:!MD5:!RC4@SECLEVEL=1".to_vec()
        } else {
            b"HIGH:!aNULL:!kRSA:!PSK:!SRP:!MD5:!RC4".to_vec()
        });
    } else if cfg.seclevel_1 != 0 {
        cfg.cipher_list = Some(b"DEFAULT@SECLEVEL=1".to_vec());
    }
}

/// `ssl_connect`: 0, or 1 after logging why.
pub fn ssl_connect(t: &mut Tunnel, ui: &dyn Ui) -> i32 {
    ssl_disconnect(t);
    let Some(sock) = tcp_connect(&t.config, &t.ctl) else {
        return 1;
    };
    let mut b = match SslContext::builder(SslMethod::tls_client()) {
        Ok(b) => b,
        Err(e) => {
            log_error!("SSL_CTX_new: {}\n", err_string(&e));
            return 1;
        }
    };
    if b.set_default_verify_paths().is_err() {
        log_error!("Could not load OS OpenSSL files.\n");
    }
    if let Some(ca) = &t.config.ca_file
        && let Err(e) = b.set_ca_file(path(ca))
    {
        log_error!("SSL_CTX_load_verify_locations: {}\n", err_string(&e));
        return 1;
    }
    default_cipher_list(&mut t.config);

    let mut pem = PemState {
        ui,
        passphrase: std::mem::take(&mut t.config.pem_passphrase),
        set: t.config.pem_passphrase_set,
    };
    // SAFETY: the callback and its user data (`pem`, which outlives every key load below) are
    // cleared again before `pem` goes out of scope.
    unsafe {
        SSL_CTX_set_default_passwd_cb(b.as_ptr(), Some(pem_passphrase_cb));
        SSL_CTX_set_default_passwd_cb_userdata(b.as_ptr(), (&mut pem as *mut PemState).cast());
    }
    let loaded = configure_ctx(&mut b, &t.config);
    // SAFETY: as above; no PEM is read after this point.
    unsafe {
        SSL_CTX_set_default_passwd_cb(b.as_ptr(), None);
        SSL_CTX_set_default_passwd_cb_userdata(b.as_ptr(), std::ptr::null_mut());
    }
    t.config.pem_passphrase = pem.passphrase;
    t.config.pem_passphrase_set = pem.set;
    if loaded.is_err() {
        return 1;
    }
    b.set_mode(SslMode::AUTO_RETRY | SslMode::ACCEPT_MOVING_WRITE_BUFFER);
    let ctx = b.build();

    let mut ssl = match Ssl::new(&ctx) {
        Ok(s) => s,
        Err(e) => {
            log_error!("SSL_new: {}\n", err_string(&e));
            return 1;
        }
    };
    let sni = text(if t.config.sni.is_empty() {
        &t.config.gateway_host
    } else {
        &t.config.sni
    });
    match ssl.set_hostname(&sni) {
        Ok(()) => log_debug!("Set SNI for TLS handshake: {}\n", sni),
        Err(e) => log_warn!("SSL_set_tlsext_host_name('{}'): {}\n", sni, err_string(&e)),
    }
    let mut stream = match ssl.connect(sock) {
        Ok(s) => s,
        Err(_) if t.ctl.cancelled() => return 1,
        Err(e) => {
            let code = match &e {
                HandshakeError::SetupFailure(s) => s.errors().last().map_or(0, |x| x.code()),
                HandshakeError::Failure(m) | HandshakeError::WouldBlock(m) => m
                    .error()
                    .ssl_error()
                    .and_then(|s| s.errors().last())
                    .map_or(0, |x| x.code()),
            };
            log_error!(
                "SSL_connect: {}\nYou might want to try --insecure-ssl or specify a different --cipher-list\n",
                err_error_string(code)
            );
            return 1;
        }
    };
    if ssl_verify_cert(&stream, &t.config) != 0 {
        let _ = stream.shutdown();
        return 1;
    }
    // SAFETY: ignoring SIGPIPE, as the C does (EPIPE then comes back as an error).
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN)
    };
    *lock(&t.ssl) = Some(stream);
    0
}

/// Cipher list, min TLS, client certificate and key (PEM files or a `pkcs11:` URI).
fn configure_ctx(b: &mut ssl::SslContextBuilder, cfg: &Config) -> Result<(), ()> {
    if let Some(list) = &cfg.cipher_list {
        log_debug!("Setting cipher list to: {}\n", B(list));
        if let Err(e) = b.set_cipher_list(&text(list)) {
            log_error!("SSL_CTX_set_cipher_list failed: {}\n", err_string(&e));
            return Err(());
        }
    }
    if cfg.min_tls > 0 {
        log_debug!(
            "Setting minimum protocol version to: 0x{:x}.\n",
            cfg.min_tls
        );
        // SAFETY: plain ctx control call on a live SSL_CTX.
        if unsafe { openssl_sys::SSL_CTX_set_min_proto_version(b.as_ptr(), cfg.min_tls as _) } == 0
        {
            log_error!(
                "Cannot set minimum protocol version ({}).\n",
                err_string(&ErrorStack::get())
            );
            return Err(());
        }
    }
    if cfg.use_engine > 0 {
        return load_pkcs11(b, opt_bytes(&cfg.user_cert));
    }
    if let Some(cert) = &cfg.user_cert
        && let Err(e) = b.set_certificate_chain_file(path(cert))
    {
        log_error!("SSL_CTX_use_certificate_chain_file: {}\n", err_string(&e));
        return Err(());
    }
    if let Some(key) = &cfg.user_key
        && let Err(e) = b.set_private_key_file(path(key), SslFiletype::PEM)
    {
        log_error!("SSL_CTX_use_PrivateKey_file: {}\n", err_string(&e));
        return Err(());
    }
    if cfg.user_cert.is_some()
        && cfg.user_key.is_some()
        && let Err(e) = b.check_private_key()
    {
        log_error!("SSL_CTX_check_private_key: {}\n", err_string(&e));
        return Err(());
    }
    Ok(())
}

/// The OpenSSL 3 OSSL_STORE path for `pkcs11:` certificates.
fn load_pkcs11(b: &mut ssl::SslContextBuilder, uri: &[u8]) -> Result<(), ()> {
    log_debug_details!("Attempting to load certificate from: {}\n", B(uri));
    let curi = cstring(uri);
    // SAFETY: valid C string; NULL UI method and callbacks are allowed.
    let store = unsafe {
        OSSL_STORE_open(
            curi.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if store.is_null() {
        log_error!(
            "PKCS11 OSSL_STORE_open failed: {}\n",
            err_string(&ErrorStack::get())
        );
        return Err(());
    }
    let mut cert: Option<X509> = None;
    let mut pkey: Option<PKey<openssl::pkey::Private>> = None;
    loop {
        // SAFETY: `store` is open; each info is freed below.
        let info = unsafe { OSSL_STORE_load(store) };
        if info.is_null() {
            break;
        }
        // SAFETY: `info` is a live OSSL_STORE_INFO; get1 returns a new reference we own.
        let ty = unsafe { OSSL_STORE_INFO_get_type(info) };
        let mut fail = None;
        if ty == OSSL_STORE_INFO_CERT {
            if cert.is_none() {
                // SAFETY: `info` is the non-null result of OSSL_STORE_load on the open `store`.
                let p = unsafe { OSSL_STORE_INFO_get1_CERT(info) };
                // SAFETY: `p` is an owned X509 reference (non-null checked).
                cert = (!p.is_null()).then(|| unsafe { X509::from_ptr(p) });
                log_debug_details!("Loaded certificate from PKCS#11 store\n");
            } else {
                fail = Some(
                    "PKCS11: Multiple certificates found in store. Please specify more specific URL parameters (e.g., ?id=... or ?label=...) to select the desired certificate.\n",
                );
            }
        } else if ty == OSSL_STORE_INFO_PKEY {
            if pkey.is_none() {
                // SAFETY: `info` is the non-null result of OSSL_STORE_load on the open `store`.
                let p = unsafe { OSSL_STORE_INFO_get1_PKEY(info) };
                // SAFETY: `p` is an owned EVP_PKEY reference (non-null checked).
                pkey = (!p.is_null()).then(|| unsafe { PKey::from_ptr(p) });
                log_debug_details!("Loaded private key from PKCS#11 store\n");
            } else {
                fail = Some(
                    "PKCS11: Multiple private keys found in store. Please specify more specific URL parameters (e.g., ?id=... or ?label=...) to select the desired private key.\n",
                );
            }
        }
        // SAFETY: frees the info we got from OSSL_STORE_load.
        unsafe { OSSL_STORE_INFO_free(info) };
        if let Some(m) = fail {
            // The C leaves the store open on this path; closing it is harmless.
            // SAFETY: `store` is open.
            unsafe { OSSL_STORE_close(store) };
            log_error!("{}", m);
            return Err(());
        }
    }
    // SAFETY: `store` is open.
    unsafe { OSSL_STORE_close(store) };
    let Some(cert) = cert else {
        log_error!("PKCS11: Could not load certificate from store\n");
        return Err(());
    };
    let Some(pkey) = pkey else {
        log_error!("PKCS11: Could not load private key from store\n");
        return Err(());
    };
    if let Err(e) = b.set_certificate(&cert) {
        log_error!(
            "PKCS11 SSL_CTX_use_certificate failed: {}\n",
            err_string(&e)
        );
        return Err(());
    }
    if let Err(e) = b.set_private_key(&pkey) {
        log_error!("PKCS11 SSL_CTX_use_PrivateKey failed: {}\n", err_string(&e));
        return Err(());
    }
    if let Err(e) = b.check_private_key() {
        log_error!("PKCS11 SSL_CTX_check_private_key: {}\n", err_string(&e));
        return Err(());
    }
    Ok(())
}

/// Lowercase hex sha256 of the certificate, as `--trusted-cert` takes it.
pub fn cert_digest(cert: &openssl::x509::X509Ref) -> Option<String> {
    let d = cert.digest(MessageDigest::sha256()).ok()?;
    (d.len() == 32).then(|| d.iter().map(|b| format!("{b:02x}")).collect())
}

/// `memcmp(digest, elem->data, 64) == 0` against the whitelist entries.
pub fn digest_whitelisted(digest: &str, whitelist: &[Vec<u8>]) -> bool {
    whitelist
        .iter()
        .any(|w| w.get(..64) == Some(digest.as_bytes()))
}

/// `X509_NAME_oneline` split on `/` with empty parts dropped (`strtok_r`).
fn name_lines(name: &X509NameRef) -> Vec<String> {
    // SAFETY: with a NULL buffer X509_NAME_oneline allocates the result, freed below.
    let p = unsafe { X509_NAME_oneline(name.as_ptr(), std::ptr::null_mut(), 0) };
    if p.is_null() {
        return Vec::new();
    }
    // SAFETY: `p` is a NUL-terminated string from OpenSSL, freed once copied.
    let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    // SAFETY: allocated by OpenSSL.
    unsafe { openssl_sys::OPENSSL_free(p.cast()) };
    s.split('/')
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// `ssl_verify_cert`: 0 when the chain and host check pass or the digest is whitelisted.
fn ssl_verify_cert(s: &TlsStream, cfg: &Config) -> i32 {
    let ssl = s.ssl();
    // SAFETY: live SSL; the verify mode only matters for a later renegotiation, as in C.
    unsafe { openssl_sys::SSL_set_verify(ssl.as_ptr(), openssl_sys::SSL_VERIFY_PEER, None) };
    let Some(cert) = ssl.peer_certificate() else {
        log_error!("Unable to get gateway certificate.\n");
        return 1;
    };
    let host = cstring(&cfg.gateway_host);
    // SAFETY: live X509 and a C string (namelen 0 = strlen); no peername out.
    let host_ok = unsafe {
        openssl_sys::X509_check_host(
            cert.as_ptr(),
            host.as_ptr(),
            0,
            0 as c_uint,
            std::ptr::null_mut(),
        )
    } == 1;
    if ssl.verify_result() == X509VerifyResult::OK && host_ok {
        log_debug!("Gateway certificate validation succeeded.\n");
        return 0;
    }
    log_debug!("Gateway certificate validation failed.\n");
    let Some(digest) = cert_digest(&cert) else {
        log_error!("Could not compute certificate sha256 digest.\n");
        return -1;
    };
    if digest_whitelisted(&digest, &cfg.cert_whitelist) {
        log_debug!("Gateway certificate digest found in white list.\n");
        return 0;
    }
    log_error!(
        "Gateway certificate validation failed, and the certificate digest is not in the local whitelist. If you trust it, rerun with:\n"
    );
    log_error!("    --trusted-cert {}\n", digest);
    log_error!("or add this line to your configuration file:\n");
    log_error!("    trusted-cert = {}\n", digest);
    log_error!("Gateway certificate:\n");
    log_error!("    subject:\n");
    for l in name_lines(cert.subject_name()) {
        log_error!("        {}\n", l);
    }
    log_error!("    issuer:\n");
    for l in name_lines(cert.issuer_name()) {
        log_error!("        {}\n", l);
    }
    log_error!("    sha256 digest:\n");
    log_error!("        {}\n", digest);
    -1
}

// ------------------------------------------------------------------------------------ pppd

#[cfg(unix)]
/// The pppd command line `pppd_run` builds (argv[0] included).
pub fn pppd_args(cfg: &Config) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = Vec::new();
    if let Some(call) = &cfg.pppd_call {
        v.extend([PPP_PATH.into(), "call".into(), call.clone()]);
    } else {
        v.extend(
            [
                PPP_PATH,
                "230400",
                ":169.254.2.1",
                "noipdefault",
                "ipcp-accept-local",
                "noaccomp",
                "noauth",
                "default-asyncmap",
                "nopcomp",
                "receive-all",
                "nodefaultroute",
                "nodetach",
                "lcp-max-configure",
                "40",
                "mru",
                "1354",
            ]
            .map(|a| a.as_bytes().to_vec()),
        );
    }
    if cfg.pppd_accept_remote != 0 {
        v.push("ipcp-accept-remote".into());
    }
    if cfg.pppd_use_peerdns != 0 {
        v.push("usepeerdns".into());
    }
    match &cfg.pppd_log {
        Some(log) => v.extend(["debug".into(), "logfile".into(), log.clone()]),
        None => v.extend(["logfd".into(), "2".into()]),
    }
    if let Some(p) = &cfg.pppd_plugin {
        v.extend(["plugin".into(), p.clone()]);
    }
    if let Some(p) = &cfg.pppd_ipparam {
        v.extend(["ipparam".into(), p.clone()]);
    }
    if let Some(p) = &cfg.pppd_ifname {
        v.extend(["ifname".into(), p.clone()]);
    }
    v
}

#[cfg(unix)]
/// `pppd_run`: fork pppd on a new pty.
fn pppd_run(t: &mut Tunnel) -> i32 {
    // SAFETY: access(2) on a static C string.
    if unsafe { libc::access(PPP_PATH_C.as_ptr(), libc::F_OK) } != 0 {
        log_error!("{}: {}.\n", PPP_PATH, strerror(c::errno()));
        return 1;
    }
    log_debug!("ppp_path: {}\n", PPP_PATH);

    // Everything the child needs is built before the fork (only async-signal-safe calls after).
    let args: Vec<CString> = pppd_args(&t.config).iter().map(|a| cstring(a)).collect();
    let mut argv: Vec<*const c_char> = args.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    let ssl_fd = lock(&t.ssl).as_ref().map_or(-1, |s| s.get_ref().raw());

    // SAFETY: dup of stderr.
    // Pretty mode hides pppd's own log; its exit status is still reported.
    let slave_stderr = unsafe {
        if crate::log::is_pretty() {
            libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY)
        } else {
            libc::dup(libc::STDERR_FILENO)
        }
    };
    if slave_stderr < 0 {
        log_error!("slave stderr: {}\n", strerror(c::errno()));
        return 1;
    }
    // SAFETY: a zeroed termios with only these fields set is what the C passes.
    let mut termp: libc::termios = unsafe { std::mem::zeroed() };
    termp.c_cflag = libc::B9600 as _;
    termp.c_cc[libc::VTIME] = 0;
    termp.c_cc[libc::VMIN] = 1;
    let mut amaster: c_int = -1;
    // SAFETY: forkpty with valid out pointer and termios; see the child branch below.
    let pid = unsafe {
        libc::forkpty(
            &mut amaster,
            std::ptr::null_mut(),
            &mut termp as *mut libc::termios as _,
            std::ptr::null_mut(),
        )
    };
    if pid == 0 {
        // Child: async-signal-safe calls only.
        // SAFETY: plain fd calls, then execv with a NULL-terminated argv built before the fork.
        unsafe {
            libc::dup2(slave_stderr, libc::STDERR_FILENO);
            libc::close(slave_stderr);
            if ssl_fd >= 0 {
                libc::close(ssl_fd);
            }
            libc::execv(argv[0], argv.as_ptr());
            let e = libc::strerror(c::errno());
            libc::write(2, c"execv: ".as_ptr().cast(), 7);
            libc::write(2, e.cast(), libc::strlen(e));
            libc::write(2, c"\n".as_ptr().cast(), 1);
            libc::_exit(libc::EXIT_FAILURE);
        }
    }
    let fork_errno = c::errno();
    // SAFETY: closing our dup.
    if unsafe { libc::close(slave_stderr) } != 0 {
        log_error!("Could not close slave stderr ({}).\n", strerror(c::errno()));
    }
    if pid == -1 {
        log_error!("forkpty: {}\n", strerror(fork_errno));
        return 1;
    }
    // SAFETY: fcntl on the pty master we own.
    let mut flags = unsafe { libc::fcntl(amaster, libc::F_GETFL, 0) };
    if flags == -1 {
        flags = 0;
    }
    // SAFETY: fcntl on our own pty master descriptor.
    if unsafe { libc::fcntl(amaster, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        log_error!("fcntl: {}\n", strerror(c::errno()));
        return 1;
    }
    t.pppd_pid = pid;
    t.pppd_pty = amaster;
    0
}

/// pppd(8) exit status messages.
#[cfg_attr(windows, allow(dead_code, reason = "pppd is unix-only"))]
const PPP_MESSAGE: [&str; 20] = [
    "Has detached, or otherwise the connection was successfully established and terminated at the peer's request.",
    "An immediately fatal error of some kind occurred, such as an essential system call failing, or running out of virtual memory.",
    "An error was detected in processing the options given, such as two mutually exclusive options being used.",
    "Is not setuid-root and the invoking user is not root.",
    "The kernel does not support PPP, for example, the PPP kernel driver is not included or cannot be loaded.",
    "Terminated because it was sent a SIGINT, SIGTERM or SIGHUP signal.",
    "The serial port could not be locked.",
    "The serial port could not be opened.",
    "The connect script failed (returned a non-zero exit status).",
    "The command specified as the argument to the pty option could not be run.",
    "The PPP negotiation failed, that is, it didn't reach the point where at least one network protocol (e.g. IP) was running.",
    "The peer system failed (or refused) to authenticate itself.",
    "The link was established successfully and terminated because it was idle.",
    "The link was established successfully and terminated because the connect time limit was reached.",
    "Callback was negotiated and an incoming call should arrive shortly.",
    "The link was terminated because the peer is not responding to echo requests.",
    "The link was terminated by the modem hanging up.",
    "The PPP negotiation failed because serial loopback was detected.",
    "The init script failed (returned a non-zero exit status).",
    "We failed to authenticate ourselves to the peer.",
];

#[cfg(unix)]
/// How `pppd_terminate` reads an exit code: what it returns, and the line it logs
/// (`(level, text)`, level as in `crate::log`).
pub fn pppd_exit_status(exit_status: i32, sig_received: i32) -> (i32, i32, String) {
    use crate::log::{OFV_LOG_DEBUG, OFV_LOG_ERROR, OFV_LOG_INFO};
    let Some(msg) = usize::try_from(exit_status)
        .ok()
        .and_then(|i| PPP_MESSAGE.get(i))
    else {
        return (
            exit_status,
            OFV_LOG_ERROR,
            format!("{PPP_DAEMON}: Returned an unknown exit status code: {exit_status}\n"),
        );
    };
    match exit_status {
        0 => (0, OFV_LOG_DEBUG, format!("{PPP_DAEMON}: {msg}\n")),
        16 if sig_received == libc::SIGINT || sig_received == libc::SIGTERM => {
            (0, OFV_LOG_INFO, format!("{PPP_DAEMON}: {msg}\n"))
        }
        _ => (exit_status, OFV_LOG_ERROR, format!("{PPP_DAEMON}: {msg}\n")),
    }
}

#[cfg(unix)]
/// `pppd_terminate`: close the pty (pppd hangs up) and reap pppd.
fn pppd_terminate(t: &mut Tunnel) -> i32 {
    // SAFETY: closing the pty master we own.
    if unsafe { libc::close(t.pppd_pty) } != 0 {
        log_warn!("Could not close pppd pty ({}).\n", strerror(c::errno()));
    }
    t.pppd_pty = -1;
    log_debug!("Waiting for {} to exit...\n", PPP_DAEMON);
    let mut status: c_int = 0;
    loop {
        // SAFETY: waiting for our own child.
        if unsafe { libc::waitpid(t.pppd_pid, &mut status, 0) } != -1 {
            break;
        }
        let e = c::errno();
        if e != libc::EINTR {
            log_error!("waitpid: {}\n", strerror(e));
            return -1;
        }
    }
    if libc::WIFEXITED(status) {
        let exit_status = libc::WEXITSTATUS(status);
        log_debug!("waitpid: {} exit status code {}\n", PPP_DAEMON, exit_status);
        let (ret, level, msg) = pppd_exit_status(exit_status, t.handle.sig_received());
        crate::log_level!(level, "{}", msg);
        return ret;
    } else if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        log_debug!("waitpid: {} terminated by signal {}\n", PPP_DAEMON, sig);
        // SAFETY: strsignal returns a valid string, copied at once.
        let name = unsafe { CStr::from_ptr(libc::strsignal(sig)) }.to_string_lossy();
        log_error!("{}: terminated by signal: {}\n", PPP_DAEMON, name);
    }
    0
}

#[cfg(unix)]
/// `ppp_interface_is_up`: a `ppp` (or `--pppd-ifname`) interface that is up with our address.
pub fn ppp_interface_is_up(t: &Tunnel) -> bool {
    let ip = lock(&t.net).ipv4.ip_addr;
    log_debug!("Got Address: {}\n", c::inet_ntoa(ip));
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a list freed below.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        log_error!("getifaddrs: {}\n", strerror(c::errno()));
        return false;
    }
    let mut found = false;
    let mut ifa = ifap;
    while !ifa.is_null() {
        // SAFETY: walking the list getifaddrs returned; names are C strings; ifa_addr is
        // checked for NULL and for AF_INET before reading it as sockaddr_in.
        let (name, flags, addr) = unsafe {
            let i = &*ifa;
            ifa = i.ifa_next;
            (
                CStr::from_ptr(i.ifa_name).to_bytes().to_vec(),
                i.ifa_flags,
                i.ifa_addr,
            )
        };
        let name_ok = t
            .config
            .pppd_ifname
            .as_ref()
            .is_some_and(|n| find(&name, cut_nul(n)).is_some())
            || find(&name, b"ppp").is_some();
        if !name_ok || flags & libc::IFF_UP as c_uint == 0 {
            continue;
        }
        // SAFETY: `addr` is non-null here and points into the live getifaddrs list.
        if addr.is_null() || i32::from(unsafe { (*addr).sa_family }) != libc::AF_INET {
            continue;
        }
        // SAFETY: AF_INET address.
        let if_ip = unsafe { (*(addr as *const libc::sockaddr_in)).sin_addr.s_addr };
        log_debug!("Interface Name: {}\n", B(&name));
        log_debug!("Interface Addr: {}\n", c::inet_ntoa(if_ip));
        if ip == if_ip {
            let mut n = name;
            n.truncate(ROUTE_IFACE_LEN - 1);
            lock(&t.net).ppp_iface = n;
            found = true;
            break;
        }
    }
    // SAFETY: frees the list from getifaddrs.
    unsafe { libc::freeifaddrs(ifap) };
    found
}

/// Windows `pppd_run`: open the Wintun adapter and the PPP engine.
#[cfg(windows)]
fn pppd_run(t: &mut Tunnel) -> i32 {
    match crate::winppp::WinPpp::open(&t.config) {
        Ok(w) => {
            log_debug!("Wintun adapter {} is ready\n", crate::winppp::ADAPTER_NAME);
            t.win = Some(Arc::new(w));
            0
        }
        Err(m) => {
            log_error!("{}\n", m);
            1
        }
    }
}

/// Windows `pppd_terminate`: stop the session and remove the adapter.
#[cfg(windows)]
fn pppd_terminate(t: &mut Tunnel) -> i32 {
    if let Some(w) = t.win.take() {
        w.shutdown();
    }
    0
}

/// Windows `ppp_interface_is_up`: the adapter has the negotiated address.
#[cfg(windows)]
pub fn ppp_interface_is_up(t: &Tunnel) -> bool {
    let Some(w) = t.win.as_ref().filter(|w| w.up.load(Relaxed)) else {
        return false;
    };
    // Routes name the interface by its index (see `winnet`).
    let Ok(index) = w.adapter.get_adapter_index() else {
        return false;
    };
    lock(&t.net).ppp_iface = index.to_string().into_bytes();
    true
}

/// `sd_notify(0, state)` without libsystemd.
#[cfg(target_os = "linux")]
fn sd_notify(state: &str) {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let path = path.to_string_lossy().into_owned();
    let addr = match path.as_bytes().first() {
        Some(b'/') => SocketAddr::from_pathname(&path),
        Some(b'@') => SocketAddr::from_abstract_name(&path.as_bytes()[1..]),
        _ => return,
    };
    if let (Ok(sock), Ok(addr)) = (UnixDatagram::unbound(), addr) {
        let _ = sock.send_to_addr(state.as_bytes(), &addr);
    }
}

#[cfg(not(target_os = "linux"))]
fn sd_notify(_state: &str) {}

/// `on_ppp_if_up`: routes, DNS, readiness.
pub fn on_ppp_if_up(t: &Tunnel) -> i32 {
    let cfg = &t.config;
    let mut net = lock(&t.net);
    let Net { ppp_iface, ipv4 } = &mut *net;
    log_info!("Interface {} is UP.\n", B(ppp_iface));
    if ipv4::ipv4_drop_wrong_route(cfg, ppp_iface, ipv4) != 0 {
        log_warn!("Issue occurs while checking for wrong route, continuing anyway.\n");
    }
    if cfg.set_routes != 0 {
        log_info!("Setting new routes...\n");
        if ipv4::ipv4_set_tunnel_routes(cfg, ppp_iface, ipv4) != 0 {
            log_warn!("Adding route table is incomplete. Please check route table.\n");
        }
    }
    if cfg.set_dns != 0 {
        log_info!("Adding VPN nameservers...\n");
        ipv4::ipv4_add_nameservers_to_resolv_conf(cfg, ppp_iface, ipv4);
    }
    spinner_set(None);
    log_info!("Tunnel is up and running.\n");
    sd_notify("READY=1");
    0
}

/// `on_ppp_if_down`: restore routes and DNS.
fn on_ppp_if_down(t: &Tunnel) -> i32 {
    sd_notify("STOPPING=1");
    let cfg = &t.config;
    let mut net = lock(&t.net);
    let Net { ppp_iface, ipv4 } = &mut *net;
    log_info!("Setting {} interface down.\n", B(ppp_iface));
    if cfg.set_routes != 0 {
        log_info!("Restoring routes...\n");
        ipv4::ipv4_restore_routes(cfg, ipv4);
    }
    if cfg.set_dns != 0 {
        log_info!("Removing VPN nameservers...\n");
        ipv4::ipv4_del_nameservers_from_resolv_conf(cfg, ppp_iface, ipv4);
    }
    0
}

// ------------------------------------------------------------------------------ run_tunnel

/// `run_tunnel`: one VPN session from resolving the gateway to logging out. `Ok` when the C
/// would return 0. `cfg` comes back with the run's mutations, as the C's `struct vpn_config`
/// does, so a persistent loop reuses the cached PEM pass phrase, the cleared OTP and the grown
/// `pppd-ipparam`.
pub fn run_tunnel(cfg: &mut Config, ui: &dyn Ui, handle: Handle) -> Result<(), TunnelError> {
    let mut t = Tunnel::new(std::mem::take(cfg), handle);
    let ret = run(&mut t, ui);
    *cfg = std::mem::take(&mut t.config);
    match ret {
        0 => Ok(()),
        CANCELLED => Err(TunnelError {
            code: 1,
            cancelled: true,
        }),
        code => Err(TunnelError {
            code,
            cancelled: false,
        }),
    }
}

fn run(t: &mut Tunnel, ui: &dyn Ui) -> i32 {
    // A cancel before the I/O loop ends the run at once and silently: the C process dies there.
    macro_rules! fail {
        ($l:lifetime) => {
            if t.ctl.cancelled() {
                break $l CANCELLED;
            }
        };
    }
    spinner_set(Some("Connecting to gateway"));
    let ret = 'tunnel: {
        log_debug!("Resolving gateway host ip\n");
        fail!('tunnel);
        if get_gateway_host_ip(&mut t.config) != 0 {
            fail!('tunnel);
            break 'tunnel 1;
        }
        log_debug!("Establishing TLS connection\n");
        if ssl_connect(t, ui) != 0 {
            fail!('tunnel);
            break 'tunnel 1;
        }
        log_info!("Connected to gateway.\n");
        spinner_set(Some("Authenticating"));

        let r = match t.config.cookie.clone() {
            Some(c) => http::auth_set_cookie(t, Some(&c)),
            None => http::auth_log_in(t, ui),
        };
        if r != 1 {
            fail!('tunnel);
            log_error!(
                "Could not authenticate to gateway. Please check the password, client certificate, etc.\n"
            );
            log_debug!("{} ({})\n", http::err_http_str(r), r);
            break 'tunnel 1;
        }
        fail!('tunnel);
        log_info!("Authenticated.\n");
        spinner_set(Some("Requesting VPN address"));
        log_debug!("Cookie: {}\n", B(&t.cookie));

        let r = http::auth_request_vpn_allocation(t, ui);
        if r != 1 {
            fail!('tunnel);
            log_error!(
                "VPN allocation request failed ({}).\n",
                http::err_http_str(r)
            );
            break 'tunnel 1;
        }
        log_info!("Remote gateway has allocated a VPN.\n");
        spinner_set(Some("Establishing tunnel"));

        if ssl_connect(t, ui) != 0 {
            fail!('tunnel);
            break 'tunnel 1;
        }
        log_debug!("Retrieving configuration\n");
        let r = http::auth_get_config(t, ui);
        if r != 1 {
            fail!('tunnel);
            log_error!(
                "Could not get VPN configuration ({}).\n",
                http::err_http_str(r)
            );
            break 'tunnel 1;
        }
        fail!('tunnel);

        log_debug!("Establishing the tunnel\n");
        if pppd_run(t) != 0 {
            break 'tunnel 1;
        }

        log_debug!("Switch to tunneling mode\n");
        let mut req = b"GET /remote/sslvpn-tunnel HTTP/1.1\r\nHost: sslvpn\r\nCookie: ".to_vec();
        req.extend_from_slice(cut_nul(&t.cookie));
        req.extend_from_slice(b"\r\n\r\n");
        let r = http::http_send(t, ui, &req);
        if r != 1 && t.ctl.cancelled() {
            // pppd is running: close its pty and reap it, as the C's death would (SIGHUP).
            let _ = pppd_terminate(t);
            break 'tunnel CANCELLED;
        }
        if r != 1 {
            log_error!("Could not start tunnel ({}).\n", http::err_http_str(r));
        } else {
            t.set_state(State::Connecting);
            log_debug!("Starting IO through the tunnel\n");
            // From here on a cancel is the C's SIGINT/SIGTERM handler: stop the I/O, then the
            // normal teardown and logout.
            t.ctl.disarm();
            io::io_loop(t);
            log_debug!("Disconnecting\n");
            if t.state() == State::Up {
                on_ppp_if_down(t);
            }
            t.set_state(State::Disconnecting);
        }
        let r = pppd_terminate(t);
        log_info!("Terminated {}.\n", PPP_DAEMON);
        r
    };
    spinner_set(None);
    if ret == CANCELLED {
        ssl_disconnect(t);
        return CANCELLED;
    }
    log_info!("Closed connection to gateway.\n");
    t.set_state(State::Down);
    // Still armed when the run failed before the I/O loop: a cancel ends the logout too.
    if ssl_connect(t, ui) != 0 {
        if t.ctl.cancelled() {
            return CANCELLED;
        }
        log_info!("Could not log out.\n");
    } else {
        http::auth_log_out(t, ui);
        if t.ctl.cancelled() {
            ssl_disconnect(t);
            return CANCELLED;
        }
        log_info!("Logged out.\n");
        ssl_disconnect(t);
    }
    ret
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config::with_defaults()
    }

    #[cfg(unix)]
    #[test]
    fn pppd_argv_default() {
        let a = pppd_args(&cfg());
        assert_eq!(
            a.join(&b' '),
            b"/usr/sbin/pppd 230400 :169.254.2.1 noipdefault ipcp-accept-local noaccomp noauth \
default-asyncmap nopcomp receive-all nodefaultroute nodetach lcp-max-configure 40 mru 1354 \
ipcp-accept-remote logfd 2"
                .to_vec()
        );
    }

    #[cfg(unix)]
    #[test]
    fn pppd_argv_all_options() {
        let mut c = cfg();
        c.pppd_call = Some(b"vpn".to_vec());
        c.pppd_accept_remote = 0;
        c.pppd_use_peerdns = 1;
        c.pppd_log = Some(b"/tmp/l".to_vec());
        c.pppd_plugin = Some(b"p.so".to_vec());
        c.pppd_ipparam = Some(b"frustivpn".to_vec());
        c.pppd_ifname = Some(b"ppp9".to_vec());
        assert_eq!(
            pppd_args(&c).join(&b' '),
            b"/usr/sbin/pppd call vpn usepeerdns debug logfile /tmp/l plugin p.so ipparam frustivpn ifname ppp9"
                .to_vec()
        );
    }

    #[cfg(unix)]
    #[test]
    fn pppd_exit_codes() {
        assert_eq!(pppd_exit_status(0, 0).0, 0);
        assert_eq!(pppd_exit_status(16, 0).0, 16);
        assert_eq!(pppd_exit_status(16, libc::SIGINT).0, 0);
        assert_eq!(
            pppd_exit_status(16, libc::SIGTERM).1,
            crate::log::OFV_LOG_INFO
        );
        let (r, _, m) = pppd_exit_status(42, 0);
        assert_eq!(r, 42);
        assert_eq!(m, "pppd: Returned an unknown exit status code: 42\n");
        assert!(
            pppd_exit_status(2, 0)
                .2
                .starts_with("pppd: An error was detected")
        );
    }

    #[test]
    fn default_ciphers() {
        let mut c = cfg();
        default_cipher_list(&mut c);
        assert_eq!(
            c.cipher_list.as_deref(),
            Some(&b"HIGH:!aNULL:!kRSA:!PSK:!SRP:!MD5:!RC4"[..])
        );
        let mut c = cfg();
        c.seclevel_1 = 1;
        default_cipher_list(&mut c);
        assert_eq!(
            c.cipher_list.as_deref(),
            Some(&b"HIGH:!aNULL:!kRSA:!PSK:!SRP:!MD5:!RC4@SECLEVEL=1"[..])
        );
        let mut c = cfg();
        c.insecure_ssl = 1;
        default_cipher_list(&mut c);
        assert_eq!(c.cipher_list, None);
        c.seclevel_1 = 1;
        default_cipher_list(&mut c);
        assert_eq!(c.cipher_list.as_deref(), Some(&b"DEFAULT@SECLEVEL=1"[..]));
    }

    #[test]
    fn whitelist_compares_first_64_bytes() {
        let d = "a".repeat(64);
        assert!(digest_whitelisted(&d, &[d.clone().into_bytes()]));
        assert!(digest_whitelisted(&d, &[format!("{d}xyz").into_bytes()]));
        assert!(!digest_whitelisted(&d, &["A".repeat(64).into_bytes()]));
        assert!(!digest_whitelisted(&d, &["a".repeat(63).into_bytes()]));
    }

    #[cfg(unix)]
    #[test]
    fn handle_cancel_wakes_registered_pipe() {
        let h = Handle::new();
        let mut fds = [0; 2];
        // SAFETY: pipe(2) fills the 2-element array.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        h.clone().set_waker(Some(fds[1]));
        assert!(!h.is_cancelled());
        h.signal(libc::SIGHUP);
        assert_eq!(h.sig_received(), libc::SIGHUP);
        assert!(!h.is_cancelled());
        h.cancel();
        assert!(h.is_cancelled());
        let mut b = [0u8; 1];
        // SAFETY: test pipe has a byte.
        assert_eq!(unsafe { libc::read(fds[0], b.as_mut_ptr().cast(), 1) }, 1);
        // SAFETY: closing test fds.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    struct NoUi;
    impl Ui for NoUi {
        fn read_password(&self, _: Option<&[u8]>, _: Option<&[u8]>, _: &[u8], _: usize) -> Vec<u8> {
            Vec::new()
        }
    }

    fn proxied() -> bool {
        ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
            .iter()
            .any(|v| std::env::var_os(v).is_some())
    }

    /// run_tunnel against `port`, cancelled after 200 ms: (result, elapsed, config after).
    fn run_cancelled(
        port: u16,
        trusted: Option<&X509>,
    ) -> (Result<(), TunnelError>, std::time::Duration, Config) {
        let mut c = cfg();
        c.gateway_host = b"127.0.0.1".to_vec();
        c.gateway_port = port;
        c.username = b"user".to_vec();
        c.password = b"pass".to_vec();
        if let Some(t) = trusted {
            c.cert_whitelist.push(cert_digest(t).unwrap().into_bytes());
        }
        let h = Handle::new();
        let h2 = h.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            h2.cancel();
        });
        let start = std::time::Instant::now();
        let r = run_tunnel(&mut c, &NoUi, h);
        (r, start.elapsed(), c)
    }

    #[test]
    fn cancel_while_the_gateway_never_answers_the_handshake() {
        if proxied() {
            return;
        }
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let _held = l.accept();
            std::thread::sleep(std::time::Duration::from_secs(10));
        });
        let (r, took, c) = run_cancelled(port, None);
        assert_eq!(
            r,
            Err(TunnelError {
                code: 1,
                cancelled: true
            })
        );
        assert!(took < std::time::Duration::from_secs(1), "took {took:?}");
        // the run's mutations come back (persistent mode keeps them)
        assert_eq!(c.gateway_ip, Ipv4Addr::LOCALHOST);
        assert_eq!(
            c.cipher_list.as_deref(),
            Some(&b"HIGH:!aNULL:!kRSA:!PSK:!SRP:!MD5:!RC4"[..])
        );
    }

    #[test]
    fn cancel_while_the_gateway_never_answers_the_login() {
        if proxied() {
            return;
        }
        let (cert, key) = crate::http::tests::cert();
        let mut acc = openssl::ssl::SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acc.set_certificate(&cert).unwrap();
        acc.set_private_key(&key).unwrap();
        let acc = acc.build();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let _s = acc.accept(l.accept().unwrap().0).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(10));
        });
        let (r, took, _) = run_cancelled(port, Some(&cert));
        assert_eq!(r.map_err(|e| e.cancelled), Err(true));
        assert!(took < std::time::Duration::from_secs(1), "took {took:?}");
    }

    /// The loopback interface stands in for ppp: `--pppd-ifname lo` makes it a candidate.
    #[cfg(unix)]
    #[test]
    fn ppp_interface_is_up_matches_name_flag_and_address() {
        let mut c = cfg();
        c.pppd_ifname = Some(b"lo".to_vec());
        let t = Tunnel::new(c, Handle::new());
        lock(&t.net).ipv4.ip_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        assert!(ppp_interface_is_up(&t));
        let iface = lock(&t.net).ppp_iface.clone();
        assert!(iface.starts_with(b"lo"), "{iface:?}");

        // the right interface but another address
        lock(&t.net).ppp_iface.clear();
        lock(&t.net).ipv4.ip_addr = u32::from_ne_bytes([10, 255, 255, 254]);
        assert!(!ppp_interface_is_up(&t));
        assert!(lock(&t.net).ppp_iface.is_empty());

        // the right address, but no name filter matches loopback ("ppp" only)
        let t = Tunnel::new(cfg(), Handle::new());
        lock(&t.net).ipv4.ip_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        assert!(!ppp_interface_is_up(&t));
    }
}
