//! io.c: the packet pump between pppd (HDLC over a pty) and the gateway (TLS records with a
//! 6-byte header), on five threads as in the C.
//!
//! Differences in mechanism, not behavior: `pthread_cancel` becomes a stop pipe every thread
//! polls plus a flag checked by condvar waits; the semaphores become one-shot events; the shared
//! `SSL*` is a `Mutex<SslStream>` over a non-blocking socket, polled outside the lock so the
//! reader never starves the writer.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

#[cfg_attr(
    windows,
    allow(unused_imports, reason = "HDLC is only used by the pppd threads")
)]
use frustivpn_hdlc::{hdlc_decode, hdlc_encode, set_need_flag_sequence};

#[cfg_attr(
    windows,
    allow(unused_imports, reason = "only the pppd threads use it")
)]
use crate::config::strerror;
use crate::log::{self, B};
use crate::tunnel::{self, ERR_TLS_AGAIN, PPP_DAEMON, State, TlsErr, Tunnel, c, err_ssl_str, lock};
use crate::{log_debug, log_error, log_info, log_packet, log_warn};

#[cfg_attr(windows, allow(dead_code, reason = "pppd threads only"))]
const PKT_BUF_SZ: usize = 0x1000;
/// Upper bound on the memory held by each packet pool (drop, never block, beyond it).
pub const PKT_POOL_MAX_BYTES: usize = 64 * 1024 * 1024;
/// `sizeof(struct ppp_packet)` without its flexible array: `next` and `len`.
const PACKET_STRUCT_SIZE: usize = 2 * std::mem::size_of::<usize>();
const MAX_DOMAIN_LENGTH: usize = 256;

#[cfg_attr(windows, allow(dead_code, reason = "pppd threads only"))]
const ERR_HDLC_NO_FRAME_FOUND: isize = -2;
#[cfg_attr(windows, allow(dead_code, reason = "pppd threads only"))]
const ERR_HDLC_INVALID_FRAME: isize = -3;
#[cfg_attr(windows, allow(dead_code, reason = "pppd threads only"))]
const ERR_HDLC_BAD_CHECKSUM: isize = -4;

/// `hdlc_find_frame`: the length of the first frame at or after `*start` (which then points at
/// the frame, past its opening flag), or `None` (`ERR_HDLC_NO_FRAME_FOUND`).
pub fn hdlc_find_frame(buffer: &[u8], start: &mut usize) -> Option<usize> {
    let mut s = buffer.get(*start..)?.iter().position(|&b| b == 0x7e)? + *start + 1;
    while s < buffer.len() && buffer[s] == 0x7e {
        s += 1;
    }
    let e = buffer.get(s..)?.iter().position(|&b| b == 0x7e)? + s;
    *start = s;
    Some(e - s)
}

/// What a queued packet costs (the allocation, not only the data).
pub fn pool_packet_cost(len: usize) -> usize {
    PACKET_STRUCT_SIZE + 6 + len
}

/// `struct ppp_packet_pool`: packets are `6-byte header + data`.
pub struct Pool {
    name: &'static str,
    inner: Mutex<PoolInner>,
    new_data: Condvar,
}

#[derive(Default)]
struct PoolInner {
    list: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    dropping: bool,
}

impl Pool {
    pub fn new(name: &'static str) -> Self {
        Pool {
            name,
            inner: Mutex::new(PoolInner::default()),
            new_data: Condvar::new(),
        }
    }

    /// `pool_push`: queue the packet, or drop it when the pool is full. Once dropping, keep
    /// dropping until half the limit has drained.
    pub fn push(&self, packet: Vec<u8>) {
        let cost = pool_packet_cost(packet.len() - 6);
        let (dropped, first_drop, resumed);
        {
            let mut p = lock(&self.inner);
            let limit = if p.dropping {
                PKT_POOL_MAX_BYTES / 2
            } else {
                PKT_POOL_MAX_BYTES
            };
            if p.queued_bytes + cost > limit {
                dropped = true;
                first_drop = !p.dropping;
                resumed = false;
                p.dropping = true;
            } else {
                p.list.push_back(packet);
                p.queued_bytes += cost;
                dropped = false;
                first_drop = false;
                resumed = p.dropping;
                p.dropping = false;
                self.new_data.notify_one();
            }
        }
        if dropped {
            if first_drop {
                log_warn!("{} queue is full, dropping packets.\n", self.name);
            }
        } else if resumed {
            log_warn!(
                "{} queue has drained, accepting packets again.\n",
                self.name
            );
        }
    }

    /// `pool_pop`: wait for a packet; `None` once `stop` is set.
    pub fn pop(&self, stop: &AtomicBool) -> Option<Vec<u8>> {
        let mut p = lock(&self.inner);
        loop {
            if let Some(pkt) = p.list.pop_front() {
                p.queued_bytes -= pool_packet_cost(pkt.len() - 6);
                return Some(pkt);
            }
            if stop.load(Relaxed) {
                return None;
            }
            p = self
                .new_data
                .wait_timeout(p, Duration::from_millis(200))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    pub fn queued_bytes(&self) -> usize {
        lock(&self.inner).queued_bytes
    }

    fn wake_all(&self) {
        self.new_data.notify_all();
    }
}

/// A one-shot semaphore (`sem_pppd_ready`, `sem_if_config`).
#[derive(Default)]
struct Event {
    posted: Mutex<bool>,
    cv: Condvar,
}

impl Event {
    fn post(&self) {
        *lock(&self.posted) = true;
        self.cv.notify_all();
    }

    /// true once posted, false when stopped first.
    fn wait(&self, stop: &AtomicBool) -> bool {
        let mut p = lock(&self.posted);
        while !*p {
            if stop.load(Relaxed) {
                return false;
            }
            p = self
                .cv
                .wait_timeout(p, Duration::from_millis(200))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }
}

/// The stop signal: any thread posts it to ask the main thread to stop everything; it stays
/// set (never drained), so every thread waiting on it wakes up (`pthread_cancel`). On unix it is
/// a pipe so that `poll` can wait on it together with a socket; on Windows a flag that the waits
/// re-check every 50 ms.
struct StopPipe {
    #[cfg(unix)]
    r: std::os::fd::RawFd,
    #[cfg(unix)]
    w: std::os::fd::RawFd,
    flag: AtomicBool,
    #[cfg(windows)]
    posted: AtomicBool,
}

#[cfg(unix)]
impl StopPipe {
    fn new() -> std::io::Result<Self> {
        let mut fds = [0; 2];
        // SAFETY: pipe(2) into a 2-int array.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        for fd in fds {
            // SAFETY: fcntl on the descriptors just created.
            unsafe {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                let fl = libc::fcntl(fd, libc::F_GETFL);
                libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
        }
        Ok(StopPipe {
            r: fds[0],
            w: fds[1],
            flag: AtomicBool::new(false),
        })
    }

    /// `SEM_POST(&sem_stop_io)`.
    fn post(&self) {
        tunnel::wake(self.w);
    }

    /// Has anyone posted? (The pipe stays readable.)
    fn readable(&self) -> bool {
        let mut p = [libc::pollfd {
            fd: self.r,
            events: libc::POLLIN,
            revents: 0,
        }];
        // SAFETY: one valid pollfd, no wait.
        unsafe { libc::poll(p.as_mut_ptr(), 1, 0) == 1 }
    }

    /// Sleeps up to `ms`, ending early when stopped.
    fn nap(&self, ms: i32) {
        let _ = wait_fd(self.r, 0, self, ms);
    }

    /// Blocks until posted (the handle's cancel posts through the pipe).
    fn wait_posted(&self, _handle: &tunnel::Handle) {
        let mut p = [libc::pollfd {
            fd: self.r,
            events: libc::POLLIN,
            revents: 0,
        }];
        // SAFETY: one valid pollfd; EINTR is retried.
        while unsafe { libc::poll(p.as_mut_ptr(), 1, -1) } == -1 && c::errno() == libc::EINTR {}
    }
}

#[cfg(unix)]
impl Drop for StopPipe {
    fn drop(&mut self) {
        // SAFETY: closing our own pipe.
        unsafe {
            libc::close(self.r);
            libc::close(self.w);
        }
    }
}

#[cfg(windows)]
impl StopPipe {
    fn new() -> std::io::Result<Self> {
        Ok(StopPipe {
            flag: AtomicBool::new(false),
            posted: AtomicBool::new(false),
        })
    }

    fn post(&self) {
        self.posted.store(true, Relaxed);
    }

    fn readable(&self) -> bool {
        self.posted.load(Relaxed)
    }

    fn nap(&self, ms: i32) {
        let end = std::time::Instant::now() + std::time::Duration::from_millis(ms as u64);
        while std::time::Instant::now() < end && !self.readable() && !self.flag.load(Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Blocks until posted or the handle is cancelled.
    fn wait_posted(&self, handle: &tunnel::Handle) {
        while !self.readable() && !handle.is_cancelled() {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

/// `poll` for `events` on `fd` and on the stop pipe. `Ok(true)` when `fd` is ready,
/// `Ok(false)` when stopped (or timed out with `timeout_ms >= 0`), `Err(errno)` on failure.
#[cfg(unix)]
fn wait_fd(
    fd: std::os::fd::RawFd,
    events: i16,
    stop: &StopPipe,
    timeout_ms: i32,
) -> Result<bool, i32> {
    loop {
        if stop.flag.load(Relaxed) {
            return Ok(false);
        }
        let mut p = [
            libc::pollfd {
                fd,
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: stop.r,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: two valid pollfd entries.
        let n = unsafe { libc::poll(p.as_mut_ptr(), 2, timeout_ms) };
        if n == -1 {
            let e = c::errno();
            if e == libc::EINTR {
                continue;
            }
            return Err(e);
        }
        if p[1].revents != 0 {
            return Ok(false);
        }
        if n == 0 {
            return Ok(false);
        }
        return Ok(true);
    }
}

/// The same on Windows, in 50 ms slices that re-check the stop flag.
#[cfg(windows)]
fn wait_fd(
    sock: crate::plat::RawSock,
    events: i16,
    stop: &StopPipe,
    timeout_ms: i32,
) -> Result<bool, i32> {
    let end = (timeout_ms >= 0)
        .then(|| std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64));
    loop {
        if stop.flag.load(Relaxed) || stop.readable() {
            return Ok(false);
        }
        match crate::plat::poll_one(sock, events, 50) {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(e) => return Err(e.raw_os_error().unwrap_or(0)),
        }
        if end.is_some_and(|e| std::time::Instant::now() >= e) {
            return Ok(false);
        }
    }
}

/// What the five threads share.
struct Io<'a> {
    t: &'a Tunnel,
    sock: crate::plat::RawSock,
    #[cfg(unix)]
    pty: std::os::fd::RawFd,
    stop: StopPipe,
    pppd_ready: Event,
    if_config: Event,
    ssl_to_pty: Pool,
    pty_to_ssl: Pool,
}

enum ReadErr {
    Cancelled,
    Tls(TlsErr),
}

impl Io<'_> {
    fn stopped(&self) -> bool {
        self.stop.flag.load(Relaxed)
    }

    /// One TLS operation under the lock; `ERR_TLS_CLOSED` when the stream is gone.
    fn tls<R>(
        &self,
        f: impl FnOnce(&mut tunnel::TlsStream) -> Result<R, TlsErr>,
    ) -> Result<R, TlsErr> {
        match lock(&self.t.ssl).as_mut() {
            Some(s) => f(s),
            None => Err(TlsErr::new(tunnel::ERR_TLS_CLOSED)),
        }
    }

    /// Waits for the socket after `ERR_TLS_AGAIN`, outside the lock; false when stopped.
    fn wait_tls(&self, want_read: bool) -> bool {
        let ev = if want_read {
            crate::plat::POLL_IN
        } else {
            crate::plat::POLL_OUT
        };
        // A short timeout re-checks the stop flag and covers state the other thread changed.
        match wait_fd(self.sock, ev, &self.stop, 100) {
            Ok(_) => !self.stopped() && !self.stop_readable(),
            Err(_) => !self.stopped(),
        }
    }

    fn stop_readable(&self) -> bool {
        self.stop.readable()
    }

    /// `safe_ssl_read_all`.
    fn ssl_read_all(&self, buf: &mut [u8]) -> Result<(), ReadErr> {
        let mut n = 0;
        while n < buf.len() {
            match self.tls(|s| tunnel::safe_ssl_read(s, &mut buf[n..])) {
                Ok(k) => n += k,
                Err(e) if e.code == ERR_TLS_AGAIN => {
                    if !self.wait_tls(e.want_read) {
                        return Err(ReadErr::Cancelled);
                    }
                }
                Err(e) => return Err(ReadErr::Tls(e)),
            }
        }
        Ok(())
    }

    /// `pppd_read`: pty bytes → HDLC frames → PPP packets → `pty_to_ssl`.
    #[cfg(unix)]
    fn pppd_read(&self) {
        let mut buf = [0u8; PKT_BUF_SZ];
        let mut first_time = true;
        let mut off_w = 0usize;
        log_debug!("pppd_read thread\n");
        'outer: loop {
            match wait_fd(self.pty, libc::POLLIN, &self.stop, -1) {
                Ok(true) => {}
                Ok(false) => return, // cancelled
                Err(e) => {
                    log_error!("select: {}\n", strerror(e));
                    break;
                }
            }
            // SAFETY: reads into the free tail of `buf` (possibly 0 bytes, as in C).
            let n = unsafe {
                libc::read(
                    self.pty,
                    buf[off_w..].as_mut_ptr().cast(),
                    PKT_BUF_SZ - off_w,
                )
            };
            if n == -1 {
                log_error!("read: {}\n", strerror(c::errno()));
                break;
            } else if n == 0 {
                log_warn!("read returned {}\n", n);
                break;
            } else if first_time {
                // pppd did talk, now we can write to it if we want
                self.pppd_ready.post();
                first_time = false;
            }
            off_w += n as usize;

            let mut off_r = 0usize;
            while let Some(frm_len) = hdlc_find_frame(&buf[..off_w], &mut off_r) {
                let mut packet = vec![0u8; 6 + frm_len];
                let size = hdlc_decode(&buf[off_r..off_r + frm_len], &mut packet[6..]);
                if size < 0 {
                    log_error!(
                        "Failed to decode PPP packet from HDLC frame ({}).\n",
                        match size {
                            ERR_HDLC_BAD_CHECKSUM => "bad checksum",
                            ERR_HDLC_INVALID_FRAME => "invalid frame",
                            _ => "unknown",
                        }
                    );
                    break 'outer;
                }
                packet.truncate(6 + size as usize);
                log_debug!("{} ---> gateway ({} bytes)\n", PPP_DAEMON, size);
                log_packet!("pppd:   ", &packet[6..]);
                self.pty_to_ssl.push(packet);
                off_r += frm_len;
            }
            let _ = ERR_HDLC_NO_FRAME_FOUND;
            // Do not discard remaining data
            if off_r > 0 && off_r < off_w {
                buf.copy_within(off_r..off_w, 0);
            }
            off_w -= off_r;
        }
        self.stop.post();
    }

    /// `pppd_write`: `ssl_to_pty` packets → HDLC → pty.
    #[cfg(unix)]
    fn pppd_write(&self) {
        // Wait for pppd to talk first, otherwise unpredictable
        if !self.pppd_ready.wait(&self.stop.flag) {
            return;
        }
        log_debug!("pppd_write thread\n");
        loop {
            let Some(packet) = self.ssl_to_pty.pop(&self.stop.flag) else {
                return;
            };
            let data = &packet[6..];
            let mut frame = vec![0u8; 9 + 2 * data.len()];
            let len = hdlc_encode(&mut frame, data);
            if len < 0 {
                log_error!("Failed to encode PPP packet into HDLC frame.\n");
                break;
            }
            let len = len as usize;
            let mut written = 0usize;
            while written < len {
                match wait_fd(self.pty, libc::POLLOUT, &self.stop, -1) {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(e) => {
                        // As in C: only the inner loop ends; the packet is dropped.
                        log_error!("select: {}\n", strerror(e));
                        break;
                    }
                }
                // SAFETY: writes from the encoded frame.
                let n = unsafe {
                    libc::write(self.pty, frame[written..len].as_ptr().cast(), len - written)
                };
                if n == -1 {
                    let e = c::errno();
                    if e == libc::EAGAIN {
                        continue;
                    }
                    log_error!("write: {}\n", strerror(e));
                    self.stop.post();
                    return;
                }
                written += n as usize;
            }
        }
        self.stop.post();
    }

    /// `debug_bad_packet`: dump the bad header and whatever follows it.
    fn debug_bad_packet(&self, header: &[u8; 6]) {
        let mut buffer = [0u8; 256];
        buffer[..6].copy_from_slice(header);
        let size = match self.tls(|s| tunnel::safe_ssl_read(s, &mut buffer[6..])) {
            Ok(n) => n,
            Err(e) if e.code == ERR_TLS_AGAIN => 0,
            Err(_) => return,
        } + 6;
        log::do_log_packet("  (hex) ", &buffer[..size]);
        // Printed as-is for front ends: no gateway-made line breaks.
        let raw: Vec<u8> = buffer[..size.min(255)]
            .iter()
            .map(|&b| if log::printable_char(b) { b } else { b'.' })
            .collect();
        crate::log::print_raw(&[b"  (raw) ", &raw[..], b"\n"].concat());
    }

    /// `ssl_read`: TLS records → `ssl_to_pty`; watches IPCP while connecting.
    fn ssl_read(&self) {
        log_debug!("ssl_read thread\n");
        loop {
            let mut header = [0u8; 6];
            match self.ssl_read_all(&mut header) {
                Ok(()) => {}
                Err(ReadErr::Cancelled) => return,
                Err(ReadErr::Tls(e)) => {
                    log_debug!("Error reading from TLS connection ({}).\n", err_ssl_str(&e));
                    break;
                }
            }
            if &header == b"HTTP/1" {
                log_error!(
                    "Could not authenticate to the gateway. Please make sure tunnel mode is allowed by the gateway, check the realm, etc.\n"
                );
                break;
            }
            let total = u16::from_be_bytes([header[0], header[1]]);
            let magic = u16::from_be_bytes([header[2], header[3]]);
            let size = u16::from_be_bytes([header[4], header[5]]);
            if magic != 0x5050 || total < 7 || total - 6 != size {
                log_error!("Received bad header from gateway:\n");
                self.debug_bad_packet(&header);
                break;
            }
            let mut packet = vec![0u8; 6 + usize::from(size)];
            packet[..6].copy_from_slice(&header);
            match self.ssl_read_all(&mut packet[6..]) {
                Ok(()) => {}
                Err(ReadErr::Cancelled) => return,
                Err(ReadErr::Tls(e)) => {
                    log_debug!("Error reading from TLS connection ({}).\n", err_ssl_str(&e));
                    break;
                }
            }
            let data = &packet[6..];
            log_debug!("gateway ---> {} ({} bytes)\n", PPP_DAEMON, data.len());
            log_packet!("gtw:    ", data);
            if self.t.state() == State::Connecting {
                if packet_is_ip_plus_dns(data) {
                    let line = self.set_tunnel_ips(data);
                    log_info!("Got addresses: {}\n", B(&line));
                }
                if packet_is_end_negociation(data) {
                    log_info!("Negotiation complete.\n");
                    self.if_config.post();
                }
            }
            self.ssl_to_pty.push(packet);
        }
        self.stop.post();
    }

    /// `set_tunnel_ips` + the "Got addresses" text.
    fn set_tunnel_ips(&self, d: &[u8]) -> Vec<u8> {
        let mut net = lock(&self.t.net);
        let ip4 = &mut net.ipv4;
        let peerdns = self.t.config.pppd_use_peerdns != 0;
        ip4.ip_addr = u32::from_ne_bytes([d[8], d[9], d[10], d[11]]);
        if d.len() >= 18 && d[12] == 0x81 && peerdns {
            ip4.ns1_addr = u32::from_ne_bytes([d[14], d[15], d[16], d[17]]);
        }
        if d.len() >= 24 && d[18] == 0x83 && peerdns {
            ip4.ns2_addr = u32::from_ne_bytes([d[20], d[21], d[22], d[23]]);
        }
        let mut line = format!(
            "[{}], ns [{}, {}",
            c::inet_ntoa(ip4.ip_addr),
            c::inet_ntoa(ip4.ns1_addr),
            c::inet_ntoa(ip4.ns2_addr)
        )
        .into_bytes();
        if let Some(s) = &ip4.dns_suffix {
            line.extend_from_slice(b"], ns_suffix [");
            let s = tunnel::cut_nul(s);
            line.extend_from_slice(&s[..s.len().min(MAX_DOMAIN_LENGTH)]);
        }
        line.push(b']');
        line
    }

    /// `ssl_write`: `pty_to_ssl` packets → TLS records.
    fn ssl_write(&self) {
        log_debug!("ssl_write thread\n");
        loop {
            let Some(mut packet) = self.pty_to_ssl.pop(&self.stop.flag) else {
                return;
            };
            let len = packet.len() - 6;
            packet[0..2].copy_from_slice(&((6 + len) as u16).to_be_bytes());
            packet[2] = 0x50;
            packet[3] = 0x50;
            packet[4..6].copy_from_slice(&(len as u16).to_be_bytes());
            let r = loop {
                match self.tls(|s| tunnel::safe_ssl_write(s, &packet)) {
                    Err(e) if e.code == ERR_TLS_AGAIN => {
                        // Retry the identical write once the socket is ready.
                        if !self.wait_tls(e.want_read) {
                            return;
                        }
                    }
                    r => break r,
                }
            };
            if let Err(e) = r {
                log_debug!("Error writing to TLS connection ({}).\n", err_ssl_str(&e));
                break;
            }
        }
        self.stop.post();
    }

    /// `if_config`: once IPCP is done, wait up to 60 s for the interface, then bring it up.
    fn if_config(&self) {
        let mut timeout: i64 = 60_000_000; // one minute
        log_debug!("if_config thread\n");
        if !self.if_config.wait(&self.stop.flag) {
            return;
        }
        loop {
            if tunnel::ppp_interface_is_up(self.t) {
                if tunnel::on_ppp_if_up(self.t) != 0 {
                    self.stop.post();
                    return;
                }
                self.t.set_state(State::Up);
                break;
            } else if timeout == 0 {
                log_error!("Timed out waiting for the ppp interface to be UP.\n");
                break;
            }
            log_debug!("if_config: not ready yet...\n");
            timeout -= 200_000;
            self.stop.nap(200);
            if self.stopped() {
                return;
            }
            if self.stop_readable() {
                return;
            }
        }
        if self.t.state() != State::Up {
            self.stop.post();
        }
    }
}

/// The Windows replacements for the two pppd threads: the userspace PPP engine and the
/// Wintun adapter.
#[cfg(windows)]
impl Io<'_> {
    fn send_ppp(&self, frames: Vec<Vec<u8>>) {
        for f in frames {
            let mut packet = vec![0u8; 6];
            packet.extend_from_slice(&f);
            log_packet!("ppp:    ", &packet[6..]);
            self.pty_to_ssl.push(packet);
        }
    }

    fn on_ppp_event(&self, win: &crate::winppp::WinPpp, ev: Option<frustivpn_ppp::Event>) {
        match ev {
            Some(frustivpn_ppp::Event::Up(lease)) => {
                log_info!("PPP negotiated {}.\n", lease.ip);
                if let Err(m) = win.configure(&lease) {
                    log_error!("{}\n", m);
                    self.stop.post();
                }
            }
            Some(frustivpn_ppp::Event::Down) => {
                log_warn!("The gateway ended the PPP link.\n");
                self.stop.post();
            }
            None => {}
        }
    }

    /// Gateway frames in: LCP/IPCP to the engine, IP packets to the adapter.
    fn ppp_thread(&self) {
        let Some(win) = self.t.win.as_ref() else {
            self.stop.post();
            return;
        };
        log_debug!("ppp thread\n");
        let out = lock(&win.engine).start();
        self.send_ppp(out.frames);
        loop {
            let Some(packet) = self.ssl_to_pty.pop(&self.stop.flag) else {
                return;
            };
            let frame = &packet[6..];
            if let Some(ip) = frustivpn_ppp::ip_packet(frame) {
                if win.up.load(Relaxed)
                    && let Ok(mut p) = win.session.allocate_send_packet(ip.len() as u16)
                {
                    p.bytes_mut().copy_from_slice(ip);
                    win.session.send_packet(p);
                }
                continue;
            }
            let out = lock(&win.engine).on_frame(frame);
            self.send_ppp(out.frames);
            self.on_ppp_event(win, out.event);
        }
    }

    /// Adapter packets out: wrapped as PPP IP frames for the gateway.
    fn tun_read(&self) {
        let Some(win) = self.t.win.as_ref() else {
            return;
        };
        log_debug!("tun_read thread\n");
        while let Ok(p) = win.session.receive_blocking() {
            if win.up.load(Relaxed) {
                let mut packet = vec![0u8; 6];
                packet.extend_from_slice(&frustivpn_ppp::ip_frame(p.bytes()));
                self.pty_to_ssl.push(packet);
            }
        }
        // `receive_blocking` fails once the session is shut down; otherwise it is an error.
        if !self.stopped() {
            log_error!("The Wintun adapter stopped delivering packets.\n");
            self.stop.post();
        }
    }

    /// Resends unanswered LCP/IPCP requests once a second.
    fn ppp_tick(&self) {
        let Some(win) = self.t.win.as_ref() else {
            return;
        };
        loop {
            self.stop.nap(1000);
            if self.stopped() || self.stop_readable() {
                return;
            }
            let out = lock(&win.engine).tick();
            self.send_ppp(out.frames);
            self.on_ppp_event(win, out.event);
        }
    }
}

/// IPCP Configure-Ack with an address (and maybe DNS).
pub fn packet_is_ip_plus_dns(d: &[u8]) -> bool {
    d.len() >= 12 && d[0] == 0x80 && d[1] == 0x21 && d[2] == 0x02 && d[6] == 0x03
}

/// IPCP Configure-Request without options, or any Configure-Ack.
pub fn packet_is_end_negociation(d: &[u8]) -> bool {
    (d.len() == 6 && d[0] == 0x80 && d[1] == 0x21 && d[2] == 0x01 && d[4] == 0x00 && d[5] == 0x04)
        || (d.len() >= 12 && d[0] == 0x80 && d[1] == 0x21 && d[2] == 0x02)
}

/// `io_loop`: run the pump until a thread fails or the handle is cancelled. 0, or 1 on a
/// setup failure or a thread that could not be joined.
pub fn io_loop(t: &mut Tunnel) -> i32 {
    let t: &Tunnel = t;
    let Some((sock, ())) = lock(&t.ssl)
        .as_ref()
        .map(|s| (s.get_ref().raw(), s.get_ref().set_nodelay()))
    else {
        return 1;
    };
    set_need_flag_sequence(true); // init_hdlc

    let stop = match StopPipe::new() {
        Ok(s) => s,
        Err(e) => {
            log_debug!("Error creating the stop pipe: {}\n", e);
            return 1;
        }
    };
    let io = Io {
        t,
        sock,
        #[cfg(unix)]
        pty: t.pppd_pty,
        stop,
        pppd_ready: Event::default(),
        if_config: Event::default(),
        ssl_to_pty: Pool::new("gateway-to-pppd"),
        pty_to_ssl: Pool::new("pppd-to-gateway"),
    };
    t.ctl.io_mode.store(true, Relaxed);
    #[cfg(unix)]
    t.handle.set_waker(Some(io.stop.w));
    if t.handle.is_cancelled() {
        io.stop.post();
    }

    let fatal = std::thread::scope(|s| {
        let io = &io;
        #[cfg(unix)]
        let names: &[&'static str] = &[
            "pty_read_thread",
            "pty_write_thread",
            "ssl_read_thread",
            "ssl_write_thread",
            "if_config_thread",
        ];
        #[cfg(windows)]
        let names: &[&'static str] = &[
            "tun_read_thread",
            "ppp_thread",
            "ssl_read_thread",
            "ssl_write_thread",
            "if_config_thread",
            "ppp_tick_thread",
        ];

        let mut handles = Vec::new();
        for (i, name) in names.iter().enumerate() {
            match std::thread::Builder::new()
                .name((*name).into())
                .spawn_scoped(s, move || match i {
                    #[cfg(unix)]
                    0 => io.pppd_read(),
                    #[cfg(unix)]
                    1 => io.pppd_write(),
                    #[cfg(windows)]
                    0 => io.tun_read(),
                    #[cfg(windows)]
                    1 => io.ppp_thread(),
                    #[cfg(windows)]
                    5 => io.ppp_tick(),
                    2 => io.ssl_read(),
                    3 => io.ssl_write(),
                    _ => io.if_config(),
                }) {
                Ok(h) => handles.push((*name, h)),
                Err(e) => {
                    log_debug!("Error creating {}: {}\n", name, e);
                    io.stop.flag.store(true, Relaxed);
                    io.stop.post();
                    return true;
                }
            }
        }

        // Wait for one of the threads (or the handle) to ask termination
        io.stop.wait_posted(&t.handle);
        log_info!("Cancelling threads...\n");
        io.stop.flag.store(true, Relaxed);
        io.stop.post();
        // Unblocks the thread waiting for packets from the adapter.
        #[cfg(windows)]
        if let Some(w) = &t.win {
            w.shutdown();
        }
        io.ssl_to_pty.wake_all();
        io.pty_to_ssl.wake_all();
        io.pppd_ready.cv.notify_all();
        io.if_config.cv.notify_all();
        log_info!("Cleanup, joining threads...\n");
        let mut fatal = false;
        // Joined in the C's order: if_config, ssl_write, ssl_read, pty_write, pty_read.
        for (name, h) in handles.into_iter().rev() {
            if h.join().is_err() {
                log_debug!("Error joining {}: {}\n", name, "the thread panicked");
                fatal = true;
            }
        }
        fatal
    });
    #[cfg(unix)]
    t.handle.set_waker(None);
    t.ctl.io_mode.store(false, Relaxed);
    i32::from(fatal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_frame() {
        let b = [0x7e, 0x7e, 1, 2, 3, 0x7e, 4, 0x7e];
        let mut off = 0;
        assert_eq!(hdlc_find_frame(&b, &mut off), Some(3));
        assert_eq!(off, 2);
        off += 3;
        assert_eq!(hdlc_find_frame(&b, &mut off), Some(1));
        assert_eq!(off, 6);
        off += 1;
        assert_eq!(hdlc_find_frame(&b, &mut off), None);
        assert_eq!(off, 7);
        let mut off = 0;
        assert_eq!(hdlc_find_frame(&[1, 2, 0x7e, 5], &mut off), None);
        assert_eq!(off, 0);
    }

    #[test]
    fn pool_drops_beyond_limit_and_resumes_at_half() {
        let pool = Pool::new("test");
        let stop = AtomicBool::new(false);
        let len = 1 << 20; // 1 MiB packets
        let cost = pool_packet_cost(len);
        let fit = PKT_POOL_MAX_BYTES / cost;
        for _ in 0..fit + 5 {
            pool.push(vec![0u8; 6 + len]);
        }
        assert_eq!(pool.queued_bytes(), fit * cost);
        assert!(lock(&pool.inner).dropping);
        // Draining a few is not enough: still above half, still dropping.
        for _ in 0..3 {
            pool.pop(&stop).unwrap();
        }
        pool.push(vec![0u8; 6 + len]);
        assert_eq!(pool.queued_bytes(), (fit - 3) * cost);
        // Drain below half: the next push is accepted and dropping ends.
        while pool.queued_bytes() + cost > PKT_POOL_MAX_BYTES / 2 {
            pool.pop(&stop).unwrap();
        }
        let before = pool.queued_bytes();
        pool.push(vec![0u8; 6 + len]);
        assert_eq!(pool.queued_bytes(), before + cost);
        assert!(!lock(&pool.inner).dropping);
    }

    #[test]
    fn pool_counts_tiny_packets_by_allocation() {
        assert_eq!(pool_packet_cost(1), PACKET_STRUCT_SIZE + 7);
        let pool = Pool::new("tiny");
        let stop = AtomicBool::new(false);
        pool.push(vec![0u8; 7]);
        assert_eq!(pool.queued_bytes(), pool_packet_cost(1));
        assert_eq!(pool.pop(&stop).map(|p| p.len()), Some(7));
        assert_eq!(pool.queued_bytes(), 0);
    }

    #[test]
    fn pool_pop_returns_none_when_stopped() {
        let pool = Pool::new("stop");
        let stop = AtomicBool::new(true);
        assert_eq!(pool.pop(&stop), None);
    }

    #[test]
    fn ipcp_classification() {
        let ack = [0x80, 0x21, 0x02, 1, 0, 10, 0x03, 6, 10, 0, 0, 1];
        assert!(packet_is_ip_plus_dns(&ack));
        assert!(packet_is_end_negociation(&ack));
        let req = [0x80, 0x21, 0x01, 7, 0x00, 0x04];
        assert!(!packet_is_ip_plus_dns(&req));
        assert!(packet_is_end_negociation(&req));
        assert!(!packet_is_end_negociation(&[0xc0, 0x21, 0x01, 1, 0, 4]));
    }

    #[cfg(unix)]
    #[test]
    fn stop_pipe_wakes_poll() {
        let s = StopPipe::new().unwrap();
        // Nothing ready: times out.
        assert_eq!(wait_fd(s.r, 0, &s, 10), Ok(false));
        s.post();
        let mut fds = [0; 2];
        // SAFETY: pipe(2) fills the 2-element array.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        assert_eq!(wait_fd(fds[0], libc::POLLIN, &s, -1), Ok(false));
        // SAFETY: closing test fds.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn pump_moves_packets_both_ways_and_stops_on_cancel() {
        use crate::config::Config;
        use crate::tunnel::{Handle, cert_digest, ssl_connect};
        use openssl::ssl::{SslAcceptor, SslMethod};
        use std::io::{Read, Write};
        use std::os::fd::IntoRawFd;
        if ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
            .iter()
            .any(|v| std::env::var_os(v).is_some())
        {
            return;
        }
        let (c, k) = crate::http::tests::cert();
        let mut acc = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acc.set_certificate(&c).unwrap();
        acc.set_private_key(&k).unwrap();
        let acc = acc.build();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut s = acc.accept(l.accept().unwrap().0).unwrap();
            // gateway -> pppd: one record with a 4-byte PPP packet
            s.write_all(&[0x00, 0x0a, 0x50, 0x50, 0x00, 0x04, 0xc0, 0x21, 0x09, 0x01])
                .unwrap();
            let mut rec = [0u8; 12];
            s.read_exact(&mut rec).unwrap();
            tx.send(rec).unwrap();
            let mut b = [0u8; 1];
            let _ = s.read(&mut b); // hold the connection until the client goes
        });

        let mut cfg = Config::with_defaults();
        cfg.gateway_host = b"localhost".to_vec();
        cfg.gateway_ip = std::net::Ipv4Addr::LOCALHOST;
        cfg.gateway_port = port;
        cfg.cert_whitelist
            .push(cert_digest(&c).unwrap().into_bytes());
        let handle = Handle::new();
        let mut t = Tunnel::new(cfg, handle.clone());
        struct NoUi;
        impl crate::userinput::Ui for NoUi {
            fn read_password(
                &self,
                _: Option<&[u8]>,
                _: Option<&[u8]>,
                _: &[u8],
                _: usize,
            ) -> Vec<u8> {
                Vec::new()
            }
        }
        assert_eq!(ssl_connect(&mut t, &NoUi), 0);
        let (ours, mut pppd) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        t.pppd_pty = ours.into_raw_fd();

        std::thread::scope(|s| {
            let h = s.spawn(|| io_loop(&mut t));
            // pppd talks first: an HDLC frame with a 6-byte LCP packet
            let pkt = [0xc0, 0x21, 0x05, 0x01, 0x00, 0x04];
            let mut frame = vec![0x7e];
            let mut enc = vec![0u8; 9 + 2 * pkt.len()];
            let n = hdlc_encode(&mut enc, &pkt);
            frame.extend_from_slice(&enc[..n as usize]);
            pppd.write_all(&frame).unwrap();
            // ...reaches the gateway with the 6-byte header
            let rec = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(&rec[..6], &[0x00, 0x0c, 0x50, 0x50, 0x00, 0x06]);
            assert_eq!(&rec[6..], &pkt);
            // and the gateway's packet reaches pppd as an HDLC frame
            pppd.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut got = Vec::new();
            let mut b = [0u8; 64];
            loop {
                let n = pppd.read(&mut b).unwrap();
                got.extend_from_slice(&b[..n]);
                let mut off = 0;
                if let Some(len) = hdlc_find_frame(&got, &mut off) {
                    let mut out = [0u8; 64];
                    let m = hdlc_decode(&got[off..off + len], &mut out);
                    assert_eq!(&out[..m as usize], &[0xc0, 0x21, 0x09, 0x01]);
                    break;
                }
            }
            handle.cancel();
            assert_eq!(h.join().unwrap(), 0);
        });
        // SAFETY: closing the pty stand-in.
        unsafe { libc::close(t.pppd_pty) };
    }
}
