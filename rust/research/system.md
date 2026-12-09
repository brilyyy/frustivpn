# System layer research: pppd spawn, I/O threads, routes/DNS, ifaddrs/sd_notify/syslog

Citation keys: `[C file:line]` = /Volumes/br/dev/openfortivpn/src (read in full for these areas);
`[libc]` = libc-0.2.191 source in ~/.cargo/registry (checked locally); `[nix]` = nix-0.31.4;
`[man X]` = man page on this macOS host; `[uapi]` = torvalds/linux include/uapi/linux/route.h (fetched);
`[fib]` = linux net/ipv4/fib_trie.c (fetched); `[sdn]` = systemd man/sd_notify.xml (fetched).
"UNVERIFIED" = I know it but could not check a primary source here.

## 1. pppd / ppp spawning (tunnel.c)

**Which binary.** Build-time (configure.ac): `HAVE_USR_SBIN_PPPD` (default `/usr/sbin/pppd`; Linux, **macOS**) vs
`HAVE_USR_SBIN_PPP` (FreeBSD only, `/usr/sbin/ppp`); if both exist pppd wins [C configure.ac:275-310]. macOS has
`/usr/sbin/pppd` and no `/usr/sbin/ppp` (checked with ls). Rust: `cfg(target_os="freebsd")` → ppp, else pppd; path
override via `--with-pppd` has no CLI equivalent, so hardcode `/usr/sbin/pppd`. Bail out early if `access(path)` fails [C tunnel.c:186].

**Spawn sequence** [C tunnel.c:170-430]:
1. `slave_stderr = dup(2)` BEFORE forkpty, because forkpty makes the pty slave fd 0/1/2; child restores
   `dup2(slave_stderr, 2)` so pppd's `logfd 2` lands on the real stderr, not the PPP data stream.
2. `forkpty(&amaster, NULL, &termp, NULL)` with termp = zeroed struct except `c_cflag = B9600`, `c_cc[VMIN]=1`,
   `c_cc[VTIME]=0` [C tunnel.c:177-181]. NOT `cfmakeraw`: iflag/oflag/lflag are all 0 (≈raw: no ICANON/ECHO/OPOST/ISIG),
   c_cflag has no CS8 (CSIZE=CS5 on Linux where CS5==0). Replicate exactly: `let mut t: libc::termios = mem::zeroed();
   t.c_cflag = libc::B9600; t.c_cc[libc::VMIN]=1; t.c_cc[libc::VTIME]=0;`. Using the `libc::VMIN/VTIME` consts matters:
   Linux VMIN=6/VTIME=5/NCCS=32, macOS VMIN=16/VTIME=17/NCCS=20, c_cflag is `c_uint` on Linux but `c_ulong` on
   macOS [libc linux_like / bsd/apple `termios`; man termios].
3. Child: (ppp only) argv; (pppd) argv; `close(ssl_socket)`; `execv(argv[0], argv)`; on failure print to stderr, `_exit(1)`.
4. Parent: close slave_stderr; `fcntl(amaster, F_SETFL, flags|O_NONBLOCK)`; save pid + master fd.

**Rust**: `libc::forkpty` exists on Linux (`[libc] unix/linux_like/mod.rs:2242`, glibc/musl, not uclibc) and macOS
(`[libc] unix/bsd/apple/mod.rs:4955`). `nix::pty::forkpty` is `unsafe` and returns `ForkptyResult` [nix pty.rs:351];
saves ~10 lines but pulls nix; raw libc is fine. libutil: on Linux `forkpty` lives in libutil (glibc <2.34 needs `-lutil`;
`libc` crate links it, 2.34+ merged into libc) — UNVERIFIED which glibc, test on the oldest target.
**Fork-safety trap**: after `forkpty` the child may only call async-signal-safe fns. Build all `CString` argv
(`Vec<*const c_char>` NULL-terminated) BEFORE forking; no allocation, no `println!`/log in the child (C logs a warn
in child on close failure — drop that). Close the TLS socket in the child: Rust std sockets are `CLOEXEC` already, so
this is automatic if the socket is created via std/socket2 (not a raw `socket()` without SOCK_CLOEXEC); verify.
Also: Rust sets SIGPIPE to ignore at startup and `exec` keeps SIG_IGN — C does the same on purpose [C tunnel.c:1331],
so nothing to do. The pty-master fd from libc's forkpty is NOT close-on-exec-sensitive (only the child execs).

**argv, pppd** (order matters only for readability; pppd processes left to right):
```
pppd [call <name>]            # --pppd-call: only "pppd call NAME" (rest of options come from /etc/ppp/peers/NAME)
else: pppd 230400 :169.254.2.1 noipdefault ipcp-accept-local noaccomp noauth default-asyncmap nopcomp
      receive-all nodefaultroute nodetach lcp-max-configure 40 mru 1354        [C tunnel.c:247-304]
+ ipcp-accept-remote   if cfg.pppd_accept_remote   (default 1; 0 when built --enable-legacy-pppd = pppd<2.5.0) [C main.c:255-258]
+ usepeerdns           if cfg.pppd_use_peerdns     (default 0; CLI --pppd-use-peerdns=0|1, --pppd-no-peerdns) [C main.c:249]
+ debug logfile <F>    if --pppd-log=F   else  logfd 2   (pppd defaults to fd 1 = the PTY, would corrupt the stream)
+ plugin <F>           --pppd-plugin
+ ipparam <S>          --pppd-ipparam  (also grows: see split routes below)
+ ifname <S>           --pppd-ifname   (also used to match the iface in ppp_interface_is_up)
```
The `-1` in config.c defaults means "unset" (merge logic), main.c overrides to concrete defaults [C config.c:60,73; main.c:249-258].
Config-file keys: `pppd-use-peerdns, pppd-log, pppd-plugin, pppd-ipparam, pppd-ifname, pppd-call,
pppd-accept-remote, ppp-system`; bare `pppd` key is ignored with a warning [C config.c:337-377].
**macOS trap**: Apple's pppd man page lists `call, debug, logfile, lcp-max-configure, nodetach, plugin, receive-all,
usepeerdns, ipparam, logfd, ipcp-accept-remote` but has NO `ifname` option (grep of `man pppd`: only `$IFNAME` env var).
So `--pppd-ifname` on macOS makes pppd exit 2 ("error in processing options"). Gate it with a warning on macOS.
Also macOS's pppd is 2.4-lineage; `ipcp-accept-remote` is present [man pppd line ~345] so the default `1` is OK.
**ppp (FreeBSD)**: argv = `ppp -direct [<ppp-system>]` [C tunnel.c:213-222, 391-395]. Low priority; `cfg(freebsd)`.

**Exit handling** `pppd_terminate` [C tunnel.c:483-571]: `close(master)` (pppd gets SIGHUP/EIO and exits) →
`waitpid(pid,&status,0)` (blocking; on error return -1) →
 * `WIFEXITED`: code 0 → ok. Code **16** ("terminated by SIGINT/SIGTERM/SIGHUP") is mapped to 0 ONLY if the global
   `sig_received` is SIGINT or SIGTERM (user Ctrl+C), else treated as failure; every other code → logged with the
   table of pppd(8) messages (0..19) and returned as-is; code ≥ table size → "unknown exit status". (ppp/sysexits
   table for FreeBSD at codes 0,64,69,70,78,99.)
 * `WIFSIGNALED`: logs "terminated by signal", returns 0 (comment: "should we?").
Rust: `libc::waitpid` loop retrying on EINTR, `libc::WIFEXITED/WEXITSTATUS/WIFSIGNALED/WTERMSIG` [libc].
Do NOT use `std::process::Child` (we fork ourselves). Keep `sig_received` as a global `AtomicI32` readable here.

`ppp_interface_is_up` [C tunnel.c:574-615]: `getifaddrs`; pppd: name contains `--pppd-ifname` OR `"ppp"`, `IFF_UP`, AF_INET addr ==
negotiated IP (compare raw `s_addr`); (ppp/FreeBSD: name contains "tun"). Copies name (ROUTE_IFACE_LEN-1). Local macOS check
shows pppd gives `ppp0` [netstat output]. `strstr` = substring, not equality — keep (e.g. `ppp10`).

## 2. io.c: threads, queues, semaphores, signals

**Five threads** + main [C io.c:673-840]:
| thread | blocks on | does | ends by |
|---|---|---|---|
| `pppd_read` | `select(pty)` + `read` (pty is O_NONBLOCK) | accumulate bytes (4096 buf), `hdlc_find_frame`/`hdlc_decode`, push to `pty_to_ssl`; first read ⇒ `SEM_POST(pppd_ready)` | error/EOF/bad HDLC ⇒ post `stop_io` |
| `pppd_write` | `SEM_WAIT(pppd_ready)` then `pool_pop(ssl_to_pty)` | `hdlc_encode`, then `select(write)`+`write` loop, EAGAIN ⇒ retry | error ⇒ post stop |
| `ssl_read` | TLS read of 6-byte header then body | check "HTTP/1" prefix (tunnel mode refused), magic 0x5050, `total-6==size`; during `STATE_CONNECTING` parse IPCP (`80 21 02 … 03`) for IP/DNS and "end of negotiation" ⇒ `SEM_POST(if_config)`; push to `ssl_to_pty` | error ⇒ post stop |
| `ssl_write` | `pool_pop(pty_to_ssl)` | fill header (len+6 BE, 0x5050, len BE), TLS write, retry while ret==0 | error ⇒ post stop |
| `if_config` | `SEM_WAIT(if_config)` | poll `ppp_interface_is_up` every 200 ms up to 60 s ⇒ `on_ppp_if_up` (routes, DNS, sd_notify READY) ⇒ `state=UP` | timeout/error ⇒ post stop; success: thread just returns (no post) |
Main: set up signals, spawn threads, `SEM_WAIT(stop_io)`, `pthread_cancel` all 5, `pthread_join` all 5 (join failure ⇒ fatal, return 1)
[C io.c:769-830]; then caller (tunnel.c) runs `on_ppp_if_down` (restore routes/DNS, sd_notify STOPPING) and `pppd_terminate` [C tunnel.c:1443-1449].
Also `setsockopt(TCP_NODELAY)` first (measured 4000 vs 1200 kbit/s — keep) [C io.c:~690].

**Queues** [C io.c:118-225]: linked-list pools with mutex+condvar, **byte-bounded, drop-not-block**: `PKT_POOL_MAX_BYTES = 64 MiB`;
cost per packet = `sizeof(struct ppp_packet) + 6 + len`; if `queued+cost > limit` the NEW packet is freed (dropped) and a
single warning logged; hysteresis: once dropping, limit is 32 MiB until a push succeeds (i.e. resume only after drained
to half) with a "has drained" warning. Rationale in the comment: blocking the producer could deadlock the I/O threads;
PPP payloads tolerate loss. **Trap**: `sync_channel` blocks the sender when full, so using `send` changes semantics
(deadlock risk: ssl_read blocked on a full `ssl_to_pty` while pppd_write… is fine, but pppd_read blocked on full `pty_to_ssl`
while the TLS side is stalled stops draining pppd → pppd's pty buffer fills → pppd blocks; and shutdown must unblock it).

**Semaphores**: macOS defines `sem_init` but it is non-functional (per the C header comment "Mac OS X defines sem_init but actually
does not implement them" [C io.c:50]), so under `HAVE_MACH_MACH_H` the C uses Mach `semaphore_create(mach_task_self(), …,
SYNC_POLICY_FIFO, 0)` / `semaphore_wait` / `semaphore_signal` / `semaphore_destroy` [C io.c:44-70]; Linux uses POSIX `sem_*`.
Rust needs neither: all three are one-shot or "wake main" signals.

**Signals** [C io.c:118-127, 237-245, 700-735]: `signal(SIGINT/SIGTERM, sig_handler)`; handler stores `sig_received=signo`
(`volatile sig_atomic_t`) and `SEM_POST(stop_io)`; `signal(SIGHUP, SIG_IGN)`; SIGPIPE ignored in tunnel.c:1331.
On non-macOS, SIGINT/SIGTERM are blocked in the spawned threads (so the main thread takes them) and restored in main
afterwards; on macOS this is skipped ("on osx this prevents the program from being stopped with ctrl-c").
`signal()` on glibc/macOS = BSD semantics = SA_RESTART.

### Proposed Rust design (std only + libc)
* `static SIG_RECEIVED: AtomicI32`. Handler (`extern "C" fn`, installed with `libc::sigaction`, SA_RESTART, no thread masking
  needed): `SIG_RECEIVED.store(sig); libc::write(STOP_W, &1u8, 1)` — only async-signal-safe ops (mpsc/Condvar are NOT).
  `SIGHUP`→`SIG_IGN` via `libc::signal`.
* **Single stop pipe** (`libc::pipe`, both ends CLOEXEC+O_NONBLOCK; macOS has no `pipe2`, use `fcntl`): replaces `sem_stop_io`.
  Any thread that wants shutdown writes one byte (EAGAIN ignored). The pipe is never drained, so it stays readable
  (level-triggered) and EVERY thread can include it in its `poll()` set → this also replaces `pthread_cancel`.
  Main: `poll([stop_r], -1)` (retry EINTR) then `join` all threads; set an `AtomicBool STOP` too for non-poll waits.
* `pppd_ready`, `if_config`: `mpsc::channel::<()>()`; `pppd_write` does `recv()` (use `recv_timeout(200ms)` loop checking STOP);
  `if_config` waits `recv_timeout` loop likewise, then its 200 ms retry loop is `poll([stop_r], 200)` instead of `usleep`
  (so it wakes on shutdown; 300 iterations = 60 s).
* **Packet pools**: `struct Pool { tx: SyncSender<Pkt>, queued: Arc<AtomicUsize>, dropping: Cell<bool> }` (one producer per pool, so
  `dropping` needs no lock). `push`: `cost = size_of::<Pkt>()+6+len; limit = if dropping {32MiB} else {64MiB};
  if queued.load()+cost > limit {drop; warn once} else {queued.fetch_add(cost); match tx.try_send(p){Ok=>…, Err(Full|Disconnected)=>{queued.fetch_sub(cost); drop}}}`.
  Channel capacity: any number ≥ max packets that fit in 64 MiB (≈ 64 MiB / (size_of+6+1)), e.g. 1<<20, so the byte limit is the real bound
  (`sync_channel` allocates lazily? UNVERIFIED — if it preallocates, use ~65536 and also drop on `Full`; that is acceptable since it is stricter).
  `pop`: `rx.recv_timeout(200 ms)` loop checking STOP; `queued.fetch_sub(cost)` on receive. A bare `sync_channel` count bound is NOT the same
  semantics (byte-based, half-drain hysteresis) — keep the AtomicUsize.
* **pty fds**: pppd_read: `poll([pty POLLIN, stop_r POLLIN])`, handle EINTR/EAGAIN (`ErrorKind::Interrupted/WouldBlock`), `read()==0` or `EIO`
  (Linux returns EIO when the slave side closes, macOS returns 0 — [man pty/ UNVERIFIED]) both ⇒ stop. pppd_write: `poll(POLLOUT)` + `write`,
  EAGAIN ⇒ continue (C loop), partial writes tracked (`written` offset).
* **ssl threads**: reads block in the TLS library; to unblock at shutdown call `libc::shutdown(sock, SHUT_RDWR)` on the raw fd from main
  after the stop signal (or give the socket a 200 ms read timeout and re-check STOP). Mind that rustls/OpenSSL objects shared by two
  threads need `Arc<Mutex<>>` or `try_clone` of the socket + split ownership (belongs to the TLS report).
* **Shutdown order** (keeps C semantics): stop ⇒ main joins threads ⇒ `on_ppp_if_down` (routes, DNS, STOPPING=1) ⇒ close pty master ⇒ `waitpid`.
  If any `join` returns Err (thread panic) ⇒ return failure like `fatal`.
* Threads: `std::thread::Builder::new().name(..).spawn`; stack default (2 MiB) is fine — C uses `uint8_t buf[4096]`. Run these threads only after
  `pppd_run` so the fork happens single-threaded-ish (child code is async-signal-safe anyway).

## 3. Routes & DNS (ipv4.c)

**Common flow** [C tunnel.c:112-147,149-168, ipv4.c:742-1088]: `on_ppp_if_up`: `ipv4_drop_wrong_route` (delete an extra `/32` route to
the gateway that pppd/tun may have created through the ppp iface) → if `set_routes`: `ipv4_set_tunnel_routes` → if `set_dns`: add nameservers →
sd_notify READY=1. `on_ppp_if_down`: STOPPING=1 → `ipv4_restore_routes` → remove nameservers.

**Route algorithm** (platform independent, keep):
1. `protect_tunnel_route`: backup default route = lookup 0.0.0.0/0 whose iface is `!<ppp>` (the `!` prefix = "any iface except"); find
   the best route to `gateway_ip/32` not via ppp; add a **host route** `gateway_ip/32` with the same gateway/iface (flags |= RTF_HOST, metric 0).
   `EEXIST` ⇒ warn, `route_to_vpn_is_added=0` (so restore won't delete it). Failure of lookup ⇒ warn "tunnel route protect failed" and continue.
2. If split routes were pushed (XML `<split-tunnel-info><addr ip= mask=>`, plus optional gateway; parsed in http.c:955-975; max
   `MAX_SPLIT_ROUTES`, cap grows by `STEP_SPLIT_ROUTES`): for each, skip if dest == gateway_ip (already protected), set iface=ppp,
   gateway=0 if gw==our tunnel IP, `RTF_GATEWAY` iff gw≠0; add; EEXIST ⇒ info. Also exports env `VPN_ROUTE_DEST_n`, `VPN_ROUTE_MASK_n`,
   `VPN_ROUTE_GATEWAY_n` (setenv no-overwrite) for ip-up scripts, and if pppd_ipparam starts with `"openfortivpn"` appends `,dest/mask/gw`
   to it (pppd only) [C ipv4.c:847-923]. NB `VPN_GATEWAY` env set in tunnel.c get_gateway_host_ip.
3. Else default: `half_internet_routes==0`: delete old default (`def_rt`), add `0.0.0.0/0 dev ppp`; else add `0.0.0.0/1` and `128.0.0.0/1` dev ppp
   (does not touch the existing default).
4. Restore (only if host route was added): delete gateway host route; if neither half-internet nor split: delete ppp default, re-add old default `def_rt`.
   Half/split routes die with the interface.

**Reading the routing table** `ipv4_get_route(rt)` [C ipv4.c:118-600]: find the best match (longest mask ≥ requested, iface filter
`NULL`=any / exact / `!name`=not-this-iface; Linux ties by lowest metric).
* **Linux** (`HAVE_PROC_NET_ROUTE`, autodetected by existence of `/proc/net/route`): read whole file (64 KiB chunks), skip header line, split lines on `\t`:
  `Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT`, all numeric fields hex [C ipv4.c:397-413]. Kernel format string:
  `"%s\t%08X\t%08X\t%04X\t%d\t%u\t%d\t%08X\t%d\t%u\t%u"` [fib fib_trie.c:2993]. **Endianness trap**: addresses are `__be32` printed as host-endian hex,
  i.e. on little-endian `192.168.0.1` appears `0100A8C0`. C parses with `strtoul(...,16)` into `uint32_t` compared with `in_addr.s_addr` (same representation).
  Rust: `u32::from_str_radix(s,16)?` then `Ipv4Addr::from(n.to_ne_bytes())`; never `Ipv4Addr::from(n)` (that is BE).
  Flags `RTF_UP=1,GATEWAY=2,HOST=4` etc [uapi route.h]. The `/proc/net/route` Iface column is padded in the kernel? C uses plain strtok, so iface names are trimmed.
* **macOS/BSD**: no /proc. C runs `popen("<NETSTAT_PATH> -f inet -rn")` (`/usr/sbin/netstat`, else `/usr/bin/netstat`) and parses text:
  skips 1+3 header lines (`Routing tables`, blank, `Internet:`, column header), stops at a line starting `Internet6`; columns
  `Destination Gateway Flags [Refs] [Use] Netif [Expire]` (Refs/Use presence detected by searching header for "Ref"/"Use").
  Destination forms: `default`, `a.b.c.d`, `a.b.c/NN`, `a.b/NN`, `a.b.c` (short forms ⇒ pad with `.0`, mask = 8*dots, or CIDR `NN`);
  Gateway may be `link#N` or a MAC (`inet_aton` fails ⇒ gtw=0); flags is a letter string mapped via a table (U,G,H,S,C,I,g,c, etc.).
  Local sample: `default 192.168.0.1 UGScg en1`, `default link#30 UCSIg ppp0`, `10.99/16 ppp0 USc ppp0` — note the multiple defaults
  with `I`(IFSCOPE)/`g` (not scoped) flags: the C does not filter RTF_IFSCOPE, so on a laptop with several scoped defaults the first
  match wins (UNVERIFIED which). **Recommended Rust**: do NOT scrape netstat; read via a `PF_ROUTE` socket / `sysctl(NET_RT_DUMP)`
  instead [man 4 route; sysctl(3)]. Mark as "later/optional": parity is possible by porting the text parser faithfully (stable, offline-testable
  with fixtures) — recommended for the first port, then replace.

**Adding/deleting** [C ipv4.c:610-731]:
* **Linux** (`HAVE_RT_ENTRY_WITH_RT_DST`): `socket(AF_INET,SOCK_DGRAM,0)`; `ioctl(fd, SIOCADDRT=0x890B / SIOCDELRT=0x890C, &rtentry)` [libc linux_l4re_shared.rs:1206].
  For delete, copies the entry and zeroes metric/mtu/window/irtt first. Errors: C returns "see errno"; caller tests `errno==EEXIST`. Rust: capture
  `io::Error::last_os_error()` immediately after the ioctl (before `close`), and compare `raw_os_error()==Some(EEXIST)`.
  **struct rtentry** [uapi route.h]: `unsigned long rt_pad1; sockaddr rt_dst, rt_gateway, rt_genmask; unsigned short rt_flags; short rt_pad2;
  unsigned long rt_pad3; void *rt_pad4; short rt_metric; char *rt_dev; unsigned long rt_mtu, rt_window; unsigned short rt_irtt;`
  `libc::rtentry` exists only for musl/uclibc (`[libc] linux_like/linux/musl/mod.rs:218`), **not glibc** ⇒ define your own `#[repr(C)]` struct from uapi
  (pad4 = `*mut c_void`; the libc/musl variant uses `[c_short;3]`, same size on LP64). `rt_dev` is a C string pointer that must outlive the ioctl.
  Use `libc::sockaddr_in` written into the `sockaddr` fields (both 16 bytes): `ptr::copy_nonoverlapping` or union; set `sin_family=AF_INET`.
  `RTF_UP` must be set for add (C sets flags via parsed table entry or default 0? it passes the flags from the copied entry; add `RTF_UP` explicitly — **UNVERIFIED**: C route_init leaves flags 0, kernel `rtentry_to_fib_config` ORs RTF_UP implicitly? check by test).
* **macOS/BSD**: `system()` of `/sbin/route -n add|delete (-host|-net) DEST [-netmask MASK] (GW | -interface IFACE)` (`-host` iff RTF_HOST; GW iff RTF_GATEWAY else `-interface`).
  Exit status ignored except `-1`; so `EEXIST` can never be detected on macOS (the C's "exists already" branch is dead there; `route` prints "route: writing to routing socket: File exists" to stderr). Rust: use `std::process::Command::new("/sbin/route")` with separate args (no shell string building — C uses a 128-byte buffer + strcat), check exit status and capture stderr to recognise `File exists`.
  Alternative: write `rt_msghdr` to `socket(PF_ROUTE, SOCK_RAW, AF_INET)` [man 4 route; `[libc] bsd/apple/mod.rs:544 rt_msghdr`, `RTM_ADD=1 RTM_DELETE=2 RTM_GET=4`, `RTM_VERSION=5`, `RTA_DST=1 RTA_GATEWAY=2 RTA_NETMASK=4 RTA_IFP=0x10`]; message = `rt_msghdr` followed by sockaddrs in RTA bit order (DST, GATEWAY, NETMASK, …), each rounded up to 4 bytes (`ROUNDUP`; sa_len=0 ⇒ 4) — [man 4 route fields; the exact rounding rule UNVERIFIED here, from XNU/route.c]; `rtm_msglen` must equal the total; reply is read on the same socket matching `rtm_pid`/`rtm_seq`; kernel errors via `rtm_errno` (EEXIST) [man 4 route:83]. `-interface` ⇒ gateway sockaddr is `sockaddr_dl` with iface index. Not worth it for v1; use `/sbin/route`.
  Scoped routes: macOS `route` has `-ifscope` [man route:94]; C never uses it. Keep parity.

**Gateway host-route trap**: `ipv4_protect_tunnel_route` runs even if split routes exist; failures are warnings, not fatal.

**DNS** [C ipv4.c:1099-1438]. Preconditions: `set_dns`; nameservers/suffix parsed from the XML (`<dns ip=…>` first two, `domain=` suffix; `;`→space) — or from IPCP when pppd_use_peerdns.
* **Linux with resolvconf** (`HAVE_RESOLVCONF` at build + runtime `--use-resolvconf` [default `USE_RESOLVCONF`] + `access(RESOLVCONF_PATH)`):
  `popen("<resolvconf> -a \"<iface>.openfortivpn\"", "w")` and write lines `nameserver X`, `nameserver Y`, `search <suffix>` to its stdin; on teardown
  `system("<resolvconf> -d \"<iface>.openfortivpn\"")`. `RESOLVCONF_PATH` found by `AC_PATH_PROG` in `$PATH:/sbin:/usr/sbin`
  (`/sbin/resolvconf` typical). Rust: `Command::new(path).args(["-a", &format!("{iface}.openfortivpn")]).stdin(piped)` — no shell, no quoting.
* **Direct edit** (fallback and the **only** path on macOS: there is no resolvconf, `/sbin/resolvconf` absent here): open `/etc/resolv.conf` `r+`, read all;
  for each of `nameserver <ns1>`, `nameserver <ns2>`, `search <suffix>` check if an identical line exists (exact `strcmp`, line-wise) and remember
  `*_was_there` (1 present, 0 not, -1 not applicable); `rewind`; write the **missing** new lines FIRST, then the old content (VPN servers go on top);
  restore: reopen with truncate (`freopen "w"`) and write back every line except those it added (`was_there==0`) [C ipv4.c:1360-1436]. Non-atomic, in-place
  rewrite (keep: `/etc/resolv.conf` may be a symlink or bind mount — `rename()` would replace it).
  Note `search` line uses the "domain;domain" list converted to spaces on add but NOT on delete (C asymmetry: delete compares the unconverted suffix, so
  a multi-domain suffix is never removed — latent C bug; decide to fix, report it).
  **macOS semantic trap**: `/etc/resolv.conf` is generated by `configd` (symlink to `/var/run/resolv.conf`) and is not read by the system resolver
  (mDNSResponder uses SystemConfiguration); editing it does little. pppd on macOS applies DNS itself when `usepeerdns`. [my assessment from macOS
  behaviour, UNVERIFIED here] ⇒ macOS DNS parity = "do exactly what C does"; real support needs `scutil`/SystemConfiguration (future).

**Commands/files touched, complete list**: Linux — `/proc/net/route` (r), `ioctl SIOCADDRT/SIOCDELRT` on an AF_INET dgram socket, `/etc/resolv.conf` (rw) or
`resolvconf -a/-d <iface>.openfortivpn`, `pppd`, notify socket. macOS — `/usr/sbin/netstat -f inet -rn`, `/sbin/route -n add|delete`,
`/etc/resolv.conf`, `/usr/sbin/pppd`, no sd_notify. FreeBSD — same as macOS but `/usr/sbin/ppp`.

## 4. getifaddrs, sd_notify, syslog

**getifaddrs** (tunnel.c:574 only; also `net/if.h` for `IFF_UP`): `libc::getifaddrs(&mut ptr)`/`freeifaddrs` [libc bsd/mod.rs:607 etc.] or the safe
`nix::ifaddrs::getifaddrs()` iterator [nix ifaddrs.rs:172] (feature `ifaddrs`) — nix saves ~25 unsafe lines here and handles `ifa_addr == NULL`
(**trap**: C checks `ifa_addr &&`; entries without an address exist, e.g. some tun/link). `ifa_flags` is `c_uint` Linux, `u_int` macOS (`IFF_UP=0x1`
both). AF_INET sockaddr via `sockaddr_in.sin_addr.s_addr` (network order); compare against the negotiated address bytes. Struct layout differs:
BSD `sockaddr` has `sa_len` first byte + `sa_family: u8`; Linux has `sa_family: u16` only — never cast through a hand-written struct, use libc's
per-OS types (`libc::sockaddr_in`), and for macOS note `sockaddr_dl` for `AF_LINK` entries (same name appears once per family).

**sd_notify** (Linux only, `HAVE_SYSTEMD` / libsystemd): `sd_notify(0,"READY=1")` after tunnel up; `"STOPPING=1"` at teardown [C tunnel.c:143,152].
Protocol [sdn]: env `$NOTIFY_SOCKET`; if its first char is `/` or `@` it is an AF_UNIX path or Linux abstract-namespace socket (`@` ⇒ replace by NUL as
`sun_path[0]`; address length = `offsetof(sun_path)+len`, **not** `sizeof(sockaddr_un)`); send ONE `SOCK_DGRAM` (the systemd man says datagram) containing
`READY=1` (newline-separated `KEY=VALUE` list). `vsock:` prefixes exist; ignore. `sd_notify(0,…)` keeps `$NOTIFY_SOCKET` set (unset_environment=0) [sdn:105 about unset flag].
Not set ⇒ return silently (0). Rust: ~20 lines with `std::os::unix::net::UnixDatagram::unbound()` + `send_to` (path) ; for `@` abstract use
`std::os::linux::net::SocketAddrExt::from_abstract_name` (stable since 1.70) — Linux-only, behind `cfg(target_os="linux")`. No libsystemd needed;
SCM_CREDENTIALS is added by the kernel/sender automatically for a unix dgram only if requested — systemd does not require it from the client for
`NotifyAccess=main/all` (it uses SO_PASSCRED on receiver side) [sdn:583-586; the receiver-side detail UNVERIFIED].
Type=notify unit file lives in the repo's systemd dir; behaviour on macOS: none (cfg out).

**syslog** [C log.c:77-82,113-155]: `set_syslog(use_syslog)` ⇒ `openlog("openfortivpn", LOG_PID, LOG_DAEMON)`; every message ⇒ `vsyslog(prio, fmt)`;
prio map: error/mute→LOG_ERR, warn→LOG_WARNING, info→LOG_INFO, debug*→LOG_DEBUG; when syslog is on the stderr/stdout output is suppressed.
Rust: `libc::openlog(ident, LOG_PID, LOG_DAEMON)` + `libc::syslog(prio, b"%s\0", msg.as_ptr())` [libc unix/mod.rs:2169,2173]. **Traps**: (1) never pass a
user string as the format (log injection / `%n`); always `"%s"`. (2) `openlog` stores the `ident` POINTER, not a copy ⇒ must be `'static` (`c"openfortivpn"`
or a leaked CString). (3) messages with interior NUL need stripping. (4) `LOG_*` constants are identical across Linux/macOS. The `log` crate has
`syslog` adapters, but 20 lines with libc is simpler and keeps the dependency list short.

## Semantic traps (consolidated)
1. **forkpty child**: only async-signal-safe code, pre-built argv; restore stderr with dup/dup2 as the C does; CLOEXEC on TLS socket.
2. **termios**: zeroed + B9600/VMIN=1/VTIME=0, not `cfmakeraw`; field widths/NCCS/VMIN index differ per OS — use `libc::` consts and `mem::zeroed`.
3. `ifname` option missing in Apple's pppd; `ipcp-accept-remote` default 1 vs legacy 0; `usepeerdns` default 0.
4. Exit code 16 ⇒ success only if SIGINT/SIGTERM was received; blocking `waitpid` after closing the pty master; EINTR retry.
5. Queue is **byte-bounded drop with 64/32 MiB hysteresis**, not a blocking bounded channel.
6. `pthread_cancel` has no Rust equivalent ⇒ stop pipe + `poll` + `shutdown(2)`; handler may only call `write`/atomic store.
7. macOS: `sem_init` is a stub ⇒ irrelevant in Rust; no `pipe2` ⇒ `pipe`+`fcntl(FD_CLOEXEC, O_NONBLOCK)`; no `/proc/net/route` ⇒ netstat parse.
8. `/proc/net/route` hex is **host-endian** of a big-endian address; mask semantics (`mask >= requested`, `!iface` filter) must be ported verbatim.
9. glibc `libc::rtentry` missing; define from uapi (`rt_pad4` is a pointer, `rt_dev` pointer must outlive the call, `rt_flags: u16`, `rt_metric: i16`).
10. errno: read `last_os_error()` before any other syscall (`close`, log); EEXIST ⇒ benign for adds; macOS via `route` command has no errno (parse stderr).
11. resolv.conf edit is in-place, order-sensitive and `search` removal asymmetry; macOS ignores `/etc/resolv.conf` for most resolution.
12. `strstr` iface matching ("ppp" substring), `inet_ntoa`'s static buffer (use `Ipv4Addr`), `setenv(...,0)` no-overwrite for `VPN_ROUTE_*`.
13. Linux `read()` on pty master returns EIO after pppd exits; macOS returns 0 ⇒ treat both as EOF (UNVERIFIED).
14. `syslog` ident pointer lifetime and `%s` format; sd_notify abstract socket address length.

## Table: C function → Rust approach → per-OS note
| C | Rust | Per-OS / note |
|---|---|---|
| `pppd_run` (`forkpty`, termios, `execv`) | `libc::forkpty` (+ prebuilt `CString` argv), `unsafe` child branch, `libc::execv`, `_exit` | Linux & macOS both have `libc::forkpty`; FreeBSD `ppp -direct`; `ifname` unsupported on Apple pppd |
| `ofv_append_varr` argv builder | `Vec<CString>` + `Vec<*const c_char>` | build before fork |
| `pppd_terminate` | `close(master)`, `waitpid` loop (EINTR), `WIFEXITED/WEXITSTATUS`, 16-mapping with `SIG_RECEIVED` | message table is pppd(8) (Linux/mac) or sysexits (FreeBSD ppp) |
| `ppp_interface_is_up` | `nix::ifaddrs::getifaddrs` or `libc::getifaddrs`; substring `ppp` + `IFF_UP` + AF_INET equal | NULL `ifa_addr`; `sa_len` on BSD |
| `io_loop` + 5 pthreads | `std::thread` ×5, stop pipe + `poll`, join all | no signal masking needed; macOS no `pipe2` |
| `pool_push/pool_pop` (64 MiB drop, 32 MiB resume) | `sync_channel` (large cap) + `AtomicUsize` bytes + `try_send`, producer-local `dropping`; `recv_timeout` | not equal to a blocking bounded channel |
| `SEM_*` (Mach sem on macOS / POSIX sem) | `mpsc::channel::<()>` for ready/if_config; stop pipe for stop_io | macOS `sem_init` unusable — avoided entirely |
| `sig_handler`, `signal()` | `libc::sigaction` (SA_RESTART) handler: `AtomicI32` + `write(pipe)`; `SIGHUP` ignore | handler async-signal-safe only |
| `pthread_cancel` | stop pipe/`shutdown(2)`/`recv_timeout` | cooperative |
| `ipv4_get_route` (Linux) | read `/proc/net/route`, split `\t`, hex → `Ipv4Addr::from(n.to_ne_bytes())` | host-endian; metric tie-break only on Linux |
| `ipv4_get_route` (mac/BSD) | parse `/usr/sbin/netstat -f inet -rn` (fixture tests) or later PF_ROUTE/sysctl | partial CIDR, `link#N`, `default`, flags letters, `Internet6` stop |
| `ipv4_set_route`/`ipv4_del_route` Linux | own `#[repr(C)] rtentry`, `ioctl(SIOCADDRT 0x890B / SIOCDELRT 0x890C)` on AF_INET dgram socket | not in libc for glibc; keep `rt_dev` alive; zero metric/mtu/window/irtt on delete |
| same, mac/BSD | `Command::new("/sbin/route").args(["-n","add","-net"|"-host",dst,"-netmask",mask,gw|"-interface",if])` | detect EEXIST from stderr; no shell |
| `ipv4_drop_wrong_route`, `protect_tunnel_route`, `set_default_routes`, `set_split_routes`, `restore_routes` | straight port over a `Route {dest,mask,gw,iface:Option<String>,flags,metric}` | `!iface` negation filter; host route `/32` to gateway; half-internet `/1` pair |
| `ipv4_add_split_vpn_route` + env `VPN_ROUTE_*` + ipparam append | `std::env::set_var` (only before threads, or avoid) + `String` push | `set_var` is `unsafe` in edition 2024 — set before spawning threads |
| `ipv4_add/del_nameservers…` (resolvconf) | `Command` `resolvconf -a|-d <if>.openfortivpn`, stdin lines | Linux only (path from `$PATH:/sbin:/usr/sbin`) |
| same (direct) | in-place `/etc/resolv.conf` edit, `*_was_there` tri-state | macOS: file mostly ignored by resolver; keep parity |
| `sd_notify` | `UnixDatagram` to `$NOTIFY_SOCKET` (`/path` or `@abstract`) | `cfg(linux)` only |
| `set_syslog`/`vsyslog` | `libc::openlog` (static ident) + `libc::syslog(prio, "%s", msg)` | same constants on Linux/macOS |
| `get_gateway_host_ip` (`getaddrinfo`, AF_INET, `setenv VPN_GATEWAY`) | `ToSocketAddrs` filtered to V4 | env no-overwrite |
