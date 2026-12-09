//! ipv4.c: routes and DNS. Table parsing, split-route records and the resolv.conf text edits are
//! `frustivpn_ipv4` (gated against the C); this module does the I/O around them: reading the
//! routing table (`/proc/net/route` on Linux, `netstat -f inet -rn` on macOS), adding/deleting
//! routes (`SIOCADDRT`/`SIOCDELRT` on Linux, `/sbin/route` on macOS), `VPN_ROUTE_*`, the
//! resolv.conf file or `resolvconf`, and the route policy of `ipv4_set_tunnel_routes`.

use std::cell::Cell;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use frustivpn_ipv4::{self as ip, RTF_GATEWAY, RTF_HOST};
pub use frustivpn_ipv4::{
    CRASH, ERR_IPV4_NO_MEM, ERR_IPV4_NO_SUCH_ROUTE, ERR_IPV4_PERMISSION, ERR_IPV4_PROC_NET_ROUTE,
    ERR_IPV4_SEE_ERRNO, MAX_DOMAIN_LENGTH, Route,
};

use crate::config::{Config, strerror};
use crate::log::B;
use crate::tunnel::c;
use crate::{log_debug, log_error, log_info, log_warn};

#[cfg_attr(windows, allow(dead_code, reason = "resolv.conf is unix-only"))]
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// `struct ipv4_config`. Addresses are `in_addr.s_addr` values (network byte order in memory).
#[derive(Clone, Debug, Default)]
pub struct Ipv4Config {
    pub ip_addr: u32,
    pub ns1_addr: u32,
    pub ns2_addr: u32,
    pub dns_suffix: Option<Vec<u8>>,
    pub ns1_was_there: i32,
    pub ns2_was_there: i32,
    pub dns_suffix_was_there: i32,
    pub route_to_vpn_is_added: bool,
    pub def_rt: Route,
    pub gtw_rt: Route,
    pub ppp_rt: Route,
    pub split_rt: Vec<Route>,
}

thread_local! {
    /// The `errno` an `ERR_IPV4_SEE_ERRNO` refers to, captured right after the failing call.
    static ERRNO: Cell<i32> = const { Cell::new(0) };
}

#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only used on Linux")
)]
fn see_errno() -> i32 {
    ERRNO.with(|e| e.set(c::errno()));
    ERR_IPV4_SEE_ERRNO
}

fn last_errno() -> i32 {
    ERRNO.with(Cell::get)
}

/// `err_ipv4_str`.
pub fn err_ipv4_str(code: i32) -> String {
    ip::err_ipv4_str(code).map_or_else(|| strerror(last_errno()), str::to_string)
}

fn is_eexist(ret: i32) -> bool {
    ret == ERR_IPV4_SEE_ERRNO && last_errno() == libc::EEXIST
}

/// `ipv4_show_route` text.
fn show_owned(r: &Route) -> String {
    String::from_utf8_lossy(&ip::show_route(r)).into_owned()
}

fn s_addr(text: &str) -> u32 {
    ip::inet_addr(text.as_bytes())
}

// ------------------------------------------------------------------------- the route table

/// The routing table text, or an error code (the route then stays zeroed, as in C).
#[cfg(target_os = "linux")]
fn read_route_table() -> Result<Vec<u8>, i32> {
    let mut f = std::fs::File::open("/proc/net/route").map_err(|e| {
        ERRNO.with(|x| x.set(e.raw_os_error().unwrap_or(0)));
        ERR_IPV4_SEE_ERRNO
    })?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).map_err(|e| {
        ERRNO.with(|x| x.set(e.raw_os_error().unwrap_or(0)));
        ERR_IPV4_SEE_ERRNO
    })?;
    Ok(buf)
}

#[cfg(windows)]
fn read_route_table() -> Result<Vec<u8>, i32> {
    crate::winnet::route_table_text().inspect_err(|&e| ERRNO.with(|x| x.set(e)))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn read_route_table() -> Result<Vec<u8>, i32> {
    const NETSTAT_PATH: &str = "/usr/sbin/netstat";
    if !Path::new(NETSTAT_PATH).exists() {
        log_error!("{}: {}.\n", NETSTAT_PATH, strerror(libc::ENOENT));
        return Err(1);
    }
    log_debug!("netstat_path: {}\n", NETSTAT_PATH);
    let out = std::process::Command::new(NETSTAT_PATH)
        .args(["-f", "inet", "-rn"])
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|e| {
            ERRNO.with(|x| x.set(e.raw_os_error().unwrap_or(0)));
            ERR_IPV4_SEE_ERRNO
        })?;
    if !out.status.success() {
        log_warn!("Could not close netstat pipe ({}).\n", strerror(0));
    }
    Ok(out.stdout)
}

/// `ipv4_get_route`: the best route to `route.dest/route.mask` (iface filter: `None` = any,
/// `name`, or `!name` = any other). 0 when found.
fn ipv4_get_route(route: &mut Route) -> i32 {
    log_debug!("ip route show {}\n", show_owned(route));
    #[cfg(test)]
    let faked = fake::TABLE.with(|t| t.borrow().clone());
    #[cfg(not(test))]
    let faked: Option<Vec<u8>> = None;
    let table = match faked.map_or_else(read_route_table, Ok) {
        Ok(t) => t,
        Err(code) => {
            route.dest = 0;
            route.mask = 0;
            route.gtw = 0;
            return code;
        }
    };
    let ret = if cfg!(any(target_os = "linux", windows)) {
        ip::get_route_proc(&table, route)
    } else {
        if crate::log::loglevel() >= crate::log::OFV_LOG_DEBUG_DETAILS {
            for line in netstat_details(&table, route) {
                crate::log_debug_details!("{}", line);
            }
        }
        ip::get_route_netstat(&table, route)
    };
    match ret {
        ERR_IPV4_PROC_NET_ROUTE if table.is_empty() => log_debug!("Routing table is empty.\n"),
        ERR_IPV4_PROC_NET_ROUTE => log_debug!("Routing table is malformed.\n"),
        ERR_IPV4_NO_SUCH_ROUTE => log_debug!("Route not found.\n"),
        // Intended difference: where the C would crash on a malformed table, say so instead.
        CRASH => log_error!("Could not parse the routing table.\n"),
        _ => {}
    }
    ret
}

// shortcut: duplicates ipv4-rs's netstat walk for the log only; remove once frustivpn_ipv4::get_route_netstat
// returns its ordered log events (lines, hex values, matches) and core just prints them.
/// The `log_debug_details` lines the C's netstat parser prints for each line of the table, with
/// `- route matches` where the line becomes the best match so far. The route itself comes from
/// `frustivpn_ipv4::get_route_netstat`; this replays the same walk for the log only, and stops
/// where that walk faults (the C would crash there).
pub fn netstat_details(table: &[u8], query: &Route) -> Vec<String> {
    let mut out = Vec::new();
    let find = |from: usize| {
        table
            .get(from..)
            .and_then(|t| t.iter().position(|&c| c == b'\n'))
            .map(|p| p + from)
    };
    let (Some(nl), true) = (find(0), !table.is_empty()) else {
        return out;
    };
    let Some(s3) = find(nl + 1)
        .and_then(|s1| find(s1 + 1))
        .and_then(|s2| find(s2 + 1))
    else {
        return out;
    };
    let has = |n: &[u8]| table.windows(n.len()).any(|w| w == n);
    let (have_ref, have_use) = (has(b"Ref"), has(b"Use"));
    let (rtdest, rtmask) = (query.dest, query.mask);
    let mut best = Route {
        iface: query.iface.clone(),
        ..Route::default()
    };
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    for line in table[s3..].split(|&c| c == b'\n').filter(|l| !l.is_empty()) {
        out.push("\n".to_string());
        out.push(format!("line: {}\n", text(line)));
        let mut toks = line.split(|&c| c == b' ').filter(|t| !t.is_empty());
        let Some(first) = toks.next() else { break };
        if first.starts_with(b"Internet6") {
            break;
        }
        out.push(format!("- Destination: {}\n", text(first)));
        let (dest, mask);
        if first.starts_with(b"default") {
            dest = 0;
            mask = 0;
        } else {
            let mut d = u32::MAX;
            let mut m = u32::MAX;
            let mut tmp: Vec<u8> = Vec::new();
            let mut is_mask_set = false;
            if first.contains(&b'/') {
                let Some(a) = first.iter().position(|&c| c != b'/') else {
                    break;
                };
                let Some(e) = first[a..].iter().position(|&c| c == b'/').map(|p| p + a) else {
                    break;
                };
                tmp = first[a..e].to_vec();
                let cidr = ip::strtoul(first.get(e + 1..).unwrap_or(&[]), 10).0 as u32;
                m = 0xffff_ffffu32.wrapping_shl(32u32.wrapping_sub(cidr));
                is_mask_set = true;
            } else if ip::inet_aton(first).is_some() {
                tmp = first.to_vec();
            }
            let dot_count = tmp.iter().skip(1).filter(|&&c| c == b'.').count() as i32;
            for _ in dot_count..3 {
                tmp.extend_from_slice(b".0");
            }
            if let Some(a) = ip::inet_aton(&tmp) {
                d = a;
            }
            if !is_mask_set {
                m = 0xffff_ffffu32.wrapping_shl(32i32.wrapping_sub((dot_count + 1) * 8) as u32);
            }
            dest = d;
            mask = m.swap_bytes();
        }
        out.push(format!("- Destination IP Hex: {dest:x}\n"));
        out.push(format!("- Destination Mask Hex: {mask:x}\n"));
        let Some(gw) = toks.next() else { break };
        if let Some(g) = ip::inet_aton(gw) {
            out.push(format!("- Gateway Mask Hex: {g:x}\n"));
        }
        if toks.next().is_none() {
            break; // flags
        }
        if have_ref {
            toks.next();
        }
        if have_use {
            toks.next();
        }
        let iface = toks.next();
        out.push(format!(
            "- Interface: {}\n",
            iface.map_or_else(|| "(null)".to_string(), text)
        ));
        let in_range =
            (dest & mask) == (rtdest & rtmask & mask) && mask >= best.mask && mask <= rtmask;
        let iface_ok = in_range
            && match &best.iface {
                None => true,
                Some(ri) => match iface {
                    None => break, // strcmp(NULL): the C crashes
                    Some(i) => {
                        i == ri.as_slice() || (!ri.is_empty() && ri[0] == b'!' && i != &ri[1..])
                    }
                },
            };
        if iface_ok {
            out.push("- route matches\n".to_string());
            best.dest = dest;
            best.mask = mask;
            let Some(i) = iface else { break };
            best.iface = Some(i.to_vec());
        }
    }
    out
}

/// Test seam: a routing table to read instead of the system's, and the route changes recorded
/// as `/sbin/route` command lines instead of being made. Active while `TABLE` is set.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        pub static TABLE: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
        pub static CALLS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    pub fn record(r: &Route, verb: &str) -> bool {
        if TABLE.with(|t| t.borrow().is_none()) {
            return false;
        }
        let (args, _) = route_command(r, verb);
        let argv: Vec<String> = args
            .iter()
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        CALLS.with(|c| {
            c.borrow_mut()
                .push(format!("/sbin/route {}", argv.join(" ")))
        });
        true
    }
}

// -------------------------------------------------------------------- adding and deleting

#[cfg(target_os = "linux")]
mod rt {
    use super::*;
    use std::ffi::{CString, c_char, c_short, c_ulong, c_ushort, c_void};

    /// `struct rtentry` of linux/route.h (glibc's libc crate lacks it).
    #[repr(C)]
    struct RtEntry {
        rt_pad1: c_ulong,
        rt_dst: libc::sockaddr,
        rt_gateway: libc::sockaddr,
        rt_genmask: libc::sockaddr,
        rt_flags: c_ushort,
        rt_pad2: c_short,
        rt_pad3: c_ulong,
        rt_pad4: *mut c_void,
        rt_metric: c_short,
        rt_dev: *mut c_char,
        rt_mtu: c_ulong,
        rt_window: c_ulong,
        rt_irtt: c_ushort,
    }

    fn sa(addr: u32) -> libc::sockaddr {
        // SAFETY: sockaddr_in and sockaddr are both 16 bytes of plain data.
        unsafe {
            let mut s: libc::sockaddr_in = std::mem::zeroed();
            s.sin_family = libc::AF_INET as libc::sa_family_t;
            s.sin_addr.s_addr = addr;
            std::ptr::from_ref(&s).cast::<libc::sockaddr>().read()
        }
    }

    /// `ioctl(SIOCADDRT/SIOCDELRT)` on an AF_INET datagram socket.
    pub fn ioctl_route(r: &Route, del: bool) -> i32 {
        let dev = r
            .iface
            .as_ref()
            .map(|i| CString::new(crate::tunnel::cut_nul(i)).unwrap_or_default());
        let mut e = RtEntry {
            rt_pad1: 0,
            rt_dst: sa(r.dest),
            rt_gateway: sa(r.gtw),
            rt_genmask: sa(r.mask),
            rt_flags: r.flags,
            rt_pad2: 0,
            rt_pad3: 0,
            rt_pad4: std::ptr::null_mut(),
            rt_metric: if del { 0 } else { r.metric },
            rt_dev: dev
                .as_ref()
                .map_or(std::ptr::null_mut(), |d| d.as_ptr().cast_mut()),
            #[allow(
                trivial_numeric_casts,
                reason = "c_ulong is u64 on 64-bit Linux but u32 on 32-bit"
            )]
            rt_mtu: if del { 0 } else { r.mtu as c_ulong },
            #[allow(
                trivial_numeric_casts,
                reason = "c_ulong is u64 on 64-bit Linux but u32 on 32-bit"
            )]
            rt_window: if del { 0 } else { r.window as c_ulong },
            rt_irtt: if del { 0 } else { r.irtt },
        };
        // SAFETY: plain socket call.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return see_errno();
        }
        let req = if del { 0x890C } else { 0x890B }; // SIOCDELRT / SIOCADDRT
        // SAFETY: the kernel reads a struct rtentry; `dev` outlives the call.
        let ret = unsafe { libc::ioctl(fd, req, &mut e) };
        let code = if ret == -1 { see_errno() } else { 0 };
        // SAFETY: closing our socket.
        if unsafe { libc::close(fd) } != 0 {
            log_warn!(
                "Could not close socket for {} route ({}).\n",
                if del { "deleting" } else { "setting" },
                strerror(c::errno())
            );
        }
        code
    }
}

/// The `/sbin/route` arguments and the command line the C logs (128-byte buffer).
pub fn route_command(r: &Route, verb: &str) -> (Vec<Vec<u8>>, String) {
    let mut args: Vec<Vec<u8>> = vec![b"-n".to_vec(), verb.as_bytes().to_vec()];
    let mut cmd = format!("/sbin/route -n {verb} ");
    let host = r.flags & RTF_HOST != 0;
    args.push(if host {
        b"-host".to_vec()
    } else {
        b"-net".to_vec()
    });
    cmd += if host { "-host " } else { "-net " };
    let dest = c::inet_ntoa(r.dest);
    cmd += &dest;
    args.push(dest.into_bytes());
    if !host {
        let mask = c::inet_ntoa(r.mask);
        cmd += " -netmask ";
        cmd += &mask;
        args.push(b"-netmask".to_vec());
        args.push(mask.into_bytes());
    }
    if r.flags & RTF_GATEWAY != 0 {
        let gw = c::inet_ntoa(r.gtw);
        cmd += " ";
        cmd += &gw;
        args.push(gw.into_bytes());
    } else {
        cmd += " -interface ";
        let iface = r.iface.as_deref().unwrap_or(b"");
        let room = 127usize.saturating_sub(cmd.len());
        let iface = &iface[..iface.len().min(room)];
        cmd += &String::from_utf8_lossy(iface);
        args.push(b"-interface".to_vec());
        args.push(iface.to_vec());
    }
    (args, cmd)
}

/// Intended difference: the C builds a shell command line for `system()`; this runs
/// `/sbin/route` directly with the same arguments (no shell, so no quoting issues). The exit
/// status is ignored as in C.
#[cfg(windows)]
fn route_cmd(r: &Route, verb: &str) -> i32 {
    log_debug!("route {}\n", crate::winnet::route_args(r, verb).join(" "));
    match crate::winnet::route_exec(r, verb) {
        Ok(()) => 0,
        Err(e) => {
            ERRNO.with(|x| x.set(e));
            ERR_IPV4_SEE_ERRNO
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn route_cmd(r: &Route, verb: &str) -> i32 {
    if !Path::new("/sbin/route").exists() {
        log_error!("/sbin/route: {}.\n", strerror(libc::ENOENT));
        return 1;
    }
    let (args, cmd) = route_command(r, verb);
    log_debug!("{}\n", cmd);
    // system(): the exit status is ignored, only a failure to run counts.
    let mut c = std::process::Command::new("/sbin/route");
    c.args(args.iter().map(|a| crate::plat::os_string(a)));
    if crate::log::is_pretty() {
        c.stdout(std::process::Stdio::null());
    }
    match c.status() {
        Ok(_) => 0,
        Err(e) => {
            ERRNO.with(|x| x.set(e.raw_os_error().unwrap_or(0)));
            ERR_IPV4_SEE_ERRNO
        }
    }
}

fn ipv4_set_route(r: &Route) -> i32 {
    #[cfg(test)]
    if fake::record(r, "add") {
        return 0;
    }
    #[cfg(target_os = "linux")]
    {
        log_debug!("ip route add {}\n", show_owned(r));
        rt::ioctl_route(r, false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        route_cmd(r, "add")
    }
}

fn ipv4_del_route(r: &Route) -> i32 {
    #[cfg(test)]
    if fake::record(r, "delete") {
        return 0;
    }
    #[cfg(target_os = "linux")]
    {
        log_debug!("ip route del {}\n", show_owned(r));
        rt::ioctl_route(r, true)
    }
    #[cfg(not(target_os = "linux"))]
    {
        route_cmd(r, "delete")
    }
}

/// `route_init` + dest/mask.
fn route(dest: u32, mask: u32, iface: Option<Vec<u8>>) -> Route {
    Route {
        dest,
        mask,
        iface,
        ..Route::default()
    }
}

fn not_iface(ppp_iface: &[u8]) -> Option<Vec<u8>> {
    Some([b"!".as_slice(), ppp_iface].concat())
}

// --------------------------------------------------------------------------- route policy

/// `ipv4_drop_wrong_route`: delete a /32 route to the gateway through the ppp interface.
pub fn ipv4_drop_wrong_route(cfg: &Config, ppp_iface: &[u8], ip4: &mut Ipv4Config) -> i32 {
    let gw = u32::from_ne_bytes(cfg.gateway_ip.octets());
    let all = s_addr("255.255.255.255");
    ip4.gtw_rt = route(gw, all, Some(ppp_iface.to_vec()));
    let mut ret = ipv4_get_route(&mut ip4.gtw_rt);
    if ret == ERR_IPV4_NO_SUCH_ROUTE {
        ret = 0;
    } else if ret == 0 && ip4.gtw_rt.dest == gw && ip4.gtw_rt.mask == all {
        log_warn!("Removing wrong route to vpn server...\n");
        log_debug!("ip route show {}\n", show_owned(&ip4.gtw_rt));
        ret = ipv4_del_route(&ip4.gtw_rt);
    }
    ip4.gtw_rt.iface = None;
    ret
}

/// `ipv4_protect_tunnel_route`: back up the default route, add a host route to the gateway.
fn ipv4_protect_tunnel_route(cfg: &Config, ppp_iface: &[u8], ip4: &mut Ipv4Config) -> i32 {
    let gw = u32::from_ne_bytes(cfg.gateway_ip.octets());
    let all = s_addr("255.255.255.255");
    ip4.gtw_rt = Route::default();
    ip4.def_rt = route(0, 0, not_iface(ppp_iface));
    let ret = ipv4_get_route(&mut ip4.def_rt);
    if ret != 0 {
        log_warn!(
            "Could not get current default route ({}).\n",
            err_ipv4_str(ret)
        );
        log_warn!(
            "Protecting tunnel route has failed. But this can be working except for some cases.\n"
        );
        ip4.def_rt.iface = None;
        ip4.route_to_vpn_is_added = false;
        return ret;
    }
    ip4.gtw_rt = route(gw, all, not_iface(ppp_iface));
    let ret = ipv4_get_route(&mut ip4.gtw_rt);
    if ret != 0 {
        log_warn!("Could not get route to gateway ({}).\n", err_ipv4_str(ret));
        log_warn!(
            "Protecting tunnel route has failed. But this can be working except for some cases.\n"
        );
        ip4.gtw_rt.iface = None;
        ip4.def_rt.iface = None;
        ip4.route_to_vpn_is_added = false;
        return ret;
    }
    ip4.gtw_rt.dest = gw;
    ip4.gtw_rt.mask = all;
    ip4.gtw_rt.flags |= RTF_HOST;
    ip4.gtw_rt.metric = 0;
    ip4.route_to_vpn_is_added = true;
    log_debug!("Setting route to vpn server...\n");
    log_debug!("ip route show {}\n", show_owned(&ip4.gtw_rt));
    let ret = ipv4_set_route(&ip4.gtw_rt);
    if is_eexist(ret) {
        log_warn!("Route to vpn server exists already.\n");
        ip4.route_to_vpn_is_added = false;
    } else if ret != 0 {
        log_warn!(
            "Could not set route to vpn server ({}).\n",
            err_ipv4_str(ret)
        );
    }
    0
}

/// `ipv4_add_split_vpn_route`: record a route pushed by the gateway (applied once the
/// interface is up), export it as `VPN_ROUTE_*_<n>`, and append it to an `frustivpn*`
/// `--pppd-ipparam`.
pub fn ipv4_add_split_vpn_route(
    cfg: &mut Config,
    ppp_iface: &[u8],
    ip4: &mut Ipv4Config,
    dest: &[u8],
    mask: &[u8],
    gateway: Option<&[u8]>,
) -> i32 {
    // add_text_route
    if let (Some(p), Some(gw)) = (&cfg.pppd_ipparam, gateway)
        && p.starts_with(b"frustivpn")
    {
        log_info!("Registering route {}/{} via {}\n", B(dest), B(mask), B(gw));
    }
    cfg.pppd_ipparam =
        ip::add_text_route(cfg.pppd_ipparam.as_deref(), Some(dest), Some(mask), gateway);

    let count = ip4.split_rt.len() as i32;
    match ip::add_split_route(count, dest, mask, gateway, ppp_iface) {
        Ok((r, _)) => {
            c::setenv_keep(&format!("VPN_ROUTE_DEST_{count}"), dest);
            c::setenv_keep(&format!("VPN_ROUTE_MASK_{count}"), mask);
            if let Some(g) = gateway {
                c::setenv_keep(&format!("VPN_ROUTE_GATEWAY_{count}"), g);
            }
            ip4.split_rt.push(r);
            0
        }
        Err(code) => code,
    }
}

/// Clears the gateway of a route through the tunnel when it is our own address; sets
/// `RTF_GATEWAY` iff a gateway remains.
pub fn fix_gateway_flag(r: &mut Route, our_ip: u32) {
    if r.gtw == our_ip {
        r.gtw = 0;
    }
    if r.gtw == 0 {
        r.flags &= !RTF_GATEWAY;
    }
    if r.gtw != 0 {
        r.flags |= RTF_GATEWAY;
    }
}

fn ipv4_set_split_routes(ppp_iface: &[u8], ip4: &mut Ipv4Config) -> i32 {
    let gw_dest = ip4.gtw_rt.dest;
    let our_ip = ip4.ip_addr;
    for r in &mut ip4.split_rt {
        if r.dest == gw_dest {
            log_debug!("Skipping route to tunnel gateway ({}).\n", show_owned(r));
            continue;
        }
        r.iface = Some(ppp_iface.to_vec());
        fix_gateway_flag(r, our_ip);
        let ret = ipv4_set_route(r);
        if is_eexist(ret) {
            log_info!("Route to gateway exists already.\n");
        } else if ret != 0 {
            log_warn!(
                "Could not set route to tunnel gateway ({}).\n",
                err_ipv4_str(ret)
            );
        }
    }
    0
}

fn ipv4_set_default_routes(cfg: &Config, ppp_iface: &[u8], ip4: &mut Ipv4Config) -> i32 {
    ip4.ppp_rt = Route::default();
    if cfg.half_internet_routes == 0 {
        log_debug!("Deleting the current default route...\n");
        let ret = ipv4_del_route(&ip4.def_rt);
        if ret != 0 {
            log_warn!(
                "Could not delete the current default route ({}).\n",
                err_ipv4_str(ret)
            );
        }
        ip4.ppp_rt.dest = s_addr("0.0.0.0");
        ip4.ppp_rt.mask = s_addr("0.0.0.0");
        ip4.ppp_rt.gtw = s_addr("0.0.0.0");
        log_debug!("Setting new default route...\n");
        ip4.ppp_rt.iface = Some(ppp_iface.to_vec());
        fix_gateway_flag(&mut ip4.ppp_rt, ip4.ip_addr);
        let ret = ipv4_set_route(&ip4.ppp_rt);
        if is_eexist(ret) {
            log_warn!("Default route exists already.\n");
        } else if ret != 0 {
            log_warn!(
                "Could not set the new default route ({}).\n",
                err_ipv4_str(ret)
            );
        }
    } else {
        log_debug!("Setting new half-internet routes...\n");
        ip4.ppp_rt.dest = s_addr("0.0.0.0");
        ip4.ppp_rt.mask = s_addr("128.0.0.0");
        ip4.ppp_rt.iface = Some(ppp_iface.to_vec());
        fix_gateway_flag(&mut ip4.ppp_rt, ip4.ip_addr);
        let ret = ipv4_set_route(&ip4.ppp_rt);
        if is_eexist(ret) {
            log_warn!("0.0.0.0/1 route exists already.\n");
        } else if ret != 0 {
            log_warn!(
                "Could not set the new 0.0.0.0/1 route ({}).\n",
                err_ipv4_str(ret)
            );
        }
        ip4.ppp_rt.dest = s_addr("128.0.0.0");
        let ret = ipv4_set_route(&ip4.ppp_rt);
        if is_eexist(ret) {
            log_warn!("128.0.0.0/1 route exists already.\n");
        } else if ret != 0 {
            log_warn!(
                "Could not set the new 128.0.0.0/1 route ({}).\n",
                err_ipv4_str(ret)
            );
        }
    }
    0
}

/// `ipv4_set_tunnel_routes`.
pub fn ipv4_set_tunnel_routes(cfg: &Config, ppp_iface: &[u8], ip4: &mut Ipv4Config) -> i32 {
    let ret = ipv4_protect_tunnel_route(cfg, ppp_iface, ip4);
    if !ip4.split_rt.is_empty() {
        // try even if ipv4_protect_tunnel_route has failed
        ipv4_set_split_routes(ppp_iface, ip4)
    } else if ret == 0 {
        ipv4_set_default_routes(cfg, ppp_iface, ip4)
    } else {
        ret
    }
}

/// `ipv4_restore_routes`.
pub fn ipv4_restore_routes(cfg: &Config, ip4: &mut Ipv4Config) -> i32 {
    if ip4.route_to_vpn_is_added {
        let ret = ipv4_del_route(&ip4.gtw_rt);
        if ret != 0 {
            log_warn!(
                "Could not delete route to vpn server ({}).\n",
                err_ipv4_str(ret)
            );
        }
        if cfg.half_internet_routes == 0 && ip4.split_rt.is_empty() {
            let ret = ipv4_del_route(&ip4.ppp_rt);
            if ret != 0 {
                log_warn!(
                    "Could not delete route through tunnel ({}).\n",
                    err_ipv4_str(ret)
                );
            }
            let ret = ipv4_set_route(&ip4.def_rt);
            if ret != 0 {
                log_warn!(
                    "Could not restore default route ({}). Already restored?\n",
                    err_ipv4_str(ret)
                );
            }
        }
    } else {
        log_debug!("Route to vpn server was not added\n");
    }
    ip4.ppp_rt.iface = None;
    ip4.def_rt.iface = None;
    ip4.gtw_rt.iface = None;
    0
}

// ------------------------------------------------------------------------------------- DNS

fn ns_line(a: u32) -> String {
    if a == 0 {
        String::new()
    } else {
        format!("nameserver {}", c::inet_ntoa(a))
    }
}

fn suffix_line(s: Option<&[u8]>, semicolons_to_spaces: bool) -> Vec<u8> {
    let Some(s) = s else { return Vec::new() };
    let mut v = [b"search ".as_slice(), &s[..s.len().min(MAX_DOMAIN_LENGTH)]].concat();
    if semicolons_to_spaces {
        for b in &mut v {
            if *b == b';' {
                *b = b' ';
            }
        }
    }
    v
}

/// `RESOLVCONF_PATH`, when the program exists (Linux builds only).
#[cfg_attr(windows, allow(dead_code, reason = "resolv.conf is unix-only"))]
fn resolvconf_path(cfg: &Config) -> Option<&'static str> {
    if !crate::config::HAVE_RESOLVCONF || cfg.use_resolvconf == 0 {
        return None;
    }
    ["/usr/sbin/resolvconf", "/sbin/resolvconf"]
        .into_iter()
        .find(|p| Path::new(p).exists())
}

/// `ipv4_add_nameservers_to_resolv_conf`.
pub fn ipv4_add_nameservers_to_resolv_conf(
    cfg: &Config,
    ppp_iface: &[u8],
    ip4: &mut Ipv4Config,
) -> i32 {
    #[cfg(windows)]
    {
        let _ = (cfg, ppp_iface);
        if ip4.dns_suffix.is_some() {
            log_debug!("The DNS suffix is not set on Windows.\n");
        }
        match crate::winnet::set_dns(crate::winppp::ADAPTER_NAME, &[ip4.ns1_addr, ip4.ns2_addr]) {
            Ok(()) => 0,
            Err(e) => {
                ERRNO.with(|x| x.set(e));
                ERR_IPV4_SEE_ERRNO
            }
        }
    }
    #[cfg(unix)]
    {
        if let Some(rc) = resolvconf_path(cfg) {
            return resolvconf_add(rc, ppp_iface, ip4);
        }
        add_nameservers(Path::new(RESOLV_CONF), ip4)
    }
}

#[cfg_attr(windows, allow(dead_code, reason = "resolv.conf is unix-only"))]
fn resolvconf_add(rc: &str, ppp_iface: &[u8], ip4: &mut Ipv4Config) -> i32 {
    ip4.ns1_was_there = if ip4.ns1_addr == 0 { -1 } else { 0 };
    ip4.ns2_was_there = if ip4.ns2_addr == 0 { -1 } else { 0 };
    ip4.dns_suffix_was_there = 0;
    log_debug!("Attempting to run {}.\n", rc);
    let name = [ppp_iface, b".frustivpn"].concat();
    log_debug!("resolvconf_call: {} -a \"{}\"\n", rc, B(&name));
    let child = std::process::Command::new(rc)
        .arg("-a")
        .arg(crate::plat::os_string(&name))
        .stdin(std::process::Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            log_warn!(
                "Could not open pipe {} -a \"{}\" ({}).\n",
                rc,
                B(&name),
                strerror(e.raw_os_error().unwrap_or(0))
            );
            return 1;
        }
    };
    let mut text = Vec::new();
    if ip4.ns1_was_there == 0 {
        text.extend_from_slice(ns_line(ip4.ns1_addr).as_bytes());
        text.push(b'\n');
    }
    if ip4.ns2_was_there == 0 {
        text.extend_from_slice(ns_line(ip4.ns2_addr).as_bytes());
        text.push(b'\n');
    }
    text.extend(suffix_line(ip4.dns_suffix.as_deref(), true));
    text.push(b'\n');
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&text);
    }
    if let Err(e) = child.wait() {
        log_warn!(
            "Could not close resolvconf pipe: {}\n",
            strerror(e.raw_os_error().unwrap_or(0))
        );
    }
    0
}

/// The direct edit of a resolv.conf file (`/etc/resolv.conf`; a temp file in tests).
#[cfg_attr(windows, allow(dead_code, reason = "resolv.conf is unix-only"))]
fn add_nameservers(path: &Path, ip4: &mut Ipv4Config) -> i32 {
    log_debug!("Attempting to modify /etc/resolv.conf directly.\n");
    ip4.ns1_was_there = if ip4.ns1_addr == 0 { -1 } else { 0 };
    ip4.ns2_was_there = if ip4.ns2_addr == 0 { -1 } else { 0 };
    ip4.dns_suffix_was_there = 0;
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    {
        Ok(f) => f,
        Err(e) => {
            log_warn!(
                "Could not open /etc/resolv.conf ({}).\n",
                strerror(e.raw_os_error().unwrap_or(0))
            );
            return 1;
        }
    };
    let mut content = Vec::new();
    if let Err(e) = f.read_to_end(&mut content) {
        log_warn!(
            "Could not stat /etc/resolv.conf ({}).\n",
            strerror(e.raw_os_error().unwrap_or(0))
        );
        return -1;
    }
    if content.is_empty() {
        log_warn!("Could not read /etc/resolv.conf ({}).\n", "Empty file");
        return -1;
    }
    let r = ip::resolv_add(
        &content,
        ip4.ns1_addr,
        ip4.ns2_addr,
        ip4.dns_suffix.as_deref(),
    );
    ip4.ns1_was_there = r.ns1_was_there;
    ip4.ns2_was_there = r.ns2_was_there;
    ip4.dns_suffix_was_there = r.dns_suffix_was_there;
    if r.ret != 0 {
        return r.ret;
    }
    let ns1 = ns_line(ip4.ns1_addr);
    let ns2 = ns_line(ip4.ns2_addr);
    let suf = suffix_line(ip4.dns_suffix.as_deref(), true);
    match r.ns1_was_there {
        1 => log_debug!("ns1 already present in /etc/resolv.conf.\n"),
        0 => log_debug!("Adding \"{}\", to /etc/resolv.conf.\n", ns1),
        _ => {}
    }
    match r.ns2_was_there {
        1 => log_debug!("ns2 already present in /etc/resolv.conf.\n"),
        0 => log_debug!("Adding \"{}\", to /etc/resolv.conf.\n", ns2),
        _ => {}
    }
    match r.dns_suffix_was_there {
        1 => log_debug!("dns_suffix already present in /etc/resolv.conf.\n"),
        0 => log_debug!("Adding \"{}\", to /etc/resolv.conf.\n", B(&suf)),
        _ => {}
    }
    // In place, no rename: /etc/resolv.conf may be a symlink or a bind mount.
    if f.seek(SeekFrom::Start(0)).is_err() || f.write_all(&r.content).is_err() {
        log_warn!(
            "Could not close /etc/resolv.conf: {}\n",
            strerror(c::errno())
        );
    }
    0
}

/// `ipv4_del_nameservers_from_resolv_conf`.
pub fn ipv4_del_nameservers_from_resolv_conf(
    cfg: &Config,
    ppp_iface: &[u8],
    ip4: &mut Ipv4Config,
) -> i32 {
    #[cfg(windows)]
    {
        // The adapter and its DNS settings go away with it.
        let _ = (cfg, ppp_iface, ip4);
        0
    }
    #[cfg(unix)]
    {
        if let Some(rc) = resolvconf_path(cfg) {
            let name = [ppp_iface, b".frustivpn"].concat();
            log_debug!("resolvconf_call: {} -d \"{}\"\n", rc, B(&name));
            return match std::process::Command::new(rc)
                .arg("-d")
                .arg(crate::plat::os_string(&name))
                .status()
            {
                Ok(_) => 0,
                Err(e) => {
                    ERRNO.with(|x| x.set(e.raw_os_error().unwrap_or(0)));
                    ERR_IPV4_SEE_ERRNO
                }
            };
        }
        del_nameservers(Path::new(RESOLV_CONF), ip4)
    }
}

#[cfg_attr(windows, allow(dead_code, reason = "resolv.conf is unix-only"))]
fn del_nameservers(path: &Path, ip4: &Ipv4Config) -> i32 {
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    {
        Ok(f) => f,
        Err(e) => {
            log_warn!(
                "Could not open /etc/resolv.conf ({}).\n",
                strerror(e.raw_os_error().unwrap_or(0))
            );
            return 1;
        }
    };
    let mut content = Vec::new();
    if f.read_to_end(&mut content).is_err() || content.is_empty() {
        log_warn!("Could not read /etc/resolv.conf.\n");
        return -1;
    }
    let (ret, out) = ip::resolv_del(
        &content,
        ip4.ns1_addr,
        ip4.ns2_addr,
        ip4.dns_suffix.as_deref(),
        ip4.ns1_was_there,
        ip4.ns2_was_there,
        ip4.dns_suffix_was_there,
    );
    if ret != 0 {
        return ret;
    }
    let ns1 = ns_line(ip4.ns1_addr);
    let ns2 = ns_line(ip4.ns2_addr);
    let suf = match ip4.dns_suffix.as_deref() {
        Some(s) if !s.is_empty() => suffix_line(Some(s), false),
        _ => Vec::new(),
    };
    let text = crate::tunnel::cut_nul(&content);
    for l in text.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        if !ns1.is_empty() && l == ns1.as_bytes() && ip4.ns1_was_there == 0 {
            log_debug!("Deleting \"{}\" from /etc/resolv.conf.\n", ns1);
        } else if !ns2.is_empty() && l == ns2.as_bytes() && ip4.ns2_was_there == 0 {
            log_debug!("Deleting \"{}\" from /etc/resolv.conf.\n", ns2);
        } else if !suf.is_empty() && l == suf.as_slice() && ip4.dns_suffix_was_there == 0 {
            log_debug!("Deleting \"{}\" from /etc/resolv.conf.\n", B(&suf));
        }
    }
    if f.set_len(0).is_err() || f.seek(SeekFrom::Start(0)).is_err() || f.write_all(&out).is_err() {
        log_warn!(
            "Could not reopen /etc/resolv.conf ({}).\n",
            strerror(c::errno())
        );
        return -1;
    }
    0
}

#[cfg(test)]
#[cfg_attr(
    windows,
    allow(dead_code, reason = "helpers of the macOS/Linux route tests")
)]
mod tests {
    use super::*;

    fn tmp(name: &str, content: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("ofv-test-{}-{name}", std::process::id()));
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn resolv_conf_add_then_del_restores_file() {
        let orig = b"# generated\nnameserver 192.168.0.1\nsearch home\n";
        let p = tmp("resolv1", orig);
        let mut ip4 = Ipv4Config {
            ns1_addr: s_addr("10.0.0.1"),
            ns2_addr: s_addr("10.0.0.2"),
            dns_suffix: Some(b"corp.example".to_vec()),
            ..Default::default()
        };
        assert_eq!(add_nameservers(&p, &mut ip4), 0);
        let added = std::fs::read(&p).unwrap();
        assert_eq!(
            added,
            b"nameserver 10.0.0.1\nnameserver 10.0.0.2\nsearch corp.example\n# generated\nnameserver 192.168.0.1\nsearch home\n"
        );
        assert_eq!(
            (
                ip4.ns1_was_there,
                ip4.ns2_was_there,
                ip4.dns_suffix_was_there
            ),
            (0, 0, 0)
        );
        assert_eq!(del_nameservers(&p, &ip4), 0);
        assert_eq!(std::fs::read(&p).unwrap(), orig);
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn resolv_conf_keeps_lines_that_were_there() {
        // ns1 already on the first line: it is not added, and not removed afterwards.
        let orig = b"nameserver 10.0.0.1\n";
        let p = tmp("resolv2", orig);
        let mut ip4 = Ipv4Config {
            ns1_addr: s_addr("10.0.0.1"),
            ..Default::default()
        };
        assert_eq!(add_nameservers(&p, &mut ip4), 0);
        assert_eq!(ip4.ns1_was_there, 1);
        assert_eq!(ip4.ns2_was_there, -1);
        assert_eq!(ip4.dns_suffix_was_there, -1);
        assert_eq!(std::fs::read(&p).unwrap(), orig);
        assert_eq!(del_nameservers(&p, &ip4), 0);
        assert!(
            std::fs::read(&p)
                .unwrap()
                .ends_with(b"nameserver 10.0.0.1\n")
        );
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn resolv_conf_empty_or_missing() {
        let p = tmp("resolv3", b"");
        let mut ip4 = Ipv4Config {
            ns1_addr: s_addr("10.0.0.1"),
            ..Default::default()
        };
        assert_eq!(add_nameservers(&p, &mut ip4), -1);
        assert_eq!(std::fs::read(&p).unwrap(), b"");
        assert_eq!(del_nameservers(&p, &ip4), -1);
        std::fs::remove_file(&p).unwrap();
        assert_eq!(add_nameservers(&p, &mut ip4), 1);
    }

    #[test]
    fn split_route_records_and_ipparam() {
        let mut cfg = Config::with_defaults();
        cfg.pppd_ipparam = Some(b"frustivpn".to_vec());
        let mut ip4 = Ipv4Config::default();
        assert_eq!(
            ipv4_add_split_vpn_route(
                &mut cfg,
                b"",
                &mut ip4,
                b"10.1.0.0",
                b"255.255.0.0",
                Some(b"10.9.9.9")
            ),
            0
        );
        assert_eq!(
            ipv4_add_split_vpn_route(&mut cfg, b"", &mut ip4, b"10.2.0.0", b"255.255.0.0", None),
            0
        );
        assert_eq!(ip4.split_rt.len(), 2);
        assert_eq!(ip4.split_rt[0].dest, s_addr("10.1.0.0"));
        assert_eq!(ip4.split_rt[0].flags & RTF_GATEWAY, RTF_GATEWAY);
        assert_eq!(ip4.split_rt[1].iface.as_deref(), Some(&b""[..]));
        assert_eq!(
            cfg.pppd_ipparam.as_deref(),
            Some(&b"frustivpn,10.1.0.0/255.255.0.0/10.9.9.9"[..])
        );
    }

    #[test]
    fn gateway_flag_follows_gateway() {
        let our = s_addr("10.0.0.5");
        let mut r = Route {
            gtw: our,
            flags: RTF_GATEWAY,
            ..Default::default()
        };
        fix_gateway_flag(&mut r, our);
        assert_eq!((r.gtw, r.flags & RTF_GATEWAY), (0, 0));
        let mut r = Route {
            gtw: s_addr("10.0.0.1"),
            ..Default::default()
        };
        fix_gateway_flag(&mut r, our);
        assert_eq!(r.flags & RTF_GATEWAY, RTF_GATEWAY);
    }

    #[test]
    fn route_command_line() {
        let r = Route {
            dest: s_addr("10.1.0.0"),
            mask: s_addr("255.255.0.0"),
            iface: Some(b"ppp0".to_vec()),
            ..Default::default()
        };
        let (args, cmd) = route_command(&r, "add");
        assert_eq!(
            cmd,
            "/sbin/route -n add -net 10.1.0.0 -netmask 255.255.0.0 -interface ppp0"
        );
        assert_eq!(args.len(), 8);
        let h = Route {
            dest: s_addr("1.2.3.4"),
            gtw: s_addr("192.168.0.1"),
            flags: RTF_HOST | RTF_GATEWAY,
            ..Default::default()
        };
        assert_eq!(
            route_command(&h, "delete").1,
            "/sbin/route -n delete -host 1.2.3.4 192.168.0.1"
        );
    }

    #[test]
    fn err_strings() {
        assert_eq!(err_ipv4_str(ERR_IPV4_NO_SUCH_ROUTE), "Route not found");
        assert_eq!(err_ipv4_str(CRASH), "unknown");
        ERRNO.with(|e| e.set(libc::EEXIST));
        assert!(is_eexist(ERR_IPV4_SEE_ERRNO));
        assert_eq!(err_ipv4_str(ERR_IPV4_SEE_ERRNO), strerror(libc::EEXIST));
    }

    const NETSTAT: &[u8] = b"Routing tables\n\nInternet:\n\
Destination        Gateway            Flags               Netif Expire\n\
default            192.168.0.1        UGScg                 en1\n\
10/8               ppp0               USc                  ppp0\n\
10.99/16           ppp0               USc                  ppp0\n\
192.168.0          link#4             UCS                   en1      !\n\
\nInternet6:\n\
default            fe80::1%en1        UGcg                  en1\n";

    fn query(dest: &str, mask: &str, iface: Option<&[u8]>) -> Route {
        Route {
            dest: s_addr(dest),
            mask: s_addr(mask),
            iface: iface.map(<[u8]>::to_vec),
            ..Default::default()
        }
    }

    #[test]
    fn netstat_details_follow_the_c_walk() {
        let q = query("0.0.0.0", "0.0.0.0", Some(b"!ppp0"));
        let lines = netstat_details(NETSTAT, &q);
        let text: String = lines.concat();
        assert!(text.starts_with(
            "\nline: default            192.168.0.1        UGScg                 en1\n\
- Destination: default\n- Destination IP Hex: 0\n- Destination Mask Hex: 0\n\
- Gateway Mask Hex: 100a8c0\n- Interface: en1\n- route matches\n"
        ));
        assert!(text.contains("- Destination: 10.99/16\n- Destination IP Hex: 630a\n- Destination Mask Hex: ffff\n- Interface: ppp0\n"));
        assert_eq!(text.matches("- route matches").count(), 1);
        // the walk stops at Internet6, like the C's `goto end`
        assert!(!text.contains("fe80"));
        let mut r = q.clone();
        assert_eq!(ip::get_route_netstat(NETSTAT, &mut r), 0);
        assert_eq!(r.iface.as_deref(), Some(&b"en1"[..]));
    }

    #[test]
    fn netstat_details_mark_each_better_match() {
        let q = query("10.99.1.1", "255.255.255.255", Some(b"!en1"));
        let text: String = netstat_details(NETSTAT, &q).concat();
        assert_eq!(text.matches("- route matches").count(), 2);
        let mut r = q.clone();
        assert_eq!(ip::get_route_netstat(NETSTAT, &mut r), 0);
        assert_eq!(r.mask, s_addr("255.255.0.0"));
        assert_eq!(r.iface.as_deref(), Some(&b"ppp0"[..]));
    }

    #[test]
    fn netstat_match_pins_the_iface_of_the_first_match() {
        // C quirk kept: once `default via en1` matched, later lines must also be on en1.
        let q = query("10.99.1.1", "255.255.255.255", None);
        let text: String = netstat_details(NETSTAT, &q).concat();
        assert_eq!(text.matches("- route matches").count(), 1);
        let mut r = q.clone();
        assert_eq!(ip::get_route_netstat(NETSTAT, &mut r), 0);
        assert_eq!((r.mask, r.iface.as_deref()), (0, Some(&b"en1"[..])));
    }

    // ------------------------------------------------- route policy over a fake routing table

    const GW: &str = "203.0.113.10";

    /// A table with `default via 192.168.0.1 dev en0`, the LAN, and `extra` lines, in the
    /// format this platform's `ipv4_get_route` parses.
    fn table(wrong_route_via_ppp0: bool) -> Vec<u8> {
        if cfg!(target_os = "linux") {
            let mut t = String::from(
                "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
en0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
en0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n",
            );
            if wrong_route_via_ppp0 {
                t += "ppp0\t0A7100CB\t00000000\t0005\t0\t0\t0\tFFFFFFFF\t0\t0\t0\n";
            }
            t.into_bytes()
        } else {
            let mut t = String::from(
                "Routing tables\n\nInternet:\n\
Destination        Gateway            Flags               Netif Expire\n\
default            192.168.0.1        UGScg                 en0\n\
192.168.0          link#4             UCS                   en0      !\n",
            );
            if wrong_route_via_ppp0 {
                t += "203.0.113.10       ppp0               UH                   ppp0\n";
            }
            t.into_bytes()
        }
    }

    fn with_fake(table: Vec<u8>) {
        fake::TABLE.with(|t| *t.borrow_mut() = Some(table));
        fake::CALLS.with(|c| c.borrow_mut().clear());
    }

    fn calls() -> Vec<String> {
        fake::CALLS.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    fn setup(half: bool) -> (Config, Ipv4Config) {
        let mut cfg = Config::with_defaults();
        cfg.gateway_ip = GW.parse().unwrap();
        cfg.half_internet_routes = i32::from(half);
        let ip4 = Ipv4Config {
            ip_addr: s_addr("10.0.0.5"),
            ..Default::default()
        };
        (cfg, ip4)
    }

    #[cfg(not(windows))] // the fake table and expected commands are /sbin/route and netstat text
    #[test]
    fn set_then_restore_default_route() {
        with_fake(table(false));
        let (cfg, mut ip4) = setup(false);
        assert_eq!(ipv4_set_tunnel_routes(&cfg, b"ppp0", &mut ip4), 0);
        assert!(ip4.route_to_vpn_is_added);
        assert_eq!(
            calls(),
            [
                "/sbin/route -n add -host 203.0.113.10 192.168.0.1",
                "/sbin/route -n delete -net 0.0.0.0 -netmask 0.0.0.0 192.168.0.1",
                "/sbin/route -n add -net 0.0.0.0 -netmask 0.0.0.0 -interface ppp0",
            ]
        );
        assert_eq!(ipv4_restore_routes(&cfg, &mut ip4), 0);
        assert_eq!(
            calls(),
            [
                "/sbin/route -n delete -host 203.0.113.10 192.168.0.1",
                "/sbin/route -n delete -net 0.0.0.0 -netmask 0.0.0.0 -interface ppp0",
                "/sbin/route -n add -net 0.0.0.0 -netmask 0.0.0.0 192.168.0.1",
            ]
        );
    }

    #[cfg(not(windows))] // the fake table and expected commands are /sbin/route and netstat text
    #[test]
    fn set_then_restore_half_internet_routes() {
        with_fake(table(false));
        let (cfg, mut ip4) = setup(true);
        assert_eq!(ipv4_set_tunnel_routes(&cfg, b"ppp0", &mut ip4), 0);
        assert_eq!(
            calls(),
            [
                "/sbin/route -n add -host 203.0.113.10 192.168.0.1",
                "/sbin/route -n add -net 0.0.0.0 -netmask 128.0.0.0 -interface ppp0",
                "/sbin/route -n add -net 128.0.0.0 -netmask 128.0.0.0 -interface ppp0",
            ]
        );
        assert_eq!(ipv4_restore_routes(&cfg, &mut ip4), 0);
        assert_eq!(
            calls(),
            ["/sbin/route -n delete -host 203.0.113.10 192.168.0.1"]
        );
    }

    #[cfg(not(windows))] // the fake table and expected commands are /sbin/route and netstat text
    #[test]
    fn set_then_restore_split_routes() {
        with_fake(table(false));
        let (mut cfg, mut ip4) = setup(false);
        for (d, m, g) in [
            (
                &b"10.1.0.0"[..],
                &b"255.255.0.0"[..],
                Some(&b"10.0.0.5"[..]),
            ), // via our own IP
            (b"10.2.0.0", b"255.255.0.0", Some(b"10.0.0.1")),
            (GW.as_bytes(), b"255.255.255.255", None), // the gateway itself: skipped
        ] {
            assert_eq!(
                ipv4_add_split_vpn_route(&mut cfg, b"", &mut ip4, d, m, g),
                0
            );
        }
        assert_eq!(ipv4_set_tunnel_routes(&cfg, b"ppp0", &mut ip4), 0);
        assert_eq!(
            calls(),
            [
                "/sbin/route -n add -host 203.0.113.10 192.168.0.1",
                "/sbin/route -n add -net 10.1.0.0 -netmask 255.255.0.0 -interface ppp0",
                "/sbin/route -n add -net 10.2.0.0 -netmask 255.255.0.0 10.0.0.1",
            ]
        );
        assert_eq!(ipv4_restore_routes(&cfg, &mut ip4), 0);
        assert_eq!(
            calls(),
            ["/sbin/route -n delete -host 203.0.113.10 192.168.0.1"]
        );
    }

    #[cfg(not(windows))] // the fake table and expected commands are /sbin/route and netstat text
    #[test]
    fn protect_fails_without_a_default_route() {
        let lan_only: Vec<u8> = table(false)
            .split(|&b| b == b'\n')
            .filter(|l| !l.starts_with(b"default") && !l.starts_with(b"en0\t00000000"))
            .flat_map(|l| l.iter().copied().chain(*b"\n"))
            .collect();
        with_fake(lan_only);
        let (cfg, mut ip4) = setup(false);
        assert_eq!(
            ipv4_protect_tunnel_route(&cfg, b"ppp0", &mut ip4),
            ERR_IPV4_NO_SUCH_ROUTE
        );
        assert!(!ip4.route_to_vpn_is_added);
        // without a default route nothing is changed, and restore has nothing to undo
        assert_eq!(
            ipv4_set_tunnel_routes(&cfg, b"ppp0", &mut ip4),
            ERR_IPV4_NO_SUCH_ROUTE
        );
        assert_eq!(ipv4_restore_routes(&cfg, &mut ip4), 0);
        assert!(calls().is_empty());
    }

    #[cfg(not(windows))] // the fake table and expected commands are /sbin/route and netstat text
    #[test]
    fn protect_records_the_backup_and_gateway_routes() {
        with_fake(table(false));
        let (cfg, mut ip4) = setup(false);
        assert_eq!(ipv4_protect_tunnel_route(&cfg, b"ppp0", &mut ip4), 0);
        assert_eq!(ip4.def_rt.gtw, s_addr("192.168.0.1"));
        assert_eq!(ip4.def_rt.iface.as_deref(), Some(&b"en0"[..]));
        assert_eq!(ip4.gtw_rt.dest, s_addr(GW));
        assert_eq!(ip4.gtw_rt.mask, s_addr("255.255.255.255"));
        assert_eq!(ip4.gtw_rt.flags & RTF_HOST, RTF_HOST);
        assert_eq!(
            calls(),
            ["/sbin/route -n add -host 203.0.113.10 192.168.0.1"]
        );
    }

    #[cfg(not(windows))] // the fake table and expected commands are /sbin/route and netstat text
    #[test]
    fn drop_wrong_route_deletes_a_gateway_route_via_ppp() {
        with_fake(table(true));
        let (cfg, mut ip4) = setup(false);
        assert_eq!(ipv4_drop_wrong_route(&cfg, b"ppp0", &mut ip4), 0);
        assert_eq!(
            calls(),
            ["/sbin/route -n delete -host 203.0.113.10 -interface ppp0"]
        );
        assert_eq!(ip4.gtw_rt.iface, None);
    }

    #[cfg(not(windows))] // the fake table and expected commands are /sbin/route and netstat text
    #[test]
    fn drop_wrong_route_leaves_a_clean_table_alone() {
        with_fake(table(false));
        let (cfg, mut ip4) = setup(false);
        assert_eq!(ipv4_drop_wrong_route(&cfg, b"ppp0", &mut ip4), 0);
        assert!(calls().is_empty());
    }
}
