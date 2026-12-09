//! Route table and resolv.conf logic, ported from the pure parts of openfortivpn `src/ipv4.c`.
//!
//! The idiomatic functions (`get_route_netstat`, `get_route_proc`, `show_route`, `err_ipv4_str`,
//! `add_text_route`, `add_split_route`, `resolv_add`, `resolv_del`, `inet_addr`, `inet_ntoa`) are
//! what `frustivpn-core` calls; the `shim_*` functions are thin adapters with the C signatures.
//!
//! Addresses are the raw `s_addr` of C (network-order bytes held in a `u32`, so `10.0.0.1` is
//! `u32::from_ne_bytes([10, 0, 0, 1])`), because the C compares and masks them in that form.
//!
//! Where the C dereferences NULL (a malformed table) the shim returns [`CRASH`] (-1000) and these
//! functions do the same, so that the faulty input is a recorded, comparable result.

#![forbid(unsafe_code)]

use std::ffi::{c_int, c_uint};

pub const ERR_IPV4_SEE_ERRNO: c_int = -1;
pub const ERR_IPV4_NO_MEM: c_int = -2;
pub const ERR_IPV4_PERMISSION: c_int = -3;
pub const ERR_IPV4_NO_SUCH_ROUTE: c_int = -4;
pub const ERR_IPV4_PROC_NET_ROUTE: c_int = -5;
/// Returned where the C would fault or abort (NULL dereference, failed assert).
pub const CRASH: c_int = -1000;
pub const MAX_SPLIT_ROUTES: c_int = 65535;
pub const ROUTE_IFACE_LEN: usize = 32;
pub const MAX_DOMAIN_LENGTH: usize = 256;
/// `RTF_*` values of macOS (what the netstat flag letters map to).
pub const RTF_UP: u16 = 0x1;
pub const RTF_GATEWAY: u16 = 0x2;
pub const RTF_HOST: u16 = 0x4;

/// The fields of `struct rtentry` that `ipv4_get_route` reads and writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Route {
    pub dest: u32,
    pub mask: u32,
    pub gtw: u32,
    pub flags: u16,
    /// `rt_dev`; a leading `!` means "any interface but this one" when searching.
    pub iface: Option<Vec<u8>>,
    pub metric: i16,
    pub mtu: u64,
    pub window: u64,
    pub irtt: u16,
}

struct Fault;

// ---------------------------------------------------------------- libc string helpers

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn digit(c: u8, base: u32) -> Option<u32> {
    (c as char).to_digit(base)
}

/// `strtoul(s, &end, base)` for base 0, 10 or 16: (value, bytes consumed (0 if no digits), ERANGE).
pub fn strtoul(s: &[u8], base: u32) -> (u64, usize, bool) {
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut base = base;
    let hex_prefix = i + 2 < s.len()
        && s[i] == b'0'
        && (s[i + 1] | 0x20) == b'x'
        && digit(s[i + 2], 16).is_some();
    if (base == 0 || base == 16) && hex_prefix {
        i += 2;
        base = 16;
    } else if base == 0 {
        base = if i < s.len() && s[i] == b'0' { 8 } else { 10 };
    }
    let start = i;
    let mut val: u64 = 0;
    let mut over = false;
    while i < s.len() {
        let Some(d) = digit(s[i], base) else { break };
        match val
            .checked_mul(base as u64)
            .and_then(|v| v.checked_add(d as u64))
        {
            Some(v) => val = v,
            None => over = true,
        }
        i += 1;
    }
    if i == start {
        return (0, 0, false);
    }
    if over {
        return (u64::MAX, i, true);
    }
    (if neg { val.wrapping_neg() } else { val }, i, false)
}

/// `inet_aton` (the BSD parser: decimal, 0octal, 0xhex parts, no sign, no overflow check, trailing
/// whitespace allowed): the raw `s_addr`, or `None` when the string is not an address.
pub fn inet_aton(s: &[u8]) -> Option<u32> {
    let mut parts = [0u32; 3];
    let mut np = 0usize;
    let mut i = 0usize;
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let mut val: u32;
    loop {
        if !at(i).is_ascii_digit() {
            return None;
        }
        val = 0;
        let mut base = 10u32;
        if at(i) == b'0' {
            i += 1;
            if at(i) == b'x' || at(i) == b'X' {
                base = 16;
                i += 1;
                if !at(i).is_ascii_hexdigit() {
                    return None; // "0x" without digits
                }
            } else {
                base = 8;
            }
        }
        loop {
            let c = at(i);
            if c.is_ascii_digit() {
                if base == 8 && (c == b'8' || c == b'9') {
                    return None;
                }
                val = val.wrapping_mul(base).wrapping_add((c - b'0') as u32);
            } else if base == 16 && c.is_ascii_hexdigit() {
                let d = if c.is_ascii_lowercase() {
                    c - b'a'
                } else {
                    c - b'A'
                } + 10;
                val = (val << 4) | d as u32;
            } else {
                break;
            }
            i += 1;
        }
        if at(i) == b'.' {
            if np >= 3 || val > 0xff {
                return None;
            }
            parts[np] = val;
            np += 1;
            i += 1;
        } else {
            break;
        }
    }
    let c = at(i);
    if c != 0 && !is_space(c) {
        return None;
    }
    match np {
        0 => {}
        1 => {
            if val > 0xff_ffff {
                return None;
            }
            val |= parts[0] << 24;
        }
        2 => {
            if val > 0xffff {
                return None;
            }
            val |= (parts[0] << 24) | (parts[1] << 16);
        }
        _ => {
            if val > 0xff {
                return None;
            }
            val |= (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8);
        }
    }
    Some(val.to_be())
}

/// `inet_addr`: like [`inet_aton`] but 0xffffffff on failure.
pub fn inet_addr(s: &[u8]) -> u32 {
    inet_aton(s).unwrap_or(u32::MAX)
}

/// `inet_ntoa`: dotted quad of a raw `s_addr`.
pub fn inet_ntoa(a: u32) -> String {
    let b = a.to_ne_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

/// Index of the first `c` at or after `from`.
fn find(s: &[u8], from: usize, c: u8) -> Option<usize> {
    s.get(from..)?
        .iter()
        .position(|&x| x == c)
        .map(|p| p + from)
}

fn contains(s: &[u8], pat: &[u8]) -> bool {
    s.windows(pat.len()).any(|w| w == pat)
}

fn copy_out(s: &[u8], out: &mut [u8]) -> c_int {
    let n = s.len().min(out.len());
    out[..n].copy_from_slice(&s[..n]);
    s.len() as c_int
}

// ---------------------------------------------------------------- messages and formatting

/// `err_ipv4_str` without the `strerror(errno)` case (`ERR_IPV4_SEE_ERRNO` gives `None`).
pub fn err_ipv4_str(code: c_int) -> Option<&'static str> {
    match code {
        ERR_IPV4_SEE_ERRNO => None,
        ERR_IPV4_NO_MEM => Some("Not enough memory"),
        ERR_IPV4_PERMISSION => Some("Permission denied"),
        ERR_IPV4_NO_SUCH_ROUTE => Some("Route not found"),
        ERR_IPV4_PROC_NET_ROUTE => Some("Parsing /proc/net/route failed"),
        _ => Some("unknown"),
    }
}

/// `ipv4_show_route`: `to D/M [via G] [dev IF]`, capped at 127 bytes like the C buffer.
pub fn show_route(route: &Route) -> Vec<u8> {
    let mut s = format!("to {}/{}", inet_ntoa(route.dest), inet_ntoa(route.mask)).into_bytes();
    if route.flags & RTF_GATEWAY != 0 {
        s.extend_from_slice(format!(" via {}", inet_ntoa(route.gtw)).as_bytes());
    }
    if let Some(i) = &route.iface {
        s.extend_from_slice(b" dev ");
        let room = 127usize.saturating_sub(s.len());
        s.extend_from_slice(&i[..i.len().min(room)]);
    }
    s
}

// ---------------------------------------------------------------- route table parsing

/// Flag letter -> `RTF_*` bit of macOS, as the C builds `flag_table`.
fn netstat_flag(ch: u8) -> u16 {
    match ch {
        b'1' => 0x8000,
        b'2' => 0x4000,
        b'B' => 0x1000,
        b'C' => 0x0100,
        b'D' => 0x0010,
        b'G' => 0x0002,
        b'H' => 0x0004,
        b'L' => 0x0400,
        b'M' => 0x0020,
        b'R' => 0x0008,
        b'S' => 0x0800,
        b'U' => 0x0001,
        b'X' => 0x0200,
        _ => 0,
    }
}

fn lines(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    s.split(|&c| c == b'\n').filter(|l| !l.is_empty())
}

/// Does a table entry match the lookup (`route` holds the best match so far)?
fn matches(
    route: &Route,
    dest: u32,
    mask: u32,
    rtdest: u32,
    rtmask: u32,
    iface: Option<&[u8]>,
) -> Result<bool, Fault> {
    if !((dest & mask) == (rtdest & rtmask & mask) && mask >= route.mask && mask <= rtmask) {
        return Ok(false);
    }
    let Some(ri) = &route.iface else {
        return Ok(true);
    };
    let i = iface.ok_or(Fault)?;
    Ok(i == ri.as_slice() || (!ri.is_empty() && ri[0] == b'!' && i != &ri[1..]))
}

/// `ipv4_get_route` over the text of `netstat -f inet -rn` (macOS/BSD). On entry `route` holds
/// what is looked for (dest, mask, optional iface, `!iface` = any other); on return the match.
/// Returns 0, `ERR_IPV4_NO_SUCH_ROUTE`, `ERR_IPV4_PROC_NET_ROUTE` or [`CRASH`].
pub fn get_route_netstat(table: &[u8], route: &mut Route) -> c_int {
    get_route(table, route, true).unwrap_or(CRASH)
}

/// `ipv4_get_route` over the text of `/proc/net/route` (Linux).
pub fn get_route_proc(table: &[u8], route: &mut Route) -> c_int {
    get_route(table, route, false).unwrap_or(CRASH)
}

fn get_route(table: &[u8], route: &mut Route, netstat: bool) -> Result<c_int, Fault> {
    let (rtdest, rtmask, rtgtw) = (route.dest, route.mask, route.gtw);
    route.dest = 0;
    route.mask = 0;
    route.gtw = 0;
    let found = if netstat {
        parse_netstat(table, route, rtdest, rtmask)?
    } else {
        parse_proc(table, route, rtdest, rtmask)?
    };
    match found {
        Err(code) => Ok(code),
        Ok(true) => Ok(0),
        Ok(false) => {
            route.dest = rtdest;
            route.mask = rtmask;
            route.gtw = rtgtw;
            Ok(ERR_IPV4_NO_SUCH_ROUTE)
        }
    }
}

/// Outer `Err(Fault)`: the C would crash. Inner `Err(code)`: an error return; `Ok(found)`.
type Parsed = Result<Result<bool, c_int>, Fault>;

fn parse_netstat(table: &[u8], route: &mut Route, rtdest: u32, rtmask: u32) -> Parsed {
    if table.is_empty() {
        return Ok(Err(ERR_IPV4_PROC_NET_ROUTE));
    }
    let Some(nl) = find(table, 0, b'\n') else {
        return Ok(Err(ERR_IPV4_PROC_NET_ROUTE));
    };
    let start = nl + 1;
    let have_ref = contains(table, b"Ref");
    let have_use = contains(table, b"Use");
    // skip 3 more lines; a missing newline in the first two is a NULL dereference in the C
    let s1 = find(table, start, b'\n').ok_or(Fault)?;
    let s2 = find(table, s1 + 1, b'\n').ok_or(Fault)?;
    let Some(s3) = find(table, s2 + 1, b'\n') else {
        return Ok(Err(ERR_IPV4_PROC_NET_ROUTE));
    };
    let mut found = false;
    for line in lines(&table[s3..]) {
        let mut toks = line.split(|&c| c == b' ').filter(|t| !t.is_empty());
        let first = toks.next().ok_or(Fault)?;
        if first.starts_with(b"Internet6") {
            break; // end of the ipv4 output
        }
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
                // strtok_r(tmpstr, "/"): skip leading slashes, token up to the next one
                let a = first.iter().position(|&c| c != b'/').ok_or(Fault)?;
                // BSD strtok_r leaves saveptr NULL when the token ends the string: strtoul(NULL)
                let e = find(first, a, b'/').ok_or(Fault)?;
                tmp = first[a..e].to_vec();
                let rest = first.get(e + 1..).unwrap_or(&[]);
                let cidr = strtoul(rest, 10).0 as u32;
                m = 0xffff_ffffu32.wrapping_shl(32u32.wrapping_sub(cidr));
                is_mask_set = true;
            } else if inet_aton(first).is_some() {
                tmp = first.to_vec();
            }
            // dots after the first character
            let dot_count = tmp.iter().skip(1).filter(|&&c| c == b'.').count() as i32;
            for _ in dot_count..3 {
                tmp.extend_from_slice(b".0");
            }
            if let Some(a) = inet_aton(&tmp) {
                d = a;
            }
            if !is_mask_set {
                m = 0xffff_ffffu32.wrapping_shl(32i32.wrapping_sub((dot_count + 1) * 8) as u32);
            }
            dest = d;
            mask = m.swap_bytes();
        }
        let gtw = inet_aton(toks.next().ok_or(Fault)?).unwrap_or(0);
        let mut flags = 0u16;
        for &c in toks.next().ok_or(Fault)? {
            flags |= netstat_flag(c);
        }
        if have_ref {
            toks.next();
        }
        if have_use {
            toks.next();
        }
        let iface = toks.next();
        if matches(route, dest, mask, rtdest, rtmask, iface)? {
            found = true;
            route.dest = dest;
            route.mask = mask;
            route.gtw = gtw;
            route.flags = flags;
            route.iface = Some(iface.ok_or(Fault)?.to_vec());
        }
    }
    Ok(Ok(found))
}

fn parse_proc(table: &[u8], route: &mut Route, rtdest: u32, rtmask: u32) -> Parsed {
    if table.is_empty() {
        return Ok(Err(ERR_IPV4_PROC_NET_ROUTE));
    }
    let Some(nl) = find(table, 0, b'\n') else {
        return Ok(Err(ERR_IPV4_PROC_NET_ROUTE));
    };
    let start = nl + 1;
    if find(table, start, b'\n').is_none() {
        return Ok(Err(ERR_IPV4_PROC_NET_ROUTE));
    }
    let mut found = false;
    for line in lines(&table[start..]) {
        let mut toks = line.split(|&c| c == b'\t').filter(|t| !t.is_empty());
        let iface = toks.next();
        let hex = |t: Option<&[u8]>| -> Result<u64, Fault> { Ok(strtoul(t.ok_or(Fault)?, 16).0) };
        let dest = hex(toks.next())? as u32;
        let gtw = hex(toks.next())? as u32;
        let flags = hex(toks.next())? as u16;
        toks.next(); // RefCnt
        toks.next(); // Use
        let metric = hex(toks.next())? as u16 as i16;
        let mask = hex(toks.next())? as u32;
        let mtu = hex(toks.next())?;
        let window = hex(toks.next())?;
        let irtt = hex(toks.next())? as u16;
        if matches(route, dest, mask, rtdest, rtmask, iface)?
            && ((mask == route.mask && metric <= route.metric) || !found || mask > route.mask)
        {
            found = true;
            route.dest = dest;
            route.mask = mask;
            route.gtw = gtw;
            route.flags = flags;
            route.iface = Some(iface.ok_or(Fault)?.to_vec());
            route.metric = metric;
            route.mtu = mtu;
            route.window = window;
            route.irtt = irtt;
        }
    }
    Ok(Ok(found))
}

// ---------------------------------------------------------------- split routes

/// `add_text_route`: the new `pppd_ipparam` (`None` = it was NULL). Appends `,dest/mask/gw`
/// when the parameter starts with `frustivpn` and none of the three is NULL.
pub fn add_text_route(
    ipparam: Option<&[u8]>,
    dest: Option<&[u8]>,
    mask: Option<&[u8]>,
    gw: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let mut p = ipparam?.to_vec();
    if let (true, Some(d), Some(m), Some(g)) = (p.starts_with(b"frustivpn"), dest, mask, gw) {
        for part in [&b","[..], d, b"/", m, b"/", g] {
            p.extend_from_slice(part);
        }
    }
    Some(p)
}

/// `ipv4_add_split_vpn_route` without the env-var side effect (the caller sets
/// `VPN_ROUTE_DEST_<n>`, `VPN_ROUTE_MASK_<n>` and, with a gateway, `VPN_ROUTE_GATEWAY_<n>` without
/// overwriting). `count` is the number of routes already registered; returns the new route and
/// the new count, or the error code (`ERR_IPV4_NO_MEM` at `MAX_SPLIT_ROUTES`, [`CRASH`] for
/// a count outside 0..=MAX).
pub fn add_split_route(
    count: c_int,
    dest: &[u8],
    mask: &[u8],
    gateway: Option<&[u8]>,
    ppp_iface: &[u8],
) -> Result<(Route, c_int), c_int> {
    if !(0..=MAX_SPLIT_ROUTES).contains(&count) {
        return Err(CRASH);
    }
    if count == MAX_SPLIT_ROUTES {
        return Err(ERR_IPV4_NO_MEM);
    }
    let mut r = Route {
        dest: inet_addr(dest),
        mask: inet_addr(mask),
        ..Route::default()
    };
    match gateway {
        Some(g) => {
            r.gtw = inet_addr(g);
            r.flags |= RTF_GATEWAY;
        }
        None => r.iface = Some(ppp_iface[..ppp_iface.len().min(ROUTE_IFACE_LEN - 1)].to_vec()),
    }
    Ok((r, count + 1))
}

// ---------------------------------------------------------------- resolv.conf

fn ns_line(a: u32) -> Vec<u8> {
    if a == 0 {
        Vec::new()
    } else {
        format!("nameserver {}", inet_ntoa(a)).into_bytes()
    }
}

fn suffix_line(s: Option<&[u8]>) -> Vec<u8> {
    match s {
        Some(s) => [b"search ".as_slice(), &s[..s.len().min(MAX_DOMAIN_LENGTH)]].concat(),
        None => Vec::new(),
    }
}

/// The part of the file the C parser sees: up to the first NUL.
fn cstr(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

/// Result of [`resolv_add`].
#[derive(Debug, PartialEq, Eq)]
pub struct ResolvAdd {
    /// 0, or -1 for an empty file (the C then leaves the file alone).
    pub ret: c_int,
    pub ns1_was_there: c_int,
    pub ns2_was_there: c_int,
    pub dns_suffix_was_there: c_int,
    /// The new file content.
    pub content: Vec<u8>,
}

/// `ipv4_add_nameservers_to_resolv_conf` on the file content. Bug kept: only the first
/// pass searches all lines; ns2 and the suffix are looked for in the first line only, because
/// the first `strtok_r` pass has already cut the buffer there.
pub fn resolv_add(content: &[u8], ns1: u32, ns2: u32, dns_suffix: Option<&[u8]>) -> ResolvAdd {
    let mut ns1_was = if ns1 == 0 { -1 } else { 0 };
    let mut ns2_was = if ns2 == 0 { -1 } else { 0 };
    let mut suf_was = 0;
    if content.is_empty() {
        return ResolvAdd {
            ret: -1,
            ns1_was_there: ns1_was,
            ns2_was_there: ns2_was,
            dns_suffix_was_there: suf_was,
            content: Vec::new(),
        };
    }
    let ns1s = ns_line(ns1);
    let ns2s = ns_line(ns2);
    let mut suf = suffix_line(dns_suffix);
    for b in suf.iter_mut() {
        if *b == b';' {
            *b = b' ';
        }
    }
    let text = cstr(content);
    if lines(text).any(|l| l == ns1s.as_slice()) {
        ns1_was = 1;
    }
    let first = lines(text).next();
    if first == Some(ns2s.as_slice()) {
        ns2_was = 1;
    }
    if suf.is_empty() {
        suf_was = -1;
    } else if first == Some(suf.as_slice()) {
        suf_was = 1;
    }
    let mut out = Vec::new();
    for (was, l) in [(ns1_was, &ns1s), (ns2_was, &ns2s), (suf_was, &suf)] {
        if was == 0 {
            out.extend_from_slice(l);
            out.push(b'\n');
        }
    }
    out.extend_from_slice(content);
    ResolvAdd {
        ret: 0,
        ns1_was_there: ns1_was,
        ns2_was_there: ns2_was,
        dns_suffix_was_there: suf_was,
        content: out,
    }
}

/// `ipv4_del_nameservers_from_resolv_conf`: (return value, new file content). The `*_was_there`
/// flags are those `resolv_add` produced. An empty file gives -1 and stays empty.
pub fn resolv_del(
    content: &[u8],
    ns1: u32,
    ns2: u32,
    dns_suffix: Option<&[u8]>,
    ns1_was: c_int,
    ns2_was: c_int,
    suffix_was: c_int,
) -> (c_int, Vec<u8>) {
    if content.is_empty() {
        return (-1, Vec::new());
    }
    let ns1s = ns_line(ns1);
    let ns2s = ns_line(ns2);
    let suf = match dns_suffix {
        Some(s) if !s.is_empty() => suffix_line(Some(s)),
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for l in lines(cstr(content)) {
        let drop = (!ns1s.is_empty() && l == ns1s.as_slice() && ns1_was == 0)
            || (!ns2s.is_empty() && l == ns2s.as_slice() && ns2_was == 0)
            || (!suf.is_empty() && l == suf.as_slice() && suffix_was == 0);
        if !drop {
            out.extend_from_slice(l);
            out.push(b'\n');
        }
    }
    (0, out)
}

// ---------------------------------------------------------------- C-signature adapters

fn set<T>(o: Option<&mut T>, v: T) {
    if let Some(o) = o {
        *o = v;
    }
}

pub fn shim_err_ipv4_str(code: c_int, out: &mut [u8]) -> c_int {
    match err_ipv4_str(code) {
        Some(s) => copy_out(s.as_bytes(), out),
        None => -1,
    }
}

pub fn shim_show_route(
    dest: c_uint,
    mask: c_uint,
    gtw: c_uint,
    has_gateway: c_int,
    iface: Option<&[u8]>,
    out: &mut [u8],
) -> c_int {
    let r = Route {
        dest,
        mask,
        gtw,
        flags: if has_gateway != 0 { RTF_GATEWAY } else { 0 },
        iface: iface.map(<[u8]>::to_vec),
        ..Route::default()
    };
    copy_out(&show_route(&r), out)
}

/// The eight scalar out-pointers of `shim_get_route_*`.
type RouteOuts<'a> = (
    Option<&'a mut c_uint>,
    Option<&'a mut c_uint>,
    Option<&'a mut c_uint>,
    Option<&'a mut c_int>,
    Option<&'a mut c_int>,
    Option<&'a mut c_uint>,
    Option<&'a mut c_uint>,
    Option<&'a mut c_int>,
);

#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the C signature it ports"
)]
fn shim_get_route(
    netstat: bool,
    table: Option<&[u8]>,
    dest: c_uint,
    mask: c_uint,
    gtw: c_uint,
    metric: c_int,
    iface: Option<&[u8]>,
    o: RouteOuts,
    out: &mut [u8],
    iface_len: Option<&mut c_int>,
) -> c_int {
    let (odest, omask, ogtw, oflags, ometric, omtu, owindow, oirtt) = o;
    let mut r = Route {
        dest,
        mask,
        gtw,
        metric: metric as i16,
        iface: iface.map(<[u8]>::to_vec),
        ..Route::default()
    };
    let table = table.unwrap_or(&[]);
    let ret = if netstat {
        get_route_netstat(table, &mut r)
    } else {
        get_route_proc(table, &mut r)
    };
    if ret == CRASH {
        r = Route::default();
        r.iface = None;
    }
    set(odest, r.dest);
    set(omask, r.mask);
    set(ogtw, r.gtw);
    set(oflags, r.flags as c_int);
    set(ometric, r.metric as c_int);
    set(omtu, r.mtu as c_uint);
    set(owindow, r.window as c_uint);
    set(oirtt, r.irtt as c_int);
    match &r.iface {
        Some(i) => {
            copy_out(i, out);
            set(iface_len, i.len() as c_int);
        }
        None => set(iface_len, -1),
    }
    ret
}

#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the C signature it ports"
)]
pub fn shim_get_route_netstat(
    table: Option<&[u8]>,
    dest: c_uint,
    mask: c_uint,
    gtw: c_uint,
    metric: c_int,
    iface: Option<&[u8]>,
    odest: Option<&mut c_uint>,
    omask: Option<&mut c_uint>,
    ogtw: Option<&mut c_uint>,
    oflags: Option<&mut c_int>,
    ometric: Option<&mut c_int>,
    omtu: Option<&mut c_uint>,
    owindow: Option<&mut c_uint>,
    oirtt: Option<&mut c_int>,
    out: &mut [u8],
    iface_len: Option<&mut c_int>,
) -> c_int {
    shim_get_route(
        true,
        table,
        dest,
        mask,
        gtw,
        metric,
        iface,
        (odest, omask, ogtw, oflags, ometric, omtu, owindow, oirtt),
        out,
        iface_len,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the C signature it ports"
)]
pub fn shim_get_route_proc(
    table: Option<&[u8]>,
    dest: c_uint,
    mask: c_uint,
    gtw: c_uint,
    metric: c_int,
    iface: Option<&[u8]>,
    odest: Option<&mut c_uint>,
    omask: Option<&mut c_uint>,
    ogtw: Option<&mut c_uint>,
    oflags: Option<&mut c_int>,
    ometric: Option<&mut c_int>,
    omtu: Option<&mut c_uint>,
    owindow: Option<&mut c_uint>,
    oirtt: Option<&mut c_int>,
    out: &mut [u8],
    iface_len: Option<&mut c_int>,
) -> c_int {
    shim_get_route(
        false,
        table,
        dest,
        mask,
        gtw,
        metric,
        iface,
        (odest, omask, ogtw, oflags, ometric, omtu, owindow, oirtt),
        out,
        iface_len,
    )
}

pub fn shim_add_text_route(
    ipparam: Option<&[u8]>,
    dest: Option<&[u8]>,
    mask: Option<&[u8]>,
    gw: Option<&[u8]>,
    out: &mut [u8],
) -> c_int {
    match add_text_route(ipparam, dest, mask, gw) {
        Some(p) => copy_out(&p, out),
        None => -1,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the C signature it ports"
)]
pub fn shim_add_split_route(
    count: c_int,
    dest: Option<&[u8]>,
    mask: Option<&[u8]>,
    gateway: Option<&[u8]>,
    ppp_iface: Option<&[u8]>,
    odest: Option<&mut c_uint>,
    omask: Option<&mut c_uint>,
    ogtw: Option<&mut c_uint>,
    oflags: Option<&mut c_int>,
    new_count: Option<&mut c_int>,
    out: &mut [u8],
    iface_len: Option<&mut c_int>,
) -> c_int {
    let (Some(dest), Some(mask), Some(ppp_iface)) = (dest, mask, ppp_iface) else {
        return CRASH;
    };
    if !(0..=MAX_SPLIT_ROUTES).contains(&count) {
        return CRASH;
    }
    let (r, n, ret) = match add_split_route(count, dest, mask, gateway, ppp_iface) {
        Ok((r, n)) => (r, n, 0),
        Err(code) => (Route::default(), count, code),
    };
    set(new_count, n);
    set(odest, r.dest);
    set(omask, r.mask);
    set(ogtw, r.gtw);
    set(oflags, r.flags as c_int);
    match &r.iface {
        Some(i) => {
            copy_out(i, out);
            set(iface_len, i.len() as c_int);
        }
        None => set(iface_len, -1),
    }
    ret
}

#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the C signature it ports"
)]
pub fn shim_resolv_add(
    content: &[u8],
    ns1: c_uint,
    ns2: c_uint,
    dns_suffix: Option<&[u8]>,
    ns1_was: Option<&mut c_int>,
    ns2_was: Option<&mut c_int>,
    suffix_was: Option<&mut c_int>,
    out: &mut [u8],
    out_n: Option<&mut c_int>,
) -> c_int {
    let r = resolv_add(content, ns1, ns2, dns_suffix);
    set(ns1_was, r.ns1_was_there);
    set(ns2_was, r.ns2_was_there);
    set(suffix_was, r.dns_suffix_was_there);
    set(out_n, copy_out(&r.content, out));
    r.ret
}

#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the C signature it ports"
)]
pub fn shim_resolv_del(
    content: &[u8],
    ns1: c_uint,
    ns2: c_uint,
    dns_suffix: Option<&[u8]>,
    ns1_was: c_int,
    ns2_was: c_int,
    suffix_was: c_int,
    out: &mut [u8],
    out_n: Option<&mut c_int>,
) -> c_int {
    let (ret, c) = resolv_del(content, ns1, ns2, dns_suffix, ns1_was, ns2_was, suffix_was);
    set(out_n, copy_out(&c, out));
    ret
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> u32 {
        inet_aton(s.as_bytes()).unwrap()
    }

    const NETSTAT: &[u8] = b"Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            192.168.0.1        UGScg                 en1       \ndefault            link#30            UCSIg                ppp0       \n10.99/16           ppp0               USc                  ppp0       \n124.158.145.34     192.168.0.1        UGHS                  en1       \n\nInternet6:\nDestination Gateway Flags Netif Expire\ndefault fe80::1%en1 UGcg en1\n";

    #[test]
    fn netstat_default_route_excluding_ppp() {
        let mut r = Route {
            iface: Some(b"!ppp0".to_vec()),
            ..Route::default()
        };
        assert_eq!(get_route_netstat(NETSTAT, &mut r), 0);
        assert_eq!(
            (r.gtw, r.iface.as_deref()),
            (ip("192.168.0.1"), Some(&b"en1"[..]))
        );
        assert_eq!(r.flags, 0x2 | 0x1 | 0x800);
        assert_eq!(
            show_route(&r),
            b"to 0.0.0.0/0.0.0.0 via 192.168.0.1 dev en1"
        );
    }

    #[test]
    fn netstat_host_route_and_missing() {
        let mut r = Route {
            dest: ip("124.158.145.34"),
            mask: u32::MAX,
            iface: Some(b"!ppp0".to_vec()),
            ..Route::default()
        };
        assert_eq!(get_route_netstat(NETSTAT, &mut r), 0);
        assert_eq!(r.mask, u32::MAX);
        let mut r = Route {
            dest: ip("8.8.8.8"),
            mask: u32::MAX,
            iface: Some(b"nope".to_vec()),
            ..Route::default()
        };
        assert_eq!(get_route_netstat(NETSTAT, &mut r), ERR_IPV4_NO_SUCH_ROUTE);
        assert_eq!((r.dest, r.mask), (ip("8.8.8.8"), u32::MAX));
        assert_eq!(get_route_netstat(b"", &mut r), ERR_IPV4_PROC_NET_ROUTE);
        assert_eq!(get_route_netstat(b"x\ny\n", &mut r), CRASH);
    }

    #[test]
    fn proc_picks_lowest_metric() {
        let t = b"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\neth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
        let mut r = Route {
            iface: Some(b"!ppp0".to_vec()),
            metric: 1000,
            ..Route::default()
        };
        assert_eq!(get_route_proc(t, &mut r), 0);
        assert_eq!(
            (r.iface.as_deref(), r.metric, r.gtw),
            (Some(&b"eth0"[..]), 0x100, ip("10.0.0.1"))
        );
    }

    #[test]
    fn inet_aton_quirks() {
        assert_eq!(inet_aton(b"127.1"), Some(ip("127.0.0.1")));
        assert_eq!(inet_aton(b"0x7f.0.0.1"), Some(ip("127.0.0.1")));
        assert_eq!(inet_aton(b"1.2.3.4 junk"), Some(ip("1.2.3.4")));
        assert_eq!(inet_aton(b"1.2.3.256"), None);
        assert_eq!(inet_addr(b"bogus"), u32::MAX);
    }

    #[test]
    fn split_route_and_ipparam() {
        let (r, n) = add_split_route(0, b"10.0.0.0", b"255.0.0.0", None, b"ppp0").unwrap();
        assert_eq!((n, r.iface.as_deref(), r.flags), (1, Some(&b"ppp0"[..]), 0));
        let (r, _) =
            add_split_route(0, b"10.0.0.0", b"255.0.0.0", Some(b"10.1.1.1"), b"ppp0").unwrap();
        assert_eq!((r.flags, r.iface), (RTF_GATEWAY, None));
        assert_eq!(
            add_split_route(MAX_SPLIT_ROUTES, b"1.1.1.1", b"255.0.0.0", None, b"p").unwrap_err(),
            ERR_IPV4_NO_MEM
        );
        assert_eq!(
            add_text_route(
                Some(b"frustivpn"),
                Some(b"1.1.1.0"),
                Some(b"255.255.255.0"),
                Some(b"2.2.2.2")
            )
            .unwrap(),
            b"frustivpn,1.1.1.0/255.255.255.0/2.2.2.2"
        );
        assert_eq!(
            add_text_route(Some(b"other"), Some(b"a"), Some(b"b"), Some(b"c")).unwrap(),
            b"other"
        );
        assert_eq!(
            add_text_route(None, Some(b"a"), Some(b"b"), Some(b"c")),
            None
        );
    }

    #[test]
    fn resolv_add_then_del_restores() {
        let orig = b"nameserver 8.8.8.8\nsearch lan\n";
        let (n1, n2) = (ip("10.1.1.1"), ip("10.1.1.2"));
        let a = resolv_add(orig, n1, n2, Some(b"corp.example.com;lan.local"));
        assert_eq!(a.content, b"nameserver 10.1.1.1\nnameserver 10.1.1.2\nsearch corp.example.com lan.local\nnameserver 8.8.8.8\nsearch lan\n");
        let (ret, back) = resolv_del(
            &a.content,
            n1,
            n2,
            Some(b"corp.example.com;lan.local"),
            a.ns1_was_there,
            a.ns2_was_there,
            a.dns_suffix_was_there,
        );
        // the C deletes by the unreplaced suffix text, so the ';' line stays
        assert_eq!(ret, 0);
        assert!(back.starts_with(b"search corp.example.com lan.local\n"));
        assert_eq!(resolv_add(b"", n1, n2, None).ret, -1);
    }
}
