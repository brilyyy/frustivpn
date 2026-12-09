//! Windows routes and DNS. The routing table is read through IP Helper and rendered in the
//! Linux `/proc/net/route` layout so the portable parser and policy in `frustivpn-ipv4` work
//! unchanged; interfaces are named by their index (the adapter's index is what `ppp_iface`
//! holds). Routes are changed with `route.exe`, DNS with `netsh`.

use std::net::Ipv4Addr;
use std::process::Command;

use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

use frustivpn_ipv4::Route;

const RTF_UP: u16 = 1;
const RTF_GATEWAY: u16 = 2;
const RTF_HOST: u16 = 4;

fn s_addr(a: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(a.octets())
}

/// The IPv4 routing table as `/proc/net/route` text; `Err` is a Win32 error code.
pub fn route_table_text() -> Result<Vec<u8>, i32> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: `table` is a valid out-pointer; the result is freed below.
    let err = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if err != 0 {
        return Err(err as i32);
    }
    let mut out = String::from(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n",
    );
    // SAFETY: GetIpForwardTable2 filled `NumEntries` rows that live until FreeMibTable.
    let rows = unsafe {
        let t = &*table;
        std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize)
    };
    for r in rows {
        // SAFETY: the table was requested for AF_INET, so the Ipv4 member is the valid one.
        let (dest, next) = unsafe {
            (
                r.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr,
                r.NextHop.Ipv4.sin_addr.S_un.S_addr,
            )
        };
        let len = u32::from(r.DestinationPrefix.PrefixLength);
        let mask = if len == 0 {
            0
        } else {
            u32::MAX << (32 - len.min(32))
        };
        let mask = s_addr(Ipv4Addr::from(mask));
        let mut flags = RTF_UP;
        if next != 0 {
            flags |= RTF_GATEWAY;
        }
        if len == 32 {
            flags |= RTF_HOST;
        }
        out.push_str(&format!(
            "{idx}\t{dest:08X}\t{next:08X}\t{flags:04X}\t0\t0\t{metric:X}\t{mask:08X}\t0\t0\t0\n",
            idx = r.InterfaceIndex,
            metric = r.Metric,
        ));
    }
    // SAFETY: frees the table GetIpForwardTable2 allocated.
    unsafe { FreeMibTable(table.cast()) };
    Ok(out.into_bytes())
}

fn ip(s_addr: u32) -> String {
    Ipv4Addr::from(s_addr.to_ne_bytes()).to_string()
}

/// `route.exe` arguments for adding or deleting `r`.
pub fn route_args(r: &Route, verb: &str) -> Vec<String> {
    let mut a = vec![verb.to_owned(), ip(r.dest), "mask".to_owned()];
    a.push(if r.flags & RTF_HOST != 0 {
        "255.255.255.255".to_owned()
    } else {
        ip(r.mask)
    });
    // On-link when there is no gateway: the interface alone carries the route.
    a.push(if r.flags & RTF_GATEWAY != 0 {
        ip(r.gtw)
    } else {
        "0.0.0.0".to_owned()
    });
    if verb == "add" && r.metric > 0 {
        a.push("metric".to_owned());
        a.push(r.metric.to_string());
    }
    if let Some(i) = r.iface.as_deref().and_then(|b| std::str::from_utf8(b).ok())
        && !i.is_empty()
        && i.chars().all(|c| c.is_ascii_digit())
    {
        a.push("if".to_owned());
        a.push(i.to_owned());
    }
    a
}

/// Runs `route.exe`; `Err` is the OS error number when it could not start.
pub fn route_exec(r: &Route, verb: &str) -> Result<(), i32> {
    Command::new("route")
        .args(route_args(r, verb))
        .stdout(std::process::Stdio::null())
        .status()
        .map(|_| ())
        .map_err(|e| e.raw_os_error().unwrap_or(0))
}

/// Sets the adapter's DNS servers (and clears them again with an empty list).
pub fn set_dns(adapter: &str, servers: &[u32]) -> Result<(), i32> {
    let netsh = |args: &[String]| {
        Command::new("netsh")
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| e.raw_os_error().unwrap_or(0))
    };
    let base = |verb: &str| -> Vec<String> {
        ["interface", "ip", verb, "dns", &format!("name={adapter}")]
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    };
    let mut first = true;
    for s in servers.iter().filter(|s| **s != 0) {
        let mut a = base(if first { "set" } else { "add" });
        if first {
            a.push("source=static".into());
            a.push(format!("address={}", ip(*s)));
            a.push("validate=no".into());
        } else {
            a.push(format!("addr={}", ip(*s)));
            a.push("validate=no".into());
        }
        netsh(&a)?;
        first = false;
    }
    if first {
        let mut a = base("set");
        a.push("source=dhcp".into());
        netsh(&a)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_arguments() {
        let r = Route {
            dest: s_addr(Ipv4Addr::new(10, 0, 0, 0)),
            mask: s_addr(Ipv4Addr::new(255, 0, 0, 0)),
            iface: Some(b"17".to_vec()),
            metric: 5,
            ..Route::default()
        };
        assert_eq!(
            route_args(&r, "add"),
            [
                "add",
                "10.0.0.0",
                "mask",
                "255.0.0.0",
                "0.0.0.0",
                "metric",
                "5",
                "if",
                "17"
            ]
        );
        assert_eq!(
            route_args(&r, "delete"),
            [
                "delete",
                "10.0.0.0",
                "mask",
                "255.0.0.0",
                "0.0.0.0",
                "if",
                "17"
            ]
        );
    }
}
