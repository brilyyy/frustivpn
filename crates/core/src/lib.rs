//! frustivpn as a library. Rules for every module: no `process::exit`, no direct
//! printing outside `log`, user prompts only through the `Ui` trait, and cancellation through
//! a handle instead of signals, so a GUI can drive it.

/// config.c: Config (= struct vpn_config), load_config, merge_config
pub mod config;
/// http.c: gateway auth requests and responses
pub mod http;
/// io.c: TLS <-> pppd pumps, threads, queues
pub mod io;
/// ipv4.c: routes and DNS
pub mod ipv4;
/// log.c: levels, syslog, hex dump
pub mod log;
/// platform differences: OS strings, error text, echo-less input
pub mod plat;
/// http_server.c: local SAML listener
pub mod saml;
/// tunnel.c + ssl.h: TLS connect/verify, pppd spawn, run_tunnel
pub mod tunnel;
/// userinput.c I/O: password prompt, pinentry; the Ui trait
pub mod userinput;
/// Windows backend: userspace PPP (`frustivpn-ppp`) over a Wintun adapter, in place of pppd
#[cfg(windows)]
pub mod winnet;
#[cfg(windows)]
pub mod winppp;
