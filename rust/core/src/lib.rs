//! openfortivpn as a library. Rules for every module (ADR-009): no `process::exit`, no direct
//! printing outside `log`, user prompts only through the `Ui` trait, and cancellation through
//! a handle instead of signals, so a GUI can drive it.

pub mod config; // config.c: Config (= struct vpn_config), load_config, merge_config  [owner: cli worker]
pub mod log; // log.c: levels, syslog, hex dump                                        [owner: cli worker]
pub mod userinput; // userinput.c I/O: password prompt, pinentry; the Ui trait        [owner: cli worker]
pub mod http; // http.c: gateway auth requests and responses                           [owner: tunnel worker]
pub mod ipv4; // ipv4.c: routes and DNS                                                [owner: tunnel worker]
pub mod saml; // http_server.c: local SAML listener                                    [owner: saml worker]
pub mod io; // io.c: TLS <-> pppd pumps, threads, queues                              [owner: tunnel worker]
pub mod tunnel; // tunnel.c + ssl.h: TLS connect/verify, pppd spawn, run_tunnel      [owner: tunnel worker]
