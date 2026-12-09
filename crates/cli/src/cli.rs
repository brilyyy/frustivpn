//! main.c: the command line, the config file, the checks, and the hand-off to the tunnel.
//! `clap` is only the carrier `units::dispatch` needs; arguments go through `getopt`.

use std::process::ExitCode;

use clap::Command;
use frustivpn_core::config::{
    COOKIE_SIZE, Config, GATEWAY_HOST_SIZE, HAVE_RESOLVCONF, IF_NAMESIZE, OTP_SIZE, PASSWORD_SIZE,
    PEM_PASSPHRASE_SIZE, REALM_SIZE, USERNAME_SIZE, cap, load_config, strerror, strtol0,
};
use frustivpn_core::log::{
    B, decode, decrease_verbosity, encode, increase_verbosity, init_logging, set_syslog,
};
use frustivpn_core::userinput::{TerminalUi, Ui, read_from_stdin};
use frustivpn_core::{log_debug, log_debug_all, log_error, log_warn};

use crate::getopt::{Getopt, HasArg, Kind, LongOpt, Step};
use crate::{session, text};

/// The command `units::dispatch` gets: argv is read by `run`, not by clap.
pub const ROOT: &str = "frustivpn";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const REVISION: &str = "unavailable";
const SYSCONFDIR: &str = "/usr/local/etc";

pub fn command() -> Command {
    Command::new(ROOT)
        .disable_help_flag(true)
        .disable_version_flag(true)
}

fn usage() -> String {
    let resolvconf = if HAVE_RESOLVCONF {
        "[--use-resolvconf=<0|1>] "
    } else {
        ""
    };
    format!("{}{resolvconf}{}", text::USAGE_A, text::USAGE_B)
}

fn help() -> String {
    let rc = if HAVE_RESOLVCONF {
        text::RESOLVCONF_HELP
    } else {
        ""
    };
    format!(
        "{}{}{}{}{}{rc}{}",
        usage(),
        text::SUMMARY,
        text::P1,
        text::P2,
        text::PPPD_HELP,
        text::CONFIG
    )
}

// Flag ids of the options that set a field.
const NO_FTM_PUSH: u8 = 0;
const NO_ROUTES: u8 = 1;
const NO_DNS: u8 = 2;
const USE_SYSLOG: u8 = 3;
const INSECURE_SSL: u8 = 4;
const SECLEVEL_1: u8 = 5;
const PPPD_NO_PEERDNS: u8 = 6;

fn long_options() -> Vec<LongOpt> {
    use HasArg::{No, Optional, Required};
    use Kind::{Flag, Short, Zero};
    let mut v = vec![
        ("help", No, Short('h')),
        ("version", No, Zero),
        ("config", Required, Short('c')),
        ("pinentry", Required, Zero),
        ("realm", Required, Zero),
        ("username", Required, Short('u')),
        ("password", Required, Short('p')),
        ("cookie", Required, Zero),
        ("cookie-on-stdin", No, Zero),
        ("saml-login", Optional, Zero),
        ("otp", Required, Short('o')),
        ("otp-prompt", Required, Zero),
        ("otp-delay", Required, Zero),
        ("no-ftm-push", No, Flag(NO_FTM_PUSH)),
        ("ifname", Required, Zero),
        ("set-routes", Required, Zero),
        ("sni", Required, Zero),
        ("no-routes", No, Flag(NO_ROUTES)),
        ("half-internet-routes", Required, Zero),
        ("set-dns", Required, Zero),
        ("no-dns", No, Flag(NO_DNS)),
        ("use-syslog", No, Flag(USE_SYSLOG)),
        ("persistent", Required, Zero),
        ("ca-file", Required, Zero),
        ("user-cert", Required, Zero),
        ("user-key", Required, Zero),
        ("pem-passphrase", Required, Zero),
        ("trusted-cert", Required, Zero),
        ("insecure-ssl", No, Flag(INSECURE_SSL)),
        ("cipher-list", Required, Zero),
        ("min-tls", Required, Zero),
        ("seclevel-1", No, Flag(SECLEVEL_1)),
        ("pppd-use-peerdns", Required, Zero),
        ("pppd-no-peerdns", No, Flag(PPPD_NO_PEERDNS)),
        ("pppd-log", Required, Zero),
        ("pppd-plugin", Required, Zero),
        ("pppd-ipparam", Required, Zero),
        ("pppd-ifname", Required, Zero),
        ("pppd-call", Required, Zero),
        ("pppd-accept-remote", Optional, Zero),
    ];
    if HAVE_RESOLVCONF {
        v.push(("use-resolvconf", Required, Zero));
    }
    v.into_iter()
        .map(|(name, has_arg, kind)| LongOpt {
            name,
            has_arg,
            kind,
        })
        .collect()
}

fn set_flag(cfg: &mut Config, id: u8) {
    match id {
        NO_FTM_PUSH => cfg.no_ftm_push = 1,
        NO_ROUTES => cfg.set_routes = 0,
        NO_DNS => cfg.set_dns = 0,
        USE_SYSLOG => cfg.use_syslog = 1,
        INSECURE_SSL => cfg.insecure_ssl = 1,
        SECLEVEL_1 => cfg.seclevel_1 = 1,
        PPPD_NO_PEERDNS => cfg.pppd_use_peerdns = 0,
        _ => {}
    }
}

/// `strdup_with_prefix`.
fn with_cookie_prefix(input: &[u8]) -> Vec<u8> {
    const PREFIX: &[u8] = b"SVPNCOOKIE=";
    if input.starts_with(PREFIX) {
        input.to_vec()
    } else {
        [PREFIX, input].concat()
    }
}

fn tob(s: &[u8]) -> i32 {
    frustivpn_config::strtob(Some(s))
}

/// A boolean option: warns and keeps the old value when the text is not one.
fn bool_opt(slot: &mut i32, name: &str, optarg: &[u8]) {
    match tob(optarg) {
        v if v < 0 => log_warn!("Bad {name} option: \"{}\"\n", B(optarg)),
        v => *slot = v,
    }
}

/// How `main` ends: `ret` is its `int ret`, which `exit` truncates to a byte.
enum End {
    Exit(i32),
    UserError(i32),
}

pub fn run(args: Vec<Vec<u8>>) -> ExitCode {
    let args: Vec<String> = args.iter().map(|a| encode(a)).collect();
    let end = match parse_and_prepare(&args) {
        Ok(prepared) => session::run(prepared, &TerminalUi as &dyn Ui),
        Err(End::Exit(ret)) => ret,
        Err(End::UserError(ret)) => {
            eprint!("{}", usage());
            ret
        }
    };
    ExitCode::from((end & 0xff) as u8)
}

/// Everything in main.c up to the root check (which is the last step, and returns on failure).
fn parse_and_prepare(args: &[String]) -> Result<Config, End> {
    let mut ret = 1;
    let toml_default = format!("{SYSCONFDIR}/frustivpn/config.toml");
    let mut config_file = if std::path::Path::new(&toml_default).exists() {
        toml_default
    } else {
        format!("{SYSCONFDIR}/frustivpn/config")
    }
    .into_bytes();
    let mut cfg = Config::with_defaults();
    let mut cli_cfg = Config::default();
    let long = long_options();

    init_logging();

    let mut g = Getopt::new(args, "hvqc:u:p:o:", &long);
    while let Some(step) = g.next() {
        match step {
            Step::Bad => return Err(End::UserError(ret)),
            Step::Flag(i) => {
                if let Kind::Flag(id) = long[i].kind {
                    set_flag(&mut cli_cfg, id);
                }
            }
            Step::Long(i, optarg) => {
                // INFALLIBLE: the parser gives an argument to every option that requires one;
                // optional ones are handled below.
                let ob = optarg.as_deref().map(decode).unwrap_or_default();
                let o = &ob[..];
                match long[i].name {
                    "version" => {
                        println!("{VERSION}");
                        if REVISION[1..] != *VERSION {
                            log_debug!("Revision {REVISION}\n");
                        }
                        return Err(End::Exit(0));
                    }
                    "pppd-use-peerdns" => {
                        bool_opt(&mut cli_cfg.pppd_use_peerdns, "pppd-use-peerdns", o)
                    }
                    "pppd-log" => cli_cfg.pppd_log = Some(o.to_vec()),
                    "pppd-plugin" => cli_cfg.pppd_plugin = Some(o.to_vec()),
                    "pppd-ifname" => cli_cfg.pppd_ifname = Some(o.to_vec()),
                    "pppd-ipparam" => cli_cfg.pppd_ipparam = Some(o.to_vec()),
                    "pppd-call" => cli_cfg.pppd_call = Some(o.to_vec()),
                    "pppd-accept-remote" => match &optarg {
                        Some(_) => match tob(o) {
                            v if v < 0 => {
                                log_warn!("Bad pppd-accept-remote option: \"{}\"\n", B(o))
                            }
                            v => cli_cfg.pppd_accept_remote = v,
                        },
                        None => cli_cfg.pppd_accept_remote = 1,
                    },
                    "use-resolvconf" => bool_opt(&mut cli_cfg.use_resolvconf, "use-resolvconf", o),
                    "ca-file" => cli_cfg.ca_file = Some(o.to_vec()),
                    "user-cert" => cli_cfg.user_cert = Some(o.to_vec()),
                    "user-key" => cli_cfg.user_key = Some(o.to_vec()),
                    "pem-passphrase" => {
                        cli_cfg.pem_passphrase = cap(o, PEM_PASSPHRASE_SIZE);
                        cli_cfg.pem_passphrase_set = true;
                    }
                    "pinentry" => cli_cfg.pinentry = Some(o.to_vec()),
                    "realm" => cli_cfg.realm = cap(o, REALM_SIZE),
                    "trusted-cert" => cli_cfg.add_trusted_cert(o),
                    "cipher-list" => cli_cfg.cipher_list = Some(o.to_vec()),
                    "min-tls" => match frustivpn_config::parse_min_tls(Some(o)) {
                        -1 => log_warn!("Bad min-tls option: \"{}\"\n", B(o)),
                        v => cli_cfg.min_tls = v,
                    },
                    "otp-prompt" => cli_cfg.otp_prompt = Some(o.to_vec()),
                    "ifname" => cli_cfg.iface_name = cap(o, IF_NAMESIZE - 1),
                    "sni" => cli_cfg.sni = cap(o, GATEWAY_HOST_SIZE),
                    "set-routes" => bool_opt(&mut cli_cfg.set_routes, "set-routes", o),
                    "half-internet-routes" => {
                        bool_opt(&mut cli_cfg.half_internet_routes, "half-internet-routes", o)
                    }
                    "otp-delay" => match strtol0(o) {
                        v if !(0..=i64::from(u32::MAX)).contains(&v) => {
                            log_warn!("Bad otp-delay option: \"{}\"\n", B(o))
                        }
                        v => cli_cfg.otp_delay = v as u32,
                    },
                    "persistent" => match strtol0(o) {
                        v if !(0..=i64::from(u32::MAX)).contains(&v) => {
                            log_warn!("Bad persistent option: \"{}\"\n", B(o))
                        }
                        v => cli_cfg.persistent = v as u32,
                    },
                    "set-dns" => bool_opt(&mut cli_cfg.set_dns, "set-dns", o),
                    "cookie" => cli_cfg.cookie = Some(with_cookie_prefix(o)),
                    "cookie-on-stdin" => match read_from_stdin(COOKIE_SIZE) {
                        None => log_error!("Could not read the cookie from stdin\n"),
                        Some(c) => cli_cfg.cookie = Some(with_cookie_prefix(&c)),
                    },
                    "saml-login" => {
                        let port = optarg.as_ref().map_or(8020, |_| strtol0(o));
                        if !(0..=65535).contains(&port) {
                            log_warn!(
                                "Invalid saml listen port: {}! Default port is 8020 \n",
                                B(o)
                            );
                        } else {
                            cli_cfg.saml_port = port as u16;
                        }
                    }
                    _ => return Err(End::UserError(ret)),
                }
            }
            Step::Opt(c, optarg) => {
                let ob = optarg.as_deref().map(decode).unwrap_or_default();
                let o = &ob[..];
                match c {
                    'h' => {
                        print!("{}", help());
                        return Err(End::Exit(0));
                    }
                    'v' => increase_verbosity(),
                    'q' => decrease_verbosity(),
                    'c' => config_file = o.to_vec(),
                    'u' => cli_cfg.username = cap(o, USERNAME_SIZE),
                    'p' => {
                        cli_cfg.password = cap(o, PASSWORD_SIZE);
                        cli_cfg.password_set = true;
                        // The C overwrites the argument with '*' so `ps` cannot show it.
                        if let Some((idx, at)) = g.optarg_at {
                            crate::argv::scrub(idx, decode(&args[idx][..at]).len(), o.len());
                        }
                    }
                    'o' => cli_cfg.otp = cap(o, OTP_SIZE),
                    _ => return Err(End::UserError(ret)),
                }
            }
        }
    }

    let operands = g.operands();
    if operands.len() > 1 {
        return Err(End::UserError(ret));
    }

    if !cli_cfg.password.is_empty() {
        log_warn!(
            "You should not pass the password on the command line. Type it interactively or use a configuration file instead.\n"
        );
    }
    log_debug_all!(
        "ATTENTION: the output contains sensitive information such as the THE CLEAR TEXT PASSWORD.\n"
    );
    log_debug!("frustivpn {VERSION}\n");
    if REVISION[1..] != *VERSION {
        log_debug!("revision {REVISION}\n");
    }

    // Load configuration file
    if !config_file.is_empty() {
        ret = match load_config(&mut cfg, &config_file) {
            Ok(()) => 0,
            Err(errno) => -errno,
        };
        if ret == 0 {
            log_debug!("Loaded configuration file \"{}\".\n", B(&config_file));
        } else {
            log_warn!(
                "Could not load configuration file \"{}\" ({}).\n",
                B(&config_file),
                strerror(-ret)
            );
        }
    }
    if cli_cfg.password_set {
        if cli_cfg.password.is_empty() {
            log_debug!("Disabled password due to empty command-line option\n");
        }
    } else if cfg.password_set {
        if cfg.password.is_empty() {
            log_debug!(
                "Disabled password due to empty entry in configuration file \"{}\"\n",
                B(&config_file)
            );
        } else {
            log_debug!(
                "Loaded password from configuration file \"{}\"\n",
                B(&config_file)
            );
        }
    }

    // Then apply CLI configuration
    cfg.merge(cli_cfg);
    set_syslog(cfg.use_syslog != 0);

    // Set default UA
    if cfg.user_agent.is_none() {
        cfg.user_agent = Some("Mozilla/5.0 SV1".into());
    }

    // Read host and port from the command line
    if let Some(host) = operands.first() {
        let host = decode(host);
        let mut host = &host[..];
        if let Some(i) = host.iter().position(|&c| c == b':') {
            let (h, port_str) = (&host[..i], &host[i + 1..]);
            let port = strtol0(port_str);
            if !(1..=65535).contains(&port) {
                log_error!("Specify a valid port.\n");
                return Err(End::UserError(ret));
            }
            cfg.gateway_port = port as u16;
            host = h;
        }
        cfg.gateway_host = cap(host, GATEWAY_HOST_SIZE);
    }

    // Check host and port
    if cfg.gateway_host.is_empty() || cfg.gateway_port == 0 {
        log_error!("Specify a valid host:port couple.\n");
        return Err(End::UserError(ret));
    }
    // Check username: need either username or cert
    if cfg.username.is_empty()
        && cfg.cookie.is_none()
        && cfg.saml_port == 0
        && cfg.user_cert.is_none()
    {
        log_error!("Specify a username.\n");
        return Err(End::UserError(ret));
    }
    // If username but no password given, interactively ask user
    if !cfg.password_set && !cfg.username.is_empty() && cfg.cookie.is_none() && cfg.saml_port == 0 {
        let hint = [
            &cfg.username[..],
            b"_",
            &cfg.realm,
            b"_",
            &cfg.gateway_host,
            b"_password",
        ]
        .concat();
        cfg.password = TerminalUi.read_password(
            cfg.pinentry.as_deref(),
            Some(&hint),
            b"VPN account password: ",
            PASSWORD_SIZE,
        );
    }
    log_debug!("Configuration host = \"{}\"\n", B(&cfg.gateway_host));
    log_debug!("Configuration realm = \"{}\"\n", B(&cfg.realm));
    log_debug!("Configuration port = \"{}\"\n", cfg.gateway_port);
    if !cfg.username.is_empty() {
        log_debug!("Configuration username = \"{}\"\n", B(&cfg.username));
    }
    log_debug_all!("Configuration password = \"{}\"\n", B(&cfg.password));
    if !cfg.otp.is_empty() {
        log_debug!("One-time password = \"{}\"\n", B(&cfg.otp));
    }

    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        log_error!("This process was not spawned with root privileges, which are required.\n");
        return Err(End::Exit(1));
    }
    Ok(cfg)
}
