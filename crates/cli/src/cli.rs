//! main.c: the command line, the config file, the checks, and the hand-off to the tunnel.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use frustivpn_core::config::{
    COOKIE_SIZE, Config, GATEWAY_HOST_SIZE, HAVE_RESOLVCONF, IF_NAMESIZE, OTP_SIZE, PASSWORD_SIZE,
    PEM_PASSPHRASE_SIZE, REALM_SIZE, USERNAME_SIZE, cap, load_config, strerror, strtol0,
};
use frustivpn_core::log::{B, decrease_verbosity, increase_verbosity, init_logging, set_syslog};
use frustivpn_core::userinput::{TerminalUi, Ui, read_from_stdin};
use frustivpn_core::{log_debug, log_debug_all, log_error, log_warn};

use crate::session;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const REVISION: &str = "unavailable";
const SYSCONFDIR: &str = "/usr/local/etc";

const ABOUT: &str = "Client for PPP+TLS VPN tunnel services.\n\
frustivpn connects to a VPN by setting up a tunnel to the gateway at <host>:<port>. \
It spawns a pppd process and operates the communication between the gateway and this process.";

const CONFIG_HELP: &str = "Configuration file:\n  \
Options can be taken from a configuration file; options on the command line override it.\n  \
Default: /usr/local/etc/frustivpn/config.toml (or the legacy `config` when only that exists);\n  \
use -c to choose another. A TOML file looks like:\n\n      \
host = \"vpn-gateway\"\n      port = 8443\n      username = \"foo\"\n      password = \"bar\"\n      \
trusted-cert = [\"certificatedigest4daa8c5fe6c...\", \"othercertificatedigest6631bf...\"]\n\n  \
See man frustivpn(1) for all keys.";

/// A flag that may be repeated (the last one wins, so a repeat is not an error).
fn flag(name: &'static str, help: &'static str, heading: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .help(help)
        .help_heading(heading)
        .action(ArgAction::SetTrue)
        .overrides_with(name)
}

/// An option with a value; every occurrence is kept, in order.
fn opt(name: &'static str, value: &'static str, help: &'static str, heading: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .value_name(value)
        .help(help)
        .help_heading(heading)
        .action(ArgAction::Append)
        .value_parser(value_parser!(OsString))
        .allow_hyphen_values(true)
}

/// `--name[=value]`: the value is optional and only attached with `=`.
fn opt_value(
    name: &'static str,
    value: &'static str,
    help: &'static str,
    heading: &'static str,
) -> Arg {
    opt(name, value, help, heading)
        .num_args(0..=1)
        .require_equals(true)
}

pub fn command() -> Command {
    const AUTH: &str = "Authentication";
    const NET: &str = "Network";
    const TLS: &str = "TLS";
    const PPPD: &str = "pppd";
    let mut c = Command::new("frustivpn")
        .about(ABOUT)
        .after_help(CONFIG_HELP)
        .version(VERSION)
        .disable_version_flag(true)
        .infer_long_args(true)
        .arg(
            Arg::new("version")
                .long("version")
                .help("Show version and exit")
                .action(ArgAction::Version),
        )
        .arg(
            Arg::new("host")
                .value_name("HOST[:PORT]")
                .help("VPN gateway, with an optional port (default 443)")
                .value_parser(value_parser!(OsString)),
        )
        .arg(opt("config", "FILE", "Custom configuration file", "General").short('c'))
        .arg(
            Arg::new("v")
                .short('v')
                .help("Increase verbosity (repeatable)")
                .help_heading("General")
                .action(ArgAction::Count),
        )
        .arg(
            Arg::new("q")
                .short('q')
                .help("Decrease verbosity (repeatable)")
                .help_heading("General")
                .action(ArgAction::Count),
        )
        .arg(flag(
            "use-syslog",
            "Log to syslog instead of the terminal",
            "General",
        ))
        .arg(opt("username", "USER", "VPN account username", AUTH).short('u'))
        .arg(opt("password", "PASS", "VPN account password", AUTH).short('p'))
        .arg(opt("otp", "OTP", "One-time password", AUTH).short('o'))
        .arg(opt(
            "otp-prompt",
            "PROMPT",
            "Look for an OTP prompt starting with this string",
            AUTH,
        ))
        .arg(opt(
            "otp-delay",
            "SECONDS",
            "Wait this long before sending the OTP",
            AUTH,
        ))
        .arg(flag(
            "no-ftm-push",
            "Do not use FTM push even if the server offers it",
            AUTH,
        ))
        .arg(opt(
            "cookie",
            "COOKIE",
            "A valid session cookie (SVPNCOOKIE)",
            AUTH,
        ))
        .arg(flag(
            "cookie-on-stdin",
            "Read the session cookie from standard input",
            AUTH,
        ))
        .arg(opt_value(
            "saml-login",
            "PORT",
            "Run an HTTP server for SAML login (default port 8020)",
            AUTH,
        ))
        .arg(opt(
            "pinentry",
            "PROGRAM",
            "Ask this program for secrets instead of the terminal",
            AUTH,
        ))
        .arg(opt("realm", "REALM", "Authentication realm", AUTH))
        .arg(opt("ifname", "IFACE", "Bind to this interface", NET))
        .arg(opt(
            "sni",
            "NAME",
            "Server name (SNI) for the TLS handshake, if not the host",
            NET,
        ))
        .arg(
            opt(
                "set-routes",
                "0|1",
                "Configure routes when the tunnel is up",
                NET,
            )
            .overrides_with("no-routes"),
        )
        .arg(
            flag("no-routes", "Do not configure routes (--set-routes=0)", NET)
                .overrides_with("set-routes"),
        )
        .arg(opt(
            "half-internet-routes",
            "0|1",
            "Add 0.0.0.0/1 and 128.0.0.0/1 instead of replacing the default route",
            NET,
        ))
        .arg(
            opt(
                "set-dns",
                "0|1",
                "Add the VPN name servers to /etc/resolv.conf",
                NET,
            )
            .overrides_with("no-dns"),
        )
        .arg(flag("no-dns", "Do not reconfigure DNS (--set-dns=0)", NET).overrides_with("set-dns"))
        .arg(opt(
            "persistent",
            "SECONDS",
            "Reconnect every SECONDS when the tunnel drops",
            NET,
        ))
        .arg(opt(
            "ca-file",
            "FILE",
            "PEM CA bundle to verify the gateway instead of the system store",
            TLS,
        ))
        .arg(opt(
            "user-cert",
            "FILE",
            "PEM client certificate (or a pkcs11: URI)",
            TLS,
        ))
        .arg(opt("user-key", "FILE", "PEM client key", TLS))
        .arg(opt(
            "pem-passphrase",
            "PASS",
            "Pass phrase for the PEM key",
            TLS,
        ))
        .arg(opt(
            "trusted-cert",
            "DIGEST",
            "Trust a gateway by its sha256 digest (repeatable)",
            TLS,
        ))
        .arg(flag(
            "insecure-ssl",
            "Do not disable insecure TLS protocols/ciphers",
            TLS,
        ))
        .arg(opt(
            "cipher-list",
            "CIPHERS",
            "OpenSSL ciphers to use (TLS 1.2 or lower)",
            TLS,
        ))
        .arg(opt(
            "min-tls",
            "VERSION",
            "Minimum TLS version: 1.0, 1.1, 1.2 or 1.3",
            TLS,
        ))
        .arg(flag(
            "seclevel-1",
            "Add @SECLEVEL=1 to the cipher list",
            TLS,
        ))
        .arg(
            opt(
                "pppd-use-peerdns",
                "0|1",
                "Ask the peer for DNS servers and let pppd rewrite resolv.conf",
                PPPD,
            )
            .overrides_with("pppd-no-peerdns"),
        )
        .arg(
            flag("pppd-no-peerdns", "Same as --pppd-use-peerdns=0", PPPD)
                .overrides_with("pppd-use-peerdns"),
        )
        .arg(opt(
            "pppd-log",
            "FILE",
            "Run pppd in debug mode and log to FILE",
            PPPD,
        ))
        .arg(opt(
            "pppd-plugin",
            "FILE",
            "Use this pppd plugin to configure resolver and routes",
            PPPD,
        ))
        .arg(opt("pppd-ifname", "NAME", "pppd interface name", PPPD))
        .arg(opt(
            "pppd-ipparam",
            "STRING",
            "Extra parameter for the ip-up/ip-down scripts",
            PPPD,
        ))
        .arg(opt(
            "pppd-call",
            "NAME",
            "Use /etc/ppp/peers/NAME and run pppd with 'call NAME'",
            PPPD,
        ))
        .arg(opt_value(
            "pppd-accept-remote",
            "0|1",
            "Run pppd with ipcp-accept-remote (disable for pppd < 2.5.0)",
            PPPD,
        ));
    if HAVE_RESOLVCONF {
        c = c.arg(opt(
            "use-resolvconf",
            "0|1",
            "Use resolvconf to update /etc/resolv.conf if possible",
            NET,
        ));
    }
    c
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

pub fn run() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let end = match parse_and_prepare(&args) {
        Ok(prepared) => session::run(prepared, &TerminalUi as &dyn Ui),
        Err(End::Exit(ret)) => ret,
        Err(End::UserError(ret)) => {
            eprintln!("{}", command().render_usage());
            ret
        }
    };
    ExitCode::from((end & 0xff) as u8)
}

/// Debug builds (the test suite) can move the config directory; release builds cannot, since
/// this runs as root.
fn sysconfdir() -> String {
    if cfg!(debug_assertions)
        && let Ok(d) = std::env::var("FRUSTIVPN_SYSCONFDIR")
    {
        return d;
    }
    SYSCONFDIR.to_string()
}

/// The values of an option, in the order given.
fn vals<'a>(m: &'a ArgMatches, id: &str) -> impl Iterator<Item = &'a [u8]> {
    m.get_many::<OsString>(id)
        .into_iter()
        .flatten()
        .map(|s| s.as_bytes())
}

/// Hides a `-p`/`--password` value from `ps` in every spelling getopt accepted: `-p X`,
/// `-pX`, `--password X`, `--password=X` and unambiguous abbreviations of the long name.
fn scrub_password(args: &[OsString], pw: &[u8]) {
    let long_of = |a: &[u8]| {
        a.strip_prefix(b"--")
            .is_some_and(|n| !n.is_empty() && b"password".starts_with(n))
    };
    for (i, a) in args.iter().enumerate() {
        let a = a.as_bytes();
        let at = if a.starts_with(b"--") {
            a.iter()
                .position(|&c| c == b'=')
                .filter(|&e| long_of(&a[..e]) && &a[e + 1..] == pw)
                .map(|e| e + 1)
        } else if a.starts_with(b"-p") && &a[2..] == pw {
            Some(2)
        } else if a == pw
            && i > 0
            && (args[i - 1].as_bytes() == b"-p" || long_of(args[i - 1].as_bytes()))
        {
            Some(0)
        } else {
            None
        };
        if let Some(at) = at {
            crate::argv::scrub(i, at, pw.len());
        }
    }
}

/// Everything in main.c up to the root check (which is the last step, and returns on failure).
fn parse_and_prepare(args: &[OsString]) -> Result<Config, End> {
    let mut ret = 1;
    let dir = format!("{}/frustivpn", sysconfdir());
    let toml_default = format!("{dir}/config.toml");
    let legacy = format!("{dir}/config");
    // TOML is the default; the legacy `config` is only used when it is the one that exists.
    let mut config_file = if !std::path::Path::new(&toml_default).exists()
        && std::path::Path::new(&legacy).exists()
    {
        legacy
    } else {
        toml_default
    }
    .into_bytes();
    let mut cfg = Config::with_defaults();
    let mut cli_cfg = Config::default();

    init_logging();

    let m = match command().try_get_matches_from(args) {
        Ok(m) => m,
        Err(e) => {
            let code = if e.use_stderr() { 1 } else { 0 };
            let _ = e.print();
            return Err(End::Exit(code));
        }
    };
    for pw in vals(&m, "password") {
        scrub_password(args, pw);
    }

    let (v, q) = (m.get_count("v"), m.get_count("q"));
    for _ in 0..v.saturating_sub(q) {
        increase_verbosity();
    }
    for _ in 0..q.saturating_sub(v) {
        decrease_verbosity();
    }
    let on = |id: &str| m.get_flag(id);
    if on("no-ftm-push") {
        cli_cfg.no_ftm_push = 1;
    }
    if on("no-routes") {
        cli_cfg.set_routes = 0;
    }
    if on("no-dns") {
        cli_cfg.set_dns = 0;
    }
    if on("use-syslog") {
        cli_cfg.use_syslog = 1;
    }
    if on("insecure-ssl") {
        cli_cfg.insecure_ssl = 1;
    }
    if on("seclevel-1") {
        cli_cfg.seclevel_1 = 1;
    }
    if on("pppd-no-peerdns") {
        cli_cfg.pppd_use_peerdns = 0;
    }

    for o in vals(&m, "config") {
        config_file = o.to_vec();
    }
    for o in vals(&m, "username") {
        cli_cfg.username = cap(o, USERNAME_SIZE);
    }
    for o in vals(&m, "password") {
        cli_cfg.password = cap(o, PASSWORD_SIZE);
        cli_cfg.password_set = true;
    }
    for o in vals(&m, "otp") {
        cli_cfg.otp = cap(o, OTP_SIZE);
    }
    for o in vals(&m, "pppd-use-peerdns") {
        bool_opt(&mut cli_cfg.pppd_use_peerdns, "pppd-use-peerdns", o);
    }
    for o in vals(&m, "pppd-log") {
        cli_cfg.pppd_log = Some(o.to_vec());
    }
    for o in vals(&m, "pppd-plugin") {
        cli_cfg.pppd_plugin = Some(o.to_vec());
    }
    for o in vals(&m, "pppd-ifname") {
        cli_cfg.pppd_ifname = Some(o.to_vec());
    }
    for o in vals(&m, "pppd-ipparam") {
        cli_cfg.pppd_ipparam = Some(o.to_vec());
    }
    for o in vals(&m, "pppd-call") {
        cli_cfg.pppd_call = Some(o.to_vec());
    }
    for occ in m
        .get_occurrences::<OsString>("pppd-accept-remote")
        .into_iter()
        .flatten()
    {
        match occ.map(|s| s.as_bytes()).next() {
            Some(o) => match tob(o) {
                v if v < 0 => log_warn!("Bad pppd-accept-remote option: \"{}\"\n", B(o)),
                v => cli_cfg.pppd_accept_remote = v,
            },
            None => cli_cfg.pppd_accept_remote = 1,
        }
    }
    if HAVE_RESOLVCONF {
        for o in vals(&m, "use-resolvconf") {
            bool_opt(&mut cli_cfg.use_resolvconf, "use-resolvconf", o);
        }
    }
    for o in vals(&m, "ca-file") {
        cli_cfg.ca_file = Some(o.to_vec());
    }
    for o in vals(&m, "user-cert") {
        cli_cfg.user_cert = Some(o.to_vec());
    }
    for o in vals(&m, "user-key") {
        cli_cfg.user_key = Some(o.to_vec());
    }
    for o in vals(&m, "pem-passphrase") {
        cli_cfg.pem_passphrase = cap(o, PEM_PASSPHRASE_SIZE);
        cli_cfg.pem_passphrase_set = true;
    }
    for o in vals(&m, "pinentry") {
        cli_cfg.pinentry = Some(o.to_vec());
    }
    for o in vals(&m, "realm") {
        cli_cfg.realm = cap(o, REALM_SIZE);
    }
    for o in vals(&m, "trusted-cert") {
        cli_cfg.add_trusted_cert(o);
    }
    for o in vals(&m, "cipher-list") {
        cli_cfg.cipher_list = Some(o.to_vec());
    }
    for o in vals(&m, "min-tls") {
        match frustivpn_config::parse_min_tls(Some(o)) {
            -1 => log_warn!("Bad min-tls option: \"{}\"\n", B(o)),
            v => cli_cfg.min_tls = v,
        }
    }
    for o in vals(&m, "otp-prompt") {
        cli_cfg.otp_prompt = Some(o.to_vec());
    }
    for o in vals(&m, "ifname") {
        cli_cfg.iface_name = cap(o, IF_NAMESIZE - 1);
    }
    for o in vals(&m, "sni") {
        cli_cfg.sni = cap(o, GATEWAY_HOST_SIZE);
    }
    for o in vals(&m, "set-routes") {
        bool_opt(&mut cli_cfg.set_routes, "set-routes", o);
    }
    for o in vals(&m, "half-internet-routes") {
        bool_opt(&mut cli_cfg.half_internet_routes, "half-internet-routes", o);
    }
    for o in vals(&m, "otp-delay") {
        match strtol0(o) {
            v if !(0..=i64::from(u32::MAX)).contains(&v) => {
                log_warn!("Bad otp-delay option: \"{}\"\n", B(o))
            }
            v => cli_cfg.otp_delay = v as u32,
        }
    }
    for o in vals(&m, "persistent") {
        match strtol0(o) {
            v if !(0..=i64::from(u32::MAX)).contains(&v) => {
                log_warn!("Bad persistent option: \"{}\"\n", B(o))
            }
            v => cli_cfg.persistent = v as u32,
        }
    }
    for o in vals(&m, "set-dns") {
        bool_opt(&mut cli_cfg.set_dns, "set-dns", o);
    }
    for o in vals(&m, "cookie") {
        cli_cfg.cookie = Some(with_cookie_prefix(o));
    }
    if on("cookie-on-stdin") {
        match read_from_stdin(COOKIE_SIZE) {
            None => log_error!("Could not read the cookie from stdin\n"),
            Some(c) => cli_cfg.cookie = Some(with_cookie_prefix(&c)),
        }
    }
    for occ in m
        .get_occurrences::<OsString>("saml-login")
        .into_iter()
        .flatten()
    {
        let given = occ.map(|s| s.as_bytes()).next();
        let port = given.map_or(8020, strtol0);
        if !(0..=65535).contains(&port) {
            log_warn!(
                "Invalid saml listen port: {}! Default port is 8020 \n",
                B(given.unwrap_or_default())
            );
        } else {
            cli_cfg.saml_port = port as u16;
        }
    }

    let operand = m.get_one::<OsString>("host").map(|h| h.as_bytes().to_vec());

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
    if let Some(host) = &operand {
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
