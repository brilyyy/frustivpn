//! config.c: `Config` (= struct vpn_config), the config-file parser, `merge_config`.
//! Build flags of the macOS reference build: pppd (not ppp), no resolvconf (Linux: resolvconf).

use std::io::BufRead;
use std::net::Ipv4Addr;

use crate::log::B;
use crate::{log_error, log_warn};
use frustivpn_config::{parse_min_tls, strtob};

pub const GATEWAY_HOST_SIZE: usize = 253;
pub const USERNAME_SIZE: usize = 64;
pub const PASSWORD_SIZE: usize = 256;
pub const OTP_SIZE: usize = 64;
pub const REALM_SIZE: usize = 63;
pub const PEM_PASSPHRASE_SIZE: usize = 31;
pub const IF_NAMESIZE: usize = 16;
pub const SHA256STRLEN: usize = 65;
pub const COOKIE_SIZE: usize = 4096;
pub const TLS1_2_VERSION: i32 = 0x0303;
/// HAVE_RESOLVCONF of the C build.
pub const HAVE_RESOLVCONF: bool = cfg!(target_os = "linux");

/// Truncates like `strncpy(dst, src, n)` into a `char[n + 1]`; bytes are kept as they are.
pub fn cap(val: &[u8], n: usize) -> Vec<u8> {
    val[..val.len().min(n)].to_vec()
}

/// `strerror(errno)` text.
pub fn strerror(errno: i32) -> String {
    // SAFETY: strerror returns a valid NUL-terminated string; it is copied at once.
    unsafe { std::ffi::CStr::from_ptr(libc::strerror(errno)) }
        .to_string_lossy()
        .into_owned()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub gateway_host: Vec<u8>,
    pub gateway_ip: Ipv4Addr,
    pub gateway_port: u16,
    pub username: Vec<u8>,
    pub password: Vec<u8>,
    pub password_set: bool,
    pub otp: Vec<u8>,
    pub cookie: Option<Vec<u8>>,
    pub saml_port: u16,
    pub saml_session_id: Vec<u8>,
    pub otp_prompt: Option<Vec<u8>>,
    pub otp_delay: u32,
    pub no_ftm_push: i32,
    pub pinentry: Option<Vec<u8>>,
    pub iface_name: Vec<u8>,
    pub realm: Vec<u8>,
    pub sni: Vec<u8>,
    pub set_routes: i32,
    pub set_dns: i32,
    pub pppd_use_peerdns: i32,
    pub use_syslog: i32,
    pub use_resolvconf: i32,
    pub half_internet_routes: i32,
    pub persistent: u32,
    pub pppd_log: Option<Vec<u8>>,
    pub pppd_plugin: Option<Vec<u8>>,
    pub pppd_ipparam: Option<Vec<u8>>,
    pub pppd_ifname: Option<Vec<u8>>,
    pub pppd_call: Option<Vec<u8>>,
    pub pppd_accept_remote: i32,
    /// Only for HAVE_USR_SBIN_PPP builds; always None here.
    pub ppp_system: Option<Vec<u8>>,
    pub ca_file: Option<Vec<u8>>,
    pub user_cert: Option<Vec<u8>>,
    pub user_key: Option<Vec<u8>>,
    pub pem_passphrase: Vec<u8>,
    pub pem_passphrase_set: bool,
    pub insecure_ssl: i32,
    pub min_tls: i32,
    pub seclevel_1: i32,
    pub cipher_list: Option<Vec<u8>>,
    pub cert_whitelist: Vec<Vec<u8>>,
    pub use_engine: i32,
    pub user_agent: Option<Vec<u8>>,
    pub hostcheck: Option<Vec<u8>>,
    pub check_virtual_desktop: Option<Vec<u8>>,
}

/// `invalid_cfg`: every "unset" marker of the C.
impl Default for Config {
    fn default() -> Self {
        Config {
            gateway_host: Vec::new(),
            gateway_ip: Ipv4Addr::UNSPECIFIED,
            gateway_port: 0,
            username: Vec::new(),
            password: Vec::new(),
            password_set: false,
            otp: Vec::new(),
            cookie: None,
            saml_port: 0,
            saml_session_id: Vec::new(),
            otp_prompt: None,
            otp_delay: u32::MAX,
            no_ftm_push: -1,
            pinentry: None,
            iface_name: Vec::new(),
            realm: Vec::new(),
            sni: Vec::new(),
            set_routes: -1,
            set_dns: -1,
            pppd_use_peerdns: -1,
            use_syslog: -1,
            use_resolvconf: -1,
            half_internet_routes: -1,
            persistent: u32::MAX,
            pppd_log: None,
            pppd_plugin: None,
            pppd_ipparam: None,
            pppd_ifname: None,
            pppd_call: None,
            pppd_accept_remote: -1,
            ppp_system: None,
            ca_file: None,
            user_cert: None,
            user_key: None,
            pem_passphrase: Vec::new(),
            pem_passphrase_set: false,
            insecure_ssl: -1,
            min_tls: -1,
            seclevel_1: -1,
            cipher_list: None,
            cert_whitelist: Vec::new(),
            use_engine: -1,
            user_agent: None,
            hostcheck: None,
            check_virtual_desktop: None,
        }
    }
}

impl Config {
    /// The initial config `main()` builds before reading the file and the command line.
    pub fn with_defaults() -> Self {
        Config {
            gateway_port: 443,
            otp_delay: 0,
            no_ftm_push: 0,
            set_routes: 1,
            set_dns: 1,
            pppd_use_peerdns: 0,
            use_syslog: 0,
            use_resolvconf: 0,
            half_internet_routes: 0,
            persistent: 0,
            pppd_accept_remote: 1,
            insecure_ssl: 0,
            min_tls: TLS1_2_VERSION,
            seclevel_1: 0,
            use_engine: 0,
            ..Config::default()
        }
    }

    /// `add_trusted_cert`: the C only fails when malloc does.
    pub fn add_trusted_cert(&mut self, digest: &[u8]) {
        self.cert_whitelist.push(cap(digest, SHA256STRLEN - 1));
    }

    /// `merge_config(dest = self, source)`: set fields of `src` replace those of `self`.
    pub fn merge(&mut self, src: Config) {
        let inv = Config::default();
        macro_rules! s { ($($f:ident),*) => {$( if !src.$f.is_empty() { self.$f = src.$f.clone(); } )*}; }
        macro_rules! i { ($($f:ident),*) => {$( if src.$f != inv.$f { self.$f = src.$f; } )*}; }
        macro_rules! o { ($($f:ident),*) => {$( if src.$f.is_some() { self.$f = src.$f.clone(); } )*}; }
        s!(gateway_host, username, otp, realm, iface_name, sni);
        i!(gateway_port, otp_delay, no_ftm_push);
        if src.password_set {
            self.password = src.password.clone();
            self.password_set = true;
        }
        o!(cookie);
        if src.saml_port != 0 {
            self.saml_port = src.saml_port;
        }
        o!(pinentry);
        i!(set_routes, set_dns, pppd_use_peerdns);
        if HAVE_RESOLVCONF {
            i!(use_resolvconf);
        }
        i!(use_syslog, half_internet_routes, persistent);
        o!(pppd_log, pppd_plugin, pppd_ipparam, pppd_ifname, pppd_call);
        i!(pppd_accept_remote);
        o!(ppp_system, ca_file);
        if let Some(c) = &src.user_cert {
            if c.starts_with(b"pkcs11:") {
                self.use_engine = 1;
            }
            self.user_cert = Some(c.clone());
        }
        o!(user_key);
        if src.pem_passphrase_set {
            self.pem_passphrase = src.pem_passphrase.clone();
            self.pem_passphrase_set = true;
        }
        i!(insecure_ssl);
        o!(cipher_list);
        if src.min_tls > 0 {
            self.min_tls = src.min_tls;
        }
        i!(seclevel_1);
        if !src.cert_whitelist.is_empty() {
            self.cert_whitelist = src.cert_whitelist.clone();
        }
        o!(user_agent, hostcheck, check_virtual_desktop);
    }
}

fn isspace(c: u8) -> bool {
    matches!(c, b' ' | b'\t'..=b'\r')
}

/// `strtol(s, NULL, 0)` on a 64-bit `long` (saturating).
pub fn strtol0(s: &[u8]) -> i64 {
    let (neg, mag, over) = parse_c_integer(s);
    if over || mag > i64::MAX as u64 + u64::from(neg) {
        return if neg { i64::MIN } else { i64::MAX };
    }
    if neg {
        (mag as i64).wrapping_neg()
    } else {
        mag as i64
    }
}

/// `strtoul(s, NULL, 0)` (a leading '-' negates modulo 2^64; overflow gives ULONG_MAX).
fn strtoul0(s: &[u8]) -> u64 {
    let (neg, mag, over) = parse_c_integer(s);
    if over {
        u64::MAX
    } else if neg {
        mag.wrapping_neg()
    } else {
        mag
    }
}

/// (negative, magnitude, overflowed) of a C integer literal in base 0.
fn parse_c_integer(s: &[u8]) -> (bool, u64, bool) {
    let mut i = 0;
    while i < s.len() && isspace(s[i]) {
        i += 1;
    }
    let neg = s.get(i) == Some(&b'-');
    if matches!(s.get(i), Some(b'-' | b'+')) {
        i += 1;
    }
    let mut radix = 10;
    if s.get(i) == Some(&b'0') {
        if matches!(s.get(i + 1), Some(b'x' | b'X'))
            && s.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
        {
            radix = 16;
            i += 2;
        } else {
            radix = 8;
        }
    }
    let (mut v, mut over) = (0u64, false);
    for d in s[i..].iter().map_while(|&c| (c as char).to_digit(radix)) {
        match v
            .checked_mul(u64::from(radix))
            .and_then(|x| x.checked_add(u64::from(d)))
        {
            Some(x) => v = x,
            None => over = true,
        }
    }
    (neg, v, over)
}

/// `strtob` on a config value.
fn tob(v: &[u8]) -> i32 {
    strtob(Some(v))
}

fn strip(s: &[u8]) -> &[u8] {
    let mut s = s;
    while let [c, rest @ ..] = s {
        if !isspace(*c) {
            break;
        }
        s = rest;
    }
    // The C loop stops at index 1: the first character is never removed.
    let mut end = s.len();
    while end > 1 && isspace(s[end - 1]) {
        end -= 1;
    }
    &s[..end]
}

/// `load_config`: reads `filename` into `cfg`. `Err` is the errno (C returns `-errno`).
/// A bad key ends the load early and still returns `Ok`, as in the C.
///
/// A file named `*.toml` is parsed as TOML instead: same kebab-case keys, each top-level
/// entry goes through the same validation as a legacy `key = value` line. Strings, booleans
/// (`true` -> 1) and integers are passed as text; an array is applied once per element
/// (`trusted-cert = ["aa", "bb"]`). Anything else is warned about and skipped.
pub fn load_config(cfg: &mut Config, filename: &[u8]) -> Result<(), i32> {
    use std::os::unix::ffi::OsStrExt;
    if filename.ends_with(b".toml") {
        return load_toml(cfg, filename);
    }
    let file = std::fs::File::open(std::ffi::OsStr::from_bytes(filename))
        .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    let mut reader = std::io::BufReader::new(file);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        match reader.read_until(b'\n', &mut raw) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(e) => return Err(e.raw_os_error().unwrap_or(libc::EIO)),
        }
        // getline's length counts everything; the string functions see up to the first NUL.
        if raw.len() < 2 {
            continue;
        }
        let line = &raw[..raw.iter().position(|&c| c == 0).unwrap_or(raw.len())];
        if line.first() == Some(&b'#') {
            continue;
        }
        let Some(eq) = line.iter().position(|&c| c == b'=') else {
            log_warn!("Bad line in configuration file: \"{}\".\n", B(line));
            continue;
        };
        let key = strip(&line[..eq]);
        let val = strip(&line[eq + 1..]);
        if !apply(cfg, key, val) {
            return Ok(());
        }
    }
}

fn load_toml(cfg: &mut Config, filename: &[u8]) -> Result<(), i32> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = std::fs::read(std::ffi::OsStr::from_bytes(filename))
        .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    let table = match std::str::from_utf8(&bytes)
        .map_err(|e| e.to_string())
        .and_then(|t| t.parse::<toml::Table>().map_err(|e| e.to_string()))
    {
        Ok(t) => t,
        Err(e) => {
            log_error!("Bad TOML in configuration file: {}\n", e.trim_end());
            return Err(libc::EINVAL);
        }
    };
    fn scalar(v: &toml::Value) -> Option<Vec<u8>> {
        match v {
            toml::Value::String(s) => Some(s.as_bytes().to_vec()),
            toml::Value::Boolean(b) => Some(vec![if *b { b'1' } else { b'0' }]),
            toml::Value::Integer(i) => Some(i.to_string().into_bytes()),
            _ => None,
        }
    }
    for (key, v) in &table {
        let vals: Vec<Option<Vec<u8>>> = match v {
            toml::Value::Array(a) => a.iter().map(scalar).collect(),
            _ => vec![scalar(v)],
        };
        for val in vals {
            let Some(val) = val else {
                log_warn!(
                    "Bad line in configuration file: \"{}\" has an unsupported type.\n",
                    key
                );
                continue;
            };
            if !apply(cfg, key.as_bytes(), &val) {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// One `key = value` line. `false` means the C did `goto err_free` (stop reading).
fn apply(cfg: &mut Config, key: &[u8], val: &[u8]) -> bool {
    let sval = val.to_vec();
    macro_rules! bool_opt {
        ($f:ident, $name:expr) => {{
            let v = tob(val);
            if v < 0 {
                log_warn!("Bad {} in configuration file: \"{}\".\n", $name, B(&sval));
            } else {
                cfg.$f = v;
            }
        }};
    }
    match key {
        b"host" => cfg.gateway_host = cap(val, GATEWAY_HOST_SIZE),
        b"port" => {
            let port = strtol0(val);
            if !(1..=65535).contains(&port) {
                log_warn!("Bad port in configuration file: \"{}\".\n", port);
            } else {
                cfg.gateway_port = port as u16;
            }
        }
        b"username" => cfg.username = cap(val, USERNAME_SIZE),
        b"password" => {
            cfg.password = cap(val, PASSWORD_SIZE);
            cfg.password_set = true;
        }
        b"otp" => cfg.otp = cap(val, OTP_SIZE),
        b"otp-prompt" => cfg.otp_prompt = Some(sval),
        b"otp-delay" => {
            let d = strtol0(val);
            if d < 0 || d > i64::from(u32::MAX) {
                log_warn!(
                    "Bad value for otp-delay in configuration file: \"{}\".\n",
                    B(&sval)
                );
            } else {
                cfg.otp_delay = d as u32;
            }
        }
        b"cookie" | b"cookie-on-stdin" => {
            log_warn!("Ignoring option \"{}\" in the config file.\n", B(key));
        }
        b"no-ftm-push" => bool_opt!(no_ftm_push, "no-ftm-push"),
        b"pinentry" => cfg.pinentry = Some(sval),
        b"realm" => cfg.realm = cap(val, REALM_SIZE),
        b"set-dns" => bool_opt!(set_dns, "set-dns"),
        b"sni" => cfg.sni = cap(val, GATEWAY_HOST_SIZE),
        b"set-routes" => bool_opt!(set_routes, "set-routes"),
        b"half-internet-routes" => bool_opt!(half_internet_routes, "half-internet-routes"),
        b"persistent" => {
            let p = strtoul0(val);
            if p > u64::from(u32::MAX) {
                log_warn!(
                    "Bad value for persistent in configuration file: \"{}\".\n",
                    B(&sval)
                );
            } else {
                cfg.persistent = p as u32;
            }
        }
        b"pppd-use-peerdns" => bool_opt!(pppd_use_peerdns, "pppd-use-peerdns"),
        b"pppd-log" => cfg.pppd_log = Some(sval),
        b"pppd-plugin" => cfg.pppd_plugin = Some(sval),
        b"pppd-ipparam" => cfg.pppd_ipparam = Some(sval),
        b"pppd-ifname" => cfg.pppd_ifname = Some(sval),
        b"pppd-call" => cfg.pppd_call = Some(sval),
        b"pppd-accept-remote" => bool_opt!(pppd_accept_remote, "pppd-accept-remote"),
        b"ppp-system" => log_warn!("Ignoring option \"{}\" in the config file.\n", B(key)),
        b"use-resolvconf" if HAVE_RESOLVCONF => {
            let v = tob(val);
            if v < 0 {
                log_warn!(
                    "Bad value for use-resolvconf in configuration file: \"{}\".\n",
                    B(&sval)
                );
            } else {
                cfg.use_resolvconf = v;
            }
        }
        b"use-resolvconf" => log_warn!("Ignoring option \"{}\" in the config file.\n", B(key)),
        b"use-syslog" => bool_opt!(use_syslog, "use-syslog"),
        b"trusted-cert" => {
            if val.len() != SHA256STRLEN - 1 {
                log_warn!(
                    "Bad certificate sha256 digest in configuration file: \"{}\".\n",
                    B(&sval)
                );
            } else {
                cfg.add_trusted_cert(&sval);
            }
        }
        b"ca-file" => cfg.ca_file = Some(sval),
        b"user-cert" => {
            if val.starts_with(b"pkcs11:") {
                cfg.use_engine = 1;
            }
            cfg.user_cert = Some(sval);
        }
        b"saml-login" => {
            let port = strtol0(val);
            if !(1..=65535).contains(&port) {
                log_error!("Bad SAML listen port: \"{}\".\n", B(&sval));
                return false;
            }
            cfg.saml_port = port as u16;
        }
        b"user-key" => cfg.user_key = Some(sval),
        b"pem-passphrase" => {
            cfg.pem_passphrase = cap(val, PEM_PASSPHRASE_SIZE);
            cfg.pem_passphrase_set = true;
        }
        b"insecure-ssl" => bool_opt!(insecure_ssl, "insecure-ssl"),
        b"cipher-list" => cfg.cipher_list = Some(sval),
        b"min-tls" => {
            let v = parse_min_tls(Some(val));
            if v == -1 {
                log_warn!("Bad min-tls in configuration file: \"{}\".\n", B(&sval));
            } else {
                cfg.min_tls = v;
            }
        }
        b"seclevel-1" => bool_opt!(seclevel_1, "seclevel-1"),
        b"user-agent" => cfg.user_agent = Some(sval),
        b"hostcheck" => cfg.hostcheck = Some(sval),
        b"check-virtual-desktop" => cfg.check_virtual_desktop = Some(sval),
        _ => {
            log_warn!("Bad key in configuration file: \"{}\".\n", B(key));
            return false;
        }
    }
    true
}

impl crate::saml::SamlConfig for Config {
    fn saml_port(&self) -> u16 {
        self.saml_port
    }
    fn gateway_host(&self) -> &[u8] {
        &self.gateway_host
    }
    fn gateway_port(&self) -> u16 {
        self.gateway_port
    }
    fn realm(&self) -> &[u8] {
        &self.realm
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toml_cfg(text: &str) -> (Result<(), i32>, Config) {
        let p = std::env::temp_dir().join(format!(
            "ofc-{}-{:?}.toml",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&p, text).unwrap();
        let mut cfg = Config::with_defaults();
        let r = load_config(&mut cfg, p.to_str().unwrap().as_bytes());
        std::fs::remove_file(&p).ok();
        (r, cfg)
    }

    #[test]
    fn toml_values() {
        let (r, c) = toml_cfg(
            "host = \"gw.example.com\"\nport = 8443\nset-dns = false\ntrusted-cert = [\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"]\n",
        );
        assert_eq!(r, Ok(()));
        assert_eq!(c.gateway_host, b"gw.example.com");
        assert_eq!((c.gateway_port, c.set_dns), (8443, 0));
        assert_eq!(
            c.cert_whitelist,
            vec![
                b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec(),
                b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_vec()
            ]
        );
    }

    #[test]
    fn toml_bad_type_skipped_and_syntax_error() {
        let (r, c) = toml_cfg("port = 1.5\nhost = \"h\"\nusername = { a = 1 }\n");
        assert_eq!(r, Ok(()));
        assert_eq!(c.gateway_host, b"h");
        assert_eq!(toml_cfg("host = = 1\n").0, Err(libc::EINVAL));
    }

    #[test]
    fn strtol_like_c() {
        assert_eq!(strtol0(b"  0x1f"), 31);
        assert_eq!(strtol0(b"017"), 15);
        assert_eq!(strtol0(b"-5x"), -5);
        assert_eq!(strtol0(b"99999999999999999999"), i64::MAX);
        assert_eq!(strtol0(b"-99999999999999999999"), i64::MIN);
        assert_eq!(strtol0(b"abc"), 0);
        assert_eq!(strtoul0(b"-1"), u64::MAX);
    }

    #[test]
    fn strip_keeps_first_char() {
        assert_eq!(strip(b"  a b \n"), b"a b");
        assert_eq!(strip(b"\n"), b"");
        assert_eq!(strip(b"x"), b"x");
    }

    #[test]
    fn merge_overrides_only_set_fields() {
        let mut dst = Config::with_defaults();
        dst.username = b"a".to_vec();
        let src = Config {
            set_dns: 0,
            cert_whitelist: vec![b"x".to_vec()],
            ..Config::default()
        };
        dst.merge(src);
        assert_eq!(
            (&dst.username[..], dst.set_dns, dst.set_routes),
            (&b"a"[..], 0, 1)
        );
        assert_eq!(dst.cert_whitelist, [b"x".to_vec()]);
    }

    fn temp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("ofv-{name}-{}", std::process::id()))
    }

    #[test]
    fn load_stops_at_bad_key() {
        let f = temp("badkey");
        std::fs::write(&f, "host = gw\nport=8443\nbogus=1\nusername=late\n").unwrap();
        let mut c = Config::with_defaults();
        let name = f.to_str().unwrap().as_bytes();
        assert_eq!(load_config(&mut c, name), Ok(()));
        assert_eq!(
            (&c.gateway_host[..], c.gateway_port, &c.username[..]),
            (&b"gw"[..], 8443, &b""[..])
        );
        std::fs::remove_file(&f).unwrap();
        assert_eq!(load_config(&mut c, name), Err(libc::ENOENT));
    }

    #[test]
    fn non_utf8_values_keep_their_bytes() {
        let f = temp("latin1");
        let mut text =
            b"username = us\xe9r\npassword = p\xe9ss\xff\nuser-agent = \xc0UA\n".to_vec();
        text.extend_from_slice(b"pppd-ipparam = \x80\n");
        std::fs::write(&f, text).unwrap();
        let mut c = Config::with_defaults();
        assert_eq!(load_config(&mut c, f.to_str().unwrap().as_bytes()), Ok(()));
        std::fs::remove_file(&f).unwrap();
        assert_eq!(c.username, b"us\xe9r");
        assert_eq!(c.password, b"p\xe9ss\xff");
        assert_eq!(c.user_agent.as_deref(), Some(&b"\xc0UA"[..]));
        assert_eq!(c.pppd_ipparam.as_deref(), Some(&b"\x80"[..]));
    }
}
