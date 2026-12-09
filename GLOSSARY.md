# GLOSSARY

C term → meaning → planned Rust name.

| Term | Meaning (C source) | Rust name |
|---|---|---|
| tunnel | `struct tunnel`: one live VPN session (SSL socket, pppd pid, IPv4 info, state) | `fortivpn_core::tunnel::Tunnel` |
| vpn_config | `struct vpn_config`: merged settings from config file + CLI | `fortivpn_core::Config` |
| cli_cfg | The config built only from CLI options, merged over the file config | `Config` built by `app`; `Config::merge(&mut self, other)` |
| gateway | The FortiGate host:port the client connects to | `Config::gateway_host`, `gateway_port` |
| realm | Authentication realm sent at login | `Config::realm` |
| cookie / SVPNCOOKIE | Session cookie from the gateway; `SVPNCOOKIE=` prefix added if missing | `SessionCookie`, `strdup_with_prefix` → `with_cookie_prefix` |
| cookie-on-stdin | Read cookie from stdin (`read_from_stdin`) | `userinput::read_from_stdin` |
| HDLC frame | PPP-in-HDLC framing (0x7e flags, escaping, FCS16) used over the TLS tunnel | `hdlc::{encode, find_frame, decode}` (`hdlc-rs` crate) |
| FCS | Frame check sequence (CRC16) of an HDLC frame | `hdlc::fcs16` |
| pppd | External PPP daemon spawned over a pty; speaks PPP with us | `io::pppd::spawn` |
| ppp-system | macOS `/usr/sbin/ppp` system alternative to pppd | `Config::ppp_system` |
| pty | Pseudo-terminal pair connecting us to pppd | `io::pty::Pty` |
| io_loop | The thread loop moving packets between TLS socket and pppd | `io::io_loop` |
| SAML | SSO login; the app runs a local HTTP listener to catch the session id | `saml`, `http_server::wait_for_http_request` → `saml::wait_for_request` |
| saml_port | Local listen port for the SAML callback (`--saml-login[=port]`, default 8020) | `Config::saml_port` |
| OTP | One-time password; `otp`, `otp-prompt`, `otp-delay` | `Config::{otp, otp_prompt, otp_delay}` |
| FTM push | FortiToken Mobile push 2FA; `no-ftm-push` disables | `Config::no_ftm_push` |
| pinentry | External program supplying a secret (`--pinentry`), Assuan protocol | `userinput::pinentry` |
| trusted-cert | SHA256 digest (64 hex) of a gateway certificate to whitelist | `Config::cert_whitelist: Vec<String>`, `add_trusted_cert` |
| cert_whitelist | Linked list of trusted digests | `Vec<TrustedCert>` |
| ca-file / user-cert / user-key | PEM files for server CA and client certificate | `Config::{ca_file, user_cert, user_key}` |
| pem-passphrase | Passphrase for the user key | `Config::pem_passphrase` |
| use_engine / pkcs11 | OpenSSL engine for smartcard certs (`pkcs11:` URI) | `tls::engine` (openssl-sys FFI) |
| insecure-ssl | Allow legacy TLS/ciphers | `Config::insecure_ssl` |
| seclevel-1 | Add `@SECLEVEL=1` to cipher list | `Config::seclevel_1` |
| min-tls | Minimum TLS version (1.0–1.3) via `parse_min_tls` | `Config::min_tls`, `parse_min_tls` |
| cipher-list | OpenSSL cipher string | `Config::cipher_list` |
| sni | Server name override at TLS handshake | `Config::sni` |
| hostcheck | Extra hostname check on cert | `Config::hostcheck` |
| check-virtual-desktop | Gateway virtual-desktop check string | `Config::check_virtual_desktop` |
| user-agent | HTTP User-Agent (default `Mozilla/5.0 SV1`) | `Config::user_agent` |
| set-routes / no-routes | Whether to configure routes when tunnel is up | `Config::set_routes` |
| half-internet-routes | Use 0.0.0.0/1 + 128.0.0.0/1 instead of replacing default route | `Config::half_internet_routes` |
| set-dns / no-dns | Whether to update `/etc/resolv.conf` | `Config::set_dns` |
| use-resolvconf | Use `resolvconf` for DNS updates | `Config::use_resolvconf` |
| persistent | Reconnect interval in seconds (0 = off) | `Config::persistent` |
| ifname / pppd-ifname | Interface to bind / name for ppp interface | `Config::iface_name`, `pppd_ifname` |
| pppd-* | pppd options (use-peerdns, log, plugin, ipparam, call, accept-remote) | `Config::pppd_*` |
| strtob | Parse a boolean string ("0"/"1", etc.), −1 on error | `config::strtob` |
| xml_find / xml_get | Tiny XML tag finder/value extractor for gateway replies | `xml::{find, get}` (`xml-rs` crate) |
| url_encode | Percent-encode for HTTP bodies | `http::url_encode` |
| auth_log_in / auth_get_config / auth_request_vpn_allocation | Gateway HTTP auth + config flow | `http::auth::{log_in, get_config, request_vpn_allocation}` |
| ipv4 routes | Route table setup and restore (route socket on macOS, `/proc/net/route` on Linux) | `ipv4::routes` |
| resolv.conf | DNS name-server editing | `ipv4::dns` |
| sd_notify | systemd readiness notification (Linux) | `sdnotify::notify` |
| verbosity | `-v`/`-q` log level; syslog via `--use-syslog` | `log::{increase_verbosity, decrease_verbosity, set_syslog}` |
| geteuid check | Root requirement at main.c:745 | `app` main, before tunnel start |
