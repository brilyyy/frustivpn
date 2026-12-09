# Obligation decisions (draft, nothing decided)

Prepared from `rust-anything obligations . --check` / `--evidence` (88 blockers) and `reference/src`.
Nothing here is waived, attested or bound. Each row is a proposal for you to accept or reject.

**Caveat for every `cli:` bind.** All 773 recorded CLI cases stop at the root check
(`main.c:226`, "not spawned with root privileges"), or earlier. A cli case proves argument
parsing, config merge and the pre-root log lines, nothing past that. That is honest for the flags
and for the config/log/userinput exports below, not for tunnel/http/io/ipv4 route code.

## 1. Flags (49): proposed `[[bind]]` entries

Suggested reason for every row: "the case passes the flag on argv; the recorded stdout/status pins how the C parses and merges it".
Cases were grepped from `args` in `rust/app-cases/*.toml`, ignoring anything after a literal `--`
(so `trap-012-u`, where `-h` follows `--`, does not count for `-h`). `trap-*` cases are skipped when a named case exists.
**No flag is unreached.** Weakest rows: `--otp` (2 cases), `-h` (1 case). `--trusted-cert` is parsed but not echoed
in stdout, so its cases pin only exit status and absence of a parse error. Counts in the last column include `trap-*` cases.

| # | Flag | Cases (`cli:<name>`) | Cases reaching it |
|--|--|--|--|
| 1 | `--ca-file` | `cli:opt-ca-file-0`, `cli:opt-ca-file-missing-arg` | 4 |
| 2 | `--cipher-list` | `cli:opt-cipher-list-0`, `cli:opt-cipher-list-missing-arg` | 4 |
| 3 | `--config` | `cli:long-config-eq`, `cli:long-config-sep`, `cli:long-config-empty` | 6 |
| 4 | `--cookie` | `cli:cookie-empty`, `cli:cookie-plain`, `cli:cookie-and-user` | 12 |
| 5 | `--cookie-on-stdin` | `cli:cookie-on-stdin`, `cli:cookie-on-stdin-long`, `cli:cookie-on-stdin-empty` | 8 |
| 6 | `--half-internet-routes` | `cli:opt-half-internet-routes-0`, `cli:opt-half-internet-routes-1`, `cli:opt-half-internet-routes-2` | 24 |
| 7 | `--help` | `cli:help-long`, `cli:help-with-extra` | 4 |
| 8 | `--ifname` | `cli:ifname-long`, `cli:opt-ifname-0`, `cli:opt-ifname-1` | 7 |
| 9 | `--insecure-ssl` | `cli:flag-insecure-ssl`, `cli:flag-insecure-ssl-with-value` | 4 |
| 10 | `--min-tls` | `cli:opt-min-tls-0`, `cli:opt-min-tls-1`, `cli:opt-min-tls-2` | 16 |
| 11 | `--no-dns` | `cli:flag-no-dns`, `cli:flag-no-dns-with-value`, `cli:conflict-no-dns-set-dns` | 8 |
| 12 | `--no-ftm-push` | `cli:flag-no-ftm-push`, `cli:flag-no-ftm-push-with-value` | 4 |
| 13 | `--no-routes` | `cli:flag-no-routes`, `cli:flag-no-routes-with-value`, `cli:flag-no-routes-then-set-routes` | 10 |
| 14 | `--otp` | `cli:short-otp-long` | 2 |
| 15 | `--otp-delay` | `cli:opt-otp-delay-0`, `cli:opt-otp-delay-1`, `cli:opt-otp-delay-2` | 15 |
| 16 | `--otp-prompt` | `cli:opt-otp-prompt-0`, `cli:otp-prompt-delay`, `cli:opt-otp-prompt-missing-arg` | 5 |
| 17 | `--password` | `cli:long-username`, `cli:example-004-vpn-gateway-8443` | 4 |
| 18 | `--pem-passphrase` | `cli:opt-pem-passphrase-0`, `cli:opt-pem-passphrase-1`, `cli:opt-pem-passphrase-missing-arg` | 6 |
| 19 | `--persistent` | `cli:opt-persistent-0`, `cli:opt-persistent-1`, `cli:opt-persistent-2` | 12 |
| 20 | `--pinentry` | `cli:opt-pinentry-0`, `cli:pinentry-with-password`, `cli:opt-pinentry-missing-arg` | 9 |
| 21 | `--ppp-system` | `cli:opt-ppp-system-0`, `cli:opt-ppp-system-missing-arg` | 4 |
| 22 | `--pppd-accept-remote` | `cli:opt-pppd-accept-remote-0`, `cli:opt-pppd-accept-remote-1`, `cli:opt-pppd-accept-remote-2` | 16 |
| 23 | `--pppd-call` | `cli:opt-pppd-call-0`, `cli:opt-pppd-call-missing-arg` | 4 |
| 24 | `--pppd-ifname` | `cli:opt-pppd-ifname-0`, `cli:opt-pppd-ifname-missing-arg` | 4 |
| 25 | `--pppd-ipparam` | `cli:opt-pppd-ipparam-0`, `cli:opt-pppd-ipparam-missing-arg` | 4 |
| 26 | `--pppd-log` | `cli:opt-pppd-log-0`, `cli:opt-pppd-log-missing-arg` | 4 |
| 27 | `--pppd-no-peerdns` | `cli:flag-pppd-no-peerdns`, `cli:conflict-pppd-no-peerdns-first`, `cli:flag-pppd-no-peerdns-with-value` | 8 |
| 28 | `--pppd-plugin` | `cli:opt-pppd-plugin-0`, `cli:opt-pppd-plugin-missing-arg` | 4 |
| 29 | `--pppd-use-peerdns` | `cli:opt-pppd-use-peerdns-0`, `cli:opt-pppd-use-peerdns-1`, `cli:opt-pppd-use-peerdns-2` | 26 |
| 30 | `--realm` | `cli:opt-realm-0`, `cli:opt-realm-1`, `cli:merge-cli-realm` | 11 |
| 31 | `--saml-login` | `cli:saml-port`, `cli:saml-default`, `cli:saml-port-abc` | 17 |
| 32 | `--seclevel-1` | `cli:flag-seclevel-1`, `cli:flag-seclevel-1-with-value` | 4 |
| 33 | `--set-dns` | `cli:opt-set-dns-0`, `cli:opt-set-dns-1`, `cli:opt-set-dns-2` | 26 |
| 34 | `--set-routes` | `cli:opt-set-routes-0`, `cli:opt-set-routes-1`, `cli:opt-set-routes-2` | 29 |
| 35 | `--sni` | `cli:sni`, `cli:opt-sni-0`, `cli:opt-sni-1` | 7 |
| 36 | `--trusted-cert` | `cli:opt-trusted-cert-0`, `cli:opt-trusted-cert-1`, `cli:opt-trusted-cert-2` | 12 |
| 37 | `--use-resolvconf` | `cli:opt-use-resolvconf-0`, `cli:opt-use-resolvconf-1`, `cli:opt-use-resolvconf-2` | 24 |
| 38 | `--use-syslog` | `cli:flag-use-syslog`, `cli:flag-use-syslog-with-value` | 4 |
| 39 | `--user-cert` | `cli:opt-user-cert-0`, `cli:user-cert-no-user`, `cli:opt-user-cert-pkcs11` | 11 |
| 40 | `--user-key` | `cli:opt-user-key-0`, `cli:opt-user-key-missing-arg`, `cli:example-004-vpn-gateway-8443` | 6 |
| 41 | `--username` | `cli:long-username`, `cli:example-001-vpn-gateway-8443`, `cli:example-002-vpn-gateway-8443` | 10 |
| 42 | `--version` | `cli:version`, `cli:version-then-help`, `cli:flag-version-with-value` | 4 |
| 43 | `-c` | `cli:cfg-everything`, `cli:cfg-crlf`, `cli:short-c-missing-arg` | 293 |
| 44 | `-h` | `cli:help-short` | 1 |
| 45 | `-o` | `cli:short-o-otp`, `cli:short-o-otp-v`, `cli:otp-prompt-delay` | 8 |
| 46 | `-p` | `cli:short-o-otp`, `cli:short-bundled`, `cli:short-p-missing-arg` | 421 |
| 47 | `-q` | `cli:short-q`, `cli:short-qq`, `cli:short-qqq` | 9 |
| 48 | `-u` | `cli:short-u-attached`, `cli:short-o-otp`, `cli:short-u-missing-arg` | 424 |
| 49 | `-v` | `cli:short-v`, `cli:short-vv`, `cli:short-v-q` | 609 |

## 2. Exports (33)

Rust path is under `rust/core/src` unless a crate is named. "Test" = a nextest test that exists today.
**bind** = a cli case reaches it. **waive** = reached only by a nextest test, or unreachable without root and a gateway.
**record** = a unit case could be recorded from the candidate (pure function).

| # | C export | What it does | Rust now | Proof | Proposal |
|--|--|--|--|--|--|
| 1 | `config.c#add_trusted_cert` | append a SHA-256 digest to the trust list | `config.rs:164 Config::add_trusted_cert` | `cli:opt-trusted-cert-0`, `cli:opt-trusted-cert-1` (parse only) | **bind** |
| 2 | `config.c#destroy_vpn_config` | free the strings of a config | none (Rust `Drop`) | nothing observable | **waive**: "memory release, no behaviour; Rust ownership drops the fields" |
| 3 | `config.c#load_config` | parse the config file | `config.rs:303 load_config` | `cli:cfg-everything`, `cli:cfg-crlf` (stdout "Loaded configuration file"); test `config::load_stops_at_bad_key` | **bind** |
| 4 | `config.c#merge_config` | CLI values override file values | `config.rs:169 Config::merge` | `cli:merge-cli-realm`, `cli:merge-cookie-vs-config-user`, `cli:merge-cli-set-routes`; test `config::merge_overrides_only_set_fields` | **bind** |
| 5 | `hdlc.c#hdlc_find_frame` | find the next 0x7e-delimited frame | `io.rs:35 hdlc_find_frame` | test `io::find_frame` | **waive**: "only reached once pppd data flows (root + gateway); covered by nextest `io::find_frame`" |
| 6 | `hdlc.c#init_hdlc` | reset the flag-sequence state | `hdlc-rs/src/port.rs:57 set_need_flag_sequence`, called at `io.rs:628` | hdlc-rs tests `encode_decode_round_trip_with_escapes`, `encode_small_buffers` | **waive**: "returns nothing; the state is observed through hdlc_encode, which is already gated; covered by hdlc-rs nextest" |
| 7 | `http.c#auth_get_config` | fetch XML config (DNS, split routes) | `http.rs:198 auth_get_config` | tests `http::password_login_allocation_config_logout`, `http::split_tunnel_events_keep_c_order` | **waive**: "needs a live gateway; covered by nextest with a scripted gateway" |
| 8 | `http.c#auth_log_in` | POST credentials, read cookie | `http.rs:179`; `http-rs/src/port.rs:776` | tests `http::password_login_allocation_config_logout`, `http::two_factor_token_from_ui`, `http-rs: login_success_sets_cookie_and_posts_credentials` | **waive** (same reason as 7) |
| 9 | `http.c#auth_log_out` | GET logout | `http.rs:187`; `http-rs/src/port.rs:954` | test `http::password_login_allocation_config_logout` | **waive** (as 7) |
| 10 | `http.c#auth_request_vpn_allocation` | GET resource allocation | `http.rs:192`; `http-rs/src/port.rs:959` | test `http::password_login_allocation_config_logout` | **waive** (as 7) |
| 11 | `http.c#auth_set_cookie` | store SVPNCOOKIE from Set-Cookie | `http.rs:153`; `http-rs/src/port.rs:350` | test `http-rs: cookie` | **waive** (as 7) |
| 12 | `http.c#http_receive` | read and parse one HTTP response | `http-rs/src/port.rs:458` (core folds it into `http_send`) | test `http-rs: receive_content_length` | **waive** (as 7) |
| 13 | `http.c#http_send` | write the request, return status | `http.rs:144`; `http-rs/src/port.rs:421` | tests `http::request_log_is_unmasked_only_at_debug_all`, `http::untrusted_certificate_is_refused` | **waive** (as 7) |
| 14 | `http.c#url_encode` | percent-encode a form value | `http-rs/src/port.rs:249 url_encode` | test `http-rs: url_encode_escapes` | **record**: `{"fn":"url_encode","args":["<arg>"]}` (pure; needs the http unit bridged). Without a new bridge: waive, covered by that test |
| 15 | `http_server.c#wait_for_http_request` | SAML listener, 5 timeouts | `saml.rs:154` | tests `saml::bad_request_then_good`, `saml::cancel_and_busy_port`, `saml::five_timeouts_fail`; `cli:saml-default`, `cli:saml-port` reach arg parsing only | **waive**: "opens a socket and waits for a browser; covered by three nextest tests" |
| 16 | `io.c#get_sig_received` | last signal seen | `tunnel.rs:76 Handle::sig_received` | test `tunnel::handle_cancel_wakes_registered_pipe` | **waive**: "signal state; Rust uses a Handle, not signals (ADR-009); covered by nextest" |
| 17 | `io.c#io_loop` | TLS <-> pppd pump loop | `io.rs:623 io_loop` | test `io::pump_moves_packets_both_ways_and_stops_on_cancel` | **waive**: "needs root, pppd and a gateway; covered by nextest" |
| 18 | `ipv4.c#ipv4_add_split_vpn_route` | add one split route, set VPN_ROUTE_* | `ipv4.rs:519` | tests `ipv4::split_route_records_and_ipparam`, `ipv4-rs: split_route_and_ipparam` | **waive**: "runs route(8) as root; covered by nextest on the record side" |
| 19 | `ipv4.c#ipv4_del_nameservers_from_resolv_conf` | remove our nameservers | `ipv4.rs:857` | tests `ipv4::resolv_conf_add_then_del_restores_file`, `ipv4::resolv_conf_empty_or_missing` | **waive**: "writes /etc/resolv.conf as root; covered by nextest on a temp file" |
| 20 | `ipv4.c#ipv4_drop_wrong_route` | delete a wrong default route | `ipv4.rs:449` | nextest (see update below) | **waive**: "changes the host routing table as root; no test" |
| 21 | `ipv4.c#ipv4_protect_tunnel_route` | pin the gateway route | `ipv4.rs:466` (private) | nextest (see update below) | **waive** (as 20) |
| 22 | `ipv4.c#ipv4_restore_routes` | undo routes on exit | `ipv4.rs:657` | nextest (see update below) | **waive** (as 20) |
| 23 | `ipv4.c#ipv4_set_tunnel_routes` | install the tunnel routes | `ipv4.rs:644` | nextest (see update below) | **waive** (as 20) |
| 24 | `log.c#decrease_verbosity` | `-q` | `log.rs:57` | `cli:short-q`, `cli:short-qq`, `cli:short-v-q`; test `log::verbosity_bounds` | **bind** |
| 25 | `log.c#do_log` | print a log line | `log.rs:122` | every cli case (stdout lines are the log), e.g. `cli:short-vv` | **bind** |
| 26 | `log.c#do_log_packet` | hex dump of a packet | `log.rs:164` | test `log::packet_dump`; no cli case reaches it | **waive**: "only called from the packet path past the root check; covered by nextest `log::packet_dump`" |
| 27 | `log.c#increase_verbosity` | `-v` | `log.rs:51` | `cli:short-v`, `cli:short-vv`, `cli:short-vvvv` | **bind** |
| 28 | `log.c#init_logging` | set default level and sink | `log.rs:32` | every cli case (default WARN lines), e.g. `cli:short-v` | **bind** |
| 29 | `log.c#set_syslog` | switch to syslog | `log.rs:42` | `cli:flag-use-syslog` (called at `main.c:168`, before the root check) | **bind** |
| 30 | `tunnel.c#ppp_interface_is_up` | poll for the ppp interface | `tunnel.rs:1419` | nextest (see update below) | **waive**: "needs a running pppd and root; no test" |
| 31 | `userinput.c#read_from_stdin` | read the cookie from stdin | `userinput.rs:82` | `cli:cookie-on-stdin`, `cli:cookie-on-stdin-empty`, `cli:cookie-on-stdin-long` (with `.in`); test `userinput::short_read_is_error` | **bind** |
| 32 | `userinput.c#read_password` | prompt for the password | `userinput.rs:18,31 Ui::read_password`; `app/src/cli.rs:412` | `cli:example-001-vpn-gateway-8443`, `cli:example-002-vpn-gateway-8443` (stdout "VPN account password:"); test `userinput::dialog_follows_assuan` | **bind** |
| 33 | `xml.c#xml_get` | pull a tag value from XML | `http.rs:224`; `http-rs/src/port.rs:1090` | tests `http-rs: xml_config_dns_and_routes`, `xml-rs` tests | **waive**: "returns a pointer so it cannot be bridged; reached only through auth_get_config; covered by nextest" |

Update (reviewer): rows 20-23 and 30 now have nextest tests (8 new: `ipv4::fake` seam checks the exact /sbin/route argv for set→restore (default, half-internet, split), protect, protect-without-default, drop-wrong; `tunnel` ppp_interface_is_up on loopback). Still untested: real route/ioctl execution and EEXIST branches (need root).
Row 14 `url_encode`: proposal changed to **bind** to an http-rs unit case (`unit:http-rs:<line>` of a url_encode case) instead of a new recording.
I did not run nextest; test names come from `#[test]` in the sources.

## 3. Families (6): `attest`

What the C has that the detectors cannot list (from `reference/src`):

| Family | What the C has | Proposed reason |
|--|--|--|
| `command` | Only the root command `openfortivpn`: one `getopt_long`, no subcommands. | "the C is a single-command program, `openfortivpn`; it has no subcommands" |
| `route` | None. It is a client, not a server. Its one listener is the SAML callback socket (`http_server.c`), covered by `saml::*` tests. | "the C serves no routes; the only listener is the one-shot SAML redirect port" |
| `env` | Reads `https_proxy`, `HTTPS_PROXY`, `all_proxy`, `ALL_PROXY` (`tunnel.c:690-696`; Rust `tunnel.rs:656`, `io.rs:832`). Sets `VPN_GATEWAY` (`tunnel.c:636`) and `VPN_ROUTE_DEST_n` / `_MASK_n` / `_GATEWAY_n` (`ipv4.c:897-903`; Rust `ipv4.rs:539-542`) for pppd scripts. `NOTIFY_SOCKET` is **not** read by the C code: libsystemd's `sd_notify` reads it (`tunnel.c:143,152`); Rust reads it itself (`tunnel.rs:1477`). `POSIXLY_CORRECT` is read only by Rust (`app/src/getopt.rs:68`, mimics glibc getopt). `TMPDIR` appears only in `shim_ipv4.c`, a test shim. | "env vars the C reads are the four proxy variables (NOTIFY_SOCKET only through libsystemd); it writes VPN_GATEWAY and VPN_ROUTE_*; reviewed against reference/src" |
| `error-path` | 136 `log_error` calls: tunnel 75, http_server 18, io 13, http 7, ipv4 7, main 7, userinput 7, config 1, log 1. About 49 are followed directly by `return`/`goto` (tunnel 21, http_server 11, ipv4 6, http 3, io 3, main 3, config 1, log 1). Counts come from grep, not a parser. The cli cases pin the `main.c` ones that fire before the root check; the rest need root and a gateway. | "error paths are the log_error + return sites (about 49 of 136 log_error calls); pre-root ones are recorded by cli cases, the rest need root and a gateway" |
| `export` | 5 sites could not be enumerated (`config.c:1` syntax error); only non-`static` functions are listed (no globals, macros, header declarations). The `config.c` functions are rows 1-4 above. | "unlisted exports are in config.c, which the C parser cannot read; its functions are decided in rows 1-4; no globals/macros are part of the interface" |
| `flag` | 49 listed. The list in `obligations-source.toml` was read by hand from `long_options` and optstring `hvqc:u:p:o:`. Not listed: `getopt_long` abbreviations (`cli:long-abbrev`), and the `#if HAVE_USR_SBIN_PPPD / HAVE_USR_SBIN_PPP / HAVE_RESOLVCONF` flags exist only on some builds. | "flag list read by hand from main.c long_options; getopt_long abbreviations are not separate flags; build-conditional flags are listed" |

Commands (one `--reason` per call, so four calls cover the six families; replace the text with yours):

```
rust-anything obligations attest command route --reason "the C is a single-command client: one command openfortivpn, no subcommands, no routes (its only listener is the one-shot SAML redirect port)" --repo .
rust-anything obligations attest env --reason "env vars the C reads are the four proxy variables (NOTIFY_SOCKET only through libsystemd); it writes VPN_GATEWAY and VPN_ROUTE_*; reviewed against reference/src" --repo .
rust-anything obligations attest error-path --reason "error paths are the log_error + return sites (about 49 of 136 log_error calls); pre-root ones are recorded by cli cases, the rest need root and a gateway" --repo .
rust-anything obligations attest export flag --reason "export: unlisted ones are in config.c (parser cannot read it), decided above; flag: list read by hand from main.c long_options, abbreviations are not separate flags" --repo .
```

## Summary

| Decision | Count | Items |
|--|--|--|
| bind flags | 49 | all 49 flags, 1-3 cases each |
| bind exports | 10 | rows 1, 3, 4, 24, 25, 27, 28, 29, 31, 32 |
| waive exports | 22 | rows 2, 5-13, 15-23, 26, 30, 33 (5 untested: 20-23, 30) |
| record exports | 1 | row 14 (`url_encode`); waive if you do not want a new bridge |
| attest families | 6 | in 4 commands |

59 binds, 22 waives, 1 record, 6 attests = 88 blockers.
