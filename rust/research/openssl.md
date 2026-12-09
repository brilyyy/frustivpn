# OpenSSL usage in openfortivpn (C) → `openssl` crate (Rust)

Versions checked: `openssl` 0.10.82, `openssl-sys` 0.9.118 (crates.io tarballs unpacked and read; paths below are inside those crates). OpenSSL man pages: openssl-3.0 branch `doc/` (raw.githubusercontent.com/openssl/openssl). C refs are `src/<file>:<line>` in /Volumes/br/dev/openfortivpn (not in ~/.cargo/registry, which only had `openssl-probe`).
Convention: [C] = this repo's C, [RS] = rust-openssl source, [MAN] = OpenSSL man page, [SYS] = openssl-sys source.

## 1. How the C uses OpenSSL (flow of `ssl_connect`, tunnel.c:999)
1. `tcp_connect` → blocking fd. `SSL_CTX_new(TLS_client_method())` (1.1+; `SSLv23_client_method` before) [C 1008-1016].
2. `SSL_CTX_set_default_verify_paths` (failure only logged: "Could not load OS OpenSSL files.") then `--ca-file` via `SSL_CTX_load_verify_locations(file, NULL)` (failure fatal) [C 1025-1034].
3. Default cipher list when none given: not insecure → `HIGH:!aNULL:!kRSA:!PSK:!SRP:!MD5:!RC4`, plus `@SECLEVEL=1` if `seclevel-1`; insecure+seclevel1 → `DEFAULT@SECLEVEL=1`; insecure alone → OpenSSL default. `SSL_CTX_set_cipher_list` [C 1039-1066]. NB: the strings are stored back into `config->cipher_list` (mutates config).
4. `SSL_CTX_set_default_passwd_cb` with `pem_passphrase_cb` (prompts "Enter PEM pass phrase: " once, caches in config) [C 960-995, 1055].
5. `min_tls > 0` → `SSL_CTX_set_min_proto_version` (≥1.1 branch). Max version is never set. The `SSL_OP_NO_*` branch is only compiled for OpenSSL <1.1 [C 1068-1105]. Config values are the raw `TLS1_*_VERSION` ints, `parse_min_tls` accepts exactly "1.0".."1.3" [config.c:154].
6. `user-cert` starting with `pkcs11:` sets `use_engine=1` (config.c:419). OpenSSL <3: ENGINE "pkcs11" + `LOAD_CERT_CTRL` + `ENGINE_load_private_key`; OpenSSL ≥3: `OSSL_STORE_open(uri)` loop collecting first CERT + first PKEY [C 1107-1263]. Then `SSL_CTX_use_certificate` / `use_PrivateKey` / `check_private_key`.
7. Else PEM files: `SSL_CTX_use_certificate_chain_file(user_cert)`, `SSL_CTX_use_PrivateKey_file(user_key, PEM)`, `SSL_CTX_check_private_key` only if both set [C 1264-1290].
8. `SSL_new`, `SSL_set_fd`, `SSL_set_mode(AUTO_RETRY)`, SNI = `config->sni` if non-empty else `gateway_host` via `SSL_set_tlsext_host_name` (failure = warning only) [C 1292-1316].
9. `SSL_connect`; on failure log: `"SSL_connect: %s\nYou might want to try --insecure-ssl or specify a different --cipher-list\n"` with `ERR_error_string(ERR_peek_last_error())` [C 1318-1322]. Then `ssl_verify_cert` [C 857].
10. `SIGPIPE` ignored; I/O threads use `safe_ssl_read/write` (ssl.h:93-170) on the one `SSL*`.

`insecure-ssl` does NOT disable certificate verification — it only skips the hardened cipher list (and, on <1.1, the NO_SSLv3/NO_COMPRESSION options). Cert trust is always through `ssl_verify_cert`.

## 2. Certificate verification — exact semantics (the biggest trap)
[C 857-940]. Sequence:
1. `SSL_set_verify(ssl, SSL_VERIFY_PEER, NULL)` is called **after** `SSL_connect`, so during the handshake the ctx mode is `SSL_VERIFY_NONE`. [MAN SSL_CTX_set_verify]: "Client mode: … The result of the certificate verification process can be checked after the handshake using SSL_get_verify_result(). The handshake will be continued regardless of the verification result." So the handshake **succeeds with an untrusted cert** and the verdict is read later.
   → Rust: do **not** use `SslConnector` (it sets `SslVerifyMode::PEER`, so an untrusted cert aborts the handshake and you never reach the digest-whitelist path). Use `SslContextBuilder::new(SslMethod::tls_client())` and `set_verify(SslVerifyMode::NONE)` (default for a bare builder) [RS ssl/mod.rs:845]; read `ssl.verify_result()` [RS :2839] after the handshake. Verify the stored result is `X509VerifyResult::OK` (`.as_raw()==0`).
2. `cert = SSL_get_peer_certificate`; NULL → log `Unable to get gateway certificate.` and fail [C 869-873]. Rust: `ssl.peer_certificate()` → `Option<X509>` (crate uses `SSL_get1_peer_certificate` on 3.x, so no leak/ref-count difference) [RS :2613].
3. Pass condition A: `verify_result == X509_V_OK && X509_check_host(cert, gateway_host, 0, 0, NULL) == 1`. Note host = `gateway_host`, **not** the SNI override. flags=0 ⇒ default: wildcards allowed in left-most label only, subject CN used only if the cert has **no DNS SAN** [MAN X509_check_host]. `X509_check_host` is DNS-name only: an IP-literal `gateway_host` will never match an IP SAN (that needs `X509_check_ip_asc`), so IP gateways effectively always fall to the whitelist/CA-chain-only-fails path. Preserve that, or consciously improve it (document the divergence).
   Rust options: (a) before handshake `ssl.param_mut().set_host(gateway_host)` [RS ssl/mod.rs:2833, x509/verify.rs:126] then `verify_result()==OK` covers hostname too (mismatch reports `X509_V_ERR_HOSTNAME_MISMATCH`; outcome identical because failure → whitelist either way). Caveat: with `SslContext` verify NONE the host check still runs in the verify pass (it is what `SslConnector` relies on, but I did not run it). (b) Exact parity: raw FFI `openssl_sys::X509_check_host(x: *mut X509, name: *const c_char, namelen: usize, flags: c_uint, peername: *mut *mut c_char) -> c_int` [SYS handwritten/x509v3.rs:151] with `cert.as_ptr()`. **Recommend (b)** for parity (single `unsafe`, 3 lines), since the C comment explicitly says the return must be compared to 1.
   Also `X509_check_host` returns -1 on internal error and 0 on mismatch; C treats only ==1 as success.
4. Pass condition B (whitelist): `X509_digest(cert, EVP_sha256())`, require len==32; hex-encode **lowercase** (`%02x`), 64 chars; compare with `memcmp` against each `--trusted-cert` entry's first 64 bytes [C 889-908]. The comparison is byte-exact and case-sensitive; config.c:97 `add_trusted_cert` stores the user string with `strncpy(…, 64)` — no lowercasing, no colon stripping, no length validation (a longer string is truncated to its first 64 chars; shorter strings compare against NUL padding and never match). Preserve: uppercase hex in config never matches (a likely user surprise; decide deliberately).
   Rust: `cert.digest(MessageDigest::sha256())?` → `DigestBytes` (derefs to `&[u8]`) [RS x509/mod.rs:617]; format with `{:02x}`.
5. Failure output (all `log_error`, i.e. stderr/log prefix per log.c — copy verbatim, **including the 4-space indents and the line order**):
```
Gateway certificate validation failed, and the certificate digest is not in the local whitelist. If you trust it, rerun with:
    --trusted-cert <64hex>
or add this line to your configuration file:
    trusted-cert = <64hex>
Gateway certificate:
    subject:
        <rdn line>          (one per RDN)
    issuer:
        <rdn line>
    sha256 digest:
        <64hex>
```
   Debug lines (log_debug): `Gateway certificate validation succeeded.` / `Gateway certificate validation failed.` / `Gateway certificate digest found in white list.`; error `Could not compute certificate sha256 digest.` Front ends may scrape this text.
   `<rdn line>`: `X509_NAME_oneline` produces `/C=US/O=Org/CN=host`, then `strtok_r(…, "/")` splits **and drops empty tokens**; a `/` inside a value also splits. Non-ASCII/control bytes are escaped `\xHH` by `X509_NAME_oneline`. `X509_NAME_oneline` is **not wrapped** by rust-openssl nor declared in openssl-sys (grep of both returned nothing) → either declare `extern "C" { fn X509_NAME_oneline(a: *const X509_NAME, buf: *mut c_char, size: c_int) -> *mut c_char; }` (+ `OPENSSL_free`/`CRYPTO_free`) for byte parity, or rebuild from `X509NameRef::entries()` [RS x509/mod.rs:1325] using short names (`nid().short_name()`) — differs for unknown OIDs, escapes, and multi-valued RDNs. Pure-Rust rebuild is acceptable if the tests allow it; flag it.
6. Cert has `X509_V_OK` but wrong host and not whitelisted → same failure text (the text says "validation failed", doesn't say why). `ssl_verify_cert` returns 1 on failure → `ssl_connect` frees SSL/ctx/socket.

## 3. Context configuration → Rust
| Item | Rust |
|---|---|
| `SSL_CTX_new(TLS_client_method())` | `SslContext::builder(SslMethod::tls_client())` (= `TLS_client_method` on 1.1+) [RS :820]. Needs openssl ≥1.1.0 or 0.10 feature `v110`; just require 1.1.1+. |
| default verify paths | `builder.set_default_verify_paths()` → `Result`; C only logs on failure (don't propagate) [RS :993]. Crate does not call `openssl-probe` unless you do (`openssl-probe` is in your registry): `ssl::init`/`openssl_probe::init_openssl_env_vars` only needed for static/vendored builds. |
| `--ca-file` | `set_ca_file(path)` = `SSL_CTX_load_verify_locations(file, NULL)` [RS :1001]. Fatal on error; message text: C prints `SSL_CTX_load_verify_locations: <ERR_error_string>` — reproduce with your own prefix + `ErrorStack` Display (format differs, see §6). |
| cipher list | `set_cipher_list(&str)` [RS :1162] — **TLS ≤1.2 only**. TLS 1.3 suites are untouched (`set_ciphersuites` [RS :1183] is separate); same as C, so TLS1.3 handshakes ignore `HIGH:!…`. `@SECLEVEL=1` inside the string is parsed by OpenSSL ≥1.1.0 (cipher-string syntax). Alternative `set_security_level(1)` [RS :1830, SYS handwritten/ssl.rs:743] — **do not substitute**: C only sets it via the string, and only when `seclevel-1`; `set_cipher_list` after `set_security_level` order matters. Keep the string for parity. |
| `min_tls` | `set_min_proto_version(Some(SslVersion))` [RS :1234]; map raw ints → `SslVersion::TLS1/TLS1_1/TLS1_2/TLS1_3` (consts at RS :744-756). Max not set. Config default `-1` means "unset" (`> 0` test). |
| `insecure_ssl` | no API; pure config logic (see §1). Do not turn it into verify NONE (already NONE until post-handshake). |
| compression off | OpenSSL ≥1.1 builds omit zlib by default; C relies on that. `set_options(SslOptions::NO_COMPRESSION)` [RS :184] is harmless; not a parity item. |
| AUTO_RETRY | `SslMode::AUTO_RETRY` [RS :308] — default on in OpenSSL ≥1.1.1; C sets it explicitly twice. See §5 re: nonblocking. |
| user cert chain / key (PEM) | `set_certificate_chain_file(path)` (PEM only, takes path only; **panics** via `unwrap()` on a non-UTF-8 path or NUL, [RS :1092-1096]); `set_private_key_file(path, SslFiletype::PEM)` [RS :1129] (same `unwrap` panic on non-UTF-8 path); `check_private_key()` [RS :1376]. Match C's guard: only call `check_private_key` when both set. A lone `user-cert` (no `user-key`) is accepted by the C: no key is loaded, no check — keep that. |
| PEM passphrase callback | `SSL_CTX_set_default_passwd_cb[_userdata]` is **not exposed** by rust-openssl or openssl-sys (grep of `openssl-sys-0.9.118/src` for `passwd_cb` returned nothing). Workaround without FFI: read key file bytes, `PKey::private_key_from_pem_callback(&pem, |buf| …)` [RS pkey.rs:762; callback fills `buf`, returns length] then `builder.set_private_key(&pkey)` [RS :1147]. Keep prompt text `Enter PEM pass phrase: `, prompt once and cache, max `PEM_PASSPHRASE_SIZE`. Behavior difference: callback runs only when the key is actually encrypted (same as C). Wrong passphrase → `ErrorStack` with PEM "bad decrypt"; C then prints `SSL_CTX_use_PrivateKey_file: <err>`. Note: PEM_read callbacks may be called with `rwflag==0` only; the "We refuse to write" branch is unreachable in Rust. |
| SNI | `ssl.set_hostname(sni)` [RS :2603] (`CString::new(..).unwrap()` **panics on interior NUL** — validate). C: failure = `log_warn`, success = `log_debug("Set SNI for TLS handshake: %s")`. An IP literal as SNI: OpenSSL sends it as-is (C does too; no RFC 6066 filtering) — match. |
| fd binding `SSL_set_fd` | not in openssl-sys. rust-openssl always drives a Rust `Read+Write` through a BIO: `Ssl::new(&ctx)` then `ssl.connect(tcp_stream)` [RS :2415] or `SslStream::new(ssl, stream)` + `connect()` [RS :3635, 3724] . TCP connect (`tcp_connect`, tunnel.c ~780) can stay in std/socket2; pass `TcpStream`. |

## 4. PKCS#11 user-cert (`pkcs11:` URI)
- **OpenSSL 3.x (OSSL_STORE)** — needs raw FFI. Grep of openssl-sys 0.9.118: no `OSSL_STORE_*` functions (only `OSSL_PROVIDER_*`, `OSSL_LIB_CTX`, `OSSL_PARAM`); rust-openssl has no wrapper. Declare in a small `extern "C"` block: `OSSL_STORE_open(uri:*const c_char, ui:*const UI_METHOD, ui_data:*mut c_void, post:*mut c_void, post_data:*mut c_void)->*mut OSSL_STORE_CTX`, `OSSL_STORE_load`, `OSSL_STORE_INFO_get_type`, `OSSL_STORE_INFO_get1_CERT`, `OSSL_STORE_INFO_get1_PKEY`, `OSSL_STORE_INFO_free`, `OSSL_STORE_close`, + `OSSL_STORE_INFO_{PKEY,CERT}` constants (OpenSSL `store.h`: NAME=1, PARAMS=2, PUBKEY=3, PKEY=4, CERT=5, CRL=6 — verify in the installed header). Wrap results with `X509::from_ptr` / `PKey::from_ptr` (ForeignType, takes ownership of the `get1` ref) and feed `builder.set_certificate(&x509)` / `builder.set_private_key(&pkey)` / `check_private_key()`.
  C semantics to keep: loop until NULL, take FIRST cert and FIRST key, error strings `PKCS11 OSSL_STORE_open failed: …`, ... when either missing; passes `ui_method=NULL` (default UI = PIN prompt on tty; with a front-end driving stdin this matters). Requires a PKCS#11 *provider* (pkcs11-provider) configured in openssl.cnf; with only the old libp11 engine it fails. The URI is also given the key (private key is a provider-held handle; signing happens in the token — works with `SSL_CTX_use_PrivateKey`).
- **OpenSSL 1.1 (ENGINE)**: needs FFI for `ENGINE_load_builtin_engines/by_id/init/set_default_RSA/ctrl_cmd/load_private_key`; not in openssl-sys (grep). Note the C 1.1 path is itself questionable (it calls `ENGINE_finish/free(e)` and *then* `ENGINE_ctrl_cmd(e, …)` — use-after-release [C 1129-1137]). **Recommendation: support PKCS#11 only on OpenSSL ≥3, drop the ENGINE path** (ENGINE is deprecated in 3.0 [MAN]). Confirm with the user.
- Alternative: skip FFI and use a PKCS#11 *client-side signing* abstraction — not available in rust-openssl 0.10.82 (no `SSL_CTX_set_client_cert_cb`/custom-key support). FFI it is.

## 5. Threads: one `SSL*` shared by reader and writer
- C: `ssl_read` and `ssl_write` threads both use `tunnel->ssl_handle` concurrently with **no lock** (io.c:489-620), over a *blocking* socket, cancelled with `pthread_cancel`. [MAN openssl-threads(7)]: "most objects are not safe for simultaneous use"; an `SSL` must not be used concurrently by two threads. The C is technically racy (works mostly for TLS 1.2 because the record layers are semi-independent, fragile for TLS 1.3 KeyUpdate / NewSessionTicket / alerts). Don't replicate.
- rust-openssl: `SslStream<S>` has `&mut self` read/write; no `try_clone`/split exists (the SSL state is single). `Ssl`/`SslRef` are `Send + Sync` via `foreign_type` but that only asserts the handle is movable; I did not find a `Sync` guarantee for concurrent use. So you need `Arc<Mutex<SslStream<TcpStream>>>` (or one I/O thread).
- **Trap**: with a blocking socket a `Mutex` deadlocks/starves — the reader holds the lock inside `SSL_read` waiting for gateway data and the writer can never send (idle tunnel can't send keepalive/PPP echo replies → the gateway drops the link). Required design: set the TCP socket **non-blocking** after the HTTP phase (`TcpStream::set_nonblocking(true)`; `SslStream::get_ref()` [RS :3549]); each thread loops: lock → `ssl_read`/`ssl_write` ([RS :3811/3869], return `ssl::Error` instead of `io::Error`) → unlock; on `WANT_READ` `poll(fd, POLLIN, ~100 ms)` **outside** the lock (use `libc::poll`/`nix`); on `WANT_WRITE` poll POLLOUT. A writer-initiated `SSL_write` may get `WANT_READ` (handshake/key-update, [MAN SSL_get_error]) — handle by polling POLLIN then **retrying the identical write**; set `SslMode::ACCEPT_MOVING_WRITE_BUFFER` for safety and don't set `ENABLE_PARTIAL_WRITE` (C relies on all-or-nothing writes: ssl.h comment, "SSL_write() will only report success once the complete chunk has been written").
  A single poll-based I/O thread (poll on tcp fd + pty fd/channels) is the simpler alternative; also removes `pthread_cancel` which has no Rust equivalent — replace with a stop flag + poll timeout / self-pipe.
- OpenSSL 1.1+ needs no locking callbacks (`init_ssl_locks` in io.c is `<1.1` only [C 74-115]); rust-openssl auto-inits (`openssl::init()` called by `SslContext::builder`).
- Shutdown: C does `SSL_shutdown` (no read of peer close_notify), `SSL_free`, `SSL_CTX_free`, then `close(fd)`; Rust: `SslStream::shutdown()` [RS :3953] then drop (frees ssl; ctx refcounted) then drop `TcpStream`. Must be done after both threads have stopped (needs exclusive `&mut`).
- SIGPIPE: Rust std sets `SIGPIPE` to ignore at start-up for binaries; C does `signal(SIGPIPE, SIG_IGN)` [C 1330]. EPIPE then arrives as an `io::Error`.

## 6. Error mapping (ssl.h `handle_ssl_error`, 93-124) and log text
C order: (1) `SSL_get_shutdown & SSL_RECEIVED_SHUTDOWN` → CLOSED; (2) `SSL_get_error`:
| `SSL_get_error` | C result | rust-openssl `ssl::Error` |
|---|---|---|
| WANT_READ / WANT_WRITE | AGAIN (caller retries; read_all loops forever, write loops on 0) | `e.code() == ErrorCode::WANT_READ / WANT_WRITE` [RS ssl/error.rs:22,27] |
| ZERO_RETURN | CLOSED | `ErrorCode::ZERO_RETURN` (clean close_notify; `SslStream::read` maps it to `Ok(0)`) |
| WANT_X509_LOOKUP | CERT | no const (`ErrorCode::from_raw(4)`) — can't happen on a client w/o cb; map to unknown |
| SYSCALL + non-empty error queue | SEE_TLSERR → prints `ERR_reason_error_string(ERR_peek_last_error())` | `ErrorCode::SYSCALL` + `e.ssl_error()` (the drained `ErrorStack`) |
| SYSCALL, ret==0, empty queue | EOF ("unexpected EOF") | `SYSCALL` with `io_error()==None` (crate's own `Read` impl treats this as `Ok(0)`, [RS :3795-3800]) |
| SYSCALL + errno EAGAIN/EINTR/ERESTART | AGAIN | `io_error().kind()==WouldBlock/Interrupted` (BIO reports through the Rust stream; with non-blocking Rust stream you get `WANT_READ/WRITE` + `io_error()` WouldBlock) |
| SYSCALL + EPIPE | CLOSED | `io_error().kind()==BrokenPipe` |
| other SYSCALL | SEE_ERRNO (strerror) | `into_io_error()` |
| SSL | PROTOCOL | `ErrorCode::SSL` + `ssl_error()` |
Traps:
- **OpenSSL 3.x vs 1.1**: a peer that closes TCP without close_notify gives `SSL_ERROR_SYSCALL` + ret 0 on 1.1 (C → EOF) but `SSL_ERROR_SSL` with reason `SSL_R_UNEXPECTED_EOF_WHILE_READING` on 3.0+ (C → PROTOCOL; [MAN SSL_get_error] explicitly says so). Log text changes (EOF vs protocol string). In Rust decide a single behaviour: treat both as "connection closed". The gateway commonly resets the TCP at session end. `SslOptions::IGNORE_UNEXPECTED_EOF` (3.0+ only, `SSL_OP_IGNORE_UNEXPECTED_EOF`) maps it to ZERO_RETURN [MAN] — exists in the crate: `SslOptions::IGNORE_UNEXPECTED_EOF` [RS ssl/mod.rs:155] (cfg-gated to 3.0+ builds).
- The C reads `ERR_peek_last_error()` which can hold **stale** queue entries from earlier unrelated failures (C never calls `ERR_clear_error`). rust-openssl drains the queue into each `Error`/`ErrorStack` (`ErrorStack::get`), so stale-error misattribution disappears; the messages C prints may differ.
- Error text: C prints `ERR_error_string(code)` = `error:0A000086:SSL routines::certificate verify failed` (3.x) / `error:14090086:SSL routines:ssl3_get_server_certificate:certificate verify failed` (1.1). rust `ErrorStack` Display = `error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed:ssl/statem/statem_clnt.c:2091:` style (library/function/reason + file:line). If tests/front-ends grep error text, use `Error::reason()` (`ERR_reason_error_string`) instead of Display. The C also uses `err_ssl_str()`: `ERR_reason_error_string` in the SEE_TLSERR case (ssl.h:89).
- The post-handshake HTTP-403 check and "Error reading from TLS connection (%s)" use these strings (io.c:503-510).
- `SSL_connect` failure message is user-facing; keep the 2nd line verbatim (§1 step 9).
- `SSL_get_shutdown` check comes **first**: after RECEIVED_SHUTDOWN, even a pending WANT_READ is reported CLOSED. Rust: `ssl.get_shutdown()` [RS :3963] returns `ShutdownState` (needs `&mut self` on `SslStream`; check `ShutdownState::RECEIVED` [RS :4277]).

## 7. Other semantic traps
- `SSL_read` partial data: a read returns up to buffer size; `safe_ssl_read_all` loops; do not use `Read::read_exact` blindly — on `WANT_READ` with non-blocking Rust stream it returns `WouldBlock`/errors; write your own loop on `ssl_read`.
- `io.c:461` `safe_ssl_read(tunnel->ssl_handle, &buffer[6], 250)` reads *without* a prior poll in the error-dump path — in non-blocking mode treat `WouldBlock` as "nothing more".
- http.c uses the same `safe_ssl_*` before the tunnel threads (blocking is fine there: `SslStream` as `Read+Write`; loop on `ssl_read`).
- The cert whitelist compare happens even when `ca_file` is set; a CA-signed cert for the wrong host is accepted only by digest.
- `SSL_CTX_free` after `SSL_free` ordering is irrelevant in Rust (refcounted drop).
- Linking/versions: Homebrew OpenSSL 3 on macOS; set `OPENSSL_DIR` or use the `vendored` feature (builds OpenSSL from source: Perl, ~minutes) — `vendored` has no system `openssl.cnf` ⇒ PKCS#11 provider config and `SSL_CERT_FILE`/system CA paths must be handled (`openssl-probe`). LibreSSL lacks OSSL_STORE/`X509_check_host` differences; not supported here.

## 8. Table: C call/feature → Rust API → notes/risk
| C | Rust | Notes / risk |
|---|---|---|
| `TLS_client_method`/`SSL_CTX_new` | `SslContext::builder(SslMethod::tls_client())` | **Not** `SslConnector` (verify=PEER aborts handshake). Low |
| `SSL_CTX_set_default_verify_paths` | `set_default_verify_paths()` | log-only on failure. Low |
| `SSL_CTX_load_verify_locations(file,NULL)` | `set_ca_file(path)` | fatal; message prefix. Low |
| `set_cipher_list` (+`@SECLEVEL=1`) | `set_cipher_list(&str)` | TLS≤1.2 only; keep string literally; config mutation in C. Low |
| `set_min_proto_version` | `set_min_proto_version(Some(SslVersion::…))` | map 0x0301..0x0304; no max set. Low |
| `SSL_OP_NO_*` (<1.1 only) | — | drop; require OpenSSL ≥1.1.1. Low |
| `use_certificate_chain_file` / `use_PrivateKey_file` / `check_private_key` | `set_certificate_chain_file`, `set_private_key_file(.., PEM)`, `check_private_key` | PEM only. Low |
| `set_default_passwd_cb(_userdata)` | `PKey::private_key_from_pem_callback` + `set_private_key` | **no FFI binding** for the ctx cb; prompt once. Medium |
| ENGINE pkcs11 (<3) | raw FFI or drop | not in openssl-sys; C has use-after-finish. Drop. Medium |
| `OSSL_STORE_*` (≥3) pkcs11 | raw `extern "C"` + `X509::from_ptr`/`PKey::from_ptr` | not in openssl-sys/openssl; needs provider; ownership of `get1`. **High** |
| `SSL_new`/`SSL_set_fd` | `Ssl::new(&ctx)` + `ssl.connect(TcpStream)` | BIO over Rust stream, not fd. Medium |
| `SSL_set_mode(AUTO_RETRY)` | `SslMode::AUTO_RETRY` (+`ACCEPT_MOVING_WRITE_BUFFER`) | default in 1.1.1+. Low |
| `SSL_set_tlsext_host_name` | `Ssl::set_hostname()` | panics on NUL; SNI≠verify host. Low |
| `SSL_connect` + message | `ssl.connect(stream)` → `HandshakeError` | match 2-line text; error text format differs. Low |
| `SSL_set_verify(PEER)` post-handshake | none (stay `NONE`) | handshake never fails on cert; **High** if SslConnector used |
| `SSL_get_peer_certificate` | `ssl.peer_certificate()` | `Option`; NULL → "Unable to get gateway certificate." Low |
| `SSL_get_verify_result` | `ssl.verify_result()` | compare to OK. Low |
| `X509_check_host(…,0,0,NULL)==1` | FFI `openssl_sys::X509_check_host` (or `param_mut().set_host`) | DNS-only, no IP SAN; CN fallback only w/o SAN. **High** (hostname semantics) |
| `X509_digest(sha256)` → lower-hex | `cert.digest(MessageDigest::sha256())` + `{:02x}` | exact 64-char lowercase, case-sensitive match. Medium |
| `X509_NAME_oneline` + strtok "/" | FFI `X509_NAME_oneline` or `entries()` rebuild | not wrapped; escaping/OID differences. Medium |
| `SSL_read` / `SSL_write` | `SslStream::ssl_read` / `ssl_write` (→ `ssl::Error`) | return `Error`, not `io::Error`; retry same buffer. Medium |
| `SSL_get_error` mapping | `Error::code()`, `io_error()`, `ssl_error()` | 1.1 vs 3.x EOF difference; stale error queue. **High** |
| `SSL_get_shutdown & RECEIVED` | `SslStream::get_shutdown()` | `&mut self`; evaluated first. Low |
| `ERR_error_string(ERR_peek_last_error())` | `ErrorStack`/`Error::reason()` | Display differs. Medium |
| shared `SSL*` unlocked, 2 threads | `Arc<Mutex<SslStream>>` + non-blocking fd + `poll` outside lock | blocking + Mutex ⇒ writer starvation. **High** |
| `pthread_cancel` of I/O threads | stop flag + poll timeout | no Rust equivalent. Medium |
| `SSL_shutdown`/`SSL_free`/`SSL_CTX_free` | `SslStream::shutdown()` then drop | after threads joined. Low |
| `signal(SIGPIPE, SIG_IGN)` | std default | EPIPE → `io::Error`. Low |
| OpenSSL<1.1 lock callbacks | none | drop. Low |

## 9. Items I could not confirm (verify when coding)
- `SslStream<TcpStream>: Send` / `Mutex` usage compiles (not tried).
- Numeric values of `OSSL_STORE_INFO_*` (from memory of `store.h`).
- Whether `X509_V_ERR_HOSTNAME_MISMATCH` is produced under `SSL_VERIFY_NONE` with `param.set_host` (from OpenSSL's verify design, not run).
