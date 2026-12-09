# DECISIONS

Source of truth for the port. ADRs are numbered in order and never renumbered; a changed decision
gets a new ADR that supersedes the old one.

## ADR-001: Shape is a CLI
Status: accepted (2026-12-09)
Context: `analyze` called the app a "server" because `http_server.c` listens on localhost. It is only the SAML callback listener, one module, not a proxy-able front door.
Decision: Treat the app as a CLI (`openfortivpn [options] [<host>[:<port>]]`).
Consequences: `app record` runs without `--http`; cases are trycmd files; the front door is a CLI parser.

## ADR-002: Scope is every feature and flag
Status: accepted (2026-12-09)
Context: `main.c` and `config.c` carry many options.
Decision: Port everything: SAML, pinentry, syslog, sd_notify (Linux), persistent mode, `--pppd-*`, `--ppp-system`, `--use-resolvconf`, cookie/OTP flows.
Consequences: No dead-feature drops. Platform-specific parts become `cfg` branches (ADR-009).

## ADR-003: Equivalence is byte for byte
Status: accepted (2026-12-09)
Context: Users script against the exact output, exit codes and error text.
Decision: stdout, stderr and exit code match byte for byte, including usage text and getopt_long error messages. The argument parser is a hand-written getopt_long-compatible parser, not clap. Config file format, keys and defaults stay the same. The recording is of the macOS (BSD getopt_long) behavior.
Consequences: Noise kinds `order`/`lines` in a recording are reported, not accepted silently.

## ADR-004: io.c is ported, not kept
Status: accepted (2026-12-09)
Context: `io.c` runs the packet pump between the TLS socket and pppd.
Decision: Port with `std::thread` + channels; pty via `libc::openpty`/`forkpty`; pppd/ppp spawned the same way.
Consequences: Bounded queues are kept (matches C commit "bound the packet queues").

## ADR-005: TLS via the openssl crate
Status: accepted (2026-12-09)
Context: Needs cipher-list, seclevel-1, min TLS, TLS<1.2 with insecure-ssl, engine/PKCS#11, trusted-cert sha256 digest pinning.
Decision: Use the `openssl` crate. ENGINE/OSSL_STORE for pkcs11 go through `openssl-sys` raw FFI, isolated `unsafe` with `// SAFETY:` comments.
Consequences: No rustls. Links against system OpenSSL (brew on macOS).

## ADR-006: System access via libc
Status: accepted (2026-12-09)
Context: ioctl, termios, getifaddrs, route sockets, syslog.
Decision: Use `libc`. sd_notify is written by hand over a unix datagram socket (no libsystemd).
Consequences: Small unsafe surface, documented per call.

## ADR-007: No checkpoints until finished
Status: accepted (2026-12-09)
Context: Long autonomous port.
Decision: No stops except when blocked or when a user decision is needed (waive/attest obligations, known-diffs).
Consequences: Obligations no case can reach (`run_tunnel`, `io_loop`, route setup need root + a gateway) are brought to the user item by item.

## ADR-008: Targets are macOS and Linux
Status: accepted (2026-12-09)
Context: User decision. The C supports both (route socket vs `/proc/net/route`).
Decision: macOS + Linux as `cfg` branches. Verified on macOS; Linux by `cargo check --target x86_64-unknown-linux-gnu` only.
Consequences: Windows and BSDs are out of scope.

## ADR-009: Cargo workspace for a future GUI
Status: accepted (2026-12-09)
Context: User plans a GUI later.
Decision: `/Volumes/br/dev/openfrusticlient` is a Cargo workspace (resolver 3, `[workspace.dependencies]` openssl + libc). Members: unit crates (`<unit>-rs`), `core` (crate `fortivpn-core`: Config, `Session::connect(cfg, &dyn Ui) -> Handle`, event channel, no `process::exit`/print), `app` (bin `openfortivpn`, thin CLI). A future `gui/` is another member calling `fortivpn-core`.
Consequences: If rust-anything rejects workspace members, unit crates go under `exclude` until the lift.

## ADR-010: Tests run with cargo nextest
Status: accepted (2026-12-09)
Context: User decision.
Decision: `cargo nextest run` for Rust tests. (After the lift, trycmd app-cases also run under `cargo test`, as the tool generates them.)
Consequences: nextest must be installed in CI.

## ADR-011: Original stays reference
Status: accepted (2026-12-09)
Context: C repo `/Volumes/br/dev/openfortivpn`, reached via symlink `rust -> /Volumes/br/dev/openfrusticlient` (excluded in `.git/info/exclude`).
Decision: Never commit to or edit `src/` of the C repo during the port.
Consequences: The C repo's git stays clean.

## ADR-012: Layout
Status: accepted (2026-12-09)
Context: The symlink `openfortivpn/rust -> openfrusticlient` made rust-anything report `rust/` and `rust/app-cases` as "a link that leaves the repository", leaving 2 `unread` wildcard blockers and 0 readable CLI cases.
Decision: `/Volumes/br/dev/openfrusticlient` is the repo root. The C original is a copy of v1.24.2 (`git archive HEAD`) in `reference/`, built in place (`reference/openfortivpn`, artifacts gitignored by its own .gitignore). Everything of the port lives in `rust/` (Cargo workspace root `rust/Cargo.toml`, `rust/target` gitignored, app, app-cases, research, docs). The symlink and its `.git/info/exclude` line in `/Volumes/br/dev/openfortivpn` are removed; that repo is untouched.
Consequences: Supersedes the symlink and "reached by path" parts of ADR-009 and ADR-011 (ADR-011's rule of not editing the C still applies, now to `reference/`). Recordings run `reference/openfortivpn` from the repo root; `rust/obligations-source.toml` points at `reference/src/main.c`.

## ADR-013: OpenSSL >= 3 only; drop the ENGINE pkcs11 path
Status: accepted (2026-12-09)
Context: The C supports OpenSSL 1.1 and 3 and uses ENGINE (libp11) for `pkcs11:` certificates. ENGINE is deprecated in OpenSSL 3, whose replacement is OSSL_STORE (provider-based).
Decision (proposed): Require OpenSSL >= 3. Drop the OpenSSL 1.1 ENGINE pkcs11 path; load `pkcs11:` URIs through OSSL_STORE via `openssl-sys` FFI. This would amend ADR-005.
Consequences: Smaller unsafe surface and no `#[allow(deprecated)]`; OpenSSL 1.1 systems and engine-only smartcard setups are no longer supported.

## ADR-014: Test shims for static C helpers
Status: accepted (2026-12-09, reviewer, within ADR-011/012)
Context: bridge sees only exported C functions; the pure logic of several units (userinput.c's uri_escape/uri_unescape/pinentry parsing, later http.c and ipv4.c parsers) is `static`, and the exports around it are I/O, so nothing could be recorded or gated.
Decision: add `reference/src/shim_<unit>.c` files that `#include "<unit>.c"` and expose non-static wrappers of the pure static helpers. The original .c files stay byte-identical to /Volumes/br/dev/openfortivpn; shims are not in Makefile.am, so the reference binary is unchanged.
Consequences: the helpers are recorded, diffed and gated like any export; the shim exports appear as obligations and are covered by their unit cases. The I/O wrappers go to fortivpn-core.

## ADR-015: Side-effect-only units are proven by app replay, not unit gates
Status: accepted (2026-12-09, reviewer)
Context: rust-anything records only return values for C. log.c's five exports return nothing and print, so a port that does nothing would pass any recording, and bridge refuses them (even with --force).
Decision: log.c (and any later unit whose exports are only I/O) is written directly in fortivpn-core. Its printed bytes are proven by `app replay`: the 773 CLI cases compare stderr byte for byte, and every user_error path prints through log_error. Pure parts (the level prefix table, the hex-dump line) get nextest unit tests against bytes captured from the C.
Consequences: there is no unit crate and no unit gate for log.c. Its 6 export obligations will need cases bound by the user before the lift.
