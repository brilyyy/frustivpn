# Changelog

## [Unreleased]

### Added
- Windows (`x86_64-pc-windows-msvc`) support for `frustivpn.exe`: userspace PPP (`frustivpn-ppp`) over a Wintun adapter instead of pppd, routes through IP Helper and `route.exe`, DNS through `netsh`, Ctrl+C handling and an Administrator check. The CI has a Windows job and the release workflow publishes a zip with `wintun.dll`. Not yet tried against a real gateway.

## [0.4.0] - 2026-12-10

### Removed
- **Breaking:** `frustivpn-tray` and `install.sh --with-tray`. A desktop app will replace it as the front end of `frustivpnd`.

### Changed
- `install.sh --with-daemon` installs the daemon and its service (it was `--with-tray`, which also installed the tray).

## [0.3.1] - 2026-12-10

### Added
- CI (`ci.yml`) and tag-triggered release (`release.yml`) workflows.
- `frustivpn-ppp`: a userspace LCP/IPCP engine with tests. Not used by any binary yet; it is the first step toward a Windows build, which is not finished.

### Changed
- `core` no longer calls `isatty`, `termios` or `strerror` directly in `log`, `config` and `userinput`; they go through a small `plat` module (unix behaviour unchanged).

### Fixed
- Linux `clippy` failure (`trivial_numeric_casts` in the route ioctl).

## [0.3.0] - 2026-12-10

### Added
- `frustivpnd`: root daemon that runs the tunnel in-process and serves a unix socket (`/var/run/frustivpn.sock`, root and admin users only). Installed as a launchd / systemd service by `install.sh`.
- `frustivpn-tray`: menu bar / system tray client of the daemon with a monochrome frustivpn icon per state and a `Connected to <gateway>` label; password and OTP prompts are relayed from the daemon.
- `frustivpn-ipc`: the JSON-lines protocol between them.
- `frustivpn_core::log::set_log_sink` for front ends that need the log lines.

## [0.2.2] - 2026-12-10

### Removed
- **Breaking:** the openfortivpn `key = value` config format and the legacy `config` default file. Config files are TOML only, whatever their name.

## [0.2.1] - 2026-12-09

### Changed
- Lint and safety pass: every `unsafe` block has a specific `// SAFETY:` comment, every `#[allow]` has a `reason`, and the `sockaddr` `transmute` is a pointer cast.
- Added `clippy.toml`, `deny.toml` and a `justfile`; code is `cargo fmt` clean.

## [0.2.0] - 2026-12-09

### Added
- Pretty terminal output: coloured `✓` `!` `✗` symbols instead of `INFO:`/`WARN:`/`ERROR:`, and a spinner that shows the connection stage. pppd's log and the per-route output from `/sbin/route` are hidden; `-v` brings back the full output. Piped output is unchanged.
- Boxed prompts for the VPN password, OTP and PEM pass phrase. Input is masked as `*`; Backspace, Ctrl-U and Enter work, and Ctrl-C aborts with the terminal restored.
- `FRUSTIVPN_SYSCONFDIR` in debug builds, so the recorded CLI cases never read the developer's real config.

### Changed
- **Breaking:** the command line is parsed by clap. `--help` and error messages differ, and `--version` prints `frustivpn <version>`. Options and exit codes are the same.
- `-v` and `-q` net out (`-qqq -vvvv` is +1). `--no-dns`/`--set-dns`, `--no-routes`/`--set-routes` and `--pppd-no-peerdns`/`--pppd-use-peerdns` are last-wins.
- **Breaking:** the default config file is `/usr/local/etc/frustivpn/config.toml`. The legacy `config` is used only when it is the only file.
- Smaller release binary (1.40 MB to 778 KB): opt-level `z`, fat LTO, one codegen unit, stripped. `panic = "abort"`, so a panic ends the process instead of unwinding.

## [0.1.1]

- `--version` and the `-v` startup log report the crate version instead of the upstream openfortivpn version.
- TOML configuration files.

[0.4.0]: https://github.com/brilyyy/frustivpn/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/brilyyy/frustivpn/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/brilyyy/frustivpn/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/brilyyy/frustivpn/compare/v0.2.1...v0.2.2
[0.2.0]: https://github.com/brilyyy/frustivpn/compare/30ff951...v0.2.0
[0.1.1]: https://github.com/brilyyy/frustivpn/commit/30ff951
