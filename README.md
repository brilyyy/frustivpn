<p align="center"><img src="assets/banner.png" alt="frustivpn: Fortinet SSL VPN client written in Rust" width="100%"></p>

# frustivpn

A Fortinet SSL VPN client written in Rust. It is a port of
[openfortivpn](https://github.com/adrienverge/openfortivpn) 1.24.2. The command line and the
config file keys work the same way as openfortivpn's; the config file is TOML.

frustivpn opens a TLS tunnel to the gateway, logs in (password, OTP, client certificate,
smartcard or SAML), then starts `pppd` and passes traffic between the two. It can set routes
and DNS while the tunnel is up.

> Status: works on macOS. The Linux code paths are ported but have not been tested on Linux yet.

## Requirements

- Rust 1.97 or newer ([rustup](https://rustup.rs))
- OpenSSL 3 or newer, with headers (`brew install openssl` / `apt install libssl-dev pkg-config`)
- `pppd` at `/usr/sbin/pppd` (included with macOS; `apt install ppp` on Linux)
- root, to start pppd and change routes and DNS

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/brilyyy/frustivpn/main/install.sh | sh
```

Or from a checkout: `git clone https://github.com/brilyyy/frustivpn.git && cd frustivpn && ./install.sh`.
Set `FRUSTIVPN_REF=v0.4.0` to install a tag instead of `main`.

This builds a release binary and installs it to `/usr/local/bin/frustivpn`. It uses `sudo` only
when that directory isn't writable. It also writes `/usr/local/etc/frustivpn/config.toml.example`
if you don't have a config there yet. Set `PREFIX=` to install somewhere else, or `DESTDIR=` to
stage the files for packaging.

To uninstall, delete `/usr/local/bin/frustivpn` and `/usr/local/etc/frustivpn`.

## Usage

```sh
sudo frustivpn vpn.example.com:443 -u me
sudo frustivpn -c ~/work-vpn.toml
sudo frustivpn vpn.example.com --saml-login     # then open the printed URL in a browser
frustivpn --help
```

If a gateway's certificate is not trusted by the system, frustivpn stops and prints the
certificate's sha256 digest. Check that the digest is the right one, then add it with
`--trusted-cert=<digest>` or put it in the config file.

## Configuration

Without `-c`, frustivpn reads `/usr/local/etc/frustivpn/config.toml`. Options on the command line override the
config file. The keys are the long option names.

```toml
host = "vpn.example.com"
port = 443
username = "me"
set-dns = true
trusted-cert = ["4daa8c5fe6c...", "6631bf..."]
```

Some options are only accepted on the command line, as in openfortivpn: `cookie` and
`cookie-on-stdin` in a config file are ignored with a warning.

## Development

```
crates/
  cli/        frustivpn binary: argument parsing, help text, config loading
  core/       tunnel and session: TLS, login, pppd, routes, DNS, logging
  config/ hdlc/ http/ ipv4/ saml/ userinput/ xml/   small pure-Rust building blocks
```

```sh
cargo build
cargo clippy --workspace --all-targets
cargo nextest run --workspace      # or: cargo test --workspace
```

`crates/cli/tests/cases/` contains about 776 recorded CLI runs, replayed with
[trycmd](https://docs.rs/trycmd). When a change is meant to alter output, re-record them with
`TRYCMD=overwrite cargo test -p frustivpn --test app_cases` and review the diff.

Before sending a change, run `just check` (`cargo fmt --check` and `cargo clippy -D warnings`).
`cargo fmt` is safe on the whole workspace.

Every `unsafe` block needs a specific `// SAFETY:` comment and every `#[allow]` a `reason`.
`deny.toml` holds the `cargo deny` supply-chain rules (`just audit`). Version bumps also change
the `frustivpn <version>` line in the recorded CLI cases.

CI (`.github/workflows/ci.yml`) runs fmt, clippy, tests and `cargo deny` on Linux and macOS. Pushing a tag `vX.Y.Z` that matches `Cargo.toml` runs `release.yml`: it builds macOS (arm64) and Linux (x86_64) archives with the three binaries and publishes them, with checksums and the CHANGELOG section, as a GitHub release.

## Windows

`frustivpn.exe` (CLI only; there is no daemon on Windows) has no pppd to lean on, so PPP (LCP and
IPCP) runs inside the program and IP packets go through a [Wintun](https://www.wintun.net/) adapter
named `frustivpn`. Put `wintun.dll` next to `frustivpn.exe` (the release zip does) and run it from
an elevated prompt (Administrator). Nothing else needs installing: OpenSSL is linked in; the
Microsoft Visual C++ Redistributable (2015-2022) must be present, as on most Windows 10/11 machines. The default config is `%ProgramData%\frustivpn\config.toml`.
Routes are set with `route.exe` and DNS with `netsh`. Not supported on Windows: the `pppd-*`
options, `use-resolvconf`, `--ifname`, `use-syslog`, the boxed password prompt and the DNS search
suffix. Build with OpenSSL from vcpkg (`vcpkg install openssl:x64-windows-static-md`, then
`VCPKGRS_TRIPLET=x64-windows-static-md cargo build --release -p frustivpn`).

**Status:** it builds and passes clippy for `x86_64-pc-windows-msvc`, but it has not yet been run
against a real gateway; expect to debug the first connection.

## Daemon

`frustivpnd` runs as root (launchd on macOS, systemd on Linux) and owns the tunnel; front ends such
as the planned desktop app talk to it over `/var/run/frustivpn.sock` (JSON lines, see `crates/ipc`).
`./install.sh --with-daemon` builds it and sets up the service; a plain `./install.sh` installs the
CLI only. The daemon reads `/usr/local/etc/frustivpn/config.toml` itself and asks the front end for
the account password or OTP only when the gateway needs one, so no secret goes through argv. Only
root and members of the `admin` group (macOS) or `sudo`/`wheel` (Linux) can use the socket. SAML
logins are not supported by the daemon yet.

## License

GPL-3.0-or-later, the same as openfortivpn, which this is a port of. See [LICENSE](LICENSE).
