<p align="center"><img src="assets/logo.png" alt="frustivpn" width="200"></p>

# frustivpn

A Fortinet SSL VPN client written in Rust. It is a port of
[openfortivpn](https://github.com/adrienverge/openfortivpn) 1.24.2. The command line and the
config file work the same way as openfortivpn's. It also reads config files written in TOML.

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
Set `FRUSTIVPN_REF=v0.2.1` to install a tag instead of `main`.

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

Without `-c`, frustivpn reads `/usr/local/etc/frustivpn/config.toml`. If that file doesn't
exist, it reads `/usr/local/etc/frustivpn/config`. Options on the command line override the
config file. The keys are the long option names.

TOML (for files named `*.toml`):

```toml
host = "vpn.example.com"
port = 443
username = "me"
set-dns = true
trusted-cert = ["4daa8c5fe6c...", "6631bf..."]
```

Any other file name is read in the openfortivpn format:

```
# this is a comment
host = vpn.example.com
port = 443
username = me
trusted-cert = 4daa8c5fe6c...
trusted-cert = 6631bf...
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
