#!/bin/sh
# Build frustivpn from source and install it.
#   ./install.sh                 install to /usr/local/bin
#   PREFIX=/opt/frustivpn ./install.sh
#   DESTDIR=/tmp/pkg ./install.sh  stage into a directory (packaging)
set -eu

PREFIX=${PREFIX:-/usr/local}
DESTDIR=${DESTDIR:-}
BINDIR="$DESTDIR$PREFIX/bin"
# The binary always reads /usr/local/etc/frustivpn (compiled in), whatever PREFIX is.
CONFDIR="$DESTDIR/usr/local/etc/frustivpn"

cd "$(dirname "$0")"

command -v cargo >/dev/null 2>&1 || {
    echo "error: cargo not found. Install Rust from https://rustup.rs first." >&2
    exit 1
}

echo "==> Building (release)"
cargo build --release --locked

# Use sudo only when the target is not writable by the current user.
SUDO=
probe=$BINDIR
while [ ! -e "$probe" ]; do probe=$(dirname "$probe"); done
if [ ! -w "$probe" ] && [ "$(id -u)" -ne 0 ]; then SUDO=sudo; fi

echo "==> Installing $BINDIR/frustivpn"
$SUDO mkdir -p "$BINDIR" "$CONFDIR"
$SUDO install -m 755 target/release/frustivpn "$BINDIR/frustivpn"

if [ ! -e "$CONFDIR/config.toml" ] && [ ! -e "$CONFDIR/config" ]; then
    echo "==> Writing example config $CONFDIR/config.toml.example"
    $SUDO sh -c "cat > '$CONFDIR/config.toml.example'" <<'EOF'
# Copy to config.toml and edit. Keys are the long command-line options.
host = "vpn.example.com"
port = 443
username = "me"
# password = "..."            # omit to be asked at connect time
# trusted-cert = ["<sha256 of the gateway certificate>"]
# set-dns = true
# set-routes = true
EOF
fi

[ -x /usr/sbin/pppd ] || echo "warning: /usr/sbin/pppd not found; frustivpn needs pppd to bring the tunnel up." >&2

echo "==> Done. Copy the example to /usr/local/etc/frustivpn/config.toml, then run: sudo frustivpn"
