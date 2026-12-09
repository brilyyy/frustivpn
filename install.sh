#!/bin/sh
# Build frustivpn from source and install it.
#   ./install.sh                 install to /usr/local/bin
#   PREFIX=/opt/frustivpn ./install.sh
#   DESTDIR=/tmp/pkg ./install.sh  stage into a directory (packaging)
#   curl -fsSL https://raw.githubusercontent.com/brilyyy/frustivpn/main/install.sh | sh
#     (FRUSTIVPN_REF=v0.2.1 picks a tag or branch; FRUSTIVPN_REPO overrides the clone URL)
set -eu

PREFIX=${PREFIX:-/usr/local}
DESTDIR=${DESTDIR:-}
BINDIR="$DESTDIR$PREFIX/bin"
# The binary always reads /usr/local/etc/frustivpn (compiled in), whatever PREFIX is.
CONFDIR="$DESTDIR/usr/local/etc/frustivpn"

# Piped from curl there is no checkout next to the script, so fetch one.
here=$(dirname "$0")
if [ ! -f "$here/crates/cli/Cargo.toml" ]; then
    command -v git >/dev/null 2>&1 || { echo "error: git not found." >&2; exit 1; }
    src=$(mktemp -d)
    trap 'rm -rf "$src"' EXIT
    echo "==> Fetching ${FRUSTIVPN_REF:-main}"
    git clone --quiet --depth 1 --branch "${FRUSTIVPN_REF:-main}" \
        "${FRUSTIVPN_REPO:-https://github.com/brilyyy/frustivpn.git}" "$src"
    here=$src
fi
cd "$here"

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
