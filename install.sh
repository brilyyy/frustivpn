#!/bin/sh
# Build frustivpn from source and install it.
#   ./install.sh                 install the CLI to /usr/local/bin
#   ./install.sh --with-tray     also the frustivpnd daemon (launchd/systemd service) and the tray app
#   PREFIX=/opt/frustivpn ./install.sh
#   DESTDIR=/tmp/pkg ./install.sh  stage into a directory (packaging)
#   curl -fsSL https://raw.githubusercontent.com/brilyyy/frustivpn/main/install.sh | sh
#     (add `-s -- --with-tray` after `sh` for the tray)
#     (FRUSTIVPN_REF=v0.3.1 picks a tag or branch; FRUSTIVPN_REPO overrides the clone URL)
set -eu

WITH_TRAY=
for arg in "$@"; do
    case "$arg" in
    --with-tray) WITH_TRAY=1 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "error: unknown option $arg (try --help)" >&2; exit 1 ;;
    esac
done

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
if [ -n "$WITH_TRAY" ]; then
    cargo build --release --locked -p frustivpn -p frustivpn-daemon -p frustivpn-tray
else
    cargo build --release --locked -p frustivpn
fi

# Use sudo only when the target is not writable by the current user.
SUDO=
probe=$BINDIR
while [ ! -e "$probe" ]; do probe=$(dirname "$probe"); done
if [ ! -w "$probe" ] && [ "$(id -u)" -ne 0 ]; then SUDO=sudo; fi

bins=frustivpn
[ -z "$WITH_TRAY" ] || bins="frustivpn frustivpnd frustivpn-tray"
echo "==> Installing $bins to $BINDIR"
$SUDO mkdir -p "$BINDIR" "$CONFDIR"
for b in $bins; do
    $SUDO install -m 755 "target/release/$b" "$BINDIR/$b"
done

# The daemon runs as root and owns the tunnel; the tray talks to it over /var/run/frustivpn.sock.
# Skipped without --with-tray and when staging into DESTDIR.
if [ -n "$WITH_TRAY" ] && [ -z "$DESTDIR" ]; then
    ROOT=; [ "$(id -u)" -eq 0 ] || ROOT=sudo
    case "$(uname -s)" in
    Darwin)
        echo "==> Installing the launchd service com.frustivpn.daemon"
        $ROOT sh -c "cat > /Library/LaunchDaemons/com.frustivpn.daemon.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.frustivpn.daemon</string>
  <key>ProgramArguments</key><array><string>$PREFIX/bin/frustivpnd</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/log/frustivpnd.log</string>
  <key>StandardErrorPath</key><string>/var/log/frustivpnd.log</string>
</dict></plist>
EOF
        $ROOT chown root:wheel /Library/LaunchDaemons/com.frustivpn.daemon.plist
        $ROOT launchctl bootout system/com.frustivpn.daemon 2>/dev/null || true
        # bootout is asynchronous: bootstrapping before it finishes fails with "Input/output error".
        n=0
        while $ROOT launchctl print system/com.frustivpn.daemon >/dev/null 2>&1 && [ "$n" -lt 100 ]; do
            sleep 0.1
            n=$((n + 1))
        done
        $ROOT launchctl bootstrap system /Library/LaunchDaemons/com.frustivpn.daemon.plist
        ;;
    Linux)
        if command -v systemctl >/dev/null 2>&1; then
            echo "==> Installing the systemd service frustivpnd"
            $ROOT sh -c "cat > /etc/systemd/system/frustivpnd.service" <<EOF
[Unit]
Description=frustivpn daemon
After=network-online.target

[Service]
ExecStart=$PREFIX/bin/frustivpnd
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
            $ROOT systemctl daemon-reload
            $ROOT systemctl enable --now frustivpnd
        else
            echo "warning: systemd not found; start $PREFIX/bin/frustivpnd as root yourself." >&2
        fi
        ;;
    esac
fi

if [ ! -e "$CONFDIR/config.toml" ]; then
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

echo "==> Done. Copy the example to /usr/local/etc/frustivpn/config.toml, then run: sudo frustivpn${WITH_TRAY:+ (or start frustivpn-tray)}."
