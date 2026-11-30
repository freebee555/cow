#!/bin/bash

set -euo pipefail

# One-command non-Docker installer/upgrader for COW + embedded Web dashboard on Linux (systemd).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

BIN_PATH=""
INSTALL_BIN="/usr/local/bin/cow"
CONF_DIR="/etc/cow"
SERVICE_FILE="/etc/systemd/system/cow.service"
PROXY_LISTEN="mixed://0.0.0.0:7777"
WEB_LISTEN="0.0.0.0:7778"
PARENT_SOCKS="socks5://127.0.0.1:1080"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary)
            BIN_PATH="$2"
            shift 2
            ;;
        --proxy)
            PARENT_SOCKS="$2"
            shift 2
            ;;
        --listen)
            PROXY_LISTEN="$2"
            shift 2
            ;;
        --web)
            WEB_LISTEN="$2"
            shift 2
            ;;
        -h|--help)
            cat <<EOF
Usage: sudo $0 [options]
  --binary <path>   Path to compiled Linux cow binary (auto-detected if omitted)
  --listen <addr>   Local proxy listen address (default: $PROXY_LISTEN)
  --web <addr>      Web dashboard listen address (default: $WEB_LISTEN)
  --proxy <addr>    Upstream SOCKS5 proxy (default: $PARENT_SOCKS)
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "Please run as root (e.g. sudo $0)" >&2
    exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) GOARCH="amd64" ;;
    aarch64|arm64) GOARCH="arm64" ;;
    *) GOARCH="$ARCH" ;;
esac

if [[ -z "$BIN_PATH" ]]; then
    for candidate in \
        "$REPO_ROOT/dist/cow-0.11.0-linux-$GOARCH" \
        "$REPO_ROOT/cow" \
        "$PWD/cow"; do
        if [[ -f "$candidate" ]]; then
            BIN_PATH="$candidate"
            break
        fi
    done
fi

if [[ -z "$BIN_PATH" ]]; then
    if command -v go >/dev/null 2>&1 && [[ -f "$REPO_ROOT/go.mod" ]]; then
        echo "No prebuilt binary found, building with Go..."
        (cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -ldflags="-s -w" -o /tmp/cow-build .)
        BIN_PATH="/tmp/cow-build"
    else
        echo "Could not find a cow Linux binary. Pass --binary /path/to/cow." >&2
        exit 1
    fi
fi

echo "Installing binary from $BIN_PATH -> $INSTALL_BIN"
install -m 0755 "$BIN_PATH" "$INSTALL_BIN"

mkdir -p "$CONF_DIR"
touch "$CONF_DIR/direct" "$CONF_DIR/blocked"

if [[ ! -f "$CONF_DIR/rc" ]]; then
    WEB_PASS="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16 || echo 'changeme123')"
    cat > "$CONF_DIR/rc" <<EOF
# Managed by install-service.sh
listen = $PROXY_LISTEN
proxy = $PARENT_SOCKS
raceDelay = 500ms

# Embedded Web status & override dashboard (no Docker required)
webAddr = $WEB_LISTEN
webAuth = admin:$WEB_PASS
EOF
    chmod 0600 "$CONF_DIR/rc"
    GENERATED_CRED="admin:$WEB_PASS"
else
    echo "Keeping existing config at $CONF_DIR/rc"
    GENERATED_CRED=""
fi

if [[ -f "$REPO_ROOT/doc/systemd/cow.service" ]]; then
    install -m 0644 "$REPO_ROOT/doc/systemd/cow.service" "$SERVICE_FILE"
else
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=COW Smart HTTP/SOCKS5 Proxy and Web Dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$INSTALL_BIN -rc $CONF_DIR/rc
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
fi

systemctl daemon-reload
systemctl enable --now cow
systemctl restart cow

echo ""
echo "=== COW installed & started ==="
echo "Service status : systemctl status cow"
echo "Config file    : $CONF_DIR/rc"
echo "Proxy listen   : $PROXY_LISTEN"
echo "Web dashboard  : http://<server-ip>:${WEB_LISTEN##*:}"
if [[ -n "$GENERATED_CRED" ]]; then
    echo "Web credentials: $GENERATED_CRED"
fi
echo "Hot-reload rules: systemctl reload cow"
echo "View logs      : journalctl -u cow -f"
