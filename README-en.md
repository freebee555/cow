# COW (Climb Over the Wall) proxy

COW is a smart HTTP / SOCKS5 proxy server that automatically detects blocked websites and only routes them through a parent proxy.

Current version: 1.0 (modernized)

## Features

- **HTTP proxy mode** — standard HTTP proxy, configure your browser and go
- **SOCKS5 listener mode** — native SOCKS5 server supporting TCP `CONNECT` and UDP `UDP ASSOCIATE` (HTTP/3 QUIC & UDP relay), auth, port filtering, and post-connect retry
- **SOCKS5 parent proxy** — SOCKS5 upstream only (optional username/password auth), supports multiple addresses with automatic failover
- **Smart routing** — learns which sites are blocked, switches between direct and proxy automatically
- **PAC auto-generation** — directly accessible domains are added to PAC for faster browsing
- **Built-in domain lists** — common Chinese direct-access sites (social, video, banking, shopping)
- **Client authentication** — IPv4/IPv6 CIDR allowlist and username/password auth (HTTP & SOCKS5)
- **Embedded Web Status & Override Dashboard** — compiled directly into the single `cow` binary (zero Docker / external assets), ideal for remote servers or routers to inspect live routing decisions and override misclassified domains in 1 click

## Differences from upstream

This project is based on [cyfdecyf/cow](https://github.com/cyfdecyf/cow) with major simplifications:

| Change | Detail |
|--------|--------|
| **Removed** Shadowsocks parent | SOCKS5 only |
| **Removed** COW encryption protocol | No more `cow://` protocol |
| **Removed** SSH tunneling | No more `ssh://` proxy |
| **Removed** HTTP parent proxy | SOCKS5 upstream only |
| **Removed** load balancing | Simplified to backup failover |
| **Added** SOCKS5 listener | `listen = socks5://` |
| **Upgraded** Go 1.23+ | From Go 1.4 |

The routing decision engine (`sitestat.go`, `estimate_timeout.go`, `site_blocked.go`, `site_direct.go`) is fully preserved.

## Quickstart

### Build

```bash
# Requires Go 1.23+
go build ./...

# Cross-compile for Windows
GOOS=windows GOARCH=amd64 go build -o cow.exe ./...
```

### Configuration

Config file: `~/.cow/rc` (Unix) or `rc.txt` in the same directory as the binary (Windows).

```ini
# Mixed listener (HTTP + SOCKS5 + PAC on a single port)
# listen = mixed://127.0.0.1:7777

# HTTP proxy listener (set browser proxy to http://127.0.0.1:7777)
listen = http://127.0.0.1:7777

# SOCKS5 listener mode (for native SOCKS5 clients)
# listen = socks5://127.0.0.1:1080

# SOCKS5 parent proxy (optional user:pass@ prefix)
proxy = socks5://127.0.0.1:1080
# proxy = socks5://user:pass@127.0.0.1:1080

# Multiple proxies: tried in order, fails over to next automatically
# proxy = socks5://192.168.1.100:1080
```

### Run

```bash
./cow &
```

PAC URL: `http://<listen address>/pac`

### Command line options

```
cow -h          show all options
cow -debug      enable debug logging
cow -rc <path>  specify config file path
```

## Configuration options

| Option | Description | Example |
|--------|-------------|---------|
| `listen` | Local listen address | `listen = mixed://127.0.0.1:7777`, `http://...`, or `socks5://...` |
| `proxy` | SOCKS5 parent proxy | `proxy = socks5://127.0.0.1:1080` or `proxy = socks5://user:pass@host:port` |
| `socksParent` | Same as above (legacy) | `socksParent = 127.0.0.1:1080` |
| `alwaysProxy` | Always use parent proxy | `alwaysProxy = true` |
| `ruleSet` | Custom routing ruleset (`direct`/`proxy`/`block`, local or remote JSON/SRS) | `ruleSet = block https://example.com/ads.srs` |
| `ruleUpdateInterval` | Remote ruleset background update interval (`0` disables) | `ruleUpdateInterval = 24h` |
| `ruleCacheDir` | Local cache directory for remote rulesets | `ruleCacheDir = ~/.cow/rules` |
| `userPasswd` | Client auth (HTTP & SOCKS5) | `userPasswd = user:pass` |
| `allowedClient` | Allowed client IP/CIDR list | `allowedClient = 127.0.0.1, 192.168.1.0/24, ::1` |
| `tunnelAllowedPort` | Allowed TCP tunnel target ports (HTTP CONNECT / SOCKS5 CONNECT) | `tunnelAllowedPort = 80, 443` |
| `udpAllowedPort` | Allowed SOCKS5 UDP target ports (unrestricted by default; supports ranges and `all`) | `udpAllowedPort = 53, 443, 10000-20000` |
| `dialTimeout` | Dial timeout | `dialTimeout = 5s` |
| `readTimeout` | Read timeout | `readTimeout = 10s` |
| `raceDelay` | Staggered racing delay (`0` disables) | `raceDelay = 500ms` |
| `logFile` | Log file path | `logFile = /var/log/cow.log` |
| `detectSSLErr` | Detect direct TLS hijacking & cert alerts (default on) | `detectSSLErr = true` |
| `estimateTarget` | Timeout estimation target | `estimateTarget = connect.rom.miui.com/generate_204` |
| `webAddr` | Embedded Web dashboard address | `webAddr = 0.0.0.0:7778` |
| `webAuth` | Web dashboard Basic auth | `webAuth = admin:secret` |

### Remote Deployment (No Docker)

The Web UI is embedded into the single `cow` binary with zero external dependencies:

1. **Direct single-binary launch** (Linux server, router, macOS, Windows):
   ```bash
   ./cow -rc ~/.cow/rc -web 0.0.0.0:7778 -webAuth admin:yourpassword
   ```
   Open `http://<remote-host-ip>:7778` in any browser to inspect decisions and override domains immediately.

2. **One-command Linux systemd install** (using [install-service.sh](script/install-service.sh) and [cow.service](doc/systemd/cow.service)):
   ```bash
   sudo ./script/install-service.sh --binary ./cow-1.0-linux-amd64 --proxy socks5://127.0.0.1:1080
   ```
   This installs `/usr/local/bin/cow`, initializes `/etc/cow/rc` with a generated `webAuth` password, and enables the `cow.service` unit (`systemctl reload cow` reloads rules without dropping connections).

## Manual blocked/direct sites

Place `blocked` and `direct` files in the config directory (auto-reloaded every 5s and on Unix `SIGHUP`). On Windows, use `blocked.txt` and `direct.txt`.

One domain per line:

- `google.com` matches `*.google.com`
- `com.hk`, `edu.cn` treated as second-level domains
- `plus.google.com` exact match only

## How it works

1. Browser request arrives at COW
2. COW checks the domain's visit statistics
3. Known direct → connect directly to the target
4. Known blocked → route through SOCKS5 parent proxy
5. Unknown → try direct first, fall back to proxy and mark as temporarily blocked
6. Enough direct successes → add to PAC
7. Consistent blocking → always proxy (with occasional direct retry to detect unblocking)

COW treats the following as GFW interference: connection reset, connection timeout, read timeout.

Blocked sites are retried directly every 2 minutes. Timeout thresholds are recalibrated every 1 minute.

## Tech stack

- **Language**: Go 1.23+
- **Protocols**: HTTP Proxy, SOCKS5 (RFC 1928)
- **Tests**: `go test ./...`

## Limitations

- No caching
- No HTTP pipelining

## Credits

Based on [cow](https://github.com/cyfdecyf/cow) by [@cyfdecyf](https://github.com/cyfdecyf). Thanks to the original author and all contributors.
