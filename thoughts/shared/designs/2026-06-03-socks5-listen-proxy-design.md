---
date: 2026-06-03
topic: "SOCKS5 Listen Proxy"
status: validated
---

## Problem Statement

COW currently only accepts incoming client connections via the HTTP proxy listener. Users who prefer SOCKS5 clients (browsers, curl, SSH clients) need SOCKS5 support. Adding a SOCKS5 listen proxy lets COW serve as a dual-protocol proxy — HTTP for the PAC auto-config path, SOCKS5 for apps that prefer it.

## Constraints

- Must implement the existing `Proxy` interface (`Serve`, `Addr`, `genConfig`)
- Must reuse COW's existing routing logic (`connectDirect()`, `parentProxy.connect()`, `SiteStat` decision engine)
- Config syntax must follow existing patterns (`listen = socks5://addr:port`)
- `go build`, `go vet`, and `go test` must pass

## Approach

**Chosen: Standalone `socksProxy` struct implementing the `Proxy` interface, with `handleSocksConnection()` performing RFC 1928 handshake + COW routing + bidirectional relay.**

This mirrors the `httpProxy` pattern — a TCP accept loop, but raw `net.Conn` (not HTTP-buffered) since SOCKS5 is binary protocol. After extracting the target destination, the code delegates to the existing `connectDirect()` / `parentProxy.connect()` routing engine and `siteStat` learning system.

**I considered** creating a shared `genericProxy` abstraction, but rejected it because HTTP and SOCKS5 have fundamentally different client protocol requirements — HTTP needs buffered parsing, SOCKS5 needs raw binary reads.

## Architecture

```
SOCKS5 client (browser/curl)
   │ TCP connect to socks5://127.0.0.1:1080
   ▼
socksProxy.Serve() accept loop
   │ raw net.Conn
   ▼
handleSocksConnection()
   │ Stage 1: VER/METHOD negotiation → no-auth reply
   │ Stage 2: Read CONNECT request (IPv4/domain/IPv6 ATYP)
   │ Stage 3: COW routing (AlwaysProxy → SiteStat → direct/parent)
   │ Stage 4: Reply success to client
   │ Stage 5: io.Copy bidirectionally
   ▼
Target server (direct or via SOCKS5 parent)
```

## Components

### `socksProxy` struct (`proxy.go`)

- **`socksProxy`** — holds the listen address, implements `Proxy` interface
- **`newSocksProxy(addr)`** — constructor, mirrors `newHttpProxy()`
- **`Addr()`** — returns listen address for logging
- **`genConfig()`** — returns `"listen = socks5://addr"` for config re-generation
- **`Serve(wg, quit)`** — TCP accept loop, same pattern as `httpProxy.Serve()`, calls `handleSocksConnection()` per connection

### `handleSocksConnection(clientConn net.Conn)` (`proxy.go`)

Full RFC 1928 server-side handshake in 5 stages:

1. **METHOD negotiation** — reads VER + NMETHODS + methods, replies with `[0x05, 0x00]` (no auth accepted)
2. **CONNECT request** — reads VER + CMD + RSV + ATYP, then address data. Supports:
   - `ATYP=0x01` (IPv4): 4 bytes IP + 2 bytes port
   - `ATYP=0x03` (domain): 1 byte length + domain + 2 bytes port
   - `ATYP=0x04` (IPv6): 16 bytes IP + 2 bytes port
3. **COW routing** — builds a `URL` from `hostPort`, queries `siteStat.GetVisitCnt()`, then follows the standard decision tree:
   - `config.AlwaysProxy` → always parent
   - `siteInfo.AsBlocked()` → parent first, fallback to direct
   - Otherwise → direct first, fallback to parent (with `siteStat.TempBlocked()`)
4. **Reply** — sends `[0x05, 0x00, 0x00, 0x01, 0,0,0,0, 0,0]` (success, bind address irrelevant)
5. **Relay** — two goroutines doing `io.Copy(srvConn, clientConn)` and `io.Copy(clientConn, srvConn)`, waiting with `sync.WaitGroup`

### Helper functions (`proxy.go`)

- **`sendSocksReply(conn, rep byte)`** — sends a standard 10-byte SOCKS5 reply packet
- **`socksErrToReply(err error) byte`** — maps Go errors to SOCKS5 reply codes:
  - `net.Error` with timeout → `0x03` (Network unreachable)
  - Everything else → `0x01` (General failure)

### `ListenSocks5` (`config.go`)

- Added to the `listenParser` receiver, following the same pattern as `ListenHttp()`
- Parses `val` as `addr` with `checkServerAddr()` validation
- Calls `addListenProxy(newSocksProxy(addr))`
- The existing `ParseListen()` reflective dispatch automatically routes `socks5://` protocol to this method

## Data Flow

```
socks5://0.0.0.0:1080  (config)
    │ listenParser.ListenSocks5()
    ▼
addListenProxy(newSocksProxy("0.0.0.0:1080"))
    │ Serve() starts TCP accept loop
    ▼
handleSocksConnection(rawConn)
    │ parses SOCKS5 CONNECT → hostPort
    │ url.ParseHostPort(hostPort) → URL
    │ siteStat.GetVisitCnt(&url) → VisitCnt
    ▼
connectDirect(url, siteInfo)  OR  parentProxy.connect(url)
    │
    ▼
io.Copy(clientConn, srvConn) ↔ io.Copy(srvConn, clientConn)
```

## Error Handling

- **Read errors on handshake** — the function returns (conn closed via `defer clientConn.Close()`)
- **CONNECT command not supported** — sends `0x07` (Command not supported)
- **ATYP not supported** — sends `0x08` (Address type not supported)
- **Connection failure** — sends `0x01` (General failure) or `0x03` (Network unreachable) via `socksErrToReply()`
- **Relay errors** — both sides close, `WaitGroup` resolves, function returns

## Testing Strategy

- **Unit tests** — test SOCKS5 packet parsing (IPv4, domain, IPv6 ATYP) with `io.ReadFull` mocks
- **Integration** — start a TCP listener, send a SOCKS5 CONNECT request, verify the reply
- **Regression** — `config_test.go` extended to parse `listen = socks5://127.0.0.1:1080` and verify `socksProxy` is created

## Open Questions

- **Username/password auth** — not implemented. Only `no-auth` (0x00) is supported. Consider if needed in the future
- **UDP ASSOCIATE** — SOCKS5 UDP is not supported, only TCP CONNECT
- **IPv4-mapped IPv6** — the `net.IP` type should handle this naturally, but unclear if any edge cases exist