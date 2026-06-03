---
date: 2026-06-03
topic: "Go Modernization for COW Proxy"
status: ready
design: "../designs/2026-06-03-go-modernization-design.md"
---

# Go Modernization + Proxy Protocol Simplification — Micro-Task Plan

## Pre-Flight Checks

Before any code changes, establish a baseline.

```bash
git stash           # save any work in progress
go build ./...      # confirm current state compiles
go test ./...       # confirm tests pass
go vet ./...        # check for warnings
```

---

## Phase 1: go.mod Foundation

**Goal:** Ensure go.mod is correct, no module changes needed (already exists).

### Task 1.1 — Verify go.mod is sufficient

- **File:** `go.mod`
- **Action:** Confirm module name is `github.com/cyfdecyf/cow` and `go 1.26.4` (or `go 1.23` per design). No changes needed.
- **Dependency:** None
- **Verify:** `go build ./...` compiles

---

## Phase 2: Delete ssh.go & main.go SSH references

**Goal:** Remove SSH tunnel support entirely.

These tasks are **INDEPENDENT** and can run in parallel.

### Task 2.1 — Delete ssh.go entire file

- **File:** `ssh.go`
- **Action:** Delete the entire file (`rm ssh.go`)
- **Why:** SSH tunnel proxy mode removal
- **Lines affected:** entire file (53 lines)

### Task 2.2 — Remove `os/exec` import from main.go

- **File:** `main.go`, line 6
- **Action:** Delete line 6: `"os/exec"`
- **Why:** `exec.LookPath` used in `lookPath()` still references `exec`, but `lookPath` calls `exec.LookPath`. **CRITICAL**: `lookPath()` on line 20 uses `exec.LookPath`. We must keep `os/exec` for the relaunch path.
- **Correction:** Do NOT remove `os/exec` from main.go. `lookPath()` (lines 19-28) uses `exec.LookPath` and `main()` line 82 calls `lookPath()`. However, with SSH gone, `runSSH` is gone. Only the `go runSSH()` call needs removal.

### Task 2.3 — Remove `go runSSH()` from main.go

- **File:** `main.go`, line 64
- **Action:** Delete the line: `go runSSH()`
- **Why:** SSH tunnel support removed, no longer needed
- **Dependency:** Task 2.1 (ssh.go deleted first)

### Phase 2 Verification

```bash
go build ./...    # must compile without ssh.go
go vet ./...      # check for import cycles / dead code
```

---

## Phase 3: Edit proxy.go — Remove cowProxy & cowConn

**Goal:** Strip COW encrypted proxy mode from the main proxy file.

### Batch 3A — Remove cowProxy type and methods (all independent edits in one file)

### Task 3.1 — Remove `ss` import from proxy.go

- **File:** `proxy.go`, line 12
- **Action:** Delete line 12: `ss "github.com/shadowsocks/shadowsocks-go/shadowsocks"`
- **Dependency:** Phase 2 complete

### Task 3.2 — Delete cowProxy struct definition

- **File:** `proxy.go`, lines 189-251
- **Action:** Delete lines 189-251 (the entire `cowProxy` struct + `newCowProxy()` + `genConfig()` + `Addr()` + `Serve()` methods)
- **Lines deleted:** 189-251 (63 lines)

### Task 3.3 — Remove `*ss.Conn` type assertion from `setReadTimeout`

- **File:** `proxy.go`, lines 290-293
- **Action:** Replace:
  ```go
  if _, ok := c.Conn.(*ss.Conn); !ok {
      // make actual timeout a little longer...
      setConnReadTimeout(c.Conn, clientConnTimeout+2*time.Second, msg)
  }
  ```
  With:
  ```go
  // make actual timeout a little longer than keep-alive value sent to client
  setConnReadTimeout(c.Conn, clientConnTimeout+2*time.Second, msg)
  ```
  (Remove the if-guard, always set timeout)

### Task 3.4 — Remove `*ss.Conn` type assertion from `unsetReadTimeout`

- **File:** `proxy.go`, lines 297-299
- **Action:** Replace:
  ```go
  if _, ok := c.Conn.(*ss.Conn); !ok {
      unsetConnReadTimeout(c.Conn, msg)
  }
  ```
  With:
  ```go
  unsetConnReadTimeout(c.Conn, msg)
  ```

### Task 3.5 — Remove cowProxy auth skip from `serve()`

- **File:** `proxy.go`, lines 443-445
- **Action:** Delete lines 443-445:
  ```go
  if _, ok := c.proxy.(*cowProxy); ok {
      authed = true
  }
  ```
  and also delete the `if auth.required && !authed {` check simplification is NOT needed — the auth code remains. Just remove the cowProxy bypass.

### Task 3.6 — Remove `isCowConn` check from `serve()` connection pool logic

- **File:** `proxy.go`, lines 558-565
- **Action:** Change:
  ```go
  _, isCowConn := sv.Conn.(cowConn)
  if rp.ConnectionKeepAlive || isCowConn {
  ```
  To:
  ```go
  if rp.ConnectionKeepAlive {
  ```
  **Also** delete line 558: `_, isCowConn := sv.Conn.(cowConn)`

### Task 3.7 — Remove `cowConn` check from `mayBeClosed()`

- **File:** `proxy.go`, lines 967-973
- **Action:** Replace:
  ```go
  func (sv *serverConn) mayBeClosed() bool {
      if _, ok := sv.Conn.(cowConn); ok {
          debug.Println("cow parent would keep alive")
          return false
      }
      return time.Now().After(sv.willCloseOn)
  }
  ```
  With:
  ```go
  func (sv *serverConn) mayBeClosed() bool {
      return time.Now().After(sv.willCloseOn)
  }
  ```

### Task 3.8 — Remove `httpConn`/`cowConn` from `sendHTTPProxyRequestHeader` and `sendRequestHeader`

- **File:** `proxy.go`, lines 1163-1168
- **Action:** In `doConnect()`, replace:
  ```go
  _, isHttpConn := sv.Conn.(httpConn)
  _, isCowConn := sv.Conn.(cowConn)
  if isHttpConn || isCowConn {
  ```
  With:
  ```go
  // All parent proxy connections go through socksParent, no special HTTP CONNECT wrapping needed
  if !r.isRetry() {
  ```
  (This removes ~8 lines of httpConn/cowConn CONNECT dispatch)

- **File:** `proxy.go`, lines 1237-1241
- **Action:** In `sendRequestHeader()`, replace:
  ```go
  switch sv.Conn.(type) {
  case httpConn, cowConn:
      return sv.sendHTTPProxyRequestHeader(r, c)
  }
  ```
  With: (remove the switch entirely, since only direct and socksParent remain)
  ```go
  if _, err = sv.Write(r.rawRequest()); err != nil {
      err = c.handleServerWriteError(r, sv, err, "send request to server")
  }
  ```

- **File:** `proxy.go`, lines 1210-1233
- **Action:** Delete `sendHTTPProxyRequestHeader()` function entirely (lines 1210-1233, 24 lines). This WAS only used for httpParent and cowParent. Also delete the `httpConn` type assertion on line 1215.

### Task 3.9 — Remove `cowConn` case from conn_pool.go Put()

- **File:** `conn_pool.go`, lines 94-98
- **Action:** In `Put()`, replace:
  ```go
  switch sv.Conn.(type) {
  case httpConn, cowConn:
      putConnToChan(sv, cp.muxConn, "muxConn")
      return
  }
  ```
  With: (remove the switch entirely — all connections go to site-specific pool)
  Delete the switch block. The muxConn channel is no longer needed but leave its cleanup goroutine structure.

### Phase 3 Verification

```bash
go build ./...
go vet ./...
```

---

## Phase 4: Edit parent_proxy.go — Delete httpParent, shadowsocksParent, cowParent, hashPool, latencyPool

**Goal:** Keep only `socksParent` and `backupParentPool`.

### Batch 4A — Remove imports (independent)

### Task 4.1 — Remove `ss` import from parent_proxy.go

- **File:** `parent_proxy.go`, line 8
- **Action:** Delete: `ss "github.com/shadowsocks/shadowsocks-go/shadowsocks"`
- **Dependency:** Phase 3 complete

### Task 4.2 — Remove `encoding/base64` import from parent_proxy.go

- **File:** `parent_proxy.go`, line 4
- **Action:** Delete: `"encoding/base64"` (only used by httpParent auth)

### Task 4.3 — Remove `encoding/binary` import from parent_proxy.go

- **File:** `parent_proxy.go`, line 5
- **Action:** Delete: `"encoding/binary"` (only used by socksParent.Write, but socksParent stays. Actually, check: `binary.BigEndian.PutUint16` on line 576 IS used by socksParent.connect. So **keep** `encoding/binary`.)
- **Correction:** Do NOT remove `encoding/binary`. It's used by `socksParent.connect()`.

### Task 4.4 — Remove `hash/crc32` import from parent_proxy.go

- **File:** `parent_proxy.go`, line 9
- **Action:** Delete: `"hash/crc32"` (only used by hashParentPool)

### Task 4.5 — Remove `math/rand` import from parent_proxy.go

- **File:** `parent_proxy.go`, line 11
- **Action:** **KEEP** `math/rand` — it's used in `connectInOrder` (line 144: `rand.Intn(...)`), which is still used by backupParentPool.

### Task 4.6 — Remove `sort` import from parent_proxy.go

- **File:** `parent_proxy.go`, line 13
- **Action:** Delete: `"sort"` (only used by latencyParentPool)

### Task 4.7 — Remove `sync` import from parent_proxy.go

- **File:** `parent_proxy.go`, line 15
- **Action:** **KEEP** `sync` — it's used by `latencyMutex` but also... actually, after removing latencyParentPool, is `sync` still used? Check: `latencyMutex` (line 203) is only used in latencyParentPool. After deletion, `sync` would be unused. Delete it.
- **Correction:** Delete `"sync"` after latencyParentPool removal.

### Batch 4B — Delete proxy types (must be in dependency order: types first, then pools)

### Task 4.8 — Delete httpParent/httpConn

- **File:** `parent_proxy.go`, lines 312-363
- **Action:** Delete all code from `// http parent proxy` comment (line 312) through end of `httpParent.connect()` (line 363). This removes:
  - `httpParent` struct (lines 313-317)
  - `httpConn` struct (lines 319-322)
  - `httpConn.String()` (lines 324-326)
  - `newHttpParent()` (lines 328-330)
  - `httpParent.getServer()` (lines 332-334)
  - `httpParent.genConfig()` (lines 336-342)
  - `httpParent.initAuth()` (lines 344-351)
  - `httpParent.connect()` (lines 353-363)

### Task 4.9 — Delete shadowsocksParent

- **File:** `parent_proxy.go`, lines 365-421
- **Action:** Delete all code from `// shadowsocks parent proxy` comment (line 365) through end of `shadowsocksParent.connect()` (line 421). This removes:
  - `shadowsocksParent` struct (lines 366-371)
  - `shadowsocksConn` struct (lines 373-376)
  - `shadowsocksConn.String()` (lines 378-380)
  - `newShadowsocksParent()` (lines 386-388)
  - `shadowsocksParent.getServer()` (lines 390-392)
  - `shadowsocksParent.genConfig()` (lines 394-400)
  - `shadowsocksParent.initCipher()` (lines 402-410)
  - `shadowsocksParent.connect()` (lines 412-421)

### Task 4.10 — Delete cowParent/cowConn

- **File:** `parent_proxy.go`, lines 423-471
- **Action:** Delete all code from `// cow parent proxy` comment (line 423) through end of `cowParent.connect()` (line 471). This removes:
  - `cowParent` struct (lines 424-429)
  - `cowConn` struct (lines 431-434)
  - `cowConn.String()` (lines 436-438)
  - `newCowParent()` (lines 440-446)
  - `cowParent.getServer()` (lines 448-450)
  - `cowParent.genConfig()` (lines 452-458)
  - `cowParent.connect()` (lines 460-471)

### Batch 4C — Delete pool types and simplify initParentPool

### Task 4.11 — Delete hashParentPool

- **File:** `parent_proxy.go`, lines 106-116
- **Action:** Delete:
  - `hashParentPool` struct and comment (lines 106-109)
  - `hashParentPool.connect()` method (lines 112-116)

### Task 4.12 — Delete latencyParentPool + all related code

- **File:** `parent_proxy.go`, lines 160-310
- **Action:** Delete:
  - `ParentWithLatency` struct (lines 161-164)
  - `latencyParentPool` struct (lines 166-168)
  - `newLatencyParentPool()` (lines 170-176)
  - `latencyParentPool.empty()` (lines 178-180)
  - `latencyParentPool.add()` (lines 182-184)
  - `latencyParentPool.Len()` (lines 187-189)
  - `latencyParentPool.Swap()` (lines 191-194)
  - `latencyParentPool.Less()` (lines 196-199)
  - `latencyMax` constant (line 201)
  - `latencyMutex` variable (line 203)
  - `latencyParentPool.connect()` (lines 205-237)
  - `ParentWithLatency.updateLatency()` (lines 239-274)
  - `latencyParentPool.updateLatency()` (lines 276-298)
  - `updateParentProxyLatency()` (lines 300-310)

### Task 4.13 — Remove hash/latency branches from initParentPool

- **File:** `parent_proxy.go`, lines 39-65
- **Action:** Replace the entire `initParentPool()` function (lines 39-65) with a simplified version:
  ```go
  func initParentPool() {
      backPool, ok := parentProxy.(*backupParentPool)
      if !ok {
          panic("initial parent pool should be backup pool")
      }
      if len(backPool.parent) == 0 {
          info.Println("no parent proxy server")
          return
      }
      if debug {
          printParentProxy(backPool.parent)
      }
  }
  ```
  This removes:
  - Lines 51-54: `len(backPool.parent) == 1` load balance simplification
  - Lines 56-64: entire `switch config.LoadBalance` block

### Task 4.14 — Remove printParentProxy branches for deleted types

- **File:** `parent_proxy.go`, lines 67-81
- **Action:** Replace `printParentProxy()` with updated version that only handles socksParent:
  ```go
  func printParentProxy(parent []ParentWithFail) {
      debug.Println("available parent proxies:")
      for _, pp := range parent {
          switch pc := pp.ParentProxy.(type) {
          case *socksParent:
              debug.Println("\tsocks parent: ", pc.server)
          }
      }
  }
  ```
  This removes the `*shadowsocksParent`, `*httpParent`, `*cowParent` cases.

### Phase 4 Verification

```bash
go build ./...
go vet ./...
```

---

## Phase 5: Edit config.go — Remove expired config parsing

**Goal:** Delete all config parsing for removed proxy types. Keep socksParent config parsing.

### Batch 5A — Remove type and struct definitions

### Task 5.1 — Delete LoadBalanceMode type

- **File:** `config.go`, lines 24-30
- **Action:** Delete:
  ```go
  type LoadBalanceMode byte
  const (
      loadBalanceBackup LoadBalanceMode = iota
      loadBalanceHash
      loadBalanceLatency
  )
  ```

### Task 5.2 — Remove SshServer field from Config struct

- **File:** `config.go`, line 50
- **Action:** Delete line: `SshServer []string`

### Task 5.3 — Remove LoadBalance field from Config struct

- **File:** `config.go`, line 46
- **Action:** Delete: `LoadBalance LoadBalanceMode // select load balance mode`

### Task 5.4 — Remove saveReqLine field from Config struct

- **File:** `config.go`, line 78
- **Action:** Delete: `saveReqLine bool // for http and cow parent, should save request line from client`

### Batch 5B — Remove proxyParser methods

### Task 5.5 — Delete ProxyHttp method

- **File:** `config.go`, lines 194-216
- **Action:** Delete `parser.ProxyHttp()` method entirely (only used by `proxy = http://...` config)

### Task 5.6 — Delete ProxySs method

- **File:** `config.go`, lines 245-253
- **Action:** Delete `parser.ProxySs()` method entirely

### Task 5.7 — Delete ProxyCow method

- **File:** `config.go`, lines 255-268
- **Action:** Delete `parser.ProxyCow()` method entirely

### Task 5.8 — Remove parseMethodPasswdServer helper

- **File:** `config.go`, lines 219-242
- **Action:** After ProxySs and ProxyCow and ListenCow are removed, `parseMethodPasswdServer` is only used by ListenCow. Delete it after ListenCow is removed.
- **Dependency:** Task 6.1 (ListenCow removal) must come first OR delete it now since ListenCow also depends on it. Actually, let's remove both ProxySs, ProxyCow, ListenCow AND parseMethodPasswdServer in this batch.

### Batch 5C — Remove listenParser methods

### Task 5.9 — Delete ListenCow method

- **File:** `config.go`, lines 294-303
- **Action:** Delete `parser.ListenCow()` method

### Batch 5D — Remove configParser methods

### Task 5.10 — Delete ParseSshServer method

- **File:** `config.go`, lines 399-413
- **Action:** Delete `parser.ParseSshServer()` method

### Task 5.11 — Delete old http struct + ParseHttpParent + ParseHttpUserPasswd

- **File:** `config.go`, lines 415-441
- **Action:** Delete:
  - `http` struct (lines 415-419)
  - `ParseHttpParent()` (lines 421-430)
  - `ParseHttpUserPasswd()` (lines 432-441)

### Task 5.12 — Delete ParseLoadBalance method

- **File:** `config.go`, lines 447-458
- **Action:** Delete `parser.ParseLoadBalance()` method

### Task 5.13 — Delete ParseSocksParent method

- **File:** `config.go`, lines 393-397
- **Action:** Delete `parser.ParseSocksParent()` method (it just wraps proxyParser.ProxySocks5)

### Task 5.14 — Delete shadowsocks deprecated compat code

- **File:** `config.go`, lines 478-542
- **Action:** Delete:
  - `shadow` struct (lines 478-486)
  - `ParseShadowSocks()` (lines 488-512)
  - `ParseShadowPasswd()` (lines 514-523)
  - `ParseShadowMethod()` (lines 525-532)
  - `checkShadowsocks()` (lines 534-542)

### Task 5.15 — Remove checkShadowsocks call from checkConfig

- **File:** `config.go`, line 744
- **Action:** Delete line: `checkShadowsocks()`

### Task 5.16 — Clean up upgradeConfig function

- **File:** `config.go`, lines 674-696
- **Action:** In `upgradeConfig()`, remove switch cases for:
  - `case "httpParent", "shadowSocks", "socksParent"` (lines 681-689) — replace with just `"socksParent"`
  - `case "httpUserPasswd", "shadowPasswd", "shadowMethod", "addrInPAC"` (line 691) — keep only `"addrInPAC"`

### Task 5.17 — Remove `configNeedUpgrade` assignment in ParseHttpParent/ParseShadowSocks/ParseSocksParent

- **File:** `config.go`
- **Action:** Already handled by deletions above. Verify `configNeedUpgrade` is still set by `ParseListen` (line 340) for old-style `listen = http://...` format.

### Phase 5 Verification

```bash
go build ./...
go vet ./...
```

---

## Phase 6: Test File Updates

**Goal:** Sync test files with deleted code.

### Batch 6A — config_test.go

### Task 6.1 — Remove httpParent test cases from TestParseProxy

- **File:** `config_test.go`, lines 64-86 (http parent test cases)
- **Action:** Delete the http proxy test entries (lines 64-86):
  - `parser.ParseProxy("http://127.0.0.1:8080")` and its assertions
  - `parser.ParseProxy("http://user:passwd@127.0.0.2:9090")` and its assertions

### Task 6.2 — Remove shadowsocksParent test case from TestParseProxy

- **File:** `config_test.go`, lines 98-103
- **Action:** Delete the ss proxy test entry:
  - `parser.ParseProxy("ss://aes-256-cfb:foobar!@127.0.0.1:1080")` and its assertion

### Task 6.3 — Fix test counter after deletions

- **File:** `config_test.go`, line 61
- **Action:** The `cnt` variable starts at -1. After deleting http and ss tests, update `cnt` increments to match. Basically, only the socks5 test should remain. Simplify the test: initialize `pool`, add one socks5 entry via `ParseProxy`, assert it's a `*socksParent`.

### Batch 6B — http_test.go

### Task 6.4 — Remove CustomHttpErr test dependency

- **File:** `http_test.go`
- **Action:** CustomHttpErr is defined in http.go at line 27 and used in proxy.go line 781. Since `isHttpErrCode()` uses it and the config's `HttpErrorCode` field is still present, CustomHttpErr itself stays. No changes needed in http_test.go for this.
- **Verdict:** No changes. Skip this task.

### Batch 6C — proxy_test.go

### Task 6.5 — Remove bufio import from proxy_test.go

- **File:** `proxy_test.go`, line 5
- **Action:** `proxy_test.go` uses `bufio.NewReaderSize` from `github.com/cyfdecyf/bufio`. This import stays for this phase (Phase 11 handles bufio fork evaluation). No changes in this phase.
- **Verdict:** Deferred to Phase 11.

### Batch 6D — conn_pool_test.go

### Task 6.6 — Verify conn_pool_test.go is compatible

- **File:** `conn_pool_test.go`
- **Action:** `conn_pool_test.go` doesn't reference `cowConn` or `httpConn` directly. It tests `Put()` and `Get()` with plain `serverConn` instances (no type assertions on the `Conn` field). After Phase 3 Task 3.9 removed the `httpConn, cowConn` switch case, all connections go through the site-specific pool path. This test should still pass as-is.
- **Verdict:** No changes.

### Phase 6 Verification

```bash
go test ./...      # tests should pass
go vet ./...
```

---

## Phase 7: syscall → golang.org/x/sys Replacement

**Goal:** Replace deprecated `syscall` usage with `golang.org/x/sys/unix` and `golang.org/x/sys/windows`.

### Task 7.1 — Add x/sys dependency

- **Action:** `go get golang.org/x/sys`
- **Dependency:** Phase 6 complete

### Batch 7A — proxy_unix.go (UNIX platform)

### Task 7.2 — Replace syscall errnos in proxy_unix.go

- **File:** `proxy_unix.go`, lines 7, 13, 42
- **Action:**
  1. Replace `import "syscall"` with `import "golang.org/x/sys/unix"` (line 7)
  2. Line 13: `syscall.ECONNRESET.Error()` → `unix.ECONNRESET.Error()`
  3. Line 42: `ne.Err == syscall.EMFILE || ne.Err == syscall.ENFILE` → `ne.Err == unix.EMFILE || ne.Err == unix.ENFILE`

### Batch 7B — proxy_windows.go (Windows platform)

### Task 7.3 — Replace syscall.Errno in proxy_windows.go

- **File:** `proxy_windows.go`, lines 6, 14
- **Action:**
  1. Replace `import "syscall"` with `import "golang.org/x/sys/windows"` (line 6)
  2. Line 14: `ne.Err.(syscall.Errno)` → `ne.Err.(windows.Errno)`

### Batch 7C — main_unix.go (UNIX signals)

### Task 7.4 — Replace syscall signals in main_unix.go

- **File:** `main_unix.go`, lines 8, 13, 19
- **Action:**
  1. Replace `import "syscall"` with `import "golang.org/x/sys/unix"` (line 8)
  2. Line 13: `syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1` → `unix.SIGINT, unix.SIGTERM, unix.SIGUSR1`
  3. Line 19: `sig == syscall.SIGUSR1` → `sig == unix.SIGUSR1`

### Batch 7D — main_windows.go (Windows signals)

### Task 7.5 — Replace syscall signals in main_windows.go

- **File:** `main_windows.go`, lines 6, 13
- **Action:**
  1. Replace `import "syscall"` with `import "golang.org/x/sys/windows"` (line 6)
  2. Line 13: `syscall.SIGINT, syscall.SIGTERM` → `windows.SIGINT, windows.SIGTERM`
  3. Line 21 (commented): `syscall.SIGUSR1` → `windows.SIGUSR1` (keep it commented)

### Batch 7E — main.go (keep syscall.Exec)

### Task 7.6 — Keep syscall.Exec in main.go for zero-downtime restart

- **File:** `main.go`, line 9
- **Action:** Keep `import "syscall"` for `syscall.Exec` (line 88). The `syscall.Exec` function has no clean `x/sys` replacement. Add a comment above the import:
  ```go
  "syscall" // kept for syscall.Exec in zero-downtime restart
  ```

### Phase 7 Verification

```bash
GOOS=linux go build ./...     # must compile
GOOS=darwin go build ./...    # must compile
GOOS=windows go build ./...   # must compile
```

---

## Phase 8: errors.As / %w Error Handling

**Goal:** Replace type-assertion-based error checking with `errors.As`, and use `%w` for error wrapping.

### Batch 8A — errors.As for net.OpError

### Task 8.1 — Replace type assertion with errors.As in proxy_unix.go

- **File:** `proxy_unix.go`, lines 12, 26, 34, 42
- **Action:** In `isErrConnReset()`:
  ```go
  // OLD: if ne, ok := err.(*net.OpError); ok {
  // NEW:
  var ne *net.OpError
  if errors.As(err, &ne) {
  ```
  Same pattern for `isErrOpWrite()`, `isErrOpRead()`, and `isErrTooManyOpenFd()`.
  Add `import "errors"` to the imports.

### Task 8.2 — Replace type assertion with errors.As in proxy_windows.go

- **File:** `proxy_windows.go`, lines 12, 37, 45
- **Action:** Same pattern as above. For the nested `errno, enok := ne.Err.(windows.Errno)` on line 14, use:
  ```go
  var errno windows.Errno
  if errors.As(ne.Err, &errno) {
  ```
  Add `import "errors"` to the imports.

### Batch 8B — %w error wrapping

### Task 8.3 — Convert %v to %w in auth.go error messages

- **File:** `auth.go`, lines 291, 347, 353
- **Action:**
  - Line 291: `fmt.Errorf("auth: nonce %v", err)` → `fmt.Errorf("auth: nonce: %w", err)`
  - Line 347: `fmt.Errorf("error generating auth response: %v", err)` → `fmt.Errorf("error generating auth response: %w", err)`
  - Line 353: `fmt.Errorf("send auth response error: %v", err)` → `fmt.Errorf("send auth response error: %w", err)`

### Task 8.4 — Convert fmt.Errorf %v → %w in proxy.go

- **File:** `proxy.go`, line 692
- **Action:** `fmt.Errorf("read response body unexpected EOF %v", rp)` → This is NOT wrapping a downstream error, it's formatting a response object. Keep as `%v`.
- **Verdict:** No change needed. The error here is new, not wrapping another error.

### Task 8.5 — Convert errors.New(fmt.Sprintf(...)) to fmt.Errorf in util.go

- **File:** `util.go`, lines 172, 192, 197
- **Action:**
  - Line 172: `errors.New(fmt.Sprintf("invalid base: %d", base))` → `fmt.Errorf("invalid base: %d", base)`
  - Line 192: `errors.New(fmt.Sprintf("invalid number: %s", b))` → `fmt.Errorf("invalid number: %s", b)`
  - Line 197: `errors.New(fmt.Sprintf("invalid base %d number: %s", base, b))` → `fmt.Errorf("invalid base %d number: %s", base, b)`
  Also add `import "fmt"`... wait, it already has `import "fmt"`.

### Task 8.6 — Convert errors.New(fmt.Sprintf(...)) in sitestat.go

- **File:** `sitestat.go`, line 47
- **Action:** `errors.New(fmt.Sprintf("unmarshaling date: invalid input %s", string(input)))` → `fmt.Errorf("unmarshaling date: invalid input %s", string(input))`

### Phase 8 Verification

```bash
go build ./...
go vet ./...
go test ./...
```

---

## Phase 9: context.Context Propagation

**Goal:** Replace `quit chan struct{}` with `context.Context` throughout the proxy chain.

### Batch 9A — Root context in main.go

### Task 9.1 — Create root context in main.go

- **File:** `main.go`, lines 9-10, 13-16, 31
- **Action:**
  1. Add `"context"` to imports on line 9 (alongside `syscall`)
  2. Change `quit chan struct{}` (line 14) to `quit context.Context`
  3. Change `quit = make(chan struct{})` (line 31) to `quit, cancel := context.WithCancel(context.Background())`
  4. Add `defer cancel()` after `quit` creation
  5. Keep the `quit` variable name for minimal code changes (it flows through sigHandler → close(quit))
- **Note:** sigHandler in main_unix.go/main_windows.go uses `close(quit)`. After context, this should be done via `cancel()`. But sigHandler is in platform-specific files. We'll need to pass `cancel` to it or use a different approach.

### Task 9.2 — Simplify: use signal.NotifyContext

- **File:** `main_unix.go`
- **Action:** Since we're already in Phase 9, replace the signal handling with `signal.NotifyContext`:
  ```go
  func sigHandler() context.Context {
      ctx, _ := signal.NotifyContext(context.Background(), unix.SIGINT, unix.SIGTERM, unix.SIGUSR1)
      go func() {
          <-ctx.Done()
          info.Println("signal caught, exit")
          storeSiteStat(siteStatExit)
      }()
      return ctx
  }
  ```
  Move `relaunch` handling to main.go via context cause checking.

### Task 9.3 — Update main_windows.go signal handler

- **File:** `main_windows.go`
- **Action:** Same pattern as above, using `windows.SIGINT, windows.SIGTERM`:
  ```go
  func sigHandler() context.Context {
      ctx, _ := signal.NotifyContext(context.Background(), windows.SIGINT, windows.SIGTERM)
      go func() {
          <-ctx.Done()
          info.Println("signal caught, exit")
          storeSiteStat(siteStatExit)
      }()
      return ctx
  }
  ```
  Add `"context"` import.

### Task 9.4 — Update main.go to use context from sigHandler

- **File:** `main.go`, lines 30-93
- **Action:**
  ```go
  func main() {
      cmdLineConfig := parseCmdLineConfig()
      // ... (parse config etc.)
      ctx := sigHandler()
      if config.EstimateTimeout {
          go runEstimateTimeout()
      }
      var wg sync.WaitGroup
      wg.Add(len(listenProxy))
      for _, proxy := range listenProxy {
          go proxy.Serve(&wg, ctx)  // pass context instead of quit channel
      }
      wg.Wait()
      // relaunch check: if relaunch { ... }
  }
  ```
  Remove `var quit chan struct{}` and `var relaunch bool` from package-level (line 14-16).
  Move `relaunch` to local `main()` scope with SIGUSR1 handling via context.

### Batch 9B — Update connection-level context

### Task 9.5 — Add context field to serverConn

- **File:** `proxy.go`, lines 81-90
- **Action:** Add `ctx context.Context` field to `serverConn` struct
  ```go
  type serverConn struct {
      net.Conn
      ctx         context.Context
      bufRd       *bufio.Reader
      // ... rest unchanged
  }
  ```

### Task 9.6 — Add context field to clientConn

- **File:** `proxy.go`, lines 92-97
- **Action:** Add `ctx context.Context` field to `clientConn` struct

### Task 9.7 — Use context-aware dial in connectDirect

- **File:** `proxy.go`, lines 738-768
- **Action:** In `connectDirect2()`, replace `net.Dial`/`net.DialTimeout` with `net.Dialer{}.DialContext(ctx, "tcp", url.HostPort)`. Add `ctx context.Context` parameter.

### Task 9.8 — Propagate context through getServerConn → createServerConn → connect → connectDirect

- **File:** `proxy.go`
- **Action:** Add `ctx context.Context` parameter to:
  - `getServerConn()` (line 715)
  - `createServerConn()` (line 862)
  - `connect()` (line 796)
  Uses the context from `clientConn.ctx` (set in `serve()` at line 435).

### Task 9.9 — Update parentProxy.connect with context

- **File:** `parent_proxy.go`, lines 20, 102
- **Action:** Update `ParentProxy` interface:
  ```go
  type ParentProxy interface {
      connect(context.Context, *URL) (net.Conn, error)
      getServer() string
      genConfig() string
  }
  ```
  Update `ParentPool` interface:
  ```go
  type ParentPool interface {
      add(ParentProxy)
      empty() bool
      connect(context.Context, *URL) (net.Conn, error)
  }
  ```
  Update all implementations: `backupParentPool.connect()`, `ParentWithFail.connect()`, `connectInOrder()`, `socksParent.connect()`.

### Task 9.10 — Update socksParent.connect with context

- **File:** `parent_proxy.go`, line 521
- **Action:** Change `func (sp *socksParent) connect(...)` to accept `ctx context.Context`. Use `net.Dialer{}.DialContext(ctx, "tcp", sp.server)`.

### Task 9.11 — Remove quit channel patterns from proxy.Serve

- **File:** `proxy.go`, lines 143-186
- **Action:** In `httpProxy.Serve()`, use `<-ctx.Done()` instead of `<-quit`. Remove the goroutine that closes listener on quit, use `ctx` directly.

### Phase 9 Verification

```bash
go build ./...
go vet ./...
go test ./...
```

---

## Phase 10: bufio Fork Evaluation (P2, May Defer)

**Goal:** Evaluate whether `github.com/cyfdecyf/bufio` can be replaced with standard library `bufio`.

### Task 10.1 — Audit bufio fork usage

- **Files using cyfdecyf/bufio:** `proxy.go`, `http.go`, `config.go`, `util.go`, `auth.go`, `sitestat.go`, `http_test.go`, `proxy_test.go`, `util_test.go`
- **Key API differences to check:**
  - `bufio.NewReaderSize` — same in stdlib
  - `bufio.NewReaderFromBuf` — uses a pre-allocated buffer (key difference from stdlib)
  - `bufio.ReadSlice` — same in stdlib
  - `bufio.PeekSlice` — NOT in stdlib! This is the fork's key addition. Used in `sendBodyChunked` (proxy.go line 1341). PeekSlice returns a slice of buffered data without advancing the reader, delimited by the given byte.
  - `bufio.ReadN` — NOT in stdlib directly. Used in `copyN` (util.go line 256). But `io.ReadFull` could work.
  - `bufio.ReadNext` — NOT in stdlib. Used in `sendBodySplitIntoChunk` (proxy.go line 1393). Reads whatever's available.
  - `bufio.NewScanner` — same in stdlib
  - `bufio.NewWriter` — same in stdlib

### Task 10.2 — Decision: PeekSlice and ReadN are blockers

- **PeekSlice:** stdlib has `Peek(n)` but no delimiter-based `PeekSlice`. This is fundamental to chunked body parsing.
- **ReadN:** Can be replaced with `io.ReadFull` + buffer management.
- **ReadNext:** Can be replaced with `Read()` calling the underlying `io.Reader`.
- **NewReaderFromBuf:** Can be replaced by creating a stdlib `bufio.Reader` with `bufio.NewReaderSize(rd, len(buf))`.
- **Recommendation:** Mark as P2, defer to a follow-up change. The effort of writing a compatibility adapter for `PeekSlice` and `Skip` methods is non-trivial and changes the semantics of core HTTP parsing.

### Task 10.3 — Document decision

- **File:** `bufio_evaluation.md` (new, in thoughts/shared/)
- **Action:** Create a brief document explaining:
  - The 3 non-stdlib APIs: `PeekSlice`, `ReadN`, `ReadNext`
  - Why `PeekSlice` is the hardest to replace
  - Recommendation to defer to P2 / future work
  - Estimated effort if greenlit: ~2-3 days for adapter + testing

### Phase 10 Verification

```bash
go build ./...    # confirms current fork still compiles
```

---

## Phase 11: Remaining Modernizations (time.Since, rand.Seed, build tags)

**Goal:** Fix all remaining Go 1.14→1.23 deprecations.

### Batch 11A — time.Now().Sub → time.Since

### Task 11.1 — Replace Sub with Since in proxy.go

- **File:** `proxy.go`, line 964
- **Action:** `time.Now().Sub(cliStart) < sslLeastDuration` → `time.Since(cliStart) < sslLeastDuration`

### Task 11.2 — Replace Sub with Since in parent_proxy.go

- **File:** `parent_proxy.go`, line 267
- **Action:** `time.Now().Sub(now)` → `time.Since(now)` (inside updateLatency, which was already deleted from Phase 4)
- **Verdict:** Already deleted in Phase 4. No action.

### Batch 11B — Fix rand.Seed deprecation

### Task 11.3 — Remove rand.Seed from sitestat.go

- **File:** `sitestat.go`, lines 17-19
- **Action:** Delete:
  ```go
  func init() {
      rand.Seed(time.Now().Unix())
  }
  ```
  Go 1.20+ auto-seeds the global random source. The `init()` function with `rand.Seed` is no longer needed and produces a vet warning.

### Batch 11C — Update build tags

### Task 11.4 — Add go:build tags to *_unix.go files

- **Files:** `proxy_unix.go`, `config_unix.go`, `main_unix.go`
- **Action:** Add `//go:build darwin || freebsd || linux || netbsd || openbsd` above the existing `// +build` line in each file.

### Task 11.5 — Add go:build tags to *_windows.go files

- **Files:** `proxy_windows.go`, `config_windows.go`, `main_windows.go`
- **Action:** Add `//go:build windows` above the existing `// +build` line (none of these have build tags currently except `config_windows.go` which has no build tag).
- **Correction:** Only `proxy_unix.go`, `config_unix.go`, `main_unix.go` have build tags. The Windows files have no build tag because they're used by default (Go convention: windows file has no tag if it also doesn't exist on unix). Actually, looking at the actual files: `main_windows.go` line 1 has no `// +build` but `main_unix.go` has `// +build`. Both `proxy_unix.go` and `proxy_windows.go` have no build tag comments visible (wait, they DO compile for specific platforms based on filename suffix `_unix.go` and `_windows.go`).
  - `proxy_unix.go` line 1: `// +build darwin freebsd linux netbsd openbsd` — YES
  - `main_unix.go` line 1: same — YES
  - `config_unix.go` line 1: same — YES
  - Windows files: no build tags because Go uses filename suffixes `_windows.go` for platform-specific files automatically.
  Add `//go:build` comments to the 3 `_unix.go` files only.

### Phase 11 Verification

```bash
go build ./...
go vet ./...
go test ./...
```

---

## Phase 12: Go vet & go test Final Verification

### Task 12.1 — Full build check

```bash
GOOS=linux GOARCH=amd64 go build ./...
GOOS=darwin GOARCH=amd64 go build ./...
GOOS=windows GOARCH=amd64 go build ./...
```

### Task 12.2 — Full test suite

```bash
go test ./...
```

### Task 12.3 — Full vet check

```bash
go vet ./...
```

### Task 12.4 — Module tidy

```bash
go mod tidy
```

### Task 12.5 — Verify no leftover imports

```bash
grep -r "github.com/shadowsocks/shadowsocks-go" --include="*.go" .
grep -r "os/exec" --include="*.go" .
grep -r "hash/crc32" --include="*.go" .
grep -r "encoding/base64" --include="*.go" .
grep -r "LoadBalance" --include="*.go" .
grep -r "SshServer" --include="*.go" .
grep -r "cowConn\|cowParent\|cowProxy\|httpConn\|httpParent\|shadowsocksParent\|shadowsocksConn" --include="*.go" .
```

---

## Summary: Task Dependency Graph

**Note (2026-06-03):** The plan's dependency ordering is wrong. **Phase 10 (bufio fork evaluation/replacement) was executed BEFORE Phase 3.** This was necessary because the bufio fork API (`PeekSlice`, `Skip`, `ReadNext`, `ReadN`) is incompatible with Go 1.26's stdlib `bufio`, making the project unbuildable from the start. In practice, the correct execution order was:

1. Phase 1 (go.mod)
2. Phase 2 (delete ssh.go)
3. **Phase 10 (bufio fork → stdlib + adapters)** — must come before Phase 3 to achieve a clean build
4. Phase 3 (remove cowProxy/cowConn from proxy.go)
5. Phase 4 (delete httpParent/shadowsocksParent/cowParent from parent_proxy.go)
6. Phase 5 onwards...

The `bufio_adapt.go` file was created with adapter functions (`NewReaderFromBuf`, `PeekSlice`, `Skip`, `ReadNext`, `ReadN`) that wrap stdlib `bufio` to provide the fork's API surface. All call sites in `proxy.go` and `util.go` have been updated. Build, vet, and tests pass cleanly. **Phase 10 is complete.**

```
Phase 1  (go.mod verify)          [standalone]
   ↓
Phase 2  (delete ssh.go)          [depends on Phase 1]
   ↓
Phase 10 (bufio replacement)      [depends on Phase 2 — must precede Phase 3]
   ↓
Phase 3  (edit proxy.go)          [depends on Phase 10]
   ↓
Phase 4  (edit parent_proxy.go)   [depends on Phase 3]
   ↓
Phase 5  (edit config.go)         [depends on Phase 4]
   ↓
Phase 6  (test updates)           [depends on Phase 5]
   ↓
Phase 7  (syscall → x/sys)        [depends on Phase 6]
   ↓
Phase 8  (errors.As / %w)         [depends on Phase 7]
   ↓
Phase 9  (context.Context)        [depends on Phase 8]
   ↓
Phase 10 (bufio evaluation)       [depends on Phase 9]
   ↓
Phase 11 (remaining modern.)      [depends on Phase 10]
   ↓
Phase 12 (final verification)     [depends on Phase 11]
```

**Estimated total tasks:** 55 micro-tasks across 12 phases
**Estimated files changed:** 14-16 files
**Estimated lines deleted:** ~650 lines
**Estimated lines added:** ~150 lines