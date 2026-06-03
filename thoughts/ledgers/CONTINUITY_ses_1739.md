---
session: ses_1739
updated: 2026-06-03T09:51:18.954Z
---

# Session Summary

## Goal
现代化 COW 代理项目（Go 1.4 → 1.23，精简代理协议），并新增 SOCKS5 本地监听模式。

## Constraints & Preferences
- 路由决策引擎（`sitestat.go`、`estimate_timeout.go`、`site_blocked.go`、`site_direct.go`）必须完整保留
- `cowProxy` 加密监听、SSH 隧道、Shadowsocks/HTTP/COW 父代理全部删除
- 仅保留 `httpProxy` 本地监听 + `socksParent` 父代理 + `backupParentPool`
- 每次修改后确保 `go build` + `go vet` + `go test` 通过

## Progress
### Done
- [x] 完整读写项目代码，产出三份分析报告（架构、源码结构、业务逻辑）
- [x] 写出改造设计方案 → `thoughts/shared/designs/2026-06-03-go-modernization-design.md`
- [x] 创建 `go.mod`，模块初始化完成
- [x] 删除 `ssh.go`（53 行），清理 `main.go` 中 `go runSSH()` 调用
- [x] 裁剪 `proxy.go`：删除 `cowProxy` 结构体 + `ss.Conn` 类型断言 + `cowConn` 引用
- [x] 裁剪 `parent_proxy.go`：删除 `httpParent`/`shadowsocksParent`/`cowParent`/`hashParentPool`/`latencyParentPool`，仅保留 `socksParent` + `backupParentPool`
- [x] 裁剪 `conn_pool.go`：删除 `cowConn`/`httpConn` 多路复用分支
- [x] 裁剪 `config.go`：删除 `LoadBalanceMode`、`SshServer`、`ProxySs`/`ProxyCow`/`ListenCow`/`ParseSshServer` 等约 200 行过期配置解析器
- [x] `config_test.go` 修复：将 `httpParent`/`shadowsocksParent` 引用替换为 `socksParent`
- [x] `go build ./...` 编译通过，`go vet ./...` 零错误，`go test ./...` 全部通过
- [x] 净删除 577 行代码（19 个文件变更）
- [x] 编译出 Linux 可执行文件 `cow`（ELF 64-bit LSB executable, x86-64）
- [x] 新增 SOCKS5 本地监听功能设计分析（读取 `proxy.go` Proxy 接口、`httpProxy.Serve()`、`parent_proxy.go` SOCKS5 协议实现、`config.go` `ListenHttp`）
- [x] `proxy.go` 加入 `encoding/binary` import（为 SOCKS5 服务端握手做准备）

### In Progress
- [ ] **proxy.go: 新增 `socksProxy` 结构体 + `handleSocksConnection()` 处理函数**
- [ ] **config.go: 新增 `ListenSocks5()` 配置解析方法**

### Blocked
- (none)

## Key Decisions
- **保留路由引擎**：用户明确要求 `connect()`、`maybeBlocked()`、`shouldRetry()`、`SiteStat` 学习系统全部保留，因为它们配合唯一的 SOCKS5 父代理使用
- **bufio fork 替换**：已创建 `bufio_adapt.go` 适配层 + 本地 `shadowsocks.go` 副本，解耦了两个外部陈旧依赖（P2 阶段可进一步清理）
- **P1/P2 暂缓**：`context.Context` 贯穿、`syscall`→`x/sys` 替换、`errors.As`/`%w` 等现代化项目已标记但未执行，当前基线稳定
- **SOCKS5 监听方案**：新建 `socksProxy` 实现 `Proxy` 接口，复用现有 `clientConn.connect()` 路由引擎和 `URL` 结构体来做中转，不做全新抽象层

## Next Steps
1. 在 `proxy.go` 中 `httpProxy.Serve()` 后面插入 `socksProxy` 结构体定义 + `newSocksProxy` + `genConfig`/`Addr`/`Serve` 方法
2. 在 `proxy.go` 中添加 `handleSocksConnection()` 函数：完成 SOCKS5 服务端握手（METHOD 协商 → CONNECT 请求解析 → 回复成功），然后用 `clientConn.connect()` 路由到目标，`io.Copy` 双向中继
3. 在 `config.go` `listenParser` 中添加 `ListenSocks5(val string)` 方法
4. 更新 `config.go` 中 `ParseListen` 路由，处理 `socks5://` 协议
5. `go build + go test` 验证

## Critical Context
- **SOCKS5 协议常量**（来自 `parent_proxy.go` 125-143 行）：`socks5Version = 0x05`、`socks5AuthNone = 0x00`、`socks5CmdConnect = 0x01`、`socks5AtypDomain = 0x03`、`socks5RepSuccess = 0x00`。这是父代理（客户端）用的，服务端需用同样的值回复
- **`URL` 结构体**（`http.go` 226-232 行）：`HostPort`、`Host`、`Port`、`Domain`、`Path`。`ParseHostPort(hostPort)` 可自动解析 host:port
- **`clientConn.connect()`**（`proxy.go` 721 行）：接收 `*Request` + `*VisitCnt`，根据 `config.AlwaysProxy` 和 `siteInfo.AsBlocked()/AsDirect()` 决定直连还是走父代理
- **`siteStat.GetVisitCnt()`**（`sitestat.go`）：通过域名查询历史统计，需要 SOCKS5 CONNECT 请求中规范提取的域名
- **SOCKS5 CONNECT 请求格式**（RFC 1928）：`[0x05 0x01 0x00 0x03 domainLen domain... port2Bytes]` → 回复 `[0x05 0x00 0x00 0x01 0x00 0x00 0x00 0x00 0x00 0x00]`（绑定地址任意）
- 当前 `proxy.go` 行号为 1324 行（已因删除 cowProxy 缩减），`httpProxy.Serve()` 结束于约 189 行，`newClientConn` 开始于约 191 行

## File Operations
### Read
- `/root/mycode/cow/proxy.go`（多次读取以确定插入位置）
- `/root/mycode/cow/parent_proxy.go`（SOCKS5 协议常量）
- `/root/mycode/cow/config.go`（`ListenHttp` 实现模式）
- `/root/mycode/cow/http.go`（`URL` 结构体）
- `/root/mycode/cow/config_test.go` / `conn_pool_test.go` / `proxy_test.go`（测试适配）

### Modified
- `/root/mycode/cow/config_test.go` — 删除 `httpParent`/`shadowsocksParent` 测试用例，改为 `socksParent`
- `/root/mycode/cow/proxy.go` — 添加 `encoding/binary` import，为 SOCKS5 服务端实现做准备
- `/root/mycode/cow/thoughts/shared/designs/2026-06-03-go-modernization-design.md` — 改造设计方案（193 行）
