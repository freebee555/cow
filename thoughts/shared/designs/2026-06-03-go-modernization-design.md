---
date: 2026-06-03
topic: "COW 项目 Go 现代化 + 代理协议精简"
status: validated
---

## Problem Statement

COW (Climb Over the Wall) 是一个基于 Go 1.4 时代的智能 HTTP 代理路由器，约 8000 行代码，距今约 10 年未更新。需要进行两方面的改造：

1. **代理协议精简**：去掉 4 种代理模式中的 3 种（COW 加密模式、SSH 隧道、Shadowsocks 父代理），去掉 HTTP 父代理，仅保留 **HTTP 本地代理 + SOCKS5 父代理**。路由决策引擎完整保留。
2. **Go 现代化**：升级到 Go 1.23，替换废弃 API，引入 context 传递，升级错误处理，评估替换自定义 bufio fork。

## Constraints

- **路由决策引擎必须完整保留**：`sitestat.go`、`estimate_timeout.go`、`site_blocked.go`、`site_direct.go` 不变
- **PAC 生成完整保留**：`pac.go` 不变
- **向后兼容**：配置文件格式简化但不改变核心语法
- **测试必须通过**：`go vet` + `go test` 零错误

## Approach

### 选定方案：渐进式裁剪 + 现代化升级

分 13 个阶段按依赖顺序执行：

**阶段 1-3**：基础设施（go.mod + 删除 ssh.go + 裁剪 proxy.go cowProxy 部分）
**阶段 4-7**：依赖清理（parent_proxy.go → conn_pool.go → config.go → main.go）
**阶段 8-11**：Go 现代化（syscall 替换 → context 贯穿 → 错误处理 → bufio 评估）
**阶段 12-13**：测试同步 + 验证

### 拒绝的方案

**一次性大重构**：风险太高，容易引入隐蔽 bug。渐进式裁剪每个阶段都可独立验证。

**仅现代化不精简协议**：保留了用户不需要的代码复杂度，维护成本高。

## Architecture

### 改造后架构

```
[浏览器]
    │
    ▼
┌─────────────────────────────────────┐
│  HTTP 代理监听层 (httpProxy)          │  http://127.0.0.1:7777
│  + PAC 服务 (/pac)                   │
└──────────────┬──────────────────────┘
               │
               ▼
┌─────────────────────────────────────┐
│  自适应路由决策引擎 (完整保留)          │
│                                      │
│  - SiteStat 学习系统                  │
│  - VisitCnt 直连/被墙计数             │
│  - maybeBlocked() GFW 检测           │
│  - shouldRetry() 重试逻辑            │
│  - estimate_timeout 动态超时校准      │
└──────────────┬──────────────────────┘
               │
         ┌─────┴─────┐
         ▼           ▼
       [直连]    [SOCKS5 父代理]
       目标        ┌──────────────────┐
                  │ backupParentPool   │  仅备份故障转移
                  │ (多个 SOCKS5)      │
                  └──────────────────┘
```

### 删除清单

| 文件 | 操作 | 原因 |
|------|------|------|
| `ssh.go` | 整文件删除 | SSH 隧道模式 |
| `proxy.go` 192-254 行 | 删除 cowProxy 结构体 | COW 加密监听 |
| `proxy.go` 293-296, 300-302 行 | 删除 ss.Conn 类型断言 | cowProxy 残余 |
| `proxy.go` 446-448 行 | 删除 cowProxy 鉴权跳过 | cowProxy 残余 |
| `proxy.go` 561, 971-973, 1167-1168, 1241 行 | 删除 cowConn 引用 | cowParent 残余 |
| `parent_proxy.go` 312-363 行 | 删除 httpParent/httpConn | HTTP 父代理 |
| `parent_proxy.go` 365-421 行 | 删除 shadowsocksParent | Shadowsocks 父代理 |
| `parent_proxy.go` 423-471 行 | 删除 cowParent/cowConn | COW 父代理 |
| `parent_proxy.go` 71-78 行 | 删除 printParentProxy 分支 | 过期代理类型 |
| `parent_proxy.go` 106-116 行 | 删除 hashParentPool | hash 负载均衡 |
| `parent_proxy.go` 160-310 行 | 删除 latencyParentPool | latency 负载均衡 |
| `conn_pool.go` 95 行 | 删除 muxConn 中的 cowConn | cowParent 残余 |
| `config.go` 多处 | 删除废弃配置解析 | ss/cow/ssh/loadBalance/httpParent |
| `main.go` 6 行 | 删除 os/exec import | ssh.go 残余 |
| `main.go` 67 行 | 删除 go runSSH() | ssh.go 残余 |

### 保留清单

| 文件 | 保留原因 |
|------|----------|
| `sitestat.go` | 自适应路由决策引擎 |
| `estimate_timeout.go` | 动态超时校准 |
| `site_blocked.go` | 内置被墙域名列表 |
| `site_direct.go` | 内置直连域名列表 |
| `pac.go` | PAC 文件生成 |
| `conn_pool.go` | 连接池复用 |
| `http.go` | HTTP 协议解析 |
| `auth.go` | 客户端认证 |
| `error.go` | 错误页面渲染 |
| `log.go` | 日志框架 |
| `util.go` | 工具函数 |
| `timeoutset.go` | TTL 缓存集 |

## Components

### proxy.go 变更（~80 行删除）

- 删除 ss import（1 行）
- 删除 cowProxy 结构体及所有方法（~60 行）
- 删除 ss.Conn 类型断言检查（2 处，~6 行）
- 删除 cowProxy 鉴权跳过（3 行）
- 删除 cowConn 引用（4 处，~5 行）

### parent_proxy.go 变更（~470 行删除，约 75% 代码量）

- 删除 ss 和 hash/crc32 imports（2 行）
- 删除 httpParent/httpConn（~52 行）
- 删除 shadowsocksParent/shadowsocksConn（~57 行）
- 删除 cowParent/cowConn（~49 行）
- 删除 printParentProxy 过期分支（4 个 case）
- 删除 hashParentPool（~11 行）
- 删除 latencyParentPool 全部（~150 行）
- 简化 initParentPool（~25 行缩减为 ~15 行）

### config.go 变更（~300 行删除）

- 删除 LoadBalanceMode 类型（7 行）
- 删除 LoadBalance/SshServer 字段
- 删除 ProxySs/ProxyCow/ListenCow 解析（~40 行）
- 删除 ParseSshServer（15 行）
- 删除旧版 http 结构体 + ParseHttpParent/ParseHttpUserPasswd（~27 行）
- 删除 ParseLoadBalance（12 行）
- 删除旧 shadowsocks 废弃兼容（~65 行）
- 删除 ParseProxy/ParseListen 中过期路由（~10 行）

### conn_pool.go 变更（~1 行删除）

- 删除 Put() 中 cowConn case 分支

### main.go 变更（~2 行删除）

- 删除 os/exec import
- 删除 go runSSH()

## Data Flow

请求处理流程不变：

```
客户端连接 → httpProxy 监听 → clientConn.serve()
    → 解析 HTTP 请求 → 鉴权 → getServerConn()
    → SiteStat.GetVisitCnt() 查询域名统计
    → AsDirect()? → 直连
    → AsBlocked()? → SOCKS5 父代理（原：多协议父代理池）
    → 未知 → 先直连试探，失败则切 SOCKS5 + 标记 TempBlocked
    → 更新 VisitCnt → 归还连接池
```

唯一变化：走父代理时只创建 socksParent 连接，不再有 HTTP/Cow/Shadowsocks 选项。

## Error Handling

Go 现代化阶段错误处理升级：

**errors.As 替换类型断言：**
- `proxy_unix.go`: `err.(*net.OpError)` → `errors.As(err, &ne)`
- `proxy_windows.go`: 双重类型断言 → `errors.As` 链

**fmt.Errorf %w 错误链：**
- 审计所有 `fmt.Errorf` 调用，下游错误使用 `%w` 包装

## Testing Strategy

测试变更范围：

| 文件 | 操作 |
|------|------|
| `sitestat_test.go` | 不变 |
| `http_test.go` | 删除 CustomHttpErr 测试用例 |
| `config_test.go` | 删除 ss/cow/ssh/http parent 相关测试用例 |
| `conn_pool_test.go` | 适配 Put() 方法变更（cowConn case 删除） |
| `proxy_test.go` | 删除 cowProxy 相关测试 |
| `auth_test.go` | 不变 |
| `util_test.go` | 不变 |

## Open Questions

- P2：`github.com/cyfdecyf/bufio` fork 是否可安全替换为标准 `bufio`？需在阶段 11 评估 `ReadSlice` 语义
- P2：`github.com/cyfdecyf/color` 是否替换为 `log/slog`？优先级低，可暂缓