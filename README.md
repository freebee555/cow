# COW (Climb Over the Wall) proxy

COW 是一个智能 HTTP / SOCKS5 代理服务器，能够自动检测被墙网站，仅对需要翻墙的网站使用二级代理。

当前版本：1.1.5  (modernized)

## 功能

- **HTTP 监听模式** — 作为标准 HTTP 代理，浏览器设置代理即可使用，支持 PAC 自动配置
- **SOCKS5 监听模式** — 原生 SOCKS5 服务器，支持 TCP `CONNECT` 与 UDP `UDP ASSOCIATE`（支持 QUIC/HTTP3 与 UDP 转发），支持认证、端口限制与连接后封锁重试
- **Mixed 监听模式** — 单端口同时兼容 HTTP Proxy（含 `/pac`）与 SOCKS5
- **Linux TPROXY 透明代理模式** — 原生支持 Linux `IP_TRANSPARENT` TCP + UDP 透明代理（支持共享上游 `UDP ASSOCIATE` 会话池），内置零依赖 TLS SNI / HTTP Host / QUIC Initial SNI 首包嗅探与 `SO_MARK` 防环路
- **SOCKS5 / HTTP CONNECT 二级代理** — 支持 SOCKS5 与轻量 HTTP CONNECT 上游（可选用户名密码认证），支持多地址故障转移与分流规则指定 `proxy` / `proxy1` / `proxy2`
- **智能路由决策** — 自动学习哪些网站被墙，直连和代理动态切换，无需手动维护名单
- **PAC 自动生成** — 直连成功的域名自动加入 PAC，浏览器可绕过 COW 直连加速
- **内置域名列表** — 内置国内常见直连网站（社交、视频、银行、购物等）
- **客户端认证** — 支持 IPv4/IPv6 CIDR 白名单与用户名/密码认证（HTTP 与 SOCKS5 均支持）
- **内置 Web 状态/诊断/纠偏面板** — 单二进制内置网页面板，支持实时上下行流量与 `ruleSet` 命中统计、运行健康指标（TCP 连接/UDP Flow/协程/内存/丢包与回包失败）、持久化故障摘要（`faults.json`）、只读分流命中诊断、实时请求查看与 1 秒强制直连/代理/解除误判并持久化热生效

## 与上游 COW 的区别

本项目基于 [cyfdecyf/cow](https://github.com/cyfdecyf/cow) 进行了大幅精简和现代化改造：

| 变更 | 说明 |
|------|------|
| **移除** Shadowsocks 父代理 | 仅保留 SOCKS5 与 HTTP CONNECT 上游 |
| **移除** COW 加密协议 | 不再支持 cow:// 协议 |
| **移除** SSH 隧道 | 不再支持 ssh:// 代理 |
| **保留/重写** HTTP CONNECT 父代理 | 支持 `proxy = http://[user:pass@]host:port` 与分流节点 |
| **移除** 负载均衡 | 简化为备份故障转移 |
| **新增** SOCKS5 监听 | listen = socks5:// |
| **升级** Go 1.23+ | 从 Go 1.4 升级 |

路由决策引擎（`sitestat.go`、`estimate_timeout.go`、`site_blocked.go`、`site_direct.go`）完整保留。

## 快速开始

### 编译

```bash
# 需要 Go 1.23+
go build ./...

# 交叉编译 Windows 版本
GOOS=windows GOARCH=amd64 go build -o cow.exe ./...
```

### 配置文件

Unix 系统配置文件为 `~/.cow/rc`，Windows 为 COW 所在目录的 `rc.txt`。

```ini
# 本地混合代理（单端口同时支持 HTTP / SOCKS5 / PAC）
# listen = mixed://127.0.0.1:7777

# Linux TPROXY 透明代理（TCP + UDP，可与 mixed 共存）
# listen = tproxy://0.0.0.0:7893
# tproxyMark = 255
# tproxySniff = true
# tproxySniffTimeout = 150ms

# 本地 HTTP 代理（浏览器代理设置为 http://127.0.0.1:7777）
listen = http://127.0.0.1:7777

# 本地 SOCKS5 代理（支持原生 SOCKS5 客户端）
# listen = socks5://127.0.0.1:1080

# SOCKS5 / HTTP CONNECT 二级代理（支持可选 user:pass@ 前缀）
proxy = socks5://127.0.0.1:1080
# proxy = socks5://user:pass@127.0.0.1:1080
# proxy1 = http://user:pass@192.168.1.100:8080

# 可配置多个二级代理，按顺序使用，失败自动切换下一个
# proxy = socks5://192.168.1.100:1080
```

### 启动

```bash
./cow &
```

PAC 地址为 `http://<监听地址>/pac`，可直接在浏览器 PAC 设置中填入。

### 命令行选项与诊断工具

```
cow -h                         查看所有选项
cow -debug                     开启调试日志
cow -rc /path/to/rc            指定配置文件路径
cow check [-rc ...] [-json]    离线校验 rc 配置、分流规则、本地 ruleSet 与命名代理完整性
cow doctor [-rc ...] [-json]   检查权限/FD上限、监听与TPROXY能力、SO_MARK、策略路由、DNS与上游连通性
```

## 配置项说明

| 配置项 | 说明 | 示例 |
|--------|------|------|
| `listen` | 本地监听地址 | `listen = mixed://127.0.0.1:7777`、`tproxy://0.0.0.0:7893`、`http://...` 或 `socks5://...` |
| `tproxyMark` | Linux TPROXY 出站 socket 的 `SO_MARK` 标记（十进制或 `0xff`，用于绕过本机 `OUTPUT` 链防环路） | `tproxyMark = 255` |
| `tproxySniff` | TPROXY 是否对 TCP（TLS SNI / HTTP Host）和 UDP（QUIC Initial SNI）执行首包域名嗅探（默认 `true`） | `tproxySniff = true` |
| `tproxySniffTimeout` | TPROXY TCP 首包嗅探超时时间（默认 `150ms`） | `tproxySniffTimeout = 150ms` |
| `proxy` | SOCKS5 / HTTP CONNECT 二级代理 | `proxy = socks5://127.0.0.1:1080` 或 `proxy = http://user:pass@host:port` |
| `socksParent` | 同上，兼容旧配置 | `socksParent = 127.0.0.1:1080` |
| `alwaysProxy` | 始终使用二级代理 | `alwaysProxy = true` |
| `ruleSet` | 自定义分流规则集（`direct`/`proxy`/`block`，支持本地或在线 JSON / SRS） | `ruleSet = block https://example.com/ads.srs` |
| `ruleUpdateInterval` | 在线规则集自动更新周期（`0` 关闭） | `ruleUpdateInterval = 24h` |
| `ruleCacheDir` | 在线规则集本地缓存目录 | `ruleCacheDir = ~/.cow/rules` |
| `userPasswd` | 客户端认证（HTTP 与 SOCKS5） | `userPasswd = user:pass` |
| `allowedClient` | 允许免认证的客户端 IP/CIDR | `allowedClient = 127.0.0.1, 192.168.1.0/24, ::1` |
| `tunnelAllowedPort` | TCP 隧道允许的目标端口（HTTP CONNECT / SOCKS5 CONNECT） | `tunnelAllowedPort = 80, 443` |
| `udpAllowedPort` | SOCKS5 UDP 允许的目标端口（默认不限制，支持端口段与 `all`） | `udpAllowedPort = 53, 443, 10000-20000` |
| `dialTimeout` | 连接超时 | `dialTimeout = 5s` |
| `readTimeout` | 读取超时 | `readTimeout = 10s` |
| `raceDelay` | 错峰竞速延迟（`0` 关闭） | `raceDelay = 500ms` |
| `logFile` | 日志文件路径 | `logFile = /var/log/cow.log` |
| `detectSSLErr` | 检测直连 TLS 劫持与证书告警（默认开启） | `detectSSLErr = true` |
| `estimateTarget` | 超时估算目标 | `estimateTarget = connect.rom.miui.com/generate_204` |
| `webAddr` | 内置 Web 面板监听地址 | `webAddr = 0.0.0.0:7778` |
| `webAuth` | Web 面板 Basic 认证 | `webAuth = admin:secret` |

### 远程部署（无需 Docker）

Web 面板直接编译进单个 `cow` 可执行文件，无需任何额外前端文件、数据库或 Docker 容器：

1. **单文件直接启动**（适用于任意 Linux 服务器、NAS、软路由、macOS、Windows）：
   ```bash
   # 在远程机器上启动代理 (7777) 与 Web 面板 (7778)
   ./cow -rc ~/.cow/rc -web 0.0.0.0:7778 -webAuth admin:yourpassword
   ```
   浏览器打开 `http://<远程主机IP>:7778` 即可实时查看请求决策并一键纠偏。

2. **Linux systemd 一键安装部署**（使用仓库自带 [install-service.sh](script/install-service.sh) 与 [cow.service](doc/systemd/cow.service)）：
   ```bash
   sudo ./script/install-service.sh --binary ./cow-1.1.5-linux-amd64 --proxy socks5://127.0.0.1:1080
   ```
   脚本会自动安装到 `/usr/local/bin/cow`，初始化 `/etc/cow/rc`（随机生成 `webAuth` 密码）并注册开机自启 systemd 服务（已含 `CAP_NET_ADMIN` 权限以支持 TPROXY）；后续修改规则可执行 `sudo systemctl reload cow`（`SIGHUP` 不中断现有连接）。

### Linux TPROXY 透明代理配合规则（nftables 示例）

在 `/etc/cow/rc` 中启用：

```ini
listen = tproxy://0.0.0.0:7893
tproxyMark = 255
```

1. 策略路由（让打了 `fwmark 1` 的数据包进入本地环回交由 COW 接收）：

```bash
ip rule add fwmark 1 table 100
ip route add local 0.0.0.0/0 dev lo table 100
```

2. `nftables` 分流规则（网关转发 `prerouting` + 可选本机劫持 `output`）：

```nft
table inet cow_tproxy {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 } return
        meta l4proto { tcp, udp } meta mark set 1 tproxy to :7893 accept
    }
    chain output {
        type route hook output priority mangle; policy accept;
        meta mark 255 return
        ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 } return
        meta l4proto { tcp, udp } meta mark set 1 accept
    }
}
```

## 手动指定被墙和直连网站

配置文件所在目录下的 `blocked` 和 `direct` 文件中可以手动指定网站（支持每 5 秒自动热重载及 Unix `SIGHUP` 信号立即重载）。

Windows 下文件名为 `blocked.txt` 和 `direct.txt`。

每行一个域名：

- 二级域名如 `google.com` 匹配 `*.google.com`
- `com.hk`、`edu.cn` 等作为二级域名处理
- 三级及以上域名做精确匹配，如 `plus.google.com`

## 工作原理

1. 浏览器请求到达 COW
2. COW 查询该域名的历史统计
3. 已知直连 → 直接连接目标服务器
4. 已知被墙 → 通过 SOCKS5 二级代理连接
5. 未知域名 → 先尝试直连，失败则走代理并标记为临时被墙
6. 直连成功累计一定次数 → 加入 PAC
7. 被墙超过一定次数 → 直接走代理（偶尔会重试直连以检测解封）

COW 将以下错误判定为 GFW 干扰：连接被重置、连接超时、读取超时。

默认每 2 分钟对被墙域名重新尝试直连，每 1 分钟动态校准超时阈值。

## 技术栈

- **语言**: Go 1.23+
- **协议**: HTTP Proxy、SOCKS5 (RFC 1928)
- **测试**: `go test ./...`

## 限制

- 不提供缓存
- 不支持 HTTP pipeline

## 致谢

本项目基于 [@cyfdecyf](https://github.com/cyfdecyf) 的 [cow](https://github.com/cyfdecyf/cow) 项目，感谢原作者和所有贡献者的工作。
