# ArmWall 架构与工程设计总览

> **适用版本**：ArmWall `v0.9.0`（集成链式代理、12 种出站协议、`sing-box` 原生 Naive 双引擎与现代化 Web 控制台）  
> **运行底座**：Go 单二进制（内置 Web UI）+ `sing-box 1.14.9+` + 外部 `naive`（按需回退）+ SQLite WAL + `nftables` TProxy  
> **关联文档**：[文档首页](../README.md) · [运维与调优手册](OPS.md) · [线上故障复盘归档](INCIDENTS.md)

---

## 目录

- [一、系统全景架构与核心组件](#一系统全景架构与核心组件)
- [二、路由、DNS 与防回环设计](#二路由dns-与防回环设计)
- [三、多协议支持与链式代理（Detour）架构](#三多协议支持与链式代理detour架构)
  - [3.4 无 AES ARM 设备性能基准与架构实测（`.217`）](#34-无-aes-arm-设备性能基准与架构实测217)
- [四、后台自动故障转移（Failover）机制](#四后台自动故障转移failover机制)
- [五、关键工程权衡与安全边界](#五关键工程权衡与安全边界)
- [六、后续演进路线图（Backlog）](#六后续演进路线图backlog)

---

## 一、系统全景架构与核心组件

ArmWall 是专为 Armbian / Debian 单板计算机（如 Amlogic S805/S912、NanoPi、Orange Pi、Raspberry Pi 等）设计的轻量级代理与透明网关管理系统。

### 1.1 核心架构拓扑

```mermaid
flowchart TD
    Client["LAN 客户端（PC / 手机 / 电视盒）"]
    WebBrowser["管理员浏览器（局域网 HTTP + Bearer Token）"]

    subgraph Host ["ArmWall 主机（Armbian / Debian Linux）"]
        WebBrowser -->|"Web API（:8080 / 敏感脱敏 / 批量测速）"| ArmWall["armwall Go 主服务（内嵌 web/js/）"]

        subgraph Data ["持久化与运行配置"]
            DB[("armwall.db<br/>SQLite WAL + Revision 事务")]
            Conf["/etc/armwall/sing-box.json"]
            MacFile["/etc/armwall/mac-acl.tsv"]
            NaiveDir["/etc/armwall/naive/*.json"]
            RulesDir["/var/lib/armwall/rules/*.srs"]
            ArmWall <--> DB
            ArmWall --> Conf
            ArmWall --> MacFile
            ArmWall --> NaiveDir
            ArmWall --> RulesDir
        end

        subgraph Core ["代理、守护与数据平面"]
            SingBox["sing-box 1.14+<br/>Clash API 127.0.0.1:9090<br/>direct inbound 12500+（链式 Naive）"]
            Naive["naiveproxy 多实例（12000+）<br/>naive-supervisor.sh 按 PID 守护"]
            NFT["nftables（inet armwall TProxy）<br/>:11081 + MAC 递增端口 + tailscale0"]
            Route["Linux 策略路由（table 233 / fwmark 0x2333）"]
        end

        ArmWall -->|"按指纹作用域重载（configFingerprint）"| SingBox
        ArmWall -->|"按指纹作用域重载（naiveConfigFingerprint）"| Naive
        ArmWall -->|"gateway.sh（单批原子提交 / 自动回滚）"| NFT
        ArmWall -->|"127.0.0.1:9090（URLTest / 故障热切）"| SingBox

        Client -->|"Mixed SOCKS5/HTTP（:11080）"| SingBox
        Client -->|"透明网关 TProxy（:11081）"| NFT
        NFT --> Route --> SingBox
        SingBox -->|"路由首段（链式直连桥 -> sniff -> 分流）"| GFW{"分流判定<br/>（forced / ads / cn / final）"}
        SingBox -->|"SOCKS5（12000+）"| Naive
        Naive -->|"链式落地 Path B（12500+）"| SingBox
    end

    GFW -->|"direct"| DirectOut["直连 / 国内流量"]
    GFW -->|"proxy / detour"| WAN["海外节点 / 前置中转服务器"]
```

### 1.2 核心模块分工

| 组件 / 模块 | 职责与关键机制 |
| :--- | :--- |
| **Go 控制面**（`main.go`、`api_*.go`、`webserver.go`、`auth_token.go`） | 单二进制静态服务，内置严格 CSP Web 控制台（`web/index.html`、`web/styles.css`、`web/js/*.js`）；支持常量时间 Bearer Token 鉴权、私网 CIDR 白名单、限流、Token 在线热更新（`0600` 写入 `/etc/armwall/armwall.env`） |
| **存储与事务管理**（`storage.go`、`state.go`、`migrations.go`） | 基于纯 Go `modernc.org/sqlite` 开启 WAL 模式；`settings` 表维护单调递增 `Revision` 与 `time.RFC3339Nano` 时间戳；`persistStore` 使用 `withStoreFileLockContext` 锁，并独立比对 `configFingerprint` 与 `naiveConfigFingerprint` 实现**按需作用域重启** |
| **规则、订阅与更新**（`subscription.go`、`rules.go`、`download.go`） | 订阅与规则抓取在锁外执行；内置 4 份离线 SRS 规则（`/usr/share/armwall/rules/`）支持纯离线启动；规则更新按 `bytes.Equal` 比对且配置比较忽略 `LastUpdated`，未变化时不重写磁盘也不重启 `sing-box`；强制 HTTPS 重定向校验 |
| **透明网关**（`gateway.sh`、`armwall-gateway.service`） | `nftables` `inet armwall` 表单批原子提交（支持失败回滚），默认覆盖 LAN 与 `tailscale0`（可通过 `ARMWALL_EXTRA_IFS` 调整），直连绕过私网与 `100.64.0.0/10`、`169.254.0.0/16`；`ExecStop` 调用 `suspend` 保留状态文件与转发，彻底关闭调用 `disable` 还原 `ip_forward` |
| **NaiveProxy 守护**（`naive.go`、`naive-supervisor.sh`、`ports.go`） | 按节点分配持久化 SOCKS 端口（`12000+`）与链式桥接端口（`12500+`），并预排 SSH/DNS/Web/Clash/TProxy/MAC 端口防冲突；监督器按 PID 文件精准启停、错峰并发探测（默认 `30s` 宽限期、`0.2s` 错峰、`5s`/`12s` 超时）并按 `300s ~ 1800s` 指数退避，SIGKILL 误杀问题已彻底消除 |

---

## 二、路由、DNS 与防回环设计

### 2.1 全天候 DNS 架构（不依赖宿主机解析器）

1. **始终生成 `dns` 块**：无论 Web 面板是否开启监听 `dns-in`（`:53`），[`config.go`](../config.go) 始终生成包含 `remote-dns`（经 TCP 出站的 DoH，自身解析使用 `direct-dns`）与 `direct-dns`（国内 UDP DNS）的 `dns` 配置块，消除对宿主机 `systemd-resolved` 的依赖。
2. **解析方向严格隔离**：
   - `route.default_domain_resolver` 与 `dns.final` 统一指向 `remote-dns`；
   - `direct` 出站与**首跳代理出站**（`Detour == ""` 且非内部 `naive`）显式设置 `"domain_resolver": "direct-dns"`，避免主节点故障或测活期间因 `remote-dns` 不可用导致备用节点无法解析上游域名而死锁；
   - 携带 `Detour` 的落地节点**省略 `domain_resolver`**，让落地节点域名经由前置代理远端解析，避免国内 DNS 污染；
   - 已废弃的 `dns.independent_cache`（sing-box 1.14 废弃、1.16 移除）已彻底移除。
3. **DNS 劫持安全逻辑**：开启 `dns.hijack` 时，使用 `sing-box` 的 `logical`（`mode: "and"`）规则，仅对 `ip_cidr` 取反（放行发往 `8.8.8.8`、`1.1.1.1`、`223.5.5.5` 等知名公共 DNS 的查询），确保 `protocol: "dns"` 本身不被取反，避免误截正常 HTTPS/TCP 流量，同时兼容上游路由器的 `dns2tcp` 链路。

### 2.2 `route.rules` 严格执行顺序

```text
[0] naive-bridge-<id> direct inbound 置顶直达规则（链式 Path B 专用，先于 sniff/私网规则，直接交前置出站）
[1] action: "sniff"（针对上游仅送 IP 目标的 TProxy 流量嗅探 SNI，必须早于域名规则与劫持规则）
[2] hijack-dns（仅在 DNS.Enabled && DNS.Hijack 时生成，logical and 排除公共 DNS）
[3] ip_is_private -> direct
[4] proxyNodeBypassTargets -> direct（仅首跳直连节点的公网 IP/域名及 Naive 中转 SNI，防自回环风暴）
[5] geosite-ads -> block（按开关启用）
[6] force_proxy_domains -> TCP 出站（内置 11 个 Google Play / 连通性检测后缀 + 用户自定义，同步优先走 remote-dns）
[7] bypass_cn 模式国内规则（刻意拆分且中间不插 action: "resolve"）：
    ├─ geosite-cn -> direct
    └─ geoip-cn -> direct
[8] UDP 阻断兜底：当有效 UDP 出站经递归判定无法中继 UDP 时插入 network: "udp" -> block，促使客户端 QUIC 秒级回落 TCP
```

> **为什么不在 `geosite-cn` 与 `geoip-cn` 之间插入 `action: "resolve"`**：实测上游 PassWall 已经解析好目标 IP（例如国内 GGC `223.106.x.x`）时，若再由本机 `resolve` 会将其改写为境外 IP 引发预期外绕行；保持仅依赖 `sniff` SNI 与 `geoip-cn` 匹配原始 IP 最稳定。

---

## 三、多协议支持与链式代理（Detour）架构

### 3.1 出站协议支持矩阵（共 12 种）

在既有 7 种核心协议基础上，已完成 A 档 5 种协议的扩展与字段白名单隔离输出：

| 协议类型 | 导入与解析 | 关键参数 / 特性 | UDP 中继 | 特殊处理与约束 |
| :--- | :--- | :--- | :---: | :--- |
| `vless` | 分享链接 / 订阅 / 手动 | Reality、Vision flow、TLS、传输层归一化 | ✅ | `normalizeTransport` 过滤 `tcp`/`none` 并映射 `h2 -> http` |
| `vmess` | 分享链接 / 订阅 / 手动 | AlterID、Security、TLS、传输层 | ✅ | 同上 |
| `trojan` | 分享链接 / 订阅 / 手动 | TLS、传输层 | ✅ | 同上 |
| `shadowsocks` (`ss`) | 分享链接 / 订阅 / 手动 | Method、Password、Plugin | ✅ | 同上 |
| `hysteria2` | 分享链接 / 订阅 / 手动 | Obfs、上下行带宽、TLS | ✅ | 若设置前置 `Detour`，要求前置整链可中继 UDP |
| `anytls` | 分享链接 / 订阅 / 手动 | Idle session、TLS | ✅ | 原生支持单链路与作为前置跳 |
| `naive` | 分享链接 / 订阅 / 手动 | `https` / `quic`、默认优先 `sing-box` 原生 `type: "naive"` outbound；回退外部模式时以 `host-resolver-rules` 映射独立 SNI | ❌ | 禁用且拒绝 `Insecure`；「服务与组件」提供开关可勾选优先使用外部 `naive` 客户端 |
| `socks` (`socks5`) | `socks://`/`socks5://` / 手动 | SOCKS5、账密可选（适配家宽 IP 白名单）、`DisableUDP` 开关 | 可选 | 不输出 `tls`/`transport`；勾选 `DisableUDP` 时视为不可中继 UDP |
| `http` (`https`) | `http(s)://` / 手动 | 账密可选、TLS 可选、`HTTPVersion`（0/1=HTTP/1.1） | ❌ | 1.14 仅支持 TCP CONNECT；`HTTPVersion >= 2` 预留并在校验层拦截直至 1.15+ |
| `snell` | 手动表单 | v4（含 v5 兼容，`obfs_mode`/`obfs_host`）与 v6（`mode`）、`PSK` 12–255 字节 | ✅ | 输出 `psk`（复用 `Password`）与专属字段，不含 `password`/`tls` |
| `tuic` (v5) | `tuic://` / 手动 | `UUID`/`Password`、`congestion_control`、`udp_relay_mode`、`zero_rtt_handshake`、`TLS` | ✅ | 若设置前置 `Detour`，要求前置整链可中继 UDP |
| `ssh` | 手动表单 | `User`/`Password`/`PrivateKey`/`PrivateKeyPassphrase`/`HostKey` | ❌ | `/api/state` 脱敏 `PrivateKey` 与 `PrivateKeyPassphrase`，更新时支持 `******` 回填 |

> **未纳入协议说明**：`http2`/`http3` 待 `sing-box 1.15.0` 正式版发布后按 `singBoxVersion()` 放开；`wireguard` / `tailscale` 属于顶层 `endpoints` 架构（非 `outbound`），`shadowtls`、`hysteria` v1、`tor` 等暂未列入运行时白名单。

### 3.2 链式代理拓扑与校验防线

```mermaid
flowchart LR
    Client["LAN 客户端 / TProxy"] --> Route["sing-box 路由<br/>（final / ACL / 策略组）"]
    Route --> B["落地节点 B<br/>（VLESS / SOCKS5 / HTTP(S) / Snell / TUIC / SSH）"]
    Route --> PathB["落地 Naive（Path B）<br/>outbound: socks -> 外部 naive (:12000+)"]
    PathB -- "proxy: <sni>:12500+<br/>MAP <sni> 127.0.0.1" --> DirectIn["sing-box direct inbound (:12500+)<br/>置顶路由直交前置"]
    B -- "node.Detour" --> A{"前置节点 / 策略组 A"}
    DirectIn -- "route.rules[0]" --> A
    A --> WAN["互联网 -> 目标服务器 / 落地服务端"]
```

1. **防环与深度限制（`validateNodeDetour`）**：禁止自环、禁止指向保留 tag（`direct` / `block` / `failover-auto`）、目标节点必须存在且 `Enabled`；沿 `Detour`（穿透 `StrategyGroup.NodeIDs`）执行 DFS 环检测，最大跳数限制 **≤ 4**。
2. **UDP 链式校验（`udpOutboundCannotRelay`）**：沿 `Detour`（含策略组全员校验，带 `visited` 防环）递归判定整条链路是否支持 UDP；当落地为 `hysteria2` / `tuic` 或 `quic` 传输的 `naive` 时，若前置链包含不可中继 UDP 的跳（`naive`、`http`、`ssh`、`socks(DisableUDP)`），在校验层直接拒绝。
3. **级联防泄密（禁止静默退化直连）**：
   - 删除节点/策略组或停用节点时，若存在已启用节点的 `Detour` 依赖该目标，API 返回 **`409 Conflict`** 并列出受影响下游节点名；
   - 订阅刷新下线或备份导入等场景经 `normalizeStore`（[`migrations.go`](../migrations.go)）兜底：将缺失或停用前置的下游节点**自动置为 `Enabled = false` 并保留 `Detour`**，杜绝悄然直连暴露真实出口 IP；
   - `validateImportedStore` 采用**两阶段校验**，允许导入文件中落地节点排列在前置节点之前；复制节点（`apiNodeCopy`）保留 `Detour` 并清零 `NaivePort` 与 `NaiveBridgePort`。
4. **订阅一致性与测速提示**：`subscriptionNodeKey` 忽略 `Detour`、`DisableUDP`、`NaiveBridgePort`，节点 ID 不漂移且订阅刷新后完整保留链式关系；`URLTest` 与故障转移测得完整链式延迟，而 `Ping` / `TCP` 仅测本机到该节点服务器的直连可达性（Web UI 对链式节点给出提示）。

### 3.3 NaiveProxy 双引擎策略（默认原生 `sing-box` + 外部客户端开关）

ArmWall 自动检测本地 `sing-box version` 是否包含 `with_naive_outbound`（基于二进制修改时间与大小缓存），并由 `Store.PreferExternalNaive`（可在 Web 面板「服务与组件 → NaiveProxy 出站引擎」切换）控制：

1. **默认模式（`sing-box` 原生 `type: "naive"` outbound，`PreferExternalNaive == false` 且核心支持）**：
   - 在 [`config.go`](../config.go) `buildNativeNaiveOutbound()` 直接生成 `type: "naive"` outbound，保留 `"domain_resolver": "direct-dns"`、最小 `tls: {"enabled": true, "server_name": ...}`（不输出 `sing-box` 禁止的 `insecure`/`alpn`/`utls` 字段）、`quic: true`（仅 `quic` 传输）及原生 `detour`；默认保持 `insecure_concurrency` 为 1（不写入），不占用 `12000+`/`12500+` 端口并自动清空 `/etc/armwall/naive/*.json`，让 `armwall-naive.service` 处于零负载等待态。
   - **2026-12-12 `.217` 升级 `sing-box 1.14.9` 后实测验收**：`1.14.9` 已修复上游纯 IPv6 中转解析与崩溃问题；直连（`bwg 个人`、`dmit ipv6`，4 并发达 `141.17 Mbps`）、纯 IPv6 中转 `ServerName != Server`（`wikih gost` HTTP `204`）与链式 `detour` 节点（`ushome` HTTP `204`、无 DNS 自锁）全部通过，单 `sing-box` RSS 约 `54.8 MiB`。
2. **外部客户端回退模式（勾选「优先使用外部 `naive` 客户端」，或核心不含 `with_naive_outbound` 时自动触发）**：
   - 保持外部 `naive`（`v154.0.8037.49-5` 及以上）进程隔离运行；直连节点走 `127.0.0.1:12000+` `socks` 桥接并配 `host-resolver-rules`，链式节点走 **路径 B**（`12500+` `direct` inbound 置顶规则 + `MAP <sni> 127.0.0.1`），[`naive-supervisor.sh`](../naive-supervisor.sh) 在探活失败时先核对 `sing-box`/桥接端口活性防止误杀。
   - 此外亦保留 **路径 A**（原生 `http` + TLS + `detour` 对接 Caddy `forwardproxy`）作为轻量备选（待 `sing-box 1.15` 开放 `version: 2` 后可原生 H2 复用）；原 `PROXY-CHAIN` 已废弃。

> **说明**：两种引擎共享统一的 `naive` 节点校验与去 `insecure` 约束；宿主机内核调优见 [运维与调优手册](OPS.md)。

### 3.4 无 AES ARM 设备性能基准与架构实测（`.217`）

在无 AES-CE / PMULL 指令的 `.217`（Armbian `armv7l` Cortex-A5 × 4，983 MiB，千兆 `eth0`）上，通过独立 x86_64 局域网压测客户端经代理拉取 `CacheFly 100mb.test` Range（1 流 `31.46 MB` / 4 并发 `83.89 MB`）并与 `/proc/stat` 采样交叉验证，得出以下硬件与架构结论：

1. **TLS 加密套件已正确命中 ChaCha20**：单核裸算力实测（`openssl speed -evp`）下，`ChaCha20-Poly1305`（16B–16KB：`7.36–90.21 MB/s`）是 `AES-128-GCM`（`2.56–27.92 MB/s`）的 **1.94×–4.57×**（256B 起为 3.23×–4.57×）；OpenSSL 探测与 `naive --log-net-log` 抓包证实主力 HTTPS 节点均顺从客户端首选 `TLS_CHACHA20_POLY1305_SHA256`（`0x1303` / `4867`）。
2. **默认系统的真实瓶颈是「CPU0 软中断垄断」与「双进程本地环回」**：
   - 未调优时 `eth0` `IRQ 42` 独占 `CPU0`（`rps_cpus=0`），`90–120 Mbps` 下 `CPU0 softirq` 飙升至 **`39.1%–39.8%`**；开启 `RPS=e` / `XPS=f`、`8 MiB` 缓冲区与 `performance` 调频后，`CPU0 softirq` 腰斩至 **`16.9%–18.8%`**，`dmit ipv6` 单流吞吐提升 `+40.5%`。
   - `sing-box → 127.0.0.1 SOCKS5 → 外部 naive` 跨进程环回损失 **`20–46 Mbps`**，且 11 个常驻 `naive` + supervisor 额外消耗 **~92 MiB RAM**；而 **`.217` 在 `sing-box` 原生 `naive`（`insecure_concurrency=4`）4 并发压测 `bwg` 时可跑到 `176.71 Mbps`**（4 核总 CPU 仅 `51.1%`），证明 32 位 Cortex-A5 在 ChaCha20 下仍有较大余量。
3. **高带宽直连节点实测对比与生产验收**（默认 `insecure_concurrency=1`，不将 `c=4` 设默认以免单流下降 `-38%`）：

| 测试节点 | 架构方案 | 1 流 (Mbps) | 4 并发 (Mbps) | CPU0 softirq% (1s/4s) | 核心进程 RSS |
| :--- | :--- | ---: | ---: | :---: | :--- |
| **`bwg 个人`** | 默认内核 · `sing-box → 外部 naive` | 122.89 | 121.27 | 17.5% / **39.8%** | `sb` 46.9M + `naive×11` ~92M |
| **`bwg 个人`** | 调优内核 · 路径 A（`http+TLS`） | 59.42 | 142.04 | 5.9% / 12.6% | 单 `sb` ~52 MiB |
| **`bwg 个人`** | 调优内核 · `sing-box` 原生 `naive` (`c=1`) | **129.44** | **143.09 (+18.0%)** | 10.4% / 18.9% | 单 `sb` **54.5–55.3 MiB** |
| **`bwg 个人`** | 调优内核 · `sing-box` 原生 `naive` (`c=4`) | 80.40 (-38%) | **176.71 (+45.7%)** | 8.2% / 24.1% | 单 `sb` 56.3–59.5 MiB |
| **`dmit ipv6`** | 默认内核 · `sing-box → 外部 naive` | 92.67 | 90.78 | 16.1% / **39.1%** | `sb` 46.9M + `naive×11` ~92M |
| **`dmit ipv6`** | 调优内核 · `sing-box → 外部 naive` | **130.20 (+40.5%)** | 97.28 | 13.9% / **18.8%** | 同上 |
| **`dmit ipv6`** | 调优内核 · `sing-box` 原生 `naive` (`c=1`) | **137.34 (+48.2%)** | **143.73 (+58.3%)** | 11.2% / 21.6% | 单 `sb` **55.3–55.7 MiB** |

- **异常/边界结论**：`dmit udp`（QUIC）在 176 KB 与 8 MiB 缓冲区下均仅 `0.12–0.25 Mbps`（运营商 UDP QoS 强限速），日常应优先使用 `https`（TCP）；首轮链式 `ushome` 测试（出口自身封顶 100M，跑 `84.5–87.7 Mbps`）表明双层加解密会使 CPU 占用比单跳翻倍（`~50–59%` vs `19.8–29.5%`）。
- **ArmWall `sing-box 1.14.9` 全量上线实测**：开启默认原生模式后，`sing-box` 承载 11 个原生 `naive` 节点初始 `VmRSS` 约 `54.8 MiB`（外部 `naive` 进程为 `0`），链式 `ushome`（`204 / 0.377s`、无 DNS 自锁）、纯 IPv6 中转 `wikih gost`（`204 / 0.705s`）及 `dmit ipv6` 4 并发 `141.17 Mbps` 均一次验收通过。

---

## 四、后台自动故障转移（Failover）机制

为彻底解决主节点静默卡死导致的长时间断网（见 [2026-10-29 故障复盘](INCIDENTS.md#1-2026-10-29naiveproxy-quic-线程假死与全网断流)），`v0.8.0` 在 [`failover.go`](../failover.go) 引入常驻后台自动故障转移状态机。

### 4.1 熔断器状态机

```mermaid
stateDiagram-v2
    [*] --> Closed: 初始状态（主节点正常）
    Closed --> Degraded: 单次 URLTest 探测失败
    Degraded --> Closed: 探测成功（清零计数）
    Degraded --> Degraded: 连续失败累计（< FailureThreshold）
    Degraded --> Open: 连续失败 >= FailureThreshold（触发熔断）
    note right of Open: 通过 Clash API 零重启热切 failover-auto<br/>按序探测 备用 1 -> 备用 2 -> ... 跳过不可用节点
    Open --> HalfOpen: auto_failback 开启且主节点连续试探恢复
    HalfOpen --> Open: 试探失败，继续保持备用节点
    HalfOpen --> Closed: 连续成功 >= RecoveryThreshold<br/>零重启平滑回切主节点
```

### 4.2 核心设计要点

- **配置模型**（[`models.go`](../models.go) `FailoverSettings`）：包含 `enabled`、有序备选列表 `backup_node_ids`、`check_interval_sec`（默认 `30s`）、`failure_threshold`（默认 `3`）、`recovery_threshold`（默认 `2`）、`auto_failback`（`*bool`）与 `test_url`。
- **生效条件**：仅当「分流与 DNS → TCP 默认出站」为「当前运行节点」时生成托管 `failover-auto` 选择器并自动接管，避免与用户手动指定的策略组冲突；`remote-dns` 的 `detour` 跟随 `failover-auto` 同步切流。
- **热切与低功耗**：切流与回切均通过本地 `127.0.0.1:9090` Clash API `PUT /proxies/failover-auto` 执行，**全程不重启 `sing-box` 与 `naive`**，LAN 既有长连接不断开；后台协程仅周期性发送 HTTP 204 探针，在嵌入式 ARM 上 CPU 增量可忽略、全天探活流量 < 1.5 MB。

---

## 五、关键工程权衡与安全边界

项目历经多轮安全审计后，明确以下设计原则不属于缺陷，应长期保持：

1. **单管理员模型与 `/api/state` 订阅地址返回**：ArmWall 定位为个人/家庭旁路网关单管理员面板（无多租户/只读角色）。`/api/state` 需提供 Bearer Token 才可访问，返回订阅 URL 是 Web 端「订阅管理」回显与编辑的必要条件；而节点密码、UUID、混淆密钥与 SSH `PrivateKey` / `PrivateKeyPassphrase` 一律脱敏为 `"******"`，仅通过受鉴权 `/api/node/get` 按需获取。
2. **`gateway.sh suspend` 保留 `ip_forward=1`**：`armwall-gateway.service` 在 `ExecStop` 时调用 `suspend`，仅清理运行时规则而保留 `/var/lib/armwall/gateway.state` 与内核 IP 转发，防止服务升级/重启瞬间局域网断网；仅用户主动 `disable` 时才将 `net.ipv4.ip_forward` 还原为 `ip-forward.before` 原值。
3. **Token 持久化在 `localStorage`**：结合路由器面板"记住登录"体验与严格 CSP（`default-src 'self'`、零外链脚本、全量 `escapeHTML`），允许将 Token 存入 `localStorage`，并在登出或清除 Token 时同步清空内存、`sessionStorage` 与 `localStorage`。
4. **反代场景与 `X-Forwarded-For`**：管理面板默认直接绑定私网或由 VPN/HTTPS 反代保护，禁止盲目信任未经配置可信代理的 `X-Forwarded-For` 请求头，防止局域网攻击者伪造源 IP 绕过 CIDR 白名单。
5. **NaiveProxy 严禁模拟「跳过证书验证」**：`naive` 客户端与 `sing-box` 内置 `naive` 均不支持跳过证书校验，UI 禁用该选项，API 拒绝携带 `insecure=true` 的 Naive 节点，导入/恢复时自动清除该标记。
6. **链式与故障转移下的 `naive` 进程隔离**：由于外部 `naive` 在极端 UDP 丢包下出现过 Chromium `ThreadPoolForeg` 线程死锁，将其保留为独立进程 + 按 PID 退避守护可把单节点故障隔离在单个实例内；针对直连高吞吐与无 AES ARM 的性能瓶颈优化路径，已另立专项评估。

---

## 六、后续演进路线图（Backlog）

以下仅列出尚未实施的中长期演进项，按收益排序：

1. **生产机（`.233`）核心同步升级与可选按需外部引擎**：`.233` 已落地 Phase 1 系统调优，后续可在维护窗口将新版 ArmWall 与 `sing-box 1.14.9+` 同步上线；若长期保留外部 `naive` 回退模式，可在 `naiveBindings()` 进一步优化为仅拉起被选中/策略组/ACL/故障转移实际引用的 `naive` 节点以减少闲置进程。
2. **`http` 协议升级 HTTP/2 / HTTP/3**（待 `sing-box 1.15.0` 正式版发布）：结合 `singBoxVersion()` 放开 `HTTPVersion = 2/3` 校验与配置输出、解除 UI 置灰，让链式 Path A 自动升级为原生 Go HTTP/2 多路复用。
3. **`wireguard`（`endpoints` 架构）支持**：为 WARP 与家宽 WireGuard 节点新增顶层 `endpoints` 配置生成与链式互操作评估。
4. **存储与可观测性深化**：
   - 将 [`storage.go`](../storage.go) `saveDB` 的全量清空重写优化为按节点 ID 差量 Upsert，减少大节点列表下的 eMMC/SD 卡写入磨损；
   - 完善多配置文件与数据库跨资源崩溃恢复日志。
5. **自动化与供应链加固**：在 CI 中引入轻量 Linux Network Namespace 集成验证 `gateway.sh` 生命周期；评估核心/发行版资产独立签名校验。
6. **普通路由器旁路由高可用与断网容灾（已评估存档）**：针对“普通家用路由器无 SSH、仅支持设置 DHCP 网关且终端零改动”场景，后续可落地「`.233` + `.217` Keepalived VRRP 单播虚拟网关 VIP + ArmWall 本机 TPROXY Fail-Open 看门狗」组合方案，详见 [运维手册第六章](OPS.md#六普通路由器旁路由高可用与断网容灾评估待落地存档)。
