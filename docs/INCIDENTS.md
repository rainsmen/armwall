# ArmWall 线上故障复盘归档

> 本文件归档 2026-10 至 2026-12 期间发生在 `.217`（`armv7l`）、`.233`（`aarch64`）与上游路由 `192.168.10.1` 的 7 次典型生产故障复盘。  
> 所有个人域名、公网 IP 与家庭 IPv6 前缀均已脱敏；系统调优与路由器侧配置变更详见 [运维与调优手册](OPS.md)，ArmWall 架构根治细节见 [架构与性能基准总览](ARCHITECTURE.md)。

---

## 故障总览表

| 编号 | 日期 | 核心现象 | 根因摘要 | 根治与落地版本 | 状态 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **#1** | 2026-10-29 | 全屋境外断网与 DNS 重试风暴 8 分钟 | `quic://` 遭遇 UDP 黑洞导致 Chromium 线程假死，本地 SOCKS 端口假活且无健康检测 | Supervisor PID 管理与退避探活（`v0.4.1`）；后台自动故障转移（`v0.8.0`） | ✅ |
| **#2** | 2026-11-03 | Google Play 列出可更新但下载一直转圈 | `geosite-cn` 命中 Play 域名、无内置 DNS 块、`ipt2socks` 未监听 IPv6、`hijack-dns` 交国内解析超时间歇失败 | 永远生成 `dns` 块、拆分 CN 规则、强制代理列表、UDP 阻断、`B0/C/D` 路由器改造（`v0.6.0`/`v0.6.1`） | ✅ |
| **#3** | 2026-11-09 | Naive 中转节点 URLTest 报错；面板 Ping IPv6 节点空超时 | `naive` 丢失 SNI 触发证书校验失败；中国移动 DNS 无法递归 `ip6.arpa` 卡死 PTR | `host-resolver-rules` 映射、禁用 Naive `insecure`、`ping -n -c 3`（`v0.8.0`）+ `ip6.arpa` 公共 DNS 分流 | ✅ |
| **#4** | 2026-11-17 | `global` 模式切换中转节点后代理全挂 | 缺乏节点自身公网地址绕过导致自回环风暴，`LimitNOFILE=1024` 耗尽 FD | `LimitNOFILE=65535`、supervisor 错峰宽限期、自动插入节点 `direct` 绕过（`v0.8.0`） | ✅ |
| **#5** | 2026-11-19 | `.233` Play 失败与 250% CPU 回环；开「分流 DNS + 劫持」全网断流 | 缺 `googleapis.cn`/`connectivitycheck`；路由器未按 MAC 放行旁路；`hijack-dns` 顶层 `invert: true` 语义错误 | 扩充 11 个强制代理后缀、`hijack-dns` 改 `logical and`（`v0.8.0`）+ 路由器 MAC ACL | ✅ |
| **#6** | 2026-11-25 | 光猫换前缀后 `.233` IPv6 节点持续失联 | 双层路由 PD 失步，`check_ipv6.sh` v1 盲区；有状态 DHCPv6 `/128` 僵尸租约被路由器 ICMPv6 Code 5 拒包 | 路由器改纯 SLAAC（1A）+ `check_ipv6.sh` v2 与热插拔钩子（2B） | ✅ |
| **#7** | 2026-12-01 | 纯 IPv4 出口中转节点无法打开 `ip.sb` 等双栈网站 | PassWall `filter_proxy_ipv6=1` 时 `chinadns-ng -N=gt` 漏过滤 `tag:none` 与 `proxy_host` 的 AAAA | 路由器 `chinadns-ng -N=gnt` + `helper_dnsmasq_add.lua` 修复（保留开关联动） | ✅ |

---

## 1. 2026-10-29：NaiveProxy `quic://` 线程假死与全网断流

- **现象**：12:18 起局域网境外访问与面板测速全部超时（持续 8 分钟），国内与网关 SSH 正常；手动切换节点后立刻恢复。期间境外 DNS 查询从 `31 次/分` 暴增至 `556 次/分`。
- **根因**：
  1. 主节点使用 `quic://`（UDP 传输），高并发后遭遇运营商 UDP QoS 丢包黑洞；
  2. NaiveProxy Chromium 工作线程（`ThreadPoolForeg`）在 UDP 单向黑洞下卡死，但本机 `127.0.0.1:12000` TCP 监听未关闭，`sing-box` 误判可用持续注入 DNS 与代理连接；
  3. 旧版 `naive-supervisor.sh` 仅监控进程退出，且退出信号链截断导致 `systemctl stop` 需等 90 秒超时强杀 `SIGKILL`。（此后 10-31 复评发现 `pkill -f` 按路径子串匹配会误杀含该路径的其它进程，已于 `v0.4.1` 彻底改为 PID 文件精准管理）。
- **根治**：
  - `v0.4.1`：[`naive-supervisor.sh`](../naive-supervisor.sh) 引入 PID 文件管理、TERM 优雅退出及并发周期探活（`generate_204`，连续 3 次失败强杀拉起新 UDP 端口）+ 指数退避（300s–1800s），重启耗时降至毫秒级；
  - `v0.8.0`：[`failover.go`](../failover.go) 实现后台 URLTest 熔断与多级备用热切，避免单点假死依赖人工切换；推荐主力节点优先使用基于 TCP 的 `https://`。

## 2. 2026-11-03：Google Play 更新卡死（双机并发机制与路由 DNS 修复）

- **现象**：手机 App 直连同一节点可更新 Google Play，经路由器 PassWall → ArmWall 时能列出更新但点击更新始终转圈。
- **根因**：两台旁路主机与路由器各自触发不同断链机制：
  1. **`.233`（`bypass_cn`）**：`geosite-cn` 收录了 `redirector.gvt1.com`、`dl.google.com`、`www.gstatic.com`、`redirector.c.play.google.com`，导致走直连超时；同时 ArmWall 关闭 DNS 模块时不输出任何 `dns` 块，直连域名跌落宿主 `systemd-resolved` 超时；Naive 拒绝 SOCKS5 UDP ASSOCIATE（`rep=7`）形成 QUIC 黑洞；
  2. **`.217`（`global`）**：路由器 `ipt2socks` 仅 `-b 0.0.0.0` 未绑 `[::]:1041`，IPv6 TProxy 流量无人接收；路由器未代理 UDP 且未丢弃境外 UDP 443；`tcp_redir_ports` 未包含 GMS/FCM 的 `5228–5230` 与 `8443`；
  3. **晚间 `*.gstatic.com` 超时**：路由器对 `*.gstatic.com` 走 `dns2tcp` → 8.8.8.8，结果被 `.217` 的 `hijack-dns` 截获并用国内 `223.5.5.5` 解析，而该线路对 `gstatic.com` 存在间歇性无应答。
- **根治**：
  - 路由器侧实施 `B0`（`ipt2socks -B ::`）、`C`（`udp_proxy_drop_ports='443'`）、`D`（`tcp_redir_ports='1:65535'`）；
  - ArmWall `v0.6.0` / `v0.6.1`：始终生成 `dns` 块并将 `default_domain_resolver` 设为 `remote-dns`；拆分 `geosite-cn` 与 `geoip-cn` 并前置 `force_proxy_domains`（同步接入 `dns.rules` 交 `remote-dns`）；UDP 出站不可中继时自动阻断 UDP 促回落 TCP；按配置指纹作用域重启并新增「连通性诊断」。

## 3. 2026-11-09～11-10：NaiveProxy 中转 SNI 校验失败与面板 Ping `ip6.arpa` 卡死

- **现象**：（1）`ServerName != Server` 的中转 Naive 节点（如 `hknat → wikih6`）可 Ping 通但 URLTest 报 `ERR_PROXY_CERTIFICATE_INVALID`；（2）面板 Ping 纯 IPv6 节点 `hknat` 在 3 秒超时后返回空报错；（3）次日光猫重启更换 IPv6 前缀导致直连 IPv6 的 VPN 客户端出现 `network is unreachable`。
- **根因**：
  1. NaiveProxy 没有独立 `sni` 参数，SNI 取自 `proxy` URL 主机名；旧 [`naive.go`](../naive.go) 丢弃了 `ServerName`，用中转域名发起 TLS 握手导致证书主机名不匹配；此外客户端不支持跳过证书校验（`insecure`）；
  2. 面板 `ping` 默认尝试对 IPv6 来源 IP 做 PTR 反向解析，中国移动 DNS 对境外 `ip6.arpa` 全部超时，导致 `chinadns-ng -f` 挂起至 `3s` 被强杀且缓冲区输出丢失；同时因路由器开启 `accept_icmp`/`accept_icmpv6`，境外 Ping `0.5ms / TTL 64` 实为路由器本地代答。
- **根治**：
  - [`naive.go`](../naive.go) 对 `ServerName != Server` 写入 `MAP <SNI> <服务器>` 到 `host-resolver-rules`，并用 `ServerName` 构造 `proxy` URL；全面禁用/拒绝/清除 Naive 节点 `Insecure` 标记；
  - [`api_nodes.go`](../api_nodes.go) 为 `ping` 增加 `-n`（禁反向解析）、发 3 包取平均（`5s` 超时），UI 提示路由器代答现象、建议以 TCP/URLTest 为准（`v0.8.0`）；
  - 路由器 `dnsmasq` 将公网 `ip6.arpa` 交公共 DNS 并将 ULA/链路本地段留给本地应答；光猫换前缀当时通过 `ifup wan6` 恢复并引出 11-25 的彻底自动化改造。

## 4. 2026-11-17：`global` 模式切换中转节点自回环风暴与 FD 耗尽

- **现象**：在 `.217` 将主节点切换为 `wikih gost`（经 `hknat` 端口 `4441` 中转）后全网代理超时，但单独用 `openssl` 或直连 `socks5h://127.0.0.1:12010` 均完全正常。
- **根因**：
  1. 上游 `192.168.10.1` 将发往节点自身端口（`4441` / `4435` / `4431`）的流量送入 `.217:11080`；`.217` 处于 `global` 模式且无节点自身地址绕过规则，切换为该节点后形成死循环风暴（单分钟 `754` 条自回环）；
  2. `armwall-naive.service` 软限制 `LimitNOFILE=1024`，回环瞬间打满 FD（`Too many open files` `2,895` 次），连带 DoH 一起失效；
  3. 11 个 `naive` 实例冷启动同毫秒并发探活且宽限期仅 `15s`（总超时 `6s`），中转链路正常握手（1.3–2.5s）在并发高峰极易被误杀进入 `300s` 退避。
- **根治**：
  - [`armwall-naive.service`](../armwall-naive.service) 与 [`armwall-sing-box.service`](../armwall-sing-box.service) 显式设置 `LimitNOFILE=65535`；
  - [`naive-supervisor.sh`](../naive-supervisor.sh) 默认宽限期调至 `30s`、探活超时 `5s`/`12s`、增加 `0.2s` 错峰；
  - [`config.go`](../config.go) `v0.8.0` 新增 `proxyNodeBypassTargets()`：自动为首跳直连节点的公网 IP/域名及 Naive 中转 SNI 插入 `direct` 绕过与 `direct-dns` 规则。

## 5. 2026-11-19：`.233` `bypass_cn` 缺后缀回环与 `hijack-dns` 顶层 `invert` 语义 Bug

- **现象**：（1）切换 `.233`（`bypass_cn`）后 Google Play 无法更新且 `sing-box` 飙升至 `250%` CPU、路由器积压千余个 `TIME_WAIT`；（2）`.233` 开启「全局模式 + 分流 DNS + DNS 劫持」后局域网所有代理网站均卡死超时。
- **根因**：
  1. [`config.go`](../config.go) `defaultForceProxyDomainSuffixes` 当时仅 8 条，遗漏 `services.googleapis.cn`、`connectivitycheck.gstatic.com`、`*.xn--ngstr-lra8j.com`，被 `geosite-cn` 判为直连；而路由器未按源地址放行 `.233`/`.217`，`.233` 发出的直连流量被路由器 `PSW` 链再次 TProxy 打回 `.233:11080`；
  2. `config.go` 在 `dns.hijack=true` 时生成了扁平规则 `{"protocol":"dns", "ip_cidr":[...], "invert":true, "action":"hijack-dns"}`。在 `sing-box` 中顶层 `invert: true` 对整条规则条件取反，导致所有 `protocol != "dns"` 的正常 TLS/TCP 流量全部命中 `hijack-dns` 被黑洞。
- **根治**（已随 `v0.8.0` 验收）：
  - 路由器 PassWall 新增按 `.217`/`.233` MAC 地址直连放行的 `acl_rule`（同时清理 `.233` 残留 `daed`）；
  - `defaultForceProxyDomainSuffixes` 扩充至 11 条（加入 `googleapis.cn`、`connectivitycheck.gstatic.com`、`xn--ngstr-lra8j.com`）；
  - `hijack-dns` 改为 `type: "logical"`, `mode: "and"`，仅对 `ip_cidr` 取反。

## 6. 2026-11-25：光猫重拨换 IPv6 前缀导致 PD 失步与 `/128` 僵尸租约选源被拒

- **现象**：夜间光猫重拨更换运营商 `/60` 前缀后，`.233` 全部 IPv6 节点持续失联逾 6 小时；手动重启路由器 WAN6 后手机立即恢复，但 `.233` 仍无法连接任何 IPv6 节点。
- **根因**：
  1. 光猫路由拨号换 `/60` 后 `eth1` 已拿到新 WAN 前缀，但光猫不推 DHCPv6 Reconfigure，旧版 `check_ipv6.sh` v1 仅看租期剩余时间且仅扫 `logread` 末尾 30 行（被高频无线日志淹没），导致持续 5 小时漏检；
  2. 路由器 `odhcpd` 先前开启了 `dhcpv6='hybrid'`（有状态 `/128`）。`NetworkManager` 通告 `accept-reconf: false` 且 RA 无法废弃 DHCPv6 租来的 `/128` 地址。路由器换前缀后，`.233` 旧 SLAAC 已标记 `deprecated`，但旧 `/128` 仍保持非废弃状态长达数小时，按 RFC 6724 命中选源，发包被路由器源地址策略路由回复 **ICMPv6 Type 1 Code 5** 拒绝。
- **根治**：在路由器落地 **方案 1A**（关闭 LAN 有状态 DHCPv6 `/128`，改纯 SLAAC + 无状态 `other-config`）与 **方案 2B**（升级 `check_ipv6.sh` v2 比对 `/60` 前缀并实测国内白名单 IPv6 出站、失败 3 次熔断，配套 `wan6 ifupdate` 热插拔脚本 `95-check-ipv6` 秒级自愈），`.217`/`.233` 清除旧租约后验证永久消除 `/128` 僵尸地址。

## 7. 2026-12-01：纯 IPv4 出口节点访问双栈网站失败（PassWall IPv6 过滤盲区）

- **现象**：切换至无公网 IPv6 的纯 IPv4 出口中转节点后，`ip.sb` 等双栈网站打不开；路由器明明开启了 `filter_proxy_ipv6='1'`，但 `ip.sb`、`chatgpt.com`、`ssl.gstatic.com`、`log.tailscale.com` 等仍能解析出 `AAAA`。
- **根因**：
  1. PassWall 开启 `ipv6_tproxy='1'` 时把境外 `AAAA` 流量以裸 IPv6 目的地址送往 `.233:11080`，`sing-box` 转交 `naive` 发给无 IPv6 出口的远端节点立即失败（`SSL_ERROR_SYSCALL`）；
  2. PassWall 4.68 的 `-N=gt` 仅过滤 `gfwlist`（`tag:gfw`），漏掉了大量 `tag:none` 未收录境外双栈域名，且 `proxy_host` 在 `chinadns_ng=1` 时被直指 `127.0.0.1#15353` 绕过了过滤；同时不能全局开启 `dnsmasq --filter-aaaa`（会误杀纯 IPv6 代理节点域名解析）。
- **根治**：修改路由器 `/usr/share/passwall/app.sh` 与 `helper_dnsmasq_add.lua`，将过滤规则改为 `-N=gnt`（同步过滤 `tag:gfw` 与 `tag:none`）、从临时国内表剔除 `proxy_host` 并将其转入 `127.0.0.1#15354`（`chinadns-ng`），完全保留与 LuCI `filter_proxy_ipv6` 开关的联动及本地补丁归档。
