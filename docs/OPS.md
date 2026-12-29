# ArmWall 运维、系统调优与路由器联动手册

> **覆盖范围**：Armbian 旁路主机系统级调优（`.217` `armv7l` / `.233` `aarch64`）、上游主路由 `192.168.10.1` PassWall 联动改造（`ImmortalWrt 21.02` + `luci-app-passwall 4.68` + `chinadns-ng` + `dnsmasq` + `odhcpd`）以及常用排障诊断命令。  
> **关联文档**：[文档首页](../README.md) · [架构与性能基准总览](ARCHITECTURE.md) · [线上故障复盘归档](INCIDENTS.md)

---

## 目录

- [一、Armbian 宿主机网络与内核调优（Phase 1，`.217` & `.233` 已落地）](#一armbian-宿主机网络与内核调优phase-1217--233-已落地)
- [二、上游路由器 PassWall 联动改造（`192.168.10.1`）](#二上游路由器-passwall-联动改造192168101)
- [三、升级 `luci-app-passwall` 后的补丁核对清单](#三升级-luci-app-passwall-后的补丁核对清单)
- [四、备份与回滚速查](#四备份与回滚速查)
- [五、ArmWall 与路由器常用诊断命令速查](#五armwall-与路由器常用诊断命令速查)
- [六、普通路由器旁路由高可用与断网容灾评估（待落地存档）](#六普通路由器旁路由高可用与断网容灾评估待落地存档)

---

## 一、Armbian 宿主机网络与内核调优（Phase 1，`.217` & `.233` 已落地）

### 1.1 内核网络参数持久化（`/etc/sysctl.d/99-zz-armwall-net.conf`）

文件名采用 **`99-zz-` 前缀**，确保按字典序晚于 `99-sysctl.conf`（指向 `/etc/sysctl.conf`）和 `99-custom-tuning.conf` 加载，防止开机后被原有低 `rmem_max`/`wmem_max` 覆盖：

```ini
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 8388608          # .217 (983 MiB RAM) 使用 8 MiB；.233 (1.8 GiB RAM) 使用 16777216 (16 MiB)
net.core.wmem_max = 8388608          # .233 为 16777216
net.ipv4.tcp_rmem = 4096 131072 8388608
net.ipv4.tcp_wmem = 4096 16384 8388608
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_fastopen = 3
```

> **重要警告（`.233` 运行时重载）**：`.233` 的 `/etc/sysctl.conf` 包含 `net.ipv6.conf.all.disable_ipv6 = 1`（开机后由 `NetworkManager` 对 `eth0` 放开 IPv6）。因此**在线下发或调整调优文件时，只能执行 `sysctl -p /etc/sysctl.d/99-zz-armwall-net.conf`，严禁执行 `sysctl --system`**，否则会瞬间清除 `.233` 的全局 IPv6 地址。

### 1.2 网卡中断均衡（RPS/XPS）、CPU 调频与闲置服务清理

| 设备 | 网卡硬中断与 RPS/XPS 配置 | CPU 调频策略 | 其它清理 |
| :--- | :--- | :--- | :--- |
| **`.217`**（4 核 Cortex-A5） | `eth0` IRQ 42 独占 `CPU0`。通过 `/usr/local/sbin/armwall-net-tune.sh` + `armwall-net-tune.service` 开机设置 `rx-0/rps_cpus = e`（避开 CPU0 分散至 CPU1–3）、`tx-0/xps_cpus = f` | 同脚本将 `policy*/scaling_governor` 设为 `performance`（原 `schedutil` 会降至 96 MHz） | 已确认无活动连接后执行 `systemctl disable --now naiveproxy.service`（独立 `:1080`），释放 ~6.6 MiB 内存并关闭未鉴权端口 |
| **`.233`**（8 核 S912） | `eth0` IRQ 30 位于 CPU3，Armbian 自带已是最优 **`rps_cpus = f3` / `xps_cpus = f3`**，保持原值勿覆盖 | 备份至 `/etc/default/cpufrequtils.bak-20261212`，设 `GOVERNOR="performance"` 并写入 `policy0` 与 `policy4`（温度约 `41°C`） | — |

### 1.3 日常协议与链路编排建议

- 在运营商存在明显 UDP/QUIC QoS 限速的网络环境中（`.217` 实测 QUIC 仅 `0.12–0.25 Mbps`），NaiveProxy 节点统一使用 **`https`（HTTP/2 over TCP）**。
- 链式代理场景下，确保前置与落地端均优先支持并协商 **ChaCha20-Poly1305**，避免在无 AES 硬件加速的 ARM 上出现双层软件模拟 AES 降速。

---

## 二、上游路由器 PassWall 联动改造（`192.168.10.1`）

当主路由（ImmortalWrt `21.02-SNAPSHOT`、`luci-app-passwall` 4.68、`chinadns-ng`、`dnsmasq` 2.85、`odhcpd`）以 SOCKS5（`:11080`）把局域网流量交给 ArmWall 时，已落地以下 6 项路由器侧改造：

### 2.1 修复 IPv6 TProxy 无监听者：`ipt2socks` 增加 `-B ::`

- **背景**：`ipt2socks 1.1.3` 默认 `-b 0.0.0.0` 仅在 IPv4 与 `[::1]` 监听，开启 `ipv6_tproxy='1'` 后发往 `[::]:1041` 的非国内 IPv6 TCP 会被丢弃。
- **改动**：将 `/usr/share/passwall/app.sh` 中 3 处 `ipt2socks` 启动参数补齐 `-B ::`：
  ```sh
  cp /usr/share/passwall/app.sh /usr/share/passwall/app.sh.bak-20261103-1326
  sed -i 's/-b 0\.0\.0\.0 -s/-b 0.0.0.0 -B :: -s/' /usr/share/passwall/app.sh
  sh -n /usr/share/passwall/app.sh && /etc/init.d/passwall restart
  ```

### 2.2 丢弃境外 UDP 443 与放开全端口 TCP 重定向

- **背景**：NaiveProxy 无法中继 UDP，且需覆盖 GMS/FCM（`5228–5230`）与 `8443` 等端口；对非国内 IP 丢弃 UDP 443 可促使应用秒级回落 TCP，不影响国内 QUIC。
- **配置**：
  ```sh
  cp /etc/config/passwall /etc/config/passwall.bak-20261103-1342
  uci set passwall.@global_forwarding[0].udp_proxy_drop_ports='443'
  uci set passwall.@global_forwarding[0].tcp_redir_ports='1:65535'
  uci commit passwall && /etc/init.d/passwall restart
  ```
- **注意**：仅当后续切换为支持 UDP 的节点并显式开启 PassWall UDP 代理时，才按需取消 `udp_proxy_drop_ports='443'`。

### 2.3 按 MAC 源地址放行旁路网关（防直连回环风暴）

- **背景**：在 `bypass_cn` 模式下，ArmWall 走 `direct` 出站的非大陆或动态 IPv6 流量会被路由器 `PSW` 链再次 TProxy 打回 `:11080` 形成死循环。按 `.217`/`.233` 的 **MAC 地址** 在 PassWall 添加 `disable` ACL 规则，可同时覆盖 IPv4 `iptables` 与 IPv6 `ip6tables` 且不受 SLAAC 地址变更影响：
  ```sh
  cp /etc/config/passwall /etc/config/passwall.bak-20261119-1320
  uci set passwall.@global[0].acl_enable='1'
  # acl_rule（备注: ArmWall旁路网关直连）：sources = '<.217 MAC> <.233 MAC>'
  # tcp_proxy_mode='disable' udp_proxy_mode='disable'
  # tcp_proxy_drop_ports='disable' udp_proxy_drop_ports='disable'
  ```

### 2.4 `dnsmasq` 精细分流 `ip6.arpa` 反向解析

- **背景**：中国移动 DNS 无法正常递归境外 `ip6.arpa`，导致 `chinadns-ng` 公平模式卡死；而 `dnsmasq 2.85` 在设置任意域名定向规则后会使对应域的 `bogus-priv` 失效，因此**必须同步为私有 IPv6 段保留本地应答**：
  ```sh
  cp -p /etc/config/dhcp /etc/config/dhcp.bak-20261110-0834
  uci add_list dhcp.@dnsmasq[0].server='/ip6.arpa/119.29.29.29'
  uci add_list dhcp.@dnsmasq[0].server='/ip6.arpa/223.5.5.5'
  uci add_list dhcp.@dnsmasq[0].server='/d.f.ip6.arpa/'     # ULA fd00::/8 本地应答
  uci add_list dhcp.@dnsmasq[0].server='/8.e.f.ip6.arpa/'   # fe80::/10 本地应答
  uci add_list dhcp.@dnsmasq[0].server='/9.e.f.ip6.arpa/'
  uci add_list dhcp.@dnsmasq[0].server='/a.e.f.ip6.arpa/'
  uci add_list dhcp.@dnsmasq[0].server='/b.e.f.ip6.arpa/'
  uci commit dhcp && /etc/init.d/dnsmasq restart
  ```

### 2.5 双层路由 IPv6 前缀变更自愈（方案 1A + 方案 2B）

- **方案 1A（关闭 LAN 有状态 DHCPv6 `/128`，改纯 SLAAC + 无状态 DHCPv6）**：消除更换前缀后 `NetworkManager` 仍以旧 `/128` 选源而被路由器 ICMPv6 Type 1 Code 5 拒包的问题：
  ```sh
  cp -a /etc/config/dhcp /etc/config/dhcp.bak-20261125-0816
  uci set dhcp.lan.ra='server' dhcp.lan.dhcpv6='server' dhcp.lan.dhcpv6_na='0' dhcp.lan.dhcpv6_pd='0' dhcp.lan.ra_management='0'
  uci delete dhcp.lan.ra_flags && uci add_list dhcp.lan.ra_flags='other-config'
  uci delete dhcp.lan.ndp
  uci commit dhcp && /etc/init.d/odhcpd restart
  ```
- **方案 2B（`/usr/bin/check_ipv6.sh` v2 + `/etc/hotplug.d/iface/95-check-ipv6`）**：实时比对 WAN SLAAC 与 PD `/60` 前缀一致性，并用 `2400:3200::1`、`2400:3200:baba::1`、`2409:8088::a` 做真实 LAN 出站探活（恢复后二次确认、连续 3 次失败熔断、`COOLDOWN=300`）；`wan6 ifupdate` 事件延迟 5 秒异步自愈。

### 2.6 补全非大陆域名 IPv6（AAAA）过滤，兼容纯 IPv4 出口节点

- **背景**：PassWall 4.68 `filter_proxy_ipv6='1'` 下 `chinadns-ng -N=gt` 会漏放 `tag:none` 域名（`ip.sb`、`www.cloudflare.com`、`log.tailscale.com` 等）且 `proxy_host` 直走 `127.0.0.1#15353` 绕过过滤（禁用全局 `filter_aaaa='1'` 以免误杀纯 IPv6 节点域名）。
- **改动**：`/usr/share/passwall/app.sh` 改为 `_no_ipv6_rules="gnt"`、用 `awk` 从临时 `chinadns_chnlist` 剔除 `proxy_host` 并追加到 `chinadns_gfwlist`、传 `-CHINADNS_FILTER_IPV6`；`/usr/share/passwall/helper_dnsmasq_add.lua` 在开启开关时将 `proxy_host` 指向 `127.0.0.1#15354`（`CHINADNS_DNS`）。完整本地归档位于 `../router/backup_192.168.10.1_20261201/` 与 `../router/passwall-ipv4-filter-20261201/`（含 `passwall-chinadns-gnt.patch`）。

---

## 三、升级 `luci-app-passwall` 后的补丁核对清单

| 组件 / 文件 | 升级后是否被覆盖 | 处理方式 |
| :--- | :---: | :--- |
| `/usr/share/passwall/app.sh` | **会被覆盖** | 核对新版是否已带 `ipt2socks -B ::` 与 `-N=gnt`；未自带时按上述与 `passwall-chinadns-gnt.patch` 补入 |
| `/usr/share/passwall/helper_dnsmasq_add.lua` | **会被覆盖** | 按 `passwall-chinadns-gnt.patch` 对照合入 `-CHINADNS_FILTER_IPV6` 联动逻辑 |
| `/etc/config/passwall`、`/etc/config/dhcp` | **通常保留** | 核查 `tcp_redir_ports`、`udp_proxy_drop_ports`、MAC ACL、`ip6.arpa` 与 `dhcp.lan.dhcpv6_na='0'` |
| `/usr/bin/check_ipv6.sh`、`95-check-ipv6` | **保留** | 执行 `/usr/bin/check_ipv6.sh --status` 核对 `/60` 一致性与出站探活 |

---

## 四、备份与回滚速查

| 改动项 | 备份路径 | 回滚命令 |
| :--- | :--- | :--- |
| `.217` 宿主机 Phase 1 调优 | — | `systemctl disable --now armwall-net-tune.service && rm -f /etc/sysctl.d/99-zz-armwall-net.conf` |
| `.233` 宿主机 Phase 1 调优 | `/etc/default/cpufrequtils.bak-20261212` | `rm -f /etc/sysctl.d/99-zz-armwall-net.conf && cp -a /etc/default/cpufrequtils.bak-20261212 /etc/default/cpufrequtils && systemctl restart cpufrequtils` |
| 路由 `ipt2socks -B ::` | `/usr/share/passwall/app.sh.bak-20261103-1326` | `cp /usr/share/passwall/app.sh.bak-20261103-1326 /usr/share/passwall/app.sh && /etc/init.d/passwall restart` |
| 路由 QUIC 443 / 全端口 TCP | `/etc/config/passwall.bak-20261103-1342` | `cp /etc/config/passwall.bak-20261103-1342 /etc/config/passwall && /etc/init.d/passwall restart` |
| 路由 MAC ACL | `/etc/config/passwall.bak-20261119-1320` | `cp /etc/config/passwall.bak-20261119-1320 /etc/config/passwall && /etc/init.d/passwall restart` |
| 路由 `dnsmasq` `ip6.arpa` 分流 | `/etc/config/dhcp.bak-20261110-0834` | `cp /etc/config/dhcp.bak-20261110-0834 /etc/config/dhcp && /etc/init.d/dnsmasq restart` |
| 路由 LAN 纯 SLAAC（方案 1A） | `/etc/config/dhcp.bak-20261125-0816` | `cp -a /etc/config/dhcp.bak-20261125-0816 /etc/config/dhcp && /etc/init.d/odhcpd restart` |
| 路由 IPv6 巡检 v2 & 热插拔（2B） | `/usr/bin/check_ipv6.sh.bak-20261125-0816` | `rm -f /etc/hotplug.d/iface/95-check-ipv6 && cp -a /usr/bin/check_ipv6.sh.bak-20261125-0816 /usr/bin/check_ipv6.sh && chmod 755 /usr/bin/check_ipv6.sh` |
| 路由 `app.sh`/`helper_dnsmasq_add.lua` | 本地 `../router/backup_192.168.10.1_20261201/` | 还原两文件并执行 `/etc/init.d/passwall restart` |

---

## 五、ArmWall 与路由器常用诊断命令速查

### 5.1 手动在 ArmWall 主机执行 `--write-config`

重启 `armwall` 服务**不会**自动重写运行配置；手动触发再生时**必须按 systemd unit 顺序先设默认环境变量，再读取 `/etc/armwall/armwall.env`**（漏掉 `ARMWALL_TPROXY=1` 会丢失 `tproxy-in`）：

```sh
set -a
ARMWALL_LISTEN=127.0.0.1:8080
ARMWALL_PROXY_PORT=11080
ARMWALL_TPROXY=1
ARMWALL_TPROXY_PORT=11081
[ -f /etc/armwall/armwall.env ] && . /etc/armwall/armwall.env
set +a
armwall --write-config
```

### 5.2 路由器与代理链路核查

```sh
# 路由器 IPv6 TProxy / DNS / 前缀监控
netstat -lnp | grep ':1041'
ip6tables -t mangle -L PSW -v -n | grep -E 'TPROXY|chnroute6|RETURN'
time nslookup 2606:4700:4700::$(printf '%x:%x' $RANDOM $RANDOM) 127.0.0.1
/usr/bin/check_ipv6.sh --status && ubus call dhcp ipv6leases

# ArmWall 域名模式 vs 裸 IP 模式（模拟 PassWall TProxy 转 IP）
curl -s -o /dev/null -w 'code=%{http_code} t=%{time_total}s\n' -x socks5h://HOST:11080 https://play.googleapis.com/generate_204
curl -s -o /dev/null -w 'code=%{http_code} t=%{time_total}s\n' -x socks5://HOST:11080  https://play.googleapis.com/generate_204

# 外部 Naive 桥接配置与 SRS 规则校验
grep -l host-resolver-rules /etc/armwall/naive/*.json 2>/dev/null || true
sing-box rule-set decompile --output /tmp/geosite-cn.json /var/lib/armwall/rules/geosite-cn.srs

# 统计 sing-box 入站协议与日志（需临时切 info 级别）
L=/var/log/armwall/sing-box.log
grep -cE 'inbound connection to \[' "$L"
grep -c 'packet connection' "$L"
grep -E 'inbound connection to' "$L" | awk '{print $NF}' | grep -cE '^[0-9.]+:'
```

> **提示**：PassWall 开启 `accept_icmp='1'` / `accept_icmpv6='1'` 时会由路由器代答非大陆 IP 的 ICMP（表现为固定 `~0.5ms / TTL 64`）。**节点真实连通性请以 Web 面板 `TCP` / `URLTest` 及「系统管理 → 连通性诊断」为准。**

### 5.3 SOCKS5 UDP ASSOCIATE 无依赖 Python 探针

```python
import socket, struct

def udp_assoc(proxy, port, dst="8.8.8.8", dport=53):
    t = socket.create_connection((proxy, port), timeout=6)
    t.settimeout(6)
    t.sendall(b"\x05\x01\x00")
    assert t.recv(2) == b"\x05\x00"
    t.sendall(b"\x05\x03\x00\x01" + b"\x00" * 4 + struct.pack(">H", 0))
    r = t.recv(64)
    if r[1] != 0:
        return f"REJECTED rep={r[1]}"
    relay = (socket.inet_ntoa(r[4:8]), struct.unpack(">H", r[8:10])[0])
    if relay[0] == "0.0.0.0":
        relay = (proxy, relay[1])
    q = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07gstatic\x03com\x00\x00\x01\x00\x01"
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(5)
    u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", dport) + q, relay)
    try:
        return f"UDP WORKS {len(u.recvfrom(4096)[0])} bytes"
    except socket.timeout:
        return "NO REPLY"
```

---

## 六、普通路由器旁路由高可用与断网容灾评估（待落地存档）

> **适用前提**：上游主路由为普通家用路由器（无 SSH/Telnet 权限，仅可配置 DHCP 默认网关与 DNS），且不考虑逐台手动修改内网设备网关。

### 6.1 两类故障边界

| 故障类型 | 典型场景 | 现有风险 | 单机架构物理上限 |
|---|---|---|---|
| **A 类（软件层）** | `sing-box` 崩溃、配置失效、节点全挂、TPROXY 规则异常 | [`gateway.sh`](../gateway.sh) 的 `inet armwall` TPROXY 规则常驻且未与 `sing-box` 存活联动，进程退出后流量仍被劫持至无监听的 `:11081`（Fail-Closed 断网） | 可通过本机看门狗自愈降级直连 |
| **B 类（整机级）** | Armbian 宿主机断电、死机、系统盘损坏、误重启卡死、网线脱落 | 内网设备持续向失效网关 IP 发送 ARP 请求直至超时断网 | **单机在物理上无法自愈**（普通路由器无主动探测与动态切换 DHCP 能力） |

### 6.2 候选方案对比评估

1. **方案 1（首选）：双机 Keepalived（VRRP 单播模式）虚拟网关 VIP**
   - **架构拓扑**：利用现有双机（`.233` 主节点 MASTER + `.217` 备节点 BACKUP）组成 VRRP 双机热备，对外暴露统一虚拟网关 IP（VIP，例如 `192.168.10.250`，避开主路由 DHCP 池）。普通路由器只需一次性将 DHCP 默认网关（及需要的 DNS）指向该 VIP。
   - **故障切换机制**：Keepalived 定时探测 `armwall-sing-box` 进程、监听端口及基础连通性；当主节点断电/死机/进程持续异常时，备节点在 **2~3 秒** 内接管 VIP 并广播免费 ARP（Gratuitous ARP）刷新路由器与终端 ARP 缓存，局域网设备无需重连 Wi-Fi 或等待 DHCP 续租即可恢复上网。
   - **备机（`.217`）两种定位**：
     - **全功能热备**：同步部署 ArmWall 节点与分流配置，切换后继续提供完整代理与分流；
     - **极简直连兜底**：仅启用内核转发 + 回退路由 `MASQUERADE`（SNAT），专注“不断网优先”，避免与主机共担代理软件或配置变更风险。
   - **实施要点与防坑清单**：
     - **必须启用 VRRP 单播（`unicast_peer`）**：大量家用路由器或无线桥接会丢弃 `224.0.0.18` VRRP 组播包导致双主脑裂，单播可规避。
     - **DNS 一致性**：若普通路由器同时将 DHCP DNS 指向 VIP，主备两机均需监听 `:53`（极简兜底模式可用轻量 `dnsmasq` 转发至公共 DNS）；若路由器下发公共 DNS，则切换几乎零依赖。
     - **防抢占抖动**：建议启用 `nopreempt` 或设置 `preempt_delay`，防止主节点刚开机或网络未稳定时反复夺回 VIP 引发短暂丢包。
     - **IPv6 边界**：VRRP 主要托管 IPv4 VIP；若需 IPv6 旁路由同样高可用，需另评估 RA 路由优先级与通告控制（普通家用光猫/路由器下 IPv6 通常直接由主路由下发 RA）。

2. **方案 2（基础加固，建议叠加）：ArmWall 本机 TPROXY Fail-Open 看门狗**
   - **机制**：守护进程监控 `armwall-sing-box.service` 与 `:11081` 端口存活；当连续多次健康检查失败且 `systemd` 重启无法恢复时，自动挂起 `inet armwall` TPROXY 劫持，保留内核 `ip_forward=1` 并对单臂转发回主路由器的流量做 `MASQUERADE`（防止非对称路由被主路由或终端丢包），让内网退回直连；待 `sing-box` 恢复后自动 `armwall-gateway restore`。
   - **评估结论**：低成本、可纳入 ArmWall 自身能力，能彻底消除软件误操作导致的整网断流；但无法覆盖 B 类整机断电/死机故障。

3. **方案 3（不推荐）：关闭主路由 DHCP，改由双机提供短租期 DHCP**
   - 客户端在租期过半（T1）前不会主动续租，中断时长仍在分钟级，且双 DHCP 地址池协调与静态租约管理复杂度高，体验显著劣于 VRRP VIP。

4. **方案 4（远期硬件替代）：更换 OpenWrt 主路由结合健康探测策略路由**
   - 主路由主动探测旁路健康度，失效自动切回主路由 WAN 出口；当前无 OpenWrt / SSH 权限前提下不可行。

### 6.3 三层容灾演进参考

| 容灾层次 | 机制 | 覆盖范围 | 当前状态 |
|---|---|---|---|
| **第 1 层（节点级）** | ArmWall 内置熔断器故障转移（`failover`） | 单个或一组代理节点失效 | **已内置** |
| **第 2 层（进程级）** | 本机 TPROXY Fail-Open 看门狗（方案 2） | `sing-box` 崩溃 / 配置报错 / 端口不可用 | 待后续立项 |
| **第 3 层（整机级）** | `.233` + `.217` Keepalived VRRP 单播 VIP（方案 1） | 宿主机断电 / 死机 / 重启 / 网卡离线 | 待后续立项 |
