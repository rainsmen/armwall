# Changelog

All notable changes to ArmWall will be documented in this file.

## [Unreleased]

## [0.9.3-beta.1] - 2026-12-31

### Fixed
- **Self-update watchdog, single completion authority, and complete rollback**: iterate raw service names line-by-line in the watchdog script; enforce strict post-restart verification (active service, new `MainPID`, non-deleted `/proc/<pid>/exe`, `--version` match, 10s stability wait, and all pre-active services); prevent premature `completed` state in `GET /api/system/update/status` and frontend polling; guard mutating routes with HTTP `409 Conflict` during install without holding `flock` across `--write-config`; stage per-task rollback bundles with SQLite `VACUUM INTO` snapshots, preserve diverged post-update databases on rollback, report rollback errors accurately, and trigger in-process rollback if watchdog launch fails.
- **Strict config import validation, store limits, and subscription node validation**: reject empty, malformed, or unknown-field import payloads in `parseConfigArchiveWithWarnings` (with legacy bare `Store` key normalization) alongside client-side JSON shape checking and change-summary confirmation; enforce store object count limits on writes; validate fetched subscription nodes and return HTTP `422` without overwriting existing nodes on failure.
- **Disabled-node dependency consistency**: count only enabled nodes in dependency validation, cascade disabled detour nodes and degraded strategy groups in `normalizeStore`, and skip under-sized groups or dangling ACL references during runtime config generation.
- **Failover actual vs desired state & read-back confirmation**: track `desired_node_id`, verify Clash API switches by read-back, surface realign/read-back failures as `degraded` with `realign_failed` events, probe the actual node carrying traffic, and show a danger banner when desired and actual nodes diverge.
- **Fresh install offline rule ordering & `ruleDataDir`**: deploy offline `.srs` rule sets before the first `--write-config` and service restarts in `install.sh`, resolve rule-set paths from `ruleDataDir`, and rewrite remote-rule configs in `bootstrapRules` when local `.srs` files exist.
- **Sole failover backup switch confirmation**: require explicit confirmation (`409` / `confirm_disable_failover`) before switching away to the sole enabled failover backup node.
- **In-place subscription ordering & partial batch refresh**: preserve manual node slots in place during subscription refresh; return HTTP `207 Multi-Status` with per-subscription results on partial batch refreshes and offer one-click retry of failed subscriptions in the Web UI.

### Changed
- **Runtime config & SQLite write efficiency**: skip redundant `writeConfig` when runtime configs are unchanged and present; use row-level diff SQLite persistence (`saveStoreDiff`) with monotonic revision tracking.
- **Web UI responsiveness**: patch `.node-failover-slot` badges in place during 15s polling (deferred while dragging or while a row menu is open), and chunk batch node latency testing with `AbortController` cancellation and incremental updates.
- **CI, cache busting & beta release automation**: bumped static asset query strings to `v=20261231-1`, added `node tests/frontend-behavior-test.mjs` to CI, and updated `.github/workflows/release.yml` to automatically pass `--prerelease` for hyphenated pre-release tags.

## [0.9.2-dev] - 2026-12-29

### Added
- **In-panel online self-update (`self_update.go`, `self_update_task.go`)**: check GitHub Releases (with optional pre-release toggle), verify `SHA256SUMS` and ELF architecture, extract safely, run transactional backup/install with automatic rollback on failure, launch a detached `systemd-run` restart watchdog, and expose async task APIs (`POST /api/system/update/apply` returning `202 Accepted` and `GET /api/system/update/status`).
- **Node list failover backup order badges**: displays ordered `备用 1`, `备用 2`, ... badges (`.pill.blue`) in「节点管理」for configured failover backup nodes, and `当前(备用 N)` when failover has hot-switched to that backup node.
- **Regression tests**: added `audit_fix_test.go`, `self_update_test.go`, `tests/frontend-behavior-test.mjs`, and state-commit rollback coverage in `tests/gateway-test.sh`.

### Fixed
- **SQLite connection leak & revision monotonicity**: close `*sql.Rows` before returning on corrupted node payloads in `loadDB()`; compute `revision` monotonically from the database inside the write transaction (`saveDBPtr`) and return committed store snapshots on import/restore.
- **Node/strategy/failover/ACL consistency & restorable backups**: add `StrategyGroup.Disabled` so degraded strategy groups remain restorable without being emitted to runtime config; refuse manual deletes/disables that would break enabled failover, strategy groups, or ACL rules with `409 Conflict`; support warning-based degradation on import/restore (`parseConfigArchiveWithWarnings`).
- **Failover primary-as-backup validation**: reject failover configs where the only enabled backup is the current primary node (`countEffectiveFailoverBackups`), filter out the primary node in the picker UI, and warn if an existing draft includes it.
- **Rule rollback ordering**: restore replaced `.srs` rule files before reloading `sing-box` on rollback (`persistStoreWithRuleRollback`), cover `bootstrapRules`, and remove stale `.bak.absent` markers.
- **Failover status & banner**: prevent read-only `GET /api/failover/status` from overwriting `stopped` with `healthy`; prioritize `stopped` and `all_down` banners over `failed_over` and hide the failback button while stopped.
- **Strict UDP detour validation**: require every enabled member of a strategy group used as a landing detour to support UDP relay (`udpOutboundAnyCannotRelay`), and validate all detours when enabling a single node.
- **Self-update frontend verification**: poll task status and strictly verify `/api/state` version matches target version before reporting success; surface `failed`/`rolled_back` outcomes and post-restart proxy service warnings; resume active update tracking after tab refresh.
- **Gateway atomic state commit**: atomically write `gateway.state` via `mktemp + chmod + mv -f` before reporting success, and roll back newly added routes, rules, and previous nftables table on write failure.
- **Failover backup list invisible due to duplicate DOM ID**: renamed picker list ID to `failoverBackupPickerList` and added `TestEmbeddedIndexHTMLHasUniqueIDs`.
- **Build & cache busting**: added `|| exit 1` to `Makefile` check loops, wired `tests/frontend-behavior-test.mjs` into `make test`, and bumped static asset query strings to `v=20261229-1`.

## [0.9.0] - 2026-12-12

### Added
- **Chain proxy (`Detour`) support**: any outbound node can chain through an upstream node or strategy group (`Detour`), with DFS loop & max-depth (≤ 4) validation, recursive `udpOutboundCannotRelay` protection, `detour`/`domain_resolver` mutual exclusion, first-hop-only node bypass rules, two-stage backup import validation, and cascade leak protection (`409 Conflict` on delete/disable of referenced front hops; `normalizeStore` auto-disables orphaned downstream nodes).
- **5 additional outbound protocols & parsers**: added `socks`/`socks5` (optional auth + `DisableUDP`), `http`/`https` (optional TLS + `HTTPVersion` reservation for sing-box 1.15+), `snell` (v4/v6), `tuic` (v5), and `ssh` (`PrivateKey`/`PrivateKeyPassphrase` masked in `/api/state` and restored on `******` updates), with share-link import for `socks://`, `http(s)://`, and `tuic://`.
- **Dual-engine NaiveProxy outbound (`with_naive_outbound` + fallback toggle)**: detects `with_naive_outbound` in `sing-box` (`sing-box` 1.14.9+ verified) and defaults to native `type: "naive"` outbounds (with `domain_resolver: "direct-dns"`, minimal TLS, and native `detour`, eliminating external worker processes and loopback overhead); adds `prefer_external_naive` setting (`POST /api/settings`) and Web UI toggle in「服务与组件」to switch to external `naive` processes (and Path B `12500+` bridging) on demand.
- **Dual-track Naive landing chaining (external engine)**: Path A (`http` + TLS + `detour` directly to Caddy `forwardproxy`) and Path B (`direct` inbound on persistent `12500+` bridge port placed at the top of `route.rules` + external `naive` `host-resolver-rules` `MAP <sni> 127.0.0.1`, paired with bridge-aware health checks in `naive-supervisor.sh`).
- **Web UI P0–P2 upgrade (`web/js/ui.js`)**: auto/light/dark theme switcher, viewport-clamped searchable pickers (fixing Overview dropdown top clipping), slide-over node/ACL/strategy edit drawers, custom confirm & token modals, floating row `···` action menu, unified 2-column 3-section Routing & DNS form layout with disabled-DNS visual indicator, routing subtabs, colored log toolbar, and responsive mobile card layout.

### Changed
- **Whole-row drag-and-drop node ordering (`web/js/drag.js`)**: holding any non-interactive area of a node row initiates drag reordering (desktop & touch) alongside existing `⋮⋮` handles and arrow buttons.
- **Documentation consolidation**: merged architecture/proposals/reviews/non-AES ARM performance benchmarks, Phase 1 Armbian host tuning + router PassWall ops, and 7 historical incident reports into three evergreen docs: `docs/ARCHITECTURE.md`, `docs/OPS.md`, and `docs/INCIDENTS.md`.

## [0.8.0] - 2026-11-25

### Added
- **Background automatic failover with ordered backups and optional auto-failback** (`POST /api/failover`, `GET /api/failover/status`, `POST /api/failover/check`, `POST /api/failover/failback`, Dashboard「自动故障转移」面板): periodically probes the active node via Clash API URLTest, hot-switches zero-downtime through a managed `failover-auto` selector (`Primary -> Backup 1 -> Backup 2 -> ...`) after consecutive failures, skips unreachable backups, keeps probing the original primary node when `auto_failback` is enabled, and smoothly switches back after consecutive recovery successes.
- **Automatic proxy node bypass rules**: `config()` inserts `direct` rules (and `direct-dns` DNS rules) for enabled nodes' public server IPs/hostnames (plus NaiveProxy relay SNIs, excluding Reality / third-party spoofed SNIs) to prevent self-loop storms in `global` and `bypass_cn` modes.

### Fixed
- **DNS hijack rule inverted all non-DNS traffic**: changed `{"protocol": "dns", "ip_cidr": ..., "invert": true, "action": "hijack-dns"}` to a `logical` `and` rule so only `ip_cidr` is inverted, preventing normal HTTPS/TCP connections from hanging when `dns.hijack` is enabled.
- **Proxy outbound `domain_resolver` deadlock during failover**: proxy outbounds now resolve their own upstream server hostname via `direct-dns` (while `route.default_domain_resolver` and `dns.final` remain `remote-dns`), preventing backup node probing/dialing from deadlocking on `remote-dns` when the primary node fails.
- **Expanded built-in forced-proxy Google Play domains**: added `googleapis.cn`, `xn--ngstr-lra8j.com`, and `connectivitycheck.gstatic.com` to `defaultForceProxyDomainSuffixes`.
- **Node ping test**: added `-n` (disable reverse PTR lookup), send 3 packets with a 5-second timeout, and parse average RTT from ping output; added UI tooltip noting upstream routers may answer ICMP directly.
- **Static directory listing & HTTPS redirect hardening**: blocked `/static/` directory listing paths ending with `/` (404), enforced HTTPS on download redirects, passed `ARMWALL_PROXY_PORT` to `armwall-update-core` in `install.sh`, and set `LimitNOFILE=65535` on `armwall-sing-box.service`.
- **NaiveProxy relay nodes failed with `ERR_PROXY_CERTIFICATE_INVALID`.** A naive node whose TLS SNI differs from its server address (for example a share link `naive+https://user:pass@relay.example:4435?sni=origin.example`) had the SNI stored but dropped when the NaiveProxy client config was generated, so the client connected with the relay hostname as SNI and rejected the certificate. The proxy URL now uses the SNI and a `host-resolver-rules` entry (`MAP <sni> <server>`) sends the connection to the server address, the same as mobile clients. Ping and TCP tests passed while URL tests failed, because only the URL test goes through TLS.
- The 「跳过证书验证」 flag had no effect on NaiveProxy nodes: neither the naive client nor sing-box's naive outbound can skip certificate verification. The checkbox is now disabled for NaiveProxy with an explanation; adding or editing a NaiveProxy node with the flag is rejected; share-link import, subscription refresh and backup restore clear the flag (link import reports how many were cleared).

### Changed
- The TLS SNI field is shown for NaiveProxy nodes. A NaiveProxy server address must be a hostname or IP address and the SNI must be a hostname.
- Nodes that already have a different SNI get the corrected NaiveProxy config when the installer upgrade runs `armwall --write-config`, or on the next configuration change.

## [0.7.0] - 2026-11-04

### Added
- **Drag-and-drop node ordering.** Hold the ⋮⋮ handle of a node row and drag it to a new position; the order is saved on release and does not restart any service. Pointer Events are used, so it works with a mouse and on touch screens; the page scrolls when the pointer is held near the top or bottom edge, and Esc cancels a drag. With a search or filter active only the visible nodes are reordered and hidden nodes keep their positions. The 上移/下移 buttons remain.
- **Change the admin token from the Web UI** (「系统管理」→「管理 Token」, `POST /api/auth/token`). The current token must be entered again; the new token needs at least 8 characters from letters, digits and `-_.~@%+=:,!^*()[]{}/?` (characters that systemd's `EnvironmentFile` parser treats specially are rejected). It is written atomically to `/etc/armwall/armwall.env` (mode 0600, other lines kept) and takes effect immediately without a restart; the old token stops working at once.

### Changed
- The minimum token length is now 8 characters, both for the Web UI and for `ARMWALL_TOKEN` in the env file. The installer no longer replaces an existing token of 8 to 15 characters on upgrade.
- 「按延迟排序」 now cycles 低→高 / 高→低 / 保存的顺序 and only changes the displayed order; dragging and 上移/下移 are disabled while it is active.
- Stopping the proxy service and enabling or disabling the transparent gateway now ask for confirmation. The gateway LAN/WAN fields are empty by default and the gateway script detects the interfaces, instead of both defaulting to `eth0`.
- Long operations (subscription, rule and core updates) show 「更新中...」 on their button.

### Fixed
- A rejected token no longer reopens the token prompt every 15 seconds: concurrent requests share one prompt, background polling never prompts, and polling pauses until a user action succeeds with a valid token. Previously cancelling the prompt (or clicking 「清除 Token」) made the page unusable and could trip the authentication failure limit.
- A temporary delay sort could be saved as the permanent node order by the next 上移/下移.
- A member chosen in a strategy-group dropdown was reset by the next status poll before 切换 was clicked.
- Node checkboxes were cleared by every search, filter change or test result. Selection is now kept; batch actions apply to the selected nodes that are currently visible.
- Double-clicking a save button or a form submit could create duplicate nodes, subscriptions, strategy groups or ACL rules.
- Opening a node editor could overwrite a password or UUID typed before the stored credentials finished loading.
- A failure to load the log when opening the 「运行日志」 view was not reported.

### Internal
- Outbound option lists for the TCP/UDP selectors, ACL editor and ACL table come from one builder; the log export uses the shared download helper.

## [0.6.1] - 2026-11-03

### Fixed
- **Forced-proxy domains are now also resolved by the remote resolver.** Several of them (`www.gstatic.com`, `*.googleapis.com`) are listed in `geosite-cn`, and the domestic resolvers of a typical Chinese uplink answer them with nothing at all, so every lookup waited for its own timeout. The forced domain suffixes now precede the China rule in `dns.rules` and are routed to `remote-dns`.
- **The DNS hijack rule no longer intercepts queries addressed to a well-known public resolver.** The rule now inverts a list of public resolvers (`8.8.8.8`, `1.1.1.1`, `223.5.5.5`, …), so plaintext DNS to some other address is still hijacked for the transparent gateway, while an upstream gateway that sends its own upstream queries through this proxy (an OpenWrt router running passwall with `dns_mode=dns2tcp`, for example) keeps its own resolver. Previously every such query was answered from here, and a name that the domestic resolver could not resolve broke for the whole LAN behind that gateway: `*.gstatic.com` stopped resolving for clients and for ArmWall's own lookups until the hijack was disabled.

### Changed
- A test assertion on the generated DNS rules is no longer index based, so adding resolver rules does not break it.

## [0.6.0] - 2026-11-03

### Added
- **Connectivity diagnostics** (`GET /api/diagnostics`, 「系统管理」页「连通性诊断」): probes the proxy port, a domain-mode request, an IP-destination request carrying the real SNI (resolved through a DoH query sent over the proxy, so it works even when the host resolver or external UDP 53 is broken), a SOCKS5 UDP ASSOCIATE round trip, and the host resolver; then reports the routing rules in effect (forced-proxy suffixes, China-direct), the effective TCP/UDP outbounds, whether the UDP outbound can relay UDP, and a summary of the recent log tail (connections by IPv4/IPv6/domain, UDP sessions, blocked datagrams, `outbound/direct` failures, last errors).
- **Forced-proxy domain list** (`force_proxy_domains` in the store, editable on the 「分流与 DNS」 page): domains that are always proxied before the China-direct rules. Built-in defaults cover the Google Play / Google APIs download and check-in hosts (`googleapis.com`, `clients.google.com`, `gvt1.com`, `gvt2.com`, `dl.google.com`, `www.gstatic.com`, `redirector.gvt1.com`, `redirector.c.play.google.com`). Several of these are listed in `geosite-cn`, so a domain-based China bypass used to dial them directly and black-hole Google Play updates on a censored uplink.

### Changed
- **Restarts are scoped to what actually changed**: naive is restarted only when a NaiveProxy client configuration changed, and sing-box only when the generated sing-box configuration changed (compared in canonical form, so reordering nodes no longer counts). Previously every store change restarted both services and dropped every relayed connection. Diagnostics report the effective outbounds, so a naive node that cannot relay UDP is visible instead of silently black-holing QUIC.
- **The sing-box `dns` block is always generated**, even when the DNS module (listening `dns-in`) is disabled. It contains a remote resolver (DoH through the TCP outbound) and a domestic resolver, with domestic domains routed to the domestic one. Without it sing-box fell back to the host resolver (`systemd-resolved`) for every domain it had to resolve itself, which hung for seconds behind a censored uplink.
- `route.default_domain_resolver` now points at the remote resolver instead of the domestic one. Domains that sing-box resolves for a proxy outbound previously went through the domestic resolver. Each outbound now also carries an explicit `domain_resolver` (`direct` → domestic, proxy nodes → remote).
- **China bypass split into two rules** (`geosite-cn` → direct, then `geoip-cn` → direct) so a sniffed foreign domain is no longer pulled back to direct by an IP match, and a UDP rule may sit between them.
- UDP is blocked (`{"network": "udp", "outbound": "block"}`) when the effective UDP outbound cannot relay UDP, which is always the case for naive nodes (their local SOCKS bridge rejects UDP ASSOCIATE). Clients fall back to TCP instead of waiting for a black-holed QUIC handshake; the behaviour is logged as a warning.
- Removed `dns.independent_cache`, deprecated in sing-box 1.14 and removed in 1.16.

## [0.5.0] - 2026-10-31

### Changed
- **Source split by responsibility**: `main.go` (about 4,000 lines) is now an entry point plus `models.go`, `state.go`, `subscription.go`, `rules.go`, `download.go`, `validate.go`, `config.go`, `naive.go`, `clash.go`, `runtime.go`, `webserver.go` and `api_*.go`. Function bodies were moved without modification.
- **API routing**: `/api/*` handlers are dispatched from two route tables (`unlockedAPIRoutes`, `lockedAPIRoutes`) instead of one large switch.
- **Tests**: `main_test.go` is split into per-area test files with shared helpers in `helpers_test.go`.
- **Web UI**: `web/app.js` is split into `web/js/{core,render,editors,operations,actions,main}.js`, loaded in order as classic scripts.

### Added
- `TestFrontendAPIPathsAreRouted` checks that every `/api/...` path used by the web UI has a backend route.
- README section describing the code layout.

No user-visible behavior changes: API responses on a test device are identical to v0.4.1.

## [0.4.1] - 2026-10-31

### Fixed
- **Rule updates no longer restart sing-box when content is unchanged**: `updateRule` now reports whether the file changed, and `persistStore` ignores `LastUpdated` when comparing rule settings. Previously every due rule check restarted the core and dropped LAN connections.
- **NaiveProxy supervisor**: instances are tracked by PID files instead of `pkill -f`, which also killed unrelated processes whose command line contained the config path. SIGTERM now exits immediately (stops took the full 90 s systemd timeout before).
- **Health check backoff**: probes run in parallel, and a port restarted by the health check is skipped with exponential backoff (300 s up to 1800 s) so nodes whose server is down are not restarted forever.
- **Legacy web access**: a non-loopback `ARMWALL_LISTEN` without `ARMWALL_WEB_ACCESS` now allows only loopback and private IPv4 ranges instead of every address.
- **Read-only API endpoints** (`/api/rules`, `/api/backups`, `/api/config/export`, `/api/backups/download`) no longer wait for the write lock; `/api/state` and `/api/node/get` require GET; `/api/service/status` uses a 5 s timeout.
- **Subscriptions**: node replacement shared by all three update paths keeps nodes in place; `POST /api/subscription` rejects a stale concurrent update.
- **Gateway**: dropped the unused `nft.backup` write; `100.64.0.0/10` and `169.254.0.0/16` bypass TProxy.

### Added
- `tests/naive-supervisor-test.sh`, run by `make test` and CI.

## [0.4.0] - 2026-10-29

### Added
- **Offline Rule Assets & Bootstrap**: Bundled precompiled official SRS rule sets (`geoip-cn.srs`, `geosite-ads.srs`, `geosite-cn.srs`, `geosite-proxy.srs`) into releases and `/usr/share/armwall/rules/`, supporting zero-network initial bootstrap (`--bootstrap-rules`).
- **Monotonic Revision Tracking**: Added `Revision int64` counter to `Store` and SQLite `settings` table, incrementing on every transaction commit, combined with `time.RFC3339Nano` timestamp precision to eliminate subscription update concurrency races.
- **Transport Normalization**: Added `normalizeTransport` handling `tcp`/`none` and `h2 -> http` mapping, preventing airport subscription parameter mismatches with sing-box.
- **Rule Update Optimization**: Added `bytes.Equal` content comparison during rule updates to skip redundant disk writes and core restarts when rule contents are identical; enhanced atomic rollback with `.absent` tracking.
- **Concurrency & Resource Safety**:
  - Wrapped global `proxyPort` in `sync.RWMutex` with safe accessors.
  - Added port reservation table in `assignNaivePorts` excluding SSH (22), DNS (53), Web (8080), Clash API (9090), Proxy, TProxy, and MAC ports.
  - Extended frontend batch test timeout to 180s and enhanced backend cancellation handling (`r.Context().Done()`).
- **Packaging & CI Gateways**:
  - Added `binutils` (`readelf`) to `install.sh` prerequisites.
  - Multi-script syntax verification in CI and Makefile (`for script in ...; do sh -n "$script"; done`).
  - Strict Go formatting check (`test -z "$(gofmt -l *.go)"`) and toolchain pinning to Go 1.26.10.

### Fixed
- **Frontend Subscription Creation**: Fixed `POST /api/subscription` payload deserialization 400 error by adding JSON struct tags for frontend attributes (`id`, `enabled`, `update_hours`, `last_updated`).
- **sing-box Protocol Sniffing Order**: Placed `action: sniff` at index 0 of route rules ahead of DNS hijack rules, ensuring proper TProxy protocol sniffing.
- **CSP Compliance**: Removed inline styles from `web/index.html` and migrated cursor styles to `web/styles.css`, achieving 100% CSP strict compliance.
- **Gateway Fault Tolerance**: Added automatic fallback to dynamic interface detection (`detect`) in `gateway.sh load_state` when saved network interface names become invalid.
- **Dead Code Cleanup**: Removed unused legacy functions (`updateSubscriptionsWithForceLocked`).
- **Repository Governance**: Purged precompiled binaries from Git tracking and updated `.gitignore`.
- **Documentation Consolidation**: Unified all historical audit reports and improvement plans into `docs/CONSOLIDATED-IMPROVEMENT-PLAN-2026-10-29.md`.

## [0.3.2] - 2026-10-28

### Added
- **Batch Node Testing Engine**: Support concurrent batch Ping, TCP handshake, and URLTest delay measurement via `/api/node/batch-test`.
- **Node Management UI Enhancements**:
  - One-click batch testing buttons (批量 Ping, 批量 TCP, 批量 URLTest).
  - Delay badges with dynamic latency grading (Green/Yellow/Red/Timeout).
  - Sort nodes by delay ascending or descending.
  - Transparent credential retrieval on demand via `/api/node/get`.
- **Protocol Sniffing Support**: Configured sing-box 1.14+ compatible route-level protocol sniffing (`action: sniff`).
- **Session Auth & Request Resiliency**: Added `sessionStorage` token support and `AbortController` timeout handling in Web UI.
- **SQLite Singleton Connection**: Reused long-lived database connection with WAL mode and memory cache preservation.
- **License & Security**: Added MIT License and SECURITY.md.

### Fixed
- **Transparent Gateway**: Added `ExecStop` to `armwall-gateway.service` and pre-uninstall cleanup in `uninstall.sh` to prevent network blackout.
- **Interface Detection**: Fixed single-NIC bypass gateway interface detection to filter virtual interfaces (Tailscale/Docker/Tun) and verify interface existence in kernel.
- **Concurrency Protection**: Added `coreOperationMu` locking around core updates and uploads.
- **Atomic Operations**: Used secure temporary files in `update-core.sh` and added directory sync in `writeAtomicFile`.
- **Input Validation**: Added reservation checks for node IDs, port conflict checks, and hyphen-injection prevention in ping.
- **Embedded ARM Timing**: Increased sing-box port readiness check timeout from 3s to 8s to accommodate rule set parsing on lower-power ARM boards.
- **Subscription Identity**: Preserved node ordering and user overrides across subscription refreshes.
- **Dead Code Cleanup**: Removed duplicate unreachable handler implementations.
