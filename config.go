package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"hash"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func detectDNSListenAddress() (string, error) {
	conn, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		return "", fmt.Errorf("cannot detect DNS listen address; enter the Armbian LAN IP")
	}
	defer conn.Close()
	address, _, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil || net.ParseIP(address) == nil {
		return "", fmt.Errorf("cannot detect DNS listen address; enter the Armbian LAN IP")
	}
	return address, nil
}

func dnsServerConfig(tag, raw, serverName, detour string) map[string]any {
	u, _ := url.Parse(raw)
	port, _ := strconv.Atoi(u.Port())
	server := map[string]any{"type": u.Scheme, "tag": tag, "server": u.Hostname()}
	switch u.Scheme {
	case "https":
		if port == 0 {
			port = 443
		}
		path := u.EscapedPath()
		if path == "" {
			path = "/dns-query"
		}
		server["path"] = path
		if serverName == "" {
			serverName = u.Hostname()
		}
		server["tls"] = map[string]any{"enabled": true, "server_name": serverName}
	case "tls":
		if port == 0 {
			port = 853
		}
		if serverName == "" {
			serverName = u.Hostname()
		}
		server["tls"] = map[string]any{"enabled": true, "server_name": serverName}
	default:
		if port == 0 {
			port = 53
		}
	}
	server["server_port"] = port
	if detour != "" {
		server["detour"] = detour
	}
	return server
}

type configResourceBackup struct {
	path    string
	backup  string
	existed bool
	isDir   bool
}

func copyConfigResource(src, dst string, info os.FileInfo) error {
	if info.IsDir() {
		if err := os.MkdirAll(dst, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			childInfo, err := entry.Info()
			if err != nil {
				return err
			}
			if err := copyConfigResource(filepath.Join(src, entry.Name()), filepath.Join(dst, entry.Name()), childInfo); err != nil {
				return err
			}
		}
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0750); err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, info.Mode().Perm()); err != nil {
		return err
	}
	return nil
}

func snapshotConfigResource(path, dir string) (configResourceBackup, error) {
	backup := configResourceBackup{path: path, backup: filepath.Join(dir, filepath.Base(path))}
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return backup, nil
	}
	if err != nil {
		return backup, err
	}
	backup.existed = true
	backup.isDir = info.IsDir()
	return backup, copyConfigResource(path, backup.backup, info)
}

func restoreConfigResource(backup configResourceBackup) error {
	if err := os.RemoveAll(backup.path); err != nil {
		return err
	}
	if !backup.existed {
		return nil
	}
	info, err := os.Stat(backup.backup)
	if err != nil {
		return err
	}
	return copyConfigResource(backup.backup, backup.path, info)
}

func macACLData(s Store) ([]byte, error) {
	var data strings.Builder
	for _, binding := range macACLBindings(s) {
		if binding.Port > 65535 {
			return nil, fmt.Errorf("too many MAC ACL rules for TProxy port %d", tproxyPort)
		}
		network := binding.Network
		if network == "" {
			network = "any"
		}
		ports := strings.Join(binding.PortRanges, ",")
		if ports == "" {
			ports = "any"
		}
		for _, mac := range binding.MACs {
			fmt.Fprintf(&data, "%d\t%s\t%s\t%s\n", binding.Port, mac, network, ports)
		}
	}
	return []byte(data.String()), nil
}

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

const failoverOutboundTag = "failover-auto"

// defaultForceProxyDomainSuffixes covers the Google Play / Google APIs
// download and check-in hosts. Several of them (www.gstatic.com,
// services.googleapis.cn, connectivitycheck.gstatic.com,
// *.xn--ngstr-lra8j.com) are listed in geosite-cn, so without this override
// a domain-based China bypass would dial them directly and black-hole Google
// Play downloads on a censored uplink.
var defaultForceProxyDomainSuffixes = []string{
	"googleapis.com",
	"googleapis.cn",
	"clients.google.com",
	"gvt1.com",
	"gvt2.com",
	"dl.google.com",
	"www.gstatic.com",
	"connectivitycheck.gstatic.com",
	"redirector.gvt1.com",
	"redirector.c.play.google.com",
	"xn--ngstr-lra8j.com",
}

func forceProxyDomainSuffixes(s Store) []string {
	suffixes := make([]string, 0, len(defaultForceProxyDomainSuffixes)+len(s.ForceProxyDomains))
	seen := make(map[string]bool, cap(suffixes))
	for _, value := range append(append([]string{}, defaultForceProxyDomainSuffixes...), s.ForceProxyDomains...) {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		suffixes = append(suffixes, value)
	}
	return suffixes
}

// proxyNodeBypassTargets returns sorted unique public IP CIDRs and hostnames
// belonging to enabled proxy nodes so inbound traffic to the proxy servers
// themselves bypasses the proxy and cannot form a forwarding loop. For SNI
// (ServerName), only NaiveProxy relay nodes are included because NaiveProxy
// always verifies certificates (so ServerName is the proxy's own origin
// domain), whereas Reality / insecure subscription nodes often spoof
// third-party public sites in ServerName.
func proxyNodeBypassTargets(s Store) (domains []string, cidrs []string) {
	seenDomains := map[string]bool{}
	seenCIDRs := map[string]bool{}
	addDomain := func(raw string) {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if host == "" || !isDNSHostname(host) || seenDomains[host] {
			return
		}
		seenDomains[host] = true
		domains = append(domains, host)
	}
	for _, n := range s.Nodes {
		if !n.Enabled || strings.TrimSpace(n.Detour) != "" {
			continue
		}
		server := strings.TrimSpace(n.Server)
		if ip := net.ParseIP(server); ip != nil {
			if !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsUnspecified() {
				cidr := ip.String() + "/128"
				if v4 := ip.To4(); v4 != nil {
					cidr = v4.String() + "/32"
				}
				if !seenCIDRs[cidr] {
					seenCIDRs[cidr] = true
					cidrs = append(cidrs, cidr)
				}
			}
		} else {
			addDomain(server)
		}
		if n.Type == "naive" {
			addDomain(n.ServerName)
		}
	}
	sort.Strings(domains)
	sort.Strings(cidrs)
	return domains, cidrs
}

// resolvePrimaryNode returns the currently selected enabled node, falling back
// to the first enabled node, or "" when no nodes are enabled.
func resolvePrimaryNode(s Store) string {
	if s.SelectedNode != "" {
		for _, n := range s.Nodes {
			if n.ID == s.SelectedNode && n.Enabled {
				return n.ID
			}
		}
	}
	for _, n := range s.Nodes {
		if n.Enabled {
			return n.ID
		}
	}
	return ""
}

// failoverChain returns the ordered failover chain [primary, backup1, backup2, ...]
// when global failover is enabled, TCPOutbound follows the active node, and at
// least one distinct enabled backup node is available.
func failoverChain(s Store) []string {
	if !s.Failover.Enabled {
		return nil
	}
	if s.TCPOutbound != "" && s.TCPOutbound != "same" {
		return nil
	}
	primary := resolvePrimaryNode(s)
	if primary == "" {
		return nil
	}
	enabled := make(map[string]bool, len(s.Nodes))
	for _, n := range s.Nodes {
		if n.Enabled {
			enabled[n.ID] = true
		}
	}
	chain := []string{primary}
	seen := map[string]bool{primary: true}
	for _, raw := range s.Failover.BackupNodeIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] || !enabled[id] {
			continue
		}
		seen[id] = true
		chain = append(chain, id)
	}
	if len(chain) < 2 {
		return nil
	}
	return chain
}

// udpOutboundCannotRelay reports whether an outbound (or any hop in its detour
// chain) can never carry UDP datagrams: naive, HTTP (1.14), SSH, and UDP-disabled
// SOCKS5 outbounds cannot relay UDP, so QUIC is blocked to fail fast.
// udpOutboundAnyCannotRelay is the strict variant used for chained-node
// validation: a strategy group can switch members at runtime, so EVERY enabled
// member must relay UDP. Groups without enabled members also fail.
func udpOutboundAnyCannotRelay(s Store, tag string) bool {
	return udpOutboundAnyCannotRelayVisited(s, tag, map[string]bool{})
}

func udpOutboundAnyCannotRelayVisited(s Store, tag string, visited map[string]bool) bool {
	if tag == "" || tag == "direct" || tag == "block" || visited[tag] {
		return false
	}
	visited[tag] = true
	defer delete(visited, tag)
	if tag == failoverOutboundTag {
		for _, id := range failoverChain(s) {
			if udpOutboundAnyCannotRelayVisited(s, id, visited) {
				return true
			}
		}
		return false
	}
	for _, n := range s.Nodes {
		if n.ID != tag {
			continue
		}
		if !n.Enabled {
			return false
		}
		if nodeCannotRelayUDPSelf(n) {
			return true
		}
		if detour := strings.TrimSpace(n.Detour); detour != "" {
			return udpOutboundAnyCannotRelayVisited(s, detour, visited)
		}
		return false
	}
	for _, group := range s.StrategyGroups {
		if group.ID != tag {
			continue
		}
		if group.Disabled {
			return true
		}
		enabledCount := 0
		for _, id := range group.NodeIDs {
			for _, n := range s.Nodes {
				if n.ID == id && n.Enabled {
					enabledCount++
					if udpOutboundAnyCannotRelayVisited(s, id, visited) {
						return true
					}
					break
				}
			}
		}
		return enabledCount == 0
	}
	return false
}

func udpOutboundCannotRelay(s Store, tag string) bool {
	return udpOutboundCannotRelayVisited(s, tag, map[string]bool{})
}

func nodeCannotRelayUDPSelf(n Node) bool {
	return n.Type == "naive" || n.Type == "http" || n.Type == "ssh" || (n.Type == "socks" && n.DisableUDP)
}

func udpOutboundCannotRelayVisited(s Store, tag string, visited map[string]bool) bool {
	if tag == "" || tag == "direct" || tag == "block" || visited[tag] {
		return false
	}
	visited[tag] = true
	defer delete(visited, tag)
	if tag == failoverOutboundTag {
		chain := failoverChain(s)
		for _, id := range chain {
			if !udpOutboundCannotRelayVisited(s, id, visited) {
				return false
			}
		}
		return len(chain) > 0
	}
	for _, n := range s.Nodes {
		if n.ID != tag {
			continue
		}
		if !n.Enabled {
			return false
		}
		if nodeCannotRelayUDPSelf(n) {
			return true
		}
		if detour := strings.TrimSpace(n.Detour); detour != "" {
			return udpOutboundCannotRelayVisited(s, detour, visited)
		}
		return false
	}
	for _, group := range s.StrategyGroups {
		if group.ID != tag || group.Disabled {
			continue
		}
		enabledCount := 0
		for _, id := range group.NodeIDs {
			for _, n := range s.Nodes {
				if n.ID == id && n.Enabled {
					enabledCount++
					if !udpOutboundCannotRelayVisited(s, id, visited) {
						return false
					}
					break
				}
			}
		}
		return enabledCount > 0
	}
	return false
}

// effectiveDNS fills the DNS settings in use when the DNS module is disabled and
// the store still carries empty values.
func effectiveDNS(s Store) (remote, direct, sni, strategy string) {
	remote = strings.TrimSpace(s.DNS.RemoteServer)
	if remote == "" {
		remote = "https://1.1.1.1/dns-query"
	}
	direct = strings.TrimSpace(s.DNS.DirectServer)
	if direct == "" {
		direct = "udp://223.5.5.5"
	}
	strategy = s.DNS.Strategy
	if strategy == "" {
		strategy = "prefer_ipv4"
	}
	return remote, direct, s.DNS.RemoteSNI, strategy
}

// resolveOutbounds mirrors the outbound selection used by config(): the TCP
// outbound falls back to the managed failover selector (when active) or the
// selected (or first enabled) node, and the UDP outbound falls back to the TCP
// outbound.
func resolveOutbounds(s Store) (tcpOutbound, udpOutbound string) {
	proxy := "direct"
	if primary := resolvePrimaryNode(s); primary != "" {
		proxy = primary
	}
	valid := map[string]bool{"direct": true}
	for _, n := range s.Nodes {
		if n.Enabled {
			valid[n.ID] = true
		}
	}
	if len(failoverChain(s)) >= 2 {
		proxy = failoverOutboundTag
		valid[failoverOutboundTag] = true
	}
	for _, group := range s.StrategyGroups {
		if group.Disabled || group.ID == "" || group.Name == "" || (group.Type != "selector" && group.Type != "urltest") {
			continue
		}
		for _, id := range group.NodeIDs {
			if valid[id] {
				valid[group.ID] = true
				break
			}
		}
	}
	choose := func(value, fallback string) string {
		if value == "" || value == "same" || !valid[value] {
			return fallback
		}
		return value
	}
	tcpOutbound = choose(s.TCPOutbound, proxy)
	return tcpOutbound, choose(s.UDPOutbound, tcpOutbound)
}

// publicResolverCIDRs lists well-known public DNS resolvers. Client queries to
// these addresses are forwarded instead of being hijacked by the DNS module.
var publicResolverCIDRs = []string{
	"8.8.8.8/32", "8.8.4.4/32",
	"1.1.1.1/32", "1.0.0.1/32",
	"9.9.9.9/32", "149.112.112.112/32",
	"208.67.222.222/32", "208.67.220.220/32",
	"223.5.5.5/32", "223.6.6.6/32",
	"119.29.29.29/32", "114.114.114.114/32", "180.76.76.76/32",
	"101.226.4.6/32", "123.125.81.6/32",
	"2001:4860:4860::8888/128", "2001:4860:4860::8844/128",
	"2606:4700:4700::1111/128", "2606:4700:4700::1001/128",
	"2620:fe::fe/128", "2620:fe::9/128",
	"2400:3200::1/128", "2402:4e00::/128",
}

// sortByTag orders a generated list of tagged objects by tag. The generated
// configuration is order-insensitive for outbounds (selector defaults and the
// fallback node are already resolved into tag values) and for rule sets, so
// canonical order keeps pure reordering from counting as a change.
func sortByTag(value any) {
	list, ok := value.([]any)
	if !ok {
		return
	}
	sort.SliceStable(list, func(i, j int) bool {
		return taggedName(list[i]) < taggedName(list[j])
	})
}

func taggedName(value any) string {
	if item, ok := value.(map[string]any); ok {
		if tag, ok := item["tag"].(string); ok {
			return tag
		}
	}
	return ""
}

func digester() hash.Hash { return sha256.New() }

// configFingerprint hashes the generated sing-box configuration in canonical
// form; it decides whether sing-box has to be restarted.
func configFingerprint(s Store) []byte {
	c := config(s)
	if route, ok := c["route"].(map[string]any); ok {
		sortByTag(route["rule_set"])
	}
	sortByTag(c["outbounds"])
	data, err := json.Marshal(c)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(data)
	return sum[:]
}

// naiveConfigFingerprint hashes the NaiveProxy client configurations, which are
// separate files that sing-box never reads.
func naiveConfigFingerprint(s Store) []byte {
	bindings := naiveBindings(s)
	sort.Slice(bindings, func(i, j int) bool { return bindings[i].Node.ID < bindings[j].Node.ID })
	hash := digester()
	for _, binding := range bindings {
		fmt.Fprintf(hash, "%s\n%s\n", binding.Node.ID, binding.Config)
	}
	return hash.Sum(nil)
}

func applyDialTarget(o map[string]any, n Node) {
	if detour := strings.TrimSpace(n.Detour); detour != "" {
		// Upstream proxy resolves the landing hostname remotely, preventing DNS
		// poisoning or loops with remote-dns.
		o["detour"] = detour
		return
	}
	o["domain_resolver"] = "direct-dns"
}

func buildNodeTLS(n Node) map[string]any {
	serverName := n.ServerName
	if serverName == "" {
		serverName = n.Server
	}
	tls := map[string]any{"enabled": true, "server_name": serverName, "insecure": n.Insecure}
	if n.ALPN != "" {
		tls["alpn"] = strings.Split(n.ALPN, ",")
	}
	if n.Fingerprint != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": n.Fingerprint}
	}
	if n.RealityPublicKey != "" {
		if n.Fingerprint == "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
		}
		reality := map[string]any{"enabled": true, "public_key": n.RealityPublicKey}
		if n.RealityShortID != "" {
			reality["short_id"] = n.RealityShortID
		}
		tls["reality"] = reality
	}
	return tls
}

func splitNonEmptyLines(raw string) []string {
	var lines []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func buildNativeNaiveOutbound(n Node) map[string]any {
	o := map[string]any{
		"type":            "naive",
		"tag":             n.ID,
		"server":          n.Server,
		"server_port":     n.Port,
		"domain_resolver": "direct-dns",
	}
	if detour := strings.TrimSpace(n.Detour); detour != "" {
		o["detour"] = detour
	}
	if n.Username != "" {
		o["username"] = n.Username
	}
	if n.Password != "" {
		o["password"] = n.Password
	}
	if n.Transport == "quic" {
		o["quic"] = true
	}
	serverName := strings.TrimSpace(n.ServerName)
	if serverName == "" {
		serverName = n.Server
	}
	// sing-box v1.14.x naive outbound rejects insecure, alpn, utls, and reality
	// TLS fields, so build a minimal TLS block instead of calling buildNodeTLS.
	o["tls"] = map[string]any{
		"enabled":     true,
		"server_name": serverName,
	}
	return o
}

func buildNodeOutbound(n Node, naivePort int, nativeNaive bool) map[string]any {
	if n.Type == "naive" {
		if nativeNaive {
			return buildNativeNaiveOutbound(n)
		}
		return map[string]any{"type": "socks", "tag": n.ID, "server": "127.0.0.1", "server_port": naivePort, "domain_resolver": "direct-dns"}
	}
	o := map[string]any{"type": n.Type, "tag": n.ID, "server": n.Server, "server_port": n.Port}
	applyDialTarget(o, n)
	switch n.Type {
	case "socks":
		o["version"] = "5"
		if n.Username != "" {
			o["username"] = n.Username
		}
		if n.Password != "" {
			o["password"] = n.Password
		}
		if n.DisableUDP {
			o["network"] = "tcp"
		}
		return o
	case "http":
		if n.Username != "" {
			o["username"] = n.Username
		}
		if n.Password != "" {
			o["password"] = n.Password
		}
		if n.Path != "" {
			o["path"] = n.Path
		}
		if n.Host != "" {
			o["headers"] = map[string]any{"Host": n.Host}
		}
		if n.TLS {
			o["tls"] = buildNodeTLS(n)
		}
		return o
	case "snell":
		ver := n.SnellVersion
		if ver == 0 {
			ver = 4
		}
		o["psk"] = n.Password
		o["version"] = ver
		if ver == 4 {
			if n.Obfs != "" {
				o["obfs_mode"] = n.Obfs
			}
			if n.Host != "" {
				o["obfs_host"] = n.Host
			}
		} else if ver == 6 && n.SnellMode != "" {
			o["mode"] = n.SnellMode
		}
		if n.SnellReuse != nil {
			o["reuse"] = *n.SnellReuse
		}
		return o
	case "tuic":
		o["uuid"] = n.UUID
		o["password"] = n.Password
		if n.CongestionControl != "" {
			o["congestion_control"] = n.CongestionControl
		}
		if n.UDPRelayMode != "" {
			o["udp_relay_mode"] = n.UDPRelayMode
		}
		if n.ZeroRTTHandshake {
			o["zero_rtt_handshake"] = true
		}
		o["tls"] = buildNodeTLS(n)
		return o
	case "ssh":
		if n.Username != "" {
			o["user"] = n.Username
		}
		if n.Password != "" {
			o["password"] = n.Password
		}
		if n.PrivateKey != "" {
			o["private_key"] = n.PrivateKey
		}
		if n.PrivateKeyPassphrase != "" {
			o["private_key_passphrase"] = n.PrivateKeyPassphrase
		}
		if keys := splitNonEmptyLines(n.HostKey); len(keys) > 0 {
			o["host_key"] = keys
		}
		return o
	}
	if n.UUID != "" {
		o["uuid"] = n.UUID
	}
	if n.Password != "" {
		o["password"] = n.Password
	}
	if n.Username != "" {
		o["username"] = n.Username
	}
	if n.Type == "vmess" {
		security := n.Security
		if security == "" {
			security = "auto"
		}
		o["security"] = security
		if n.AlterID > 0 {
			o["alter_id"] = n.AlterID
		}
	} else if n.Method != "" {
		o["method"] = n.Method
	}
	if n.Type == "shadowsocks" && n.Plugin != "" {
		o["plugin"] = n.Plugin
		if n.PluginOpts != "" {
			o["plugin_opts"] = n.PluginOpts
		}
	}
	if n.Type == "hysteria2" {
		if n.Obfs != "" {
			o["obfs"] = map[string]any{"type": n.Obfs, "password": n.ObfsPassword}
		}
		if n.UpMbps > 0 {
			o["up_mbps"] = n.UpMbps
		}
		if n.DownMbps > 0 {
			o["down_mbps"] = n.DownMbps
		}
	}
	if n.Flow != "" {
		o["flow"] = n.Flow
	}
	if n.Transport != "" && n.Transport != "tcp" && n.Transport != "none" {
		tr := map[string]any{"type": n.Transport}
		if n.Transport == "grpc" {
			serviceName := n.ServiceName
			if serviceName == "" {
				serviceName = strings.TrimPrefix(n.Path, "/")
			}
			if serviceName != "" {
				tr["service_name"] = serviceName
			}
		} else if n.Path != "" {
			tr["path"] = n.Path
		}
		if n.Host != "" {
			tr["headers"] = map[string]any{"Host": n.Host}
		}
		o["transport"] = tr
	}
	if n.TLS {
		o["tls"] = buildNodeTLS(n)
	}
	return o
}

func applyRuleTarget(rule map[string]any, target string) {
	if target == "block" {
		rule["action"] = "reject"
		return
	}
	rule["outbound"] = target
}

func config(s Store) map[string]any {
	nativeNaive := useNativeNaiveOutbound(s)
	outs := []any{map[string]any{"type": "direct", "tag": "direct", "domain_resolver": "direct-dns"}}
	naiveList := naiveBindings(s)
	naivePorts := map[string]int{}
	for _, binding := range naiveList {
		naivePorts[binding.Node.ID] = binding.Port
	}
	nodeTags := map[string]bool{}
	for _, n := range s.Nodes {
		if !n.Enabled {
			continue
		}
		nodeTags[n.ID] = true
		// Proxy outbounds resolve their own upstream server hostname via
		// direct-dns (or delegate to their detour) so dialing a backup node
		// cannot deadlock on remote-dns when the primary node fails.
		outs = append(outs, buildNodeOutbound(n, naivePorts[n.ID], nativeNaive))
	}
	emittedOutbounds := map[string]bool{"direct": true}
	for id := range nodeTags {
		emittedOutbounds[id] = true
	}
	for _, group := range s.StrategyGroups {
		if group.Disabled || group.ID == "" || group.Name == "" {
			continue
		}
		groupType := group.Type
		if groupType != "selector" && groupType != "urltest" {
			continue
		}
		members := make([]string, 0, len(group.NodeIDs))
		seenMember := map[string]bool{}
		for _, id := range group.NodeIDs {
			if nodeTags[id] && !seenMember[id] {
				seenMember[id] = true
				members = append(members, id)
			}
		}
		if len(members) == 0 || (groupType != "selector" && len(members) < 2) {
			continue
		}
		emittedOutbounds[group.ID] = true
		o := map[string]any{"type": groupType, "tag": group.ID, "outbounds": members}
		if groupType == "selector" {
			selected := group.Selected
			if !nodeTags[selected] {
				selected = members[0]
			}
			o["default"] = selected
		} else {
			testURL := group.TestURL
			if testURL == "" {
				testURL = "https://www.gstatic.com/generate_204"
			}
			interval := group.IntervalSec
			if interval < 10 {
				interval = 180
			}
			o["url"] = testURL
			o["interval"] = fmt.Sprintf("%ds", interval)
			o["tolerance"] = group.ToleranceMS
		}
		outs = append(outs, o)
	}
	if chain := failoverChain(s); len(chain) >= 2 {
		outs = append(outs, map[string]any{
			"type":      "selector",
			"tag":       failoverOutboundTag,
			"outbounds": chain,
			"default":   chain[0],
		})
	}
	tcpOutbound, udpOutbound := resolveOutbounds(s)
	proxy := tcpOutbound
	rules := []any{}
	// Bridged landing naive connections must be handed directly to their detour
	// at the very top (before sniff / private IP / geoip rules) so domain
	// targets are resolved by the upstream hop without hitting remote-dns.
	for _, binding := range naiveList {
		if binding.BridgePort > 0 && strings.TrimSpace(binding.Node.Detour) != "" {
			rules = append(rules, map[string]any{"inbound": []string{naiveBridgeTag(binding.Node.ID)}, "outbound": strings.TrimSpace(binding.Node.Detour)})
		}
	}
	if s.DNS.Enabled {
		rules = append(rules, map[string]any{"inbound": []string{"dns-in"}, "action": "hijack-dns"})
	}
	rules = append(rules, map[string]any{"action": "sniff"})
	if s.DNS.Enabled && s.DNS.Hijack {
		// Plaintext DNS from clients is hijacked so that they cannot bypass the
		// configured resolver, but queries addressed to a well-known public
		// resolver are forwarded. Use a logical AND rule so only ip_cidr is
		// inverted; a top-level invert would match every non-DNS connection.
		rules = append(rules, map[string]any{
			"type": "logical",
			"mode": "and",
			"rules": []any{
				map[string]any{"protocol": "dns"},
				map[string]any{"ip_cidr": publicResolverCIDRs, "invert": true},
			},
			"action": "hijack-dns",
		})
	}
	for _, acl := range s.ACLRules {
		if !acl.Enabled {
			continue
		}
		if acl.Outbound != "block" && !emittedOutbounds[acl.Outbound] {
			continue
		}
		if len(acl.SourceCIDRs) > 0 {
			rule := map[string]any{"source_ip_cidr": acl.SourceCIDRs}
			applyRuleTarget(rule, acl.Outbound)
			if acl.Network != "" {
				rule["network"] = []string{acl.Network}
			}
			if len(acl.PortRanges) > 0 {
				ports, ranges := splitPortMatches(acl.PortRanges)
				if len(ports) > 0 {
					rule["port"] = ports
				}
				if len(ranges) > 0 {
					rule["port_range"] = ranges
				}
			}
			rules = append(rules, rule)
		}
	}
	macBindings := macACLBindings(s)
	for _, binding := range macBindings {
		if binding.Outbound != "block" && !emittedOutbounds[binding.Outbound] {
			continue
		}
		rule := map[string]any{"inbound": []string{binding.Tag}}
		applyRuleTarget(rule, binding.Outbound)
		rules = append(rules, rule)
	}
	rules = append(rules, map[string]any{"ip_is_private": true, "outbound": "direct"})
	nodeDomains, nodeCIDRs := proxyNodeBypassTargets(s)
	if len(nodeDomains) > 0 {
		rules = append(rules, map[string]any{"domain": nodeDomains, "outbound": "direct"})
	}
	if len(nodeCIDRs) > 0 {
		rules = append(rules, map[string]any{"ip_cidr": nodeCIDRs, "outbound": "direct"})
	}
	ruleSets := []any{}
	ruleSetTags := map[string]bool{}
	addRuleSet := func(tag string) {
		if ruleSetTags[tag] {
			return
		}
		ruleSetTags[tag] = true
		ruleSets = append(ruleSets, ruleSet(tag))
	}
	if boolValue(s.AdBlockEnabled, true) {
		rules = append(rules, map[string]any{"rule_set": []string{"geosite-ads"}, "action": "reject"})
		addRuleSet("geosite-ads")
	}
	// Forced-proxy domains are matched against the sniffed SNI and therefore
	// must be evaluated before the China-direct rules.
	if suffixes := forceProxyDomainSuffixes(s); len(suffixes) > 0 {
		rules = append(rules, map[string]any{"domain_suffix": suffixes, "outbound": tcpOutbound})
	}
	// naive nodes cannot relay UDP, so their UDP is blocked instead of being
	// left to time out. The China-direct rules come first, so domestic UDP is
	// unaffected.
	udpTarget := udpOutbound
	if s.Mode != "gfw" && udpOutboundCannotRelay(s, udpOutbound) {
		udpTarget = "block"
	}
	final := proxy
	switch s.Mode {
	case "bypass_cn":
		// Domain rules are evaluated separately from the IP-based China rule so
		// that a sniffed foreign domain is never pulled back to direct by a
		// polluted Chinese IP address in geoip-cn. The UDP rule must stay after
		// both China rules, otherwise domestic UDP would be caught by it: most
		// upstream gateways hand over bare IP destinations, which only the
		// IP-based rule can match.
		rules = append(rules, map[string]any{"rule_set": []string{"geosite-cn"}, "outbound": "direct"})
		addRuleSet("geosite-cn")
		rules = append(rules, map[string]any{"rule_set": []string{"geoip-cn"}, "outbound": "direct"})
		addRuleSet("geoip-cn")
		if udpTarget != tcpOutbound {
			rule := map[string]any{"network": "udp"}
			applyRuleTarget(rule, udpTarget)
			rules = append(rules, rule)
		}
	case "gfw":
		if udpOutbound != tcpOutbound {
			rules = append(rules, map[string]any{"rule_set": []string{"geosite-proxy"}, "network": "udp", "outbound": udpOutbound}, map[string]any{"rule_set": []string{"geosite-proxy"}, "network": "tcp", "outbound": tcpOutbound})
		} else {
			rules = append(rules, map[string]any{"rule_set": []string{"geosite-proxy"}, "outbound": tcpOutbound})
		}
		addRuleSet("geosite-proxy")
		final = "direct"
	default:
		if udpTarget != tcpOutbound {
			rule := map[string]any{"network": "udp"}
			applyRuleTarget(rule, udpTarget)
			rules = append(rules, rule)
		}
	}
	if s.Mode != "gfw" {
		final = tcpOutbound
	}
	// The DNS rules reference this rule set in every mode.
	addRuleSet("geosite-cn")
	listenPort := getProxyPort()
	if s.ProxyPort > 0 {
		listenPort = s.ProxyPort
	}
	mixedListen := "0.0.0.0"
	if addr := os.Getenv("ARMWALL_PROXY_LISTEN"); addr != "" {
		mixedListen = addr
	}
	inbounds := []any{map[string]any{"type": "mixed", "tag": "mixed-in", "listen": mixedListen, "listen_port": listenPort}}
	if s.DNS.Enabled {
		inbounds = append(inbounds, map[string]any{"type": "direct", "tag": "dns-in", "listen": s.DNS.ListenAddress, "listen_port": s.DNS.ListenPort})
	}
	if tproxyEnabled {
		inbounds = append(inbounds, map[string]any{"type": "tproxy", "tag": "tproxy-in", "listen": "0.0.0.0", "listen_port": tproxyPort})
	}
	for _, binding := range macBindings {
		inbounds = append(inbounds, map[string]any{"type": "tproxy", "tag": binding.Tag, "listen": "0.0.0.0", "listen_port": binding.Port})
	}
	for _, binding := range naiveList {
		if binding.BridgePort > 0 && strings.TrimSpace(binding.Node.Detour) != "" {
			inbounds = append(inbounds, map[string]any{
				"type":             "direct",
				"tag":              naiveBridgeTag(binding.Node.ID),
				"listen":           "127.0.0.1",
				"listen_port":      binding.BridgePort,
				"override_address": binding.Node.Server,
				"override_port":    binding.Node.Port,
			})
		}
	}
	level := s.LogLevel
	if level == "" {
		level = "info"
	}
	clashAPI := map[string]any{"external_controller": fmt.Sprintf("127.0.0.1:%d", clashAPIPort)}
	if secret := currentClashAPISecret(); secret != "" {
		clashAPI["secret"] = secret
	}
	result := map[string]any{"log": map[string]any{"level": level, "output": filepath.Join(logDir, "sing-box.log"), "timestamp": true}, "inbounds": inbounds, "outbounds": outs, "route": map[string]any{"auto_detect_interface": true, "rules": rules, "rule_set": ruleSets, "final": final}, "experimental": map[string]any{"clash_api": clashAPI}}
	// The DNS block is generated even when the DNS module is disabled: without
	// it sing-box falls back to the host resolver (systemd-resolved) for every
	// domain it has to resolve itself, which is unreliable behind a censored
	// uplink and was responsible for hangs of several seconds.
	remoteServer, directServer, remoteSNI, dnsStrategy := effectiveDNS(s)
	remoteDetour := tcpOutbound
	if remoteDetour == "direct" {
		remoteDetour = ""
	}
	remoteDNS := dnsServerConfig("remote-dns", remoteServer, remoteSNI, remoteDetour)
	remoteDNS["domain_resolver"] = "direct-dns"
	dnsServers := []any{remoteDNS, dnsServerConfig("direct-dns", directServer, "", "")}
	dnsRules := []any{}
	if len(nodeDomains) > 0 {
		dnsRules = append(dnsRules, map[string]any{"domain": nodeDomains, "action": "route", "server": "direct-dns"})
	}
	if suffixes := forceProxyDomainSuffixes(s); len(suffixes) > 0 {
		// Domains that are forced through the proxy must also be resolved by the
		// remote resolver. Several of them are listed in geosite-cn
		// (www.gstatic.com, *.googleapis.com), and the domestic resolvers of this
		// uplink return nothing for them, so every lookup waited for its own
		// timeout instead of being answered.
		dnsRules = append(dnsRules, map[string]any{"domain_suffix": suffixes, "action": "route", "server": "remote-dns"})
	}
	dnsRules = append(dnsRules, map[string]any{"rule_set": []string{"geosite-cn"}, "action": "route", "server": "direct-dns"})
	dns := map[string]any{"servers": dnsServers, "rules": dnsRules, "final": "remote-dns", "strategy": dnsStrategy}
	if s.DNS.Enabled && s.DNS.FakeIP {
		dnsServers = append(dnsServers, map[string]any{"type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18"})
		dns["servers"] = dnsServers
		dns["rules"] = append(dns["rules"].([]any), map[string]any{"query_type": []string{"A", "AAAA"}, "action": "route", "server": "fakeip"})
		dns["reverse_mapping"] = true
	}
	result["dns"] = dns
	// Domains resolved by sing-box itself go through the remote resolver; the
	// direct outbound overrides this with the domestic resolver.
	result["route"].(map[string]any)["default_domain_resolver"] = "remote-dns"
	return result
}

func writeConfig(s Store) error {
	if err := validateRuntimePorts(s); err != nil {
		return err
	}
	if _, udpOutbound := resolveOutbounds(s); s.Mode != "gfw" && udpOutboundCannotRelay(s, udpOutbound) {
		log.Printf("warning: UDP outbound %q cannot relay UDP; UDP is blocked so clients fall back to TCP", udpOutbound)
	}
	if err := validateDNSSettings(&s.DNS); err != nil {
		return err
	}
	if _, err := ensureClashAPISecret(); err != nil {
		return err
	}
	macData, err := macACLData(s)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(config(s), "", "  ")
	if err := os.MkdirAll(filepath.Dir(configPath), 0750); err != nil {
		return err
	}
	if err := os.MkdirAll(logDir, 0750); err != nil {
		return err
	}
	backupDir, err := os.MkdirTemp("", "armwall-config-backup-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(backupDir)
	backups := make([]configResourceBackup, 0, 3)
	for _, path := range []string{naiveConfigDir, macACLPath, configPath} {
		backup, backupErr := snapshotConfigResource(path, backupDir)
		if backupErr != nil {
			return backupErr
		}
		backups = append(backups, backup)
	}
	restoreAll := func(cause error) error {
		var restoreErrs []string
		for _, backup := range backups {
			if restoreErr := restoreConfigResource(backup); restoreErr != nil {
				restoreErrs = append(restoreErrs, backup.path+": "+restoreErr.Error())
			}
		}
		if len(restoreErrs) > 0 {
			return fmt.Errorf("%w (resource restore failed: %s)", cause, strings.Join(restoreErrs, "; "))
		}
		return cause
	}
	tmp, err := os.CreateTemp(filepath.Dir(configPath), "."+filepath.Base(configPath)+".candidate-*")
	if err != nil {
		return err
	}
	candidate := tmp.Name()
	defer func() {
		if candidate != "" {
			_ = os.Remove(candidate)
		}
	}()
	if err := tmp.Chmod(0640); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	checker, lookErr := exec.LookPath("sing-box")
	if lookErr == nil {
		out, err := runCommandTimeout(15*time.Second, checker, "check", "-c", candidate)
		if err != nil {
			return fmt.Errorf("invalid sing-box config: %s", strings.TrimSpace(string(out)))
		}
	}
	if err := writeNaiveConfigs(s); err != nil {
		return restoreAll(fmt.Errorf("write NaiveProxy configs: %w", err))
	}
	if err := writeAtomicFile(macACLPath, macData, 0640); err != nil {
		return restoreAll(fmt.Errorf("write MAC ACL bindings: %w", err))
	}
	if err := os.Rename(candidate, configPath); err != nil {
		return restoreAll(err)
	}
	candidate = ""
	return nil
}
