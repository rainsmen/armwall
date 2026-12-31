package main

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const maxDetourDepth = 4

func validateNode(n *Node) error {
	n.Name = strings.TrimSpace(n.Name)
	n.Type = strings.ToLower(strings.TrimSpace(n.Type))
	n.Server = strings.TrimSpace(n.Server)
	n.Group = strings.TrimSpace(n.Group)
	n.Detour = strings.TrimSpace(n.Detour)
	switch n.Type {
	case "ss":
		n.Type = "shadowsocks"
	case "socks5":
		n.Type = "socks"
	case "https":
		n.Type = "http"
		n.TLS = true
	}
	allowed := map[string]bool{
		"vless": true, "vmess": true, "trojan": true, "shadowsocks": true,
		"hysteria2": true, "anytls": true, "naive": true,
		"socks": true, "http": true, "snell": true, "tuic": true, "ssh": true,
	}
	if !allowed[n.Type] {
		return fmt.Errorf("unsupported node type")
	}
	if n.Name == "" || n.Server == "" || n.Port < 1 || n.Port > 65535 {
		return fmt.Errorf("name, server and valid port are required")
	}
	if n.Group == "" {
		n.Group = "手动节点"
	}
	switch n.Type {
	case "vless", "vmess":
		if strings.TrimSpace(n.UUID) == "" {
			return fmt.Errorf("%s node requires uuid", n.Type)
		}
	case "trojan":
		if strings.TrimSpace(n.Password) == "" {
			return fmt.Errorf("trojan node requires password")
		}
		if !n.TLS {
			return fmt.Errorf("trojan node requires TLS")
		}
	case "shadowsocks":
		if strings.TrimSpace(n.Method) == "" || strings.TrimSpace(n.Password) == "" {
			return fmt.Errorf("shadowsocks node requires method and password")
		}
	case "hysteria2":
		if strings.TrimSpace(n.Password) == "" {
			return fmt.Errorf("hysteria2 node requires password")
		}
		if !n.TLS {
			return fmt.Errorf("hysteria2 node requires TLS")
		}
	case "anytls":
		if strings.TrimSpace(n.Password) == "" {
			return fmt.Errorf("anytls node requires password")
		}
		if !n.TLS {
			return fmt.Errorf("anytls node requires TLS")
		}
	case "socks":
		if n.TLS {
			return fmt.Errorf("socks node does not support TLS")
		}
	case "http":
		if n.HTTPVersion < 0 || n.HTTPVersion > 3 {
			return fmt.Errorf("invalid HTTP version")
		}
		if n.HTTPVersion >= 2 {
			return fmt.Errorf("HTTP/2 and HTTP/3 require sing-box >= 1.15.0")
		}
	case "snell":
		if strings.TrimSpace(n.Password) == "" {
			return fmt.Errorf("snell node requires psk")
		}
		if n.SnellVersion == 0 {
			n.SnellVersion = 4
		}
		if n.SnellVersion != 4 && n.SnellVersion != 6 {
			return fmt.Errorf("snell version must be 4 or 6")
		}
		if n.SnellVersion == 6 && (len(n.Password) < 12 || len(n.Password) > 255) {
			return fmt.Errorf("snell v6 psk must be 12 to 255 bytes")
		}
		n.Obfs = strings.ToLower(strings.TrimSpace(n.Obfs))
		if n.SnellVersion == 4 && n.Obfs != "" && n.Obfs != "http" && n.Obfs != "tls" {
			return fmt.Errorf("snell v4 obfs must be http or tls")
		}
		n.SnellMode = strings.ToLower(strings.TrimSpace(n.SnellMode))
		if n.SnellVersion == 6 && n.SnellMode != "" && n.SnellMode != "default" && n.SnellMode != "unshaped" && n.SnellMode != "unsafe-raw" {
			return fmt.Errorf("snell v6 mode must be default, unshaped or unsafe-raw")
		}
	case "tuic":
		if strings.TrimSpace(n.UUID) == "" || strings.TrimSpace(n.Password) == "" {
			return fmt.Errorf("tuic node requires uuid and password")
		}
		if !n.TLS {
			return fmt.Errorf("tuic node requires TLS")
		}
		n.CongestionControl = strings.ToLower(strings.TrimSpace(n.CongestionControl))
		if n.CongestionControl != "" && n.CongestionControl != "cubic" && n.CongestionControl != "new_reno" && n.CongestionControl != "bbr" {
			return fmt.Errorf("invalid tuic congestion_control")
		}
		n.UDPRelayMode = strings.ToLower(strings.TrimSpace(n.UDPRelayMode))
		if n.UDPRelayMode != "" && n.UDPRelayMode != "native" && n.UDPRelayMode != "quic" {
			return fmt.Errorf("invalid tuic udp_relay_mode")
		}
	case "ssh":
		if strings.TrimSpace(n.Password) == "" && strings.TrimSpace(n.PrivateKey) == "" {
			return fmt.Errorf("ssh node requires password or private_key")
		}
	}
	if n.Type == "naive" {
		if strings.TrimSpace(n.Username) == "" || strings.TrimSpace(n.Password) == "" {
			return fmt.Errorf("NaiveProxy node requires username and password")
		}
		if n.Transport == "" {
			n.Transport = "https"
		}
		if n.Transport != "https" && n.Transport != "quic" {
			return fmt.Errorf("NaiveProxy transport must be https or quic")
		}
		if n.Insecure {
			return fmt.Errorf("NaiveProxy does not support skipping certificate verification")
		}
		// Both values end up in the proxy URL and the host resolver rule.
		n.ServerName = strings.TrimSpace(n.ServerName)
		if net.ParseIP(n.Server) == nil && !isDNSHostname(n.Server) {
			return fmt.Errorf("NaiveProxy server must be a hostname or IP address")
		}
		if n.ServerName != "" && !isDNSHostname(n.ServerName) {
			return fmt.Errorf("NaiveProxy SNI must be a hostname")
		}
	} else if n.Type != "socks" && n.Type != "http" && n.Type != "snell" && n.Type != "tuic" && n.Type != "ssh" {
		n.Transport = normalizeTransport(n.Transport)
		if n.Transport != "" {
			validTransports := map[string]bool{"http": true, "ws": true, "quic": true, "grpc": true, "httpupgrade": true}
			if !validTransports[n.Transport] {
				return fmt.Errorf("unsupported transport: %s", n.Transport)
			}
		}
	}
	if n.RealityPublicKey != "" {
		n.TLS = true
		if n.Fingerprint == "" {
			n.Fingerprint = "chrome"
		}
	}
	return nil
}

func storeWithNode(s Store, n Node) Store {
	nodes := make([]Node, 0, len(s.Nodes)+1)
	replaced := false
	for _, existing := range s.Nodes {
		if existing.ID == n.ID && n.ID != "" {
			nodes = append(nodes, n)
			replaced = true
		} else {
			nodes = append(nodes, existing)
		}
	}
	if !replaced {
		nodes = append(nodes, n)
	}
	s.Nodes = nodes
	return s
}

func validateNodeDetour(n Node, s Store) error {
	detour := strings.TrimSpace(n.Detour)
	if detour == "" {
		return nil
	}
	if n.ID != "" && detour == n.ID {
		return fmt.Errorf("node detour cannot reference itself")
	}
	if detour == "direct" || detour == "block" || detour == failoverOutboundTag {
		return fmt.Errorf("reserved detour target: %s", detour)
	}
	temp := storeWithNode(s, n)
	enabledNodes := make(map[string]Node, len(temp.Nodes))
	for _, item := range temp.Nodes {
		if item.Enabled {
			enabledNodes[item.ID] = item
		}
	}
	groups := make(map[string]StrategyGroup, len(temp.StrategyGroups))
	for _, group := range temp.StrategyGroups {
		groups[group.ID] = group
	}
	var walk func(tag string, hops int, onStack map[string]bool) error
	walk = func(tag string, hops int, onStack map[string]bool) error {
		if onStack[tag] {
			return fmt.Errorf("detour cycle detected")
		}
		if node, ok := enabledNodes[tag]; ok {
			if hops > maxDetourDepth {
				return fmt.Errorf("detour chain exceeds max depth %d", maxDetourDepth)
			}
			next := strings.TrimSpace(node.Detour)
			if next == "" {
				return nil
			}
			onStack[tag] = true
			err := walk(next, hops+1, onStack)
			delete(onStack, tag)
			return err
		}
		if group, ok := groups[tag]; ok {
			if group.Disabled {
				return fmt.Errorf("detour strategy %q is disabled", group.Name)
			}
			enabledMembers := 0
			onStack[tag] = true
			defer delete(onStack, tag)
			for _, memberID := range group.NodeIDs {
				if _, ok := enabledNodes[memberID]; !ok {
					continue
				}
				enabledMembers++
				if err := walk(memberID, hops, onStack); err != nil {
					return err
				}
			}
			if enabledMembers == 0 {
				return fmt.Errorf("detour strategy %q has no enabled nodes", group.Name)
			}
			return nil
		}
		return fmt.Errorf("detour target %q is disabled or does not exist", tag)
	}
	onStack := map[string]bool{}
	if n.ID != "" {
		onStack[n.ID] = true
	}
	if err := walk(detour, 2, onStack); err != nil {
		return err
	}
	needsUDP := n.Type == "hysteria2" || n.Type == "tuic" || (n.Type == "naive" && n.Transport == "quic")
	if needsUDP && udpOutboundAnyCannotRelay(temp, detour) {
		return fmt.Errorf("upstream detour cannot relay UDP for %s node", n.Type)
	}
	return nil
}

func validateAllNodeDetours(s Store) error {
	for _, node := range s.Nodes {
		if !node.Enabled || strings.TrimSpace(node.Detour) == "" {
			continue
		}
		if err := validateNodeDetour(node, s); err != nil {
			return fmt.Errorf("node %q: %w", node.Name, err)
		}
	}
	return nil
}

func detourDependents(s Store, targetIDs map[string]bool) []string {
	var names []string
	for _, node := range s.Nodes {
		detour := strings.TrimSpace(node.Detour)
		if !node.Enabled || detour == "" || targetIDs[node.ID] {
			continue
		}
		if targetIDs[detour] {
			name := strings.TrimSpace(node.Name)
			if name == "" {
				name = node.ID
			}
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// clearNaiveInsecure drops the insecure flag from NaiveProxy nodes, since
// neither the naive binary nor sing-box's naive outbound can skip certificate
// verification. Bulk paths (link import, subscriptions, backup restore) use it
// so one such link does not fail the whole batch; it returns the change count.
func clearNaiveInsecure(nodes []Node) int {
	cleared := 0
	for i := range nodes {
		if nodes[i].Insecure && strings.EqualFold(strings.TrimSpace(nodes[i].Type), "naive") {
			nodes[i].Insecure = false
			cleared++
		}
	}
	return cleared
}

// isDNSHostname reports whether value is a syntactically valid DNS name that is
// not an IP literal.
func isDNSHostname(value string) bool {
	value = strings.TrimSuffix(value, ".")
	if value == "" || len(value) > 253 || net.ParseIP(value) != nil {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

const (
	maxStoreNodes          = 10000
	maxStoreSubscriptions  = 1000
	maxStoreStrategyGroups = 1000
	maxStoreACLRules       = 1000
)

func validateStoreLimits(s Store) error {
	if len(s.Nodes) > maxStoreNodes {
		return fmt.Errorf("too many nodes (max %d)", maxStoreNodes)
	}
	if len(s.Subscriptions) > maxStoreSubscriptions {
		return fmt.Errorf("too many subscriptions (max %d)", maxStoreSubscriptions)
	}
	if len(s.StrategyGroups) > maxStoreStrategyGroups {
		return fmt.Errorf("too many strategy groups (max %d)", maxStoreStrategyGroups)
	}
	if len(s.ACLRules) > maxStoreACLRules {
		return fmt.Errorf("too many ACL rules (max %d)", maxStoreACLRules)
	}
	return nil
}

type subscriptionValidationError struct {
	msg string
}

func (e *subscriptionValidationError) Error() string { return e.msg }

func validateSubscriptionNodes(nodes []Node) error {
	var invalid []string
	total := 0
	for i := range nodes {
		if err := validateNode(&nodes[i]); err != nil {
			total++
			if len(invalid) < 5 {
				label := strings.TrimSpace(nodes[i].Name)
				if label == "" {
					label = strings.TrimSpace(nodes[i].Server)
				}
				if label == "" {
					label = fmt.Sprintf("#%d", i+1)
				}
				invalid = append(invalid, fmt.Sprintf("%s: %v", label, err))
			}
		}
	}
	if total == 0 {
		return nil
	}
	summary := strings.Join(invalid, "; ")
	if total > len(invalid) {
		summary = fmt.Sprintf("%s; ... (共 %d 个无效节点)", summary, total)
	}
	return &subscriptionValidationError{msg: "subscription contains invalid nodes: " + summary}
}

func enabledNodeSet(s Store) map[string]bool {
	enabled := make(map[string]bool, len(s.Nodes))
	for _, node := range s.Nodes {
		if node.Enabled {
			enabled[node.ID] = true
		}
	}
	return enabled
}

func groupMeetsMinSize(group StrategyGroup, enabledNodes map[string]bool) bool {
	seen := map[string]bool{}
	for _, id := range group.NodeIDs {
		if enabledNodes[id] {
			seen[id] = true
		}
	}
	t := strings.ToLower(strings.TrimSpace(group.Type))
	if t == "selector" {
		return len(seen) >= 1
	}
	return len(seen) >= 2
}

func validateStrategyGroup(group *StrategyGroup, s Store) error {
	group.Name = strings.TrimSpace(group.Name)
	group.Type = strings.ToLower(strings.TrimSpace(group.Type))
	if group.Type == "fallback" {
		group.Type = "urltest"
	}
	if group.Name == "" || (group.Type != "selector" && group.Type != "urltest") {
		return fmt.Errorf("strategy name and valid type are required")
	}
	if group.ID == failoverOutboundTag {
		return fmt.Errorf("reserved strategy id")
	}
	enabled := make(map[string]bool, len(s.Nodes))
	for _, node := range s.Nodes {
		if node.ID == group.ID {
			return fmt.Errorf("strategy id conflicts with node")
		}
		if node.Enabled {
			enabled[node.ID] = true
		}
	}
	seen := map[string]bool{}
	members := group.NodeIDs[:0]
	for _, id := range group.NodeIDs {
		if enabled[id] && !seen[id] {
			members = append(members, id)
			seen[id] = true
		}
	}
	group.NodeIDs = members
	if !group.Disabled {
		if len(group.NodeIDs) == 0 {
			return fmt.Errorf("strategy requires at least one enabled node")
		}
		if group.Type != "selector" && len(group.NodeIDs) < 2 {
			return fmt.Errorf("automatic strategy requires at least two enabled nodes")
		}
	}
	if !seen[group.Selected] {
		group.Selected = ""
		if len(group.NodeIDs) > 0 {
			group.Selected = group.NodeIDs[0]
		}
	}
	if group.TestURL == "" {
		group.TestURL = "https://www.gstatic.com/generate_204"
	}
	if !strings.HasPrefix(group.TestURL, "https://") {
		return fmt.Errorf("test url must use https")
	}
	if group.IntervalSec == 0 {
		group.IntervalSec = 180
	}
	if group.IntervalSec < 10 || group.IntervalSec > 86400 || group.ToleranceMS < 0 || group.ToleranceMS > 10000 {
		return fmt.Errorf("invalid strategy interval or tolerance")
	}
	for _, existingGroup := range s.StrategyGroups {
		if existingGroup.ID != group.ID && existingGroup.Name == group.Name {
			return fmt.Errorf("strategy name already exists")
		}
	}
	return nil
}

func validOutboundTags(s Store) map[string]bool {
	enabledNodes := enabledNodeSet(s)
	valid := map[string]bool{"direct": true, "block": true}
	for id := range enabledNodes {
		valid[id] = true
	}
	for _, group := range s.StrategyGroups {
		if !group.Disabled && groupMeetsMinSize(group, enabledNodes) {
			valid[group.ID] = true
		}
	}
	return valid
}

func validatePortRange(value string) bool {
	parts := strings.Split(strings.TrimSpace(value), ":")
	if len(parts) < 1 || len(parts) > 2 {
		return false
	}
	first, err := strconv.Atoi(parts[0])
	if err != nil || first < 1 || first > 65535 {
		return false
	}
	if len(parts) == 1 {
		return true
	}
	last, err := strconv.Atoi(parts[1])
	return err == nil && last >= first && last <= 65535
}

func splitPortMatches(values []string) ([]int, []string) {
	ports := make([]int, 0, len(values))
	ranges := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if strings.Contains(value, ":") {
			ranges = append(ranges, value)
			continue
		}
		port, err := strconv.Atoi(value)
		if err == nil {
			ports = append(ports, port)
		}
	}
	return ports, ranges
}

const maxForceProxyDomains = 200

// normalizeForceProxyDomains trims, lowercases and de-duplicates domain
// entries, dropping a leading "*." so that entries are stored as bare suffixes.
func normalizeForceProxyDomains(values []string) []string {
	cleaned := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		value := strings.ToLower(strings.TrimSpace(raw))
		value = strings.TrimPrefix(value, "*.")
		value = strings.TrimSuffix(value, ".")
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		cleaned = append(cleaned, value)
	}
	return cleaned
}

func validateForceProxyDomains(values []string) error {
	if len(values) > maxForceProxyDomains {
		return fmt.Errorf("too many force proxy domains (limit %d)", maxForceProxyDomains)
	}
	for _, value := range values {
		if len(value) > 253 {
			return fmt.Errorf("force proxy domain is too long: %s", value)
		}
		if !strings.Contains(value, ".") {
			return fmt.Errorf("force proxy domain must be a fully qualified name: %s", value)
		}
		if strings.HasPrefix(value, ".") || strings.HasPrefix(value, "-") || strings.HasSuffix(value, "-") || strings.Contains(value, "..") {
			return fmt.Errorf("invalid force proxy domain: %s", value)
		}
		for _, char := range value {
			valid := char == '.' || char == '-' || char == '_' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9'
			if !valid {
				return fmt.Errorf("invalid force proxy domain: %s", value)
			}
		}
	}
	return nil
}

func validateACLRule(rule *ACLRule, s Store) error {
	rule.Name = strings.TrimSpace(rule.Name)
	rule.Network = strings.ToLower(strings.TrimSpace(rule.Network))
	if rule.Name == "" || (rule.Network != "" && rule.Network != "tcp" && rule.Network != "udp") {
		return fmt.Errorf("ACL name and valid network are required")
	}
	if rule.Enabled && !validOutboundTags(s)[rule.Outbound] {
		return fmt.Errorf("ACL outbound does not exist")
	}
	cidrs := make([]string, 0, len(rule.SourceCIDRs))
	seenCIDR := map[string]bool{}
	for _, raw := range rule.SourceCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if ip := net.ParseIP(raw); ip != nil {
			if ip.To4() != nil {
				raw += "/32"
			} else {
				raw += "/128"
			}
		}
		if _, _, err := net.ParseCIDR(raw); err != nil {
			return fmt.Errorf("invalid source CIDR: %s", raw)
		}
		if !seenCIDR[raw] {
			cidrs = append(cidrs, raw)
			seenCIDR[raw] = true
		}
	}
	rule.SourceCIDRs = cidrs
	macs := make([]string, 0, len(rule.SourceMACs))
	seenMAC := map[string]bool{}
	for _, raw := range rule.SourceMACs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		mac, err := net.ParseMAC(raw)
		if err != nil {
			return fmt.Errorf("invalid source MAC: %s", raw)
		}
		normalized := strings.ToLower(mac.String())
		if !seenMAC[normalized] {
			macs = append(macs, normalized)
			seenMAC[normalized] = true
		}
	}
	rule.SourceMACs = macs
	if len(rule.SourceCIDRs) == 0 && len(rule.SourceMACs) == 0 {
		return fmt.Errorf("ACL requires a source IP/CIDR or MAC")
	}
	ports := make([]string, 0, len(rule.PortRanges))
	for _, raw := range rule.PortRanges {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !validatePortRange(raw) {
			return fmt.Errorf("invalid destination port range: %s", raw)
		}
		ports = append(ports, raw)
	}
	rule.PortRanges = ports
	return nil
}

func validateDNSSettings(settings *DNSSettings) error {
	if !settings.Enabled {
		return nil
	}
	settings.ListenAddress = strings.TrimSpace(settings.ListenAddress)
	if settings.ListenAddress == "" {
		address, err := detectDNSListenAddress()
		if err != nil {
			return err
		}
		settings.ListenAddress = address
	}
	if net.ParseIP(settings.ListenAddress) == nil {
		return fmt.Errorf("DNS listen address must be an IP address")
	}
	if settings.ListenPort == 0 {
		settings.ListenPort = 53
	}
	if settings.ListenPort < 1 || settings.ListenPort > 65535 {
		return fmt.Errorf("invalid DNS listen port")
	}
	if settings.RemoteServer == "" {
		settings.RemoteServer = "https://1.1.1.1/dns-query"
	}
	if settings.DirectServer == "" {
		settings.DirectServer = "udp://223.5.5.5"
	}
	if settings.Strategy == "" {
		settings.Strategy = "prefer_ipv4"
	}
	validStrategy := map[string]bool{"prefer_ipv4": true, "prefer_ipv6": true, "ipv4_only": true, "ipv6_only": true}
	if !validStrategy[settings.Strategy] {
		return fmt.Errorf("invalid DNS strategy")
	}
	for _, raw := range []string{settings.RemoteServer, settings.DirectServer} {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "tls" && u.Scheme != "udp" && u.Scheme != "tcp") {
			return fmt.Errorf("invalid DNS server: %s", raw)
		}
	}
	if settings.FakeIP {
		settings.Hijack = true
	}
	return nil
}

func normalizeFailoverSettings(cfg *FailoverSettings, existingNodes map[string]bool) {
	ensureDefaultBool(&cfg.AutoFailback, true)
	if cfg.CheckIntervalSec <= 0 {
		cfg.CheckIntervalSec = defaultFailoverIntervalSec
	}
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = defaultFailoverFailureThreshold
	}
	if cfg.RecoveryThreshold <= 0 {
		cfg.RecoveryThreshold = defaultFailoverRecoveryThreshold
	}
	cfg.TestURL = strings.TrimSpace(cfg.TestURL)
	if cfg.TestURL == "" {
		cfg.TestURL = defaultFailoverTestURL
	}
	kept := make([]string, 0, len(cfg.BackupNodeIDs))
	seen := make(map[string]bool, len(cfg.BackupNodeIDs))
	for _, raw := range cfg.BackupNodeIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		if existingNodes != nil && !existingNodes[id] {
			continue
		}
		seen[id] = true
		kept = append(kept, id)
	}
	cfg.BackupNodeIDs = kept
}

func validateFailoverSettings(cfg *FailoverSettings, s Store) error {
	ensureDefaultBool(&cfg.AutoFailback, true)
	if cfg.CheckIntervalSec == 0 {
		cfg.CheckIntervalSec = defaultFailoverIntervalSec
	}
	if cfg.CheckIntervalSec < 10 || cfg.CheckIntervalSec > 3600 {
		return fmt.Errorf("failover check interval must be between 10 and 3600 seconds")
	}
	if cfg.FailureThreshold == 0 {
		cfg.FailureThreshold = defaultFailoverFailureThreshold
	}
	if cfg.FailureThreshold < 1 || cfg.FailureThreshold > 20 {
		return fmt.Errorf("failover failure threshold must be between 1 and 20")
	}
	if cfg.RecoveryThreshold == 0 {
		cfg.RecoveryThreshold = defaultFailoverRecoveryThreshold
	}
	if cfg.RecoveryThreshold < 1 || cfg.RecoveryThreshold > 20 {
		return fmt.Errorf("failover recovery threshold must be between 1 and 20")
	}
	cfg.TestURL = strings.TrimSpace(cfg.TestURL)
	if cfg.TestURL == "" {
		cfg.TestURL = defaultFailoverTestURL
	}
	u, err := url.Parse(cfg.TestURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("failover test url must be a valid http or https url")
	}
	existing := make(map[string]bool, len(s.Nodes))
	enabled := make(map[string]bool, len(s.Nodes))
	for _, node := range s.Nodes {
		existing[node.ID] = true
		if node.Enabled {
			enabled[node.ID] = true
		}
	}
	cleaned := make([]string, 0, len(cfg.BackupNodeIDs))
	seen := make(map[string]bool, len(cfg.BackupNodeIDs))
	enabledBackups := 0
	for _, raw := range cfg.BackupNodeIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		if id == "direct" || id == "block" || id == failoverOutboundTag || !existing[id] {
			return fmt.Errorf("backup node does not exist: %s", id)
		}
		seen[id] = true
		cleaned = append(cleaned, id)
		if enabled[id] {
			enabledBackups++
		}
	}
	cfg.BackupNodeIDs = cleaned
	if cfg.Enabled && enabledBackups == 0 {
		return fmt.Errorf("failover requires at least one enabled backup node")
	}
	if cfg.Enabled && countEffectiveFailoverBackups(*cfg, s) == 0 {
		return fmt.Errorf("failover backup cannot be only the current primary node; choose another enabled node")
	}
	return nil
}

// countEffectiveFailoverBackups counts distinct enabled backup nodes other than
// the node currently acting as primary: only those can ever join the chain.
func countEffectiveFailoverBackups(cfg FailoverSettings, s Store) int {
	primary := resolvePrimaryNode(s)
	enabled := make(map[string]bool, len(s.Nodes))
	for _, n := range s.Nodes {
		if n.Enabled {
			enabled[n.ID] = true
		}
	}
	seen := map[string]bool{}
	count := 0
	for _, raw := range cfg.BackupNodeIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] || id == primary || !enabled[id] {
			continue
		}
		seen[id] = true
		count++
	}
	return count
}

// manualMutationConflict reports whether a manual node/strategy mutation left
// the (previously consistent) store with dependants that would silently stop
// working, so the caller can refuse with 409 instead of degrading them.
func manualMutationConflict(after Store) error {
	if after.Failover.Enabled && countEffectiveFailoverBackups(after.Failover, after) == 0 {
		return fmt.Errorf("would leave failover enabled without any usable backup node; update failover settings first")
	}
	enabledNodes := enabledNodeSet(after)
	for _, group := range after.StrategyGroups {
		if group.Disabled {
			continue
		}
		if !groupMeetsMinSize(group, enabledNodes) {
			return fmt.Errorf("would leave strategy %q with too few enabled nodes; edit or delete the strategy first", group.Name)
		}
	}
	valid := validOutboundTags(after)
	if after.TCPOutbound != "" && after.TCPOutbound != "direct" && !valid[after.TCPOutbound] {
		return fmt.Errorf("would break TCP outbound %q; update routing settings first", after.TCPOutbound)
	}
	if after.UDPOutbound != "" && after.UDPOutbound != "same" && after.UDPOutbound != "direct" && !valid[after.UDPOutbound] {
		return fmt.Errorf("would break UDP outbound %q; update routing settings first", after.UDPOutbound)
	}
	for _, rule := range after.ACLRules {
		if rule.Enabled && !valid[rule.Outbound] {
			return fmt.Errorf("would break enabled ACL rule %q (outbound removed or disabled); edit or disable the rule first", rule.Name)
		}
	}
	return nil
}

func safeIface(v string) bool {
	if v == "" || len(v) > 32 {
		return false
	}
	for _, r := range v {
		if !(r == '-' || r == '_' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
