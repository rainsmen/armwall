package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	singBoxNativeNaiveMu    sync.Mutex
	singBoxNativeNaivePath  string
	singBoxNativeNaiveMod   time.Time
	singBoxNativeNaiveSize  int64
	singBoxNativeNaiveVal   bool
	singBoxNativeNaiveValid bool
)

var singBoxSupportsNativeNaiveFn = detectSingBoxNativeNaive

func detectSingBoxNativeNaive() bool {
	path, err := exec.LookPath("sing-box")
	if err != nil {
		return false
	}
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	singBoxNativeNaiveMu.Lock()
	if singBoxNativeNaiveValid && singBoxNativeNaivePath == path && singBoxNativeNaiveMod.Equal(info.ModTime()) && singBoxNativeNaiveSize == info.Size() {
		val := singBoxNativeNaiveVal
		singBoxNativeNaiveMu.Unlock()
		return val
	}
	singBoxNativeNaiveMu.Unlock()

	out, err := runCommandTimeout(5*time.Second, path, "version")
	supported := err == nil && strings.Contains(string(out), "with_naive_outbound")

	singBoxNativeNaiveMu.Lock()
	singBoxNativeNaivePath = path
	singBoxNativeNaiveMod = info.ModTime()
	singBoxNativeNaiveSize = info.Size()
	singBoxNativeNaiveVal = supported
	singBoxNativeNaiveValid = true
	singBoxNativeNaiveMu.Unlock()
	return supported
}

func useNativeNaiveOutbound(s Store) bool {
	return !s.PreferExternalNaive && singBoxSupportsNativeNaiveFn()
}

func macACLBindings(s Store) []macACLBinding {
	bindings := make([]macACLBinding, 0)
	for _, acl := range s.ACLRules {
		if !acl.Enabled || len(acl.SourceMACs) == 0 {
			continue
		}
		index := len(bindings) + 1
		bindings = append(bindings, macACLBinding{
			ACLID:      acl.ID,
			Tag:        fmt.Sprintf("acl-mac-%d", index),
			Port:       tproxyPort + index,
			MACs:       append([]string(nil), acl.SourceMACs...),
			Network:    acl.Network,
			PortRanges: append([]string(nil), acl.PortRanges...),
			Outbound:   acl.Outbound,
		})
	}
	return bindings
}

func naiveBridgeTag(nodeID string) string {
	return "naive-bridge-" + nodeID
}

func naiveBindings(s Store) []naiveBinding {
	if useNativeNaiveOutbound(s) {
		return nil
	}
	assignNaivePorts(&s)
	bindings := make([]naiveBinding, 0)
	for _, node := range s.Nodes {
		if !node.Enabled || node.Type != "naive" {
			continue
		}
		port := node.NaivePort
		transport := node.Transport
		if transport != "quic" {
			transport = "https"
		}
		config := map[string]string{"listen": fmt.Sprintf("socks://127.0.0.1:%d", port)}
		proxyHost := node.Server
		targetPort := node.Port
		bridgePort := 0
		if strings.TrimSpace(node.Detour) != "" {
			if sni := naiveServerName(node); sni != "" {
				proxyHost = sni
			}
			targetPort = node.NaiveBridgePort
			bridgePort = node.NaiveBridgePort
			config["host-resolver-rules"] = "MAP " + proxyHost + " 127.0.0.1"
		} else if sni := naiveServerName(node); sni != "" {
			// NaiveProxy has no separate SNI option: the proxy URL host is used for
			// both SNI and certificate verification. Put the SNI in the URL and map it
			// back to the real server address, as relay links on mobile clients do.
			proxyHost = sni
			config["host-resolver-rules"] = "MAP " + sni + " " + naiveResolverTarget(node.Server)
		}
		proxy := &url.URL{Scheme: transport, Host: net.JoinHostPort(proxyHost, strconv.Itoa(targetPort))}
		if node.Username != "" || node.Password != "" {
			proxy.User = url.UserPassword(node.Username, node.Password)
		}
		config["proxy"] = proxy.String()
		configData, _ := json.MarshalIndent(config, "", "  ")
		bindings = append(bindings, naiveBinding{Node: node, Port: port, BridgePort: bridgePort, Config: string(configData)})
	}
	return bindings
}

// naiveServerName returns the TLS server name that differs from the dial
// address, or "" when the proxy URL host alone is sufficient. Subscription
// refreshes bypass validateNode, so malformed values are dropped here instead
// of being spliced into the resolver rule.
func naiveServerName(node Node) string {
	sni := strings.TrimSpace(node.ServerName)
	if sni == "" || strings.EqualFold(sni, node.Server) || !isDNSHostname(sni) {
		return ""
	}
	if net.ParseIP(node.Server) == nil && !isDNSHostname(node.Server) {
		return ""
	}
	return sni
}

// naiveResolverTarget formats the dial address as a Chromium host resolver
// rule replacement, which requires brackets around IPv6 literals.
func naiveResolverTarget(server string) string {
	if ip := net.ParseIP(server); ip != nil && ip.To4() == nil {
		return "[" + server + "]"
	}
	return server
}

func assignNaivePorts(s *Store) error {
	used := make(map[int]bool)
	used[22] = true           // SSH
	used[53] = true           // DNS
	used[clashAPIPort] = true // Clash API
	if webPort, err := webPortFromAddress(); err == nil && webPort > 0 {
		used[webPort] = true
	}
	if s.DNS.Enabled && s.DNS.ListenPort > 0 {
		used[s.DNS.ListenPort] = true
	}
	proxy := s.ProxyPort
	if proxy <= 0 {
		proxy = getProxyPort()
	}
	if proxy > 0 {
		used[proxy] = true
	}
	if tproxyPort > 0 {
		used[tproxyPort] = true
	}
	for _, binding := range macACLBindings(*s) {
		used[binding.Port] = true
	}
	for i := range s.Nodes {
		n := &s.Nodes[i]
		if n.Type != "naive" {
			n.NaiveBridgePort = 0
			continue
		}
		if n.NaivePort != 0 {
			used[n.NaivePort] = true
		}
		if strings.TrimSpace(n.Detour) == "" {
			n.NaiveBridgePort = 0
		} else if n.NaiveBridgePort != 0 {
			used[n.NaiveBridgePort] = true
		}
	}
	allocPort := func(start int, label string) (int, error) {
		for port := start; port <= 65535; port++ {
			if !used[port] && validateListenerPort(port, label) == nil {
				used[port] = true
				return port, nil
			}
		}
		return 0, fmt.Errorf("no available %s port", label)
	}
	for i := range s.Nodes {
		n := &s.Nodes[i]
		if n.Type != "naive" {
			continue
		}
		if n.NaivePort == 0 {
			port, err := allocPort(naiveProxyPort, "NaiveProxy")
			if err != nil {
				return err
			}
			n.NaivePort = port
		}
		if strings.TrimSpace(n.Detour) != "" && n.NaiveBridgePort == 0 {
			port, err := allocPort(naiveBridgePort, "NaiveProxy bridge")
			if err != nil {
				return err
			}
			n.NaiveBridgePort = port
		}
	}
	return nil
}

func writeNaiveConfigs(s Store) error {
	if err := assignNaivePorts(&s); err != nil {
		return err
	}
	parent := filepath.Dir(naiveConfigDir)
	if err := os.MkdirAll(parent, 0750); err != nil {
		return err
	}
	candidate, err := os.MkdirTemp(parent, ".naive-candidate-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(candidate)
	for i, binding := range naiveBindings(s) {
		path := filepath.Join(candidate, fmt.Sprintf("%04d.json", i+1))
		if err := os.WriteFile(path, []byte(binding.Config+"\n"), 0600); err != nil {
			return err
		}
	}
	previous := naiveConfigDir + ".previous"
	_ = os.RemoveAll(previous)
	if err := os.Rename(naiveConfigDir, previous); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(candidate, naiveConfigDir); err != nil {
		_ = os.Rename(previous, naiveConfigDir)
		return err
	}
	_ = os.RemoveAll(previous)
	return nil
}
