package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	configArchiveFormat = "armwall-config-v1"
	maxConfigSize       = 16 << 20
	maxCoreUploadSize   = 128 << 20
)

type configArchive struct {
	Format    string    `json:"format"`
	CreatedAt time.Time `json:"created_at"`
	Store     Store     `json:"store"`
}

type backupInfo struct {
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}

var backupDir = "/var/lib/armwall/backups/config"
var coreUploadDir = "/var/lib/armwall/uploads"
var updateCorePath = "/usr/local/bin/armwall-update-core"
var coreOperationMu sync.Mutex

func marshalConfigArchive(s Store) ([]byte, error) {
	return json.MarshalIndent(configArchive{Format: configArchiveFormat, CreatedAt: time.Now().UTC(), Store: s}, "", "  ")
}

func parseConfigArchive(data []byte) (Store, error) {
	s, _, err := parseConfigArchiveWithWarnings(data)
	return s, err
}

var storeFieldTagMap = func() map[string]string {
	m := map[string]string{}
	t := reflect.TypeOf(Store{})
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := strings.Split(f.Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			tag = f.Name
		}
		m[strings.ToLower(tag)] = tag
		m[strings.ToLower(f.Name)] = tag
	}
	return m
}()

// parseConfigArchiveWithWarnings parses and validates an archive. Dependants
// broken by earlier node deletions/disables (small strategy groups, ACL rules,
// failover lists, chained nodes) are degraded to disabled with a warning
// instead of rejecting the whole archive, so such backups stay restorable.
func parseConfigArchiveWithWarnings(data []byte) (Store, []string, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return Store{}, nil, fmt.Errorf("invalid configuration JSON: %w", err)
	}
	if len(top) == 0 {
		return Store{}, nil, fmt.Errorf("invalid configuration JSON: expected non-empty object")
	}
	_, hasFormat := top["format"]
	_, hasStore := top["store"]
	var rawStore []byte
	if hasFormat || hasStore {
		for k := range top {
			if k != "format" && k != "created_at" && k != "store" {
				return Store{}, nil, fmt.Errorf("invalid configuration archive: unknown field %q", k)
			}
		}
		var format string
		if err := json.Unmarshal(top["format"], &format); err != nil || format != configArchiveFormat {
			return Store{}, nil, fmt.Errorf("unsupported configuration format")
		}
		var storeObj map[string]json.RawMessage
		if err := json.Unmarshal(top["store"], &storeObj); err != nil || storeObj == nil {
			return Store{}, nil, fmt.Errorf("invalid configuration store: expected object")
		}
		rawStore = top["store"]
	} else {
		normalized := make(map[string]json.RawMessage, len(top))
		for k, v := range top {
			canonical, ok := storeFieldTagMap[strings.ToLower(k)]
			if !ok {
				return Store{}, nil, fmt.Errorf("invalid configuration store: unknown field %q", k)
			}
			normalized[canonical] = v
		}
		reencoded, err := json.Marshal(normalized)
		if err != nil {
			return Store{}, nil, fmt.Errorf("invalid configuration store: %w", err)
		}
		rawStore = reencoded
	}
	var s Store
	dec := json.NewDecoder(strings.NewReader(string(rawStore)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Store{}, nil, fmt.Errorf("invalid configuration store: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Store{}, nil, fmt.Errorf("invalid configuration store: trailing data")
	}
	warnings, err := validateImportedStoreWithWarnings(&s)
	if err != nil {
		return Store{}, nil, err
	}
	return s, warnings, nil
}

func validateImportedStore(s *Store) error {
	_, err := validateImportedStoreWithWarnings(s)
	return err
}

func validateImportedStoreWithWarnings(s *Store) ([]string, error) {
	var warnings []string
	if err := validateStoreLimits(*s); err != nil {
		return nil, err
	}
	if s.Mode == "" {
		s.Mode = "bypass_cn"
	}
	if s.Mode != "bypass_cn" && s.Mode != "gfw" && s.Mode != "global" {
		return nil, fmt.Errorf("invalid routing mode")
	}
	if s.ProxyPort == 0 {
		s.ProxyPort = 11080
	}
	if s.ProxyPort < 1 || s.ProxyPort > 65535 {
		return nil, fmt.Errorf("invalid proxy port")
	}
	if err := validateProxyPort(s.ProxyPort); err != nil {
		return nil, err
	}
	if s.LogLevel == "" {
		s.LogLevel = "info"
	}
	if !map[string]bool{"trace": true, "debug": true, "info": true, "warn": true, "error": true}[s.LogLevel] {
		return nil, fmt.Errorf("invalid log level")
	}
	normalizeRuleSettings(s)
	s.ForceProxyDomains = normalizeForceProxyDomains(s.ForceProxyDomains)
	if err := validateForceProxyDomains(s.ForceProxyDomains); err != nil {
		return nil, err
	}
	for tag, setting := range s.RuleSettings {
		if _, ok := ruleURLs[tag]; !ok {
			return nil, fmt.Errorf("unknown rule setting: %s", tag)
		}
		if setting.UpdateHours < 1 || setting.UpdateHours > 168 {
			return nil, fmt.Errorf("invalid update interval for rule %s", tag)
		}
		if setting.BackupURL != "" && !httpsURL(setting.BackupURL) {
			return nil, fmt.Errorf("invalid backup URL for rule %s", tag)
		}
	}
	seenNodes := map[string]bool{}
	clearNaiveInsecure(s.Nodes)
	for i := range s.Nodes {
		node := &s.Nodes[i]
		if node.ID == "" || node.ID == "direct" || node.ID == "block" || node.ID == failoverOutboundTag || seenNodes[node.ID] {
			return nil, fmt.Errorf("invalid or duplicate node id")
		}
		if err := validateNode(node); err != nil {
			return nil, fmt.Errorf("node %q: %w", node.Name, err)
		}
		seenNodes[node.ID] = true
	}
	seenSubscriptions := map[string]bool{}
	seenURLs := map[string]bool{}
	for i := range s.Subscriptions {
		sub := &s.Subscriptions[i]
		sub.ID = strings.TrimSpace(sub.ID)
		sub.Name = strings.TrimSpace(sub.Name)
		sub.URL = strings.TrimSpace(sub.URL)
		u, err := url.Parse(sub.URL)
		if sub.ID == "" || sub.Name == "" || seenSubscriptions[sub.ID] || seenURLs[sub.URL] || err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return nil, fmt.Errorf("invalid or duplicate subscription")
		}
		if sub.UpdateHours == 0 {
			sub.UpdateHours = 6
		}
		if sub.UpdateHours < 1 || sub.UpdateHours > 168 {
			return nil, fmt.Errorf("invalid subscription update interval")
		}
		seenSubscriptions[sub.ID] = true
		seenURLs[sub.URL] = true
	}
	for _, name := range disableBrokenDetourNodes(s) {
		warnings = append(warnings, fmt.Sprintf("节点 %q 的链式上游已不存在或已停用，已导入为停用状态", name))
	}
	seenGroups := map[string]bool{}
	for i := range s.StrategyGroups {
		group := &s.StrategyGroups[i]
		if group.ID == "" || group.ID == "direct" || group.ID == "block" || group.ID == failoverOutboundTag || seenNodes[group.ID] || seenGroups[group.ID] {
			return nil, fmt.Errorf("invalid or duplicate strategy id")
		}
		if !group.Disabled && importedGroupTooSmall(group, *s) {
			group.Disabled = true
			warnings = append(warnings, fmt.Sprintf("策略组 %q 可用成员不足，已导入为停用状态", group.Name))
		}
		if err := validateStrategyGroup(group, *s); err != nil {
			return nil, fmt.Errorf("strategy %q: %w", group.Name, err)
		}
		seenGroups[group.ID] = true
	}
	for i := range s.ACLRules {
		if s.ACLRules[i].Enabled && !validOutboundTags(*s)[s.ACLRules[i].Outbound] {
			s.ACLRules[i].Enabled = false
			warnings = append(warnings, fmt.Sprintf("ACL 规则 %q 的出站已不存在或已停用，已导入为停用状态", s.ACLRules[i].Name))
		}
		if s.ACLRules[i].ID == "" {
			return nil, fmt.Errorf("ACL rule id is required")
		}
		if err := validateACLRule(&s.ACLRules[i], *s); err != nil {
			return nil, fmt.Errorf("ACL %q: %w", s.ACLRules[i].Name, err)
		}
	}
	if err := validateDNSSettings(&s.DNS); err != nil {
		return nil, err
	}
	warnings = append(warnings, degradeImportedFailover(s)...)
	if err := validateFailoverSettings(&s.Failover, *s); err != nil {
		return nil, err
	}
	// Run detour disable cascade again in case strategy groups were disabled above.
	for _, name := range disableBrokenDetourNodes(s) {
		warnings = append(warnings, fmt.Sprintf("节点 %q 的链式上游已不存在或已停用，已导入为停用状态", name))
	}
	if err := validateAllNodeDetours(*s); err != nil {
		return nil, err
	}
	normalizeStore(s)
	return warnings, nil
}

func importedGroupTooSmall(group *StrategyGroup, s Store) bool {
	return !groupMeetsMinSize(*group, enabledNodeSet(s))
}

// degradeImportedFailover drops unknown backup ids and switches failover off
// when no usable distinct backup remains, returning warnings.
func degradeImportedFailover(s *Store) []string {
	var warnings []string
	existing := make(map[string]bool, len(s.Nodes))
	for _, n := range s.Nodes {
		existing[n.ID] = true
	}
	kept := s.Failover.BackupNodeIDs[:0:0]
	dropped := 0
	for _, raw := range s.Failover.BackupNodeIDs {
		id := strings.TrimSpace(raw)
		if id == "direct" || id == "block" || id == failoverOutboundTag || existing[id] || id == "" {
			kept = append(kept, raw)
		} else {
			dropped++
		}
	}
	s.Failover.BackupNodeIDs = kept
	if dropped > 0 {
		warnings = append(warnings, fmt.Sprintf("故障转移已移除 %d 个不存在的备用节点", dropped))
	}
	if s.Failover.Enabled && countEffectiveFailoverBackups(s.Failover, *s) == 0 {
		s.Failover.Enabled = false
		warnings = append(warnings, "故障转移没有可用的备用节点，已导入为停用状态")
	}
	return warnings
}

func createConfigBackup(s Store, prefix string) (backupInfo, error) {
	if prefix == "" {
		prefix = "armwall-backup"
	}
	data, err := marshalConfigArchive(s)
	if err != nil {
		return backupInfo{}, err
	}
	stamp := time.Now().UTC()
	name := fmt.Sprintf("%s-%s.json", prefix, stamp.Format("20060102-150405.000000000"))
	path := filepath.Join(backupDir, name)
	if err := writeAtomicFile(path, data, 0600); err != nil {
		return backupInfo{}, err
	}
	pruneConfigBackups(20)
	return backupInfo{Name: name, Size: int64(len(data)), CreatedAt: stamp}, nil
}

func pruneConfigBackups(keep int) {
	if keep <= 0 {
		return
	}
	backups, err := listConfigBackups()
	if err != nil || len(backups) <= keep {
		return
	}
	for _, backup := range backups[keep:] {
		_ = os.Remove(filepath.Join(backupDir, backup.Name))
	}
}

func validBackupName(name string) bool {
	if name == "" || filepath.Base(name) != name || !strings.HasSuffix(name, ".json") {
		return false
	}
	if !strings.HasPrefix(name, "armwall-backup-") && !strings.HasPrefix(name, "pre-restore-") && !strings.HasPrefix(name, "pre-import-") {
		return false
	}
	for _, char := range name {
		if !(char == '-' || char == '.' || char >= '0' && char <= '9' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z') {
			return false
		}
	}
	return true
}

func configBackupPath(name string) (string, error) {
	if !validBackupName(name) {
		return "", fmt.Errorf("invalid backup name")
	}
	return filepath.Join(backupDir, name), nil
}

func listConfigBackups() ([]backupInfo, error) {
	entries, err := os.ReadDir(backupDir)
	if os.IsNotExist(err) {
		return []backupInfo{}, nil
	}
	if err != nil {
		return nil, err
	}
	backups := make([]backupInfo, 0, len(entries))
	for _, entry := range entries {
		if entry.Type().IsRegular() && validBackupName(entry.Name()) {
			info, err := entry.Info()
			if err == nil {
				backups = append(backups, backupInfo{Name: entry.Name(), Size: info.Size(), CreatedAt: info.ModTime()})
			}
		}
	}
	sort.Slice(backups, func(i, j int) bool { return backups[i].CreatedAt.After(backups[j].CreatedAt) })
	return backups, nil
}

func readLimitedBody(body io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("request is too large")
	}
	return data, nil
}

func handleCoreUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	coreOperationMu.Lock()
	defer coreOperationMu.Unlock()
	r.Body = http.MaxBytesReader(w, r.Body, maxCoreUploadSize+(1<<20))
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		http.Error(w, "invalid or oversized upload", http.StatusBadRequest)
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	core := r.FormValue("core")
	if core != "sing-box" && core != "naive" {
		http.Error(w, "invalid core", http.StatusBadRequest)
		return
	}
	source, _, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "core file is required", http.StatusBadRequest)
		return
	}
	defer source.Close()
	if err := os.MkdirAll(coreUploadDir, 0750); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	tmp, err := os.CreateTemp(coreUploadDir, "."+core+"-upload-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	written, copyErr := io.Copy(tmp, io.LimitReader(source, maxCoreUploadSize+1))
	closeErr := tmp.Close()
	if copyErr != nil || closeErr != nil || written == 0 || written > maxCoreUploadSize {
		http.Error(w, "invalid or oversized core file", http.StatusBadRequest)
		return
	}
	out, err := runCommandTimeout(60*time.Second, updateCorePath, core, "manual", tmpPath)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err != nil {
		http.Error(w, strings.TrimSpace(string(out)), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(out)
}
