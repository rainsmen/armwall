package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func auditStore() Store {
	s := makeTestFailoverStore(true)
	s.Failover.BackupNodeIDs = []string{"backup1"}
	s.StrategyGroups = []StrategyGroup{{ID: "g1", Name: "auto", Type: "urltest", NodeIDs: []string{"backup1", "backup2"}, Selected: "backup1", TestURL: "https://www.gstatic.com/generate_204", IntervalSec: 180}}
	s.ACLRules = []ACLRule{{ID: "a1", Name: "rule", Enabled: true, SourceCIDRs: []string{"192.168.10.20/32"}, Network: "tcp", Outbound: "backup2"}}
	return s
}

// Issue 08: primary node as the only backup is rejected.
func TestFailoverRejectsPrimaryAsOnlyBackup(t *testing.T) {
	s := makeTestFailoverStore(true)
	cfg := s.Failover
	cfg.BackupNodeIDs = []string{"primary"}
	if err := validateFailoverSettings(&cfg, s); err == nil || !strings.Contains(err.Error(), "primary") {
		t.Fatalf("expected primary-only rejection, got %v", err)
	}
	cfg.BackupNodeIDs = []string{"primary", "backup1"}
	if err := validateFailoverSettings(&cfg, s); err != nil {
		t.Fatalf("valid backups rejected: %v", err)
	}
}

// Issue 01: manual deletes/disables that would break dependants are refused
// with 409, while the stored config stays restorable.
func TestManualMutationsRefusedWhenTheyBreakDependants(t *testing.T) {
	setupAPITest(t, auditStore())
	for _, tc := range []struct{ path, body string }{
		{"/api/node/delete", `{"ID":"backup1"}`},                 // only failover backup + group member
		{"/api/node/toggle", `{"ID":"backup1","Enabled":false}`}, // only failover backup
		{"/api/node/batch-delete", `{"IDs":["backup2"]}`},        // group would drop below 2 + ACL outbound
	} {
		rec := callAPI(t, tc.path, tc.body)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s: expected 409, got %d %s", tc.path, rec.Code, rec.Body.String())
		}
	}
	if got := load(); len(got.Nodes) != 3 || !got.Failover.Enabled {
		t.Fatalf("refused mutation must not change the store: %+v", got)
	}
}

// Issue 01: automatic degradation keeps a backup that can be restored.
func TestDegradedStoreBackupIsRestorable(t *testing.T) {
	s := auditStore()
	s.Nodes = s.Nodes[:2] // backup2 vanished (e.g. subscription refresh)
	normalizeStore(&s)
	if !s.StrategyGroups[0].Disabled || s.ACLRules[0].Enabled {
		t.Fatalf("group/ACL must degrade: %+v %+v", s.StrategyGroups[0], s.ACLRules[0])
	}
	s.Nodes[1].Enabled = false
	normalizeStore(&s)
	if s.Failover.Enabled {
		t.Fatal("failover without enabled backup must be disabled")
	}
	data, err := marshalConfigArchive(s)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := parseConfigArchiveWithWarnings(data)
	if err != nil {
		t.Fatalf("degraded backup must restore: %v", err)
	}
	if !got.StrategyGroups[0].Disabled || got.ACLRules[0].Enabled || got.Failover.Enabled {
		t.Fatalf("unexpected restored store: %+v", got)
	}
}

// Legacy backups created before the fix (dangling references) must restore with warnings.
func TestLegacyBrokenArchiveRestoresWithWarnings(t *testing.T) {
	s := auditStore()
	s.Nodes = s.Nodes[:2]
	s.Failover.BackupNodeIDs = []string{"backup2"}
	data, err := marshalConfigArchive(s)
	if err != nil {
		t.Fatal(err)
	}
	got, warnings, err := parseConfigArchiveWithWarnings(data)
	if err != nil {
		t.Fatalf("legacy broken archive must restore: %v", err)
	}
	if len(warnings) < 3 || got.Failover.Enabled || !got.StrategyGroups[0].Disabled || got.ACLRules[0].Enabled {
		t.Fatalf("warnings=%v store=%+v", warnings, got)
	}
	if _, err := parseConfigArchive([]byte(`{"mode":"bogus"}`)); err == nil {
		t.Fatal("malformed config must still be rejected")
	}
}

// Issue 11: import/restore responses carry the committed revision.
func TestImportResponseCarriesCommittedRevision(t *testing.T) {
	setupAPITest(t, auditStore())
	for i := 0; i < 3; i++ {
		s := load()
		if err := save(s); err != nil {
			t.Fatal(err)
		}
	}
	archive := auditStore()
	archive.Revision = 1
	data, _ := marshalConfigArchive(archive)
	rec := callAPI(t, "/api/config/import", string(data))
	if rec.Code != http.StatusOK {
		t.Fatalf("import status=%d %s", rec.Code, rec.Body.String())
	}
	stored := load()
	if stored.Revision <= 3 || !strings.Contains(rec.Body.String(), `"revision":`+strconv.FormatInt(stored.Revision, 10)) {
		t.Fatalf("response revision must match stored %d: %s", stored.Revision, rec.Body.String())
	}
}

// Issue 02: rule files are restored BEFORE the rollback reload.
func TestRuleRollbackRunsBeforeRollbackReload(t *testing.T) {
	setupAPITest(t, auditStore())
	var order []string
	calls := 0
	reloadProxyFn = func(bool, bool) error {
		calls++
		if calls == 1 {
			order = append(order, "reload-new")
			return errors.New("sing-box refused new rules")
		}
		order = append(order, "reload-rollback")
		return nil
	}
	s := load()
	s.Mode = "gfw"
	err := persistStoreWithRuleRollback(s, true, true, func() error {
		order = append(order, "restore-rules")
		return nil
	})
	if err == nil {
		t.Fatal("expected reload failure")
	}
	want := "reload-new,restore-rules,reload-rollback"
	if strings.Join(order, ",") != want {
		t.Fatalf("order=%v want %s", order, want)
	}
}

func TestRestoreRuleBackupsRemovesAbsentMarker(t *testing.T) {
	setupAPITest(t, Store{Mode: "bypass_cn", ProxyPort: 11080})
	if err := os.MkdirAll(ruleDataDir, 0750); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(ruleDataDir, "geosite-cn.srs")
	_ = os.WriteFile(target, []byte("new"), 0640)
	_ = os.WriteFile(target+".bak.absent", nil, 0640)
	if err := restoreRuleBackups([]string{"geosite-cn"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("new rule file must be removed")
	}
	if _, err := os.Stat(target + ".bak.absent"); !os.IsNotExist(err) {
		t.Fatal("absent marker must be removed")
	}
}

// Issue 07: a status query never turns "stopped" into "healthy".
func TestFailoverStatusQueryKeepsStoppedState(t *testing.T) {
	s := makeTestFailoverStore(true)
	m := newFailoverManager()
	m.proxyRunningFn = func() bool { return false }
	m.syncConfigState(s)
	if st := m.status(); st.State != "stopped" {
		t.Fatalf("proxy down must report stopped, got %q", st.State)
	}
	m.proxyRunningFn = func() bool { return true }
	m.syncConfigState(s) // read-only query path
	if st := m.status(); st.State != "stopped" {
		t.Fatalf("status query must not clobber stopped, got %q", st.State)
	}
}

// Issue 09: every enabled member of a landing group must relay UDP.
func TestMixedStrategyGroupRejectedForUDPDetour(t *testing.T) {
	s := Store{
		Nodes: []Node{
			{ID: "ss", Name: "ss", Type: "shadowsocks", Server: "a.example.com", Port: 443, Method: "aes-128-gcm", Password: "p", Enabled: true},
			{ID: "nv", Name: "nv", Type: "naive", Server: "b.example.com", Port: 443, Username: "u", Password: "p", Enabled: true},
		},
		StrategyGroups: []StrategyGroup{{ID: "mix", Name: "mix", Type: "urltest", NodeIDs: []string{"ss", "nv"}}},
	}
	hy := Node{ID: "hy", Name: "hy", Type: "hysteria2", Server: "c.example.com", Port: 8443, Password: "p", TLS: true, Enabled: true, Detour: "mix"}
	if err := validateNodeDetour(hy, s); err == nil || !strings.Contains(err.Error(), "UDP") {
		t.Fatalf("mixed group must be rejected for UDP detour, got %v", err)
	}
	s.StrategyGroups[0].NodeIDs = []string{"ss"}
	if err := validateNodeDetour(hy, s); err != nil {
		t.Fatalf("all-UDP group must pass: %v", err)
	}
}
