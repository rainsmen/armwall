package main

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigArchiveAndBackupLifecycle(t *testing.T) {
	dir := t.TempDir()
	oldBackupDir := backupDir
	backupDir = dir
	t.Cleanup(func() { backupDir = oldBackupDir })
	want := Store{Mode: "global", ProxyPort: 11080, LogLevel: "info", SelectedNode: "n1", Nodes: []Node{{ID: "n1", Name: "node", Type: "anytls", Server: "example.com", Port: 443, Password: "secret", TLS: true, Enabled: true}}}
	created, err := createConfigBackup(want, "armwall-backup")
	if err != nil {
		t.Fatal(err)
	}
	if !validBackupName(created.Name) || validBackupName("../"+created.Name) {
		t.Fatalf("unexpected backup name validation for %q", created.Name)
	}
	backups, err := listConfigBackups()
	if err != nil || len(backups) != 1 || backups[0].Name != created.Name {
		t.Fatalf("unexpected backup list: %+v, %v", backups, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, created.Name))
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseConfigArchive(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.ProxyPort != want.ProxyPort || len(got.Nodes) != 1 || got.Nodes[0].Password != "secret" {
		t.Fatalf("unexpected restored store: %+v", got)
	}
}

func TestConfigArchiveClearsNaiveInsecure(t *testing.T) {
	data := []byte(`{"Mode":"global","ProxyPort":11080,"Nodes":[{"ID":"n1","Name":"n","Type":"naive","Server":"relay.example","Port":443,"Username":"u","Password":"p","Insecure":true,"Enabled":true}]}`)
	got, err := parseConfigArchive(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Nodes) != 1 || got.Nodes[0].Insecure {
		t.Fatalf("NaiveProxy insecure flag survived restore: %+v", got.Nodes)
	}
}

func TestCoreUploadUsesManagedTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	oldUploadDir, oldUpdateCorePath := coreUploadDir, updateCorePath
	coreUploadDir = filepath.Join(dir, "uploads")
	updateCorePath = filepath.Join(dir, "fake-update")
	t.Cleanup(func() { coreUploadDir, updateCorePath = oldUploadDir, oldUpdateCorePath })
	script := "#!/bin/sh\n[ \"$1:$2\" = \"naive:manual\" ] || exit 2\n[ -s \"$3\" ] || exit 3\nprintf 'naive uploaded\\n'\n"
	if err := os.WriteFile(updateCorePath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("core", "naive"); err != nil {
		t.Fatal(err)
	}
	part, err := writer.CreateFormFile("file", "naive")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("test binary")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/core/upload", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	recorder := httptest.NewRecorder()
	handleCoreUpload(recorder, req)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "naive uploaded") {
		t.Fatalf("upload status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	entries, err := os.ReadDir(coreUploadDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("temporary upload was not removed: %+v, %v", entries, err)
	}
}

func TestCoreUpdateReceivesCurrentProxyPort(t *testing.T) {
	dir := t.TempDir()
	oldUpdateCorePath, oldProxyPort := updateCorePath, proxyPort
	updateCorePath = filepath.Join(dir, "fake-update")
	proxyPort = 12080
	t.Cleanup(func() { updateCorePath, proxyPort = oldUpdateCorePath, oldProxyPort })
	if err := os.WriteFile(updateCorePath, []byte("#!/bin/sh\nprintf '%s' \"$ARMWALL_PROXY_PORT\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	runCoreUpdate(recorder, "sing-box", "latest")
	if recorder.Code != http.StatusOK || recorder.Body.String() != "12080" {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestLogPreviewIsBoundedAndExportIsComplete(t *testing.T) {
	setupAPITest(t, Store{Mode: "bypass_cn", ProxyPort: 11080})
	if err := os.MkdirAll(logDir, 0750); err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("0123456789abcdef"), 20000)
	if err := os.WriteFile(filepath.Join(logDir, "sing-box.log"), content, 0640); err != nil {
		t.Fatal(err)
	}
	previewRequest := httptest.NewRequest(http.MethodGet, "/api/logs", nil)
	preview := httptest.NewRecorder()
	api(preview, previewRequest)
	if preview.Code != http.StatusOK || preview.Body.Len() != 256<<10 {
		t.Fatalf("preview status=%d size=%d", preview.Code, preview.Body.Len())
	}
	exportRequest := httptest.NewRequest(http.MethodGet, "/api/logs?download=1", nil)
	export := httptest.NewRecorder()
	api(export, exportRequest)
	if export.Code != http.StatusOK || !bytes.Equal(export.Body.Bytes(), content) || !strings.Contains(export.Header().Get("Content-Disposition"), "armwall.log") {
		t.Fatalf("export status=%d size=%d disposition=%q", export.Code, export.Body.Len(), export.Header().Get("Content-Disposition"))
	}
}

func TestConfigImportTwoPhaseDetourValidation(t *testing.T) {
	setupAPITest(t, Store{Mode: "global", ProxyPort: 11080})

	// Landing node appears BEFORE its upstream node in the imported JSON.
	validStore := Store{
		Mode:      "global",
		ProxyPort: 11080,
		Nodes: []Node{
			{ID: "landing", Name: "Landing", Type: "http", Server: "land.example", Port: 443, TLS: true, Detour: "front", Enabled: true},
			{ID: "front", Name: "Front", Type: "anytls", Server: "front.example", Port: 443, Password: "pw", TLS: true, Enabled: true},
		},
	}
	archive, err := marshalConfigArchive(validStore)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseConfigArchive(archive); err != nil {
		t.Fatalf("two-phase import should accept landing before front: %v", err)
	}

	// Cycle in imported store must be rejected.
	cycleStore := Store{
		Mode:      "global",
		ProxyPort: 11080,
		Nodes: []Node{
			{ID: "a", Name: "A", Type: "anytls", Server: "a.example", Port: 443, Password: "pw", TLS: true, Detour: "b", Enabled: true},
			{ID: "b", Name: "B", Type: "anytls", Server: "b.example", Port: 443, Password: "pw", TLS: true, Detour: "a", Enabled: true},
		},
	}
	badArchive, _ := marshalConfigArchive(cycleStore)
	if _, err := parseConfigArchive(badArchive); err == nil {
		t.Fatal("expected cycle in imported archive to be rejected")
	}
}

func TestConfigArchiveRejectsArbitraryJSON(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"empty_object", `{}`},
		{"null", `null`},
		{"array", `[]`},
		{"arbitrary_object", `{"foo":"bar"}`},
		{"package_json", `{"name":"app","version":"1.0.0","dependencies":{}}`},
		{"singbox_json", `{"inbounds":[],"outbounds":[],"route":{}}`},
		{"bad_format", `{"format":"other-v1","store":{"mode":"global"}}`},
		{"null_store", `{"format":"armwall-config-v1","store":null}`},
		{"extra_envelope_key", `{"format":"armwall-config-v1","store":{"mode":"global"},"evil":1}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseConfigArchive([]byte(tc.body)); err == nil {
				t.Fatalf("expected %s (%s) to be rejected", tc.name, tc.body)
			}
		})
	}
}

func TestStoreRecordLimitsEnforcedConsistently(t *testing.T) {
	nodes := make([]Node, maxStoreNodes)
	for i := range nodes {
		nodes[i] = Node{
			ID:       "n-" + string(rune('a'+i%26)) + "-" + strings.Repeat("0", 0) + strings.TrimSpace(strings.ReplaceAll(filepath.Base("/"+string(rune(i))), "/", "")),
			Name:     "node",
			Type:     "shadowsocks",
			Server:   "1.2.3.4",
			Port:     8388,
			Method:   "aes-128-gcm",
			Password: "pw",
			Enabled:  true,
		}
		nodes[i].ID = "n" + strings.Repeat("x", 0) + string(rune('a'+(i%26))) + "-" + string(rune('a'+((i/26)%26))) + "-" + string(rune('a'+((i/676)%26))) + "-" + string(rune('a'+((i/17576)%26)))
	}
	// Quick ACL & strategy group boundary checks (1000 vs 1001).
	acls := make([]ACLRule, maxStoreACLRules)
	for i := range acls {
		acls[i] = ACLRule{ID: "acl-" + strings.TrimSpace(string(rune('a'+(i%26)))) + string(rune('0'+(i/26))), Name: "r", Enabled: true, SourceCIDRs: []string{"10.0.0.1/32"}, Outbound: "direct"}
	}
	setupAPITest(t, Store{Mode: "global", ProxyPort: 11080, ACLRules: acls})
	if rec := callAPI(t, "/api/acl", `{"name":"extra","enabled":true,"source_cidrs":["10.0.0.2/32"],"outbound":"direct"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when exceeding ACL limit, got %d %s", rec.Code, rec.Body.String())
	}

	strats := make([]StrategyGroup, maxStoreStrategyGroups)
	for i := range strats {
		strats[i] = StrategyGroup{ID: "sg-" + string(rune('a'+(i%26))) + string(rune('0'+(i/26))), Name: "g", Type: "selector", NodeIDs: []string{"n1"}, Disabled: true}
	}
	setupAPITest(t, Store{
		Mode:           "global",
		ProxyPort:      11080,
		Nodes:          []Node{{ID: "n1", Name: "n1", Type: "shadowsocks", Server: "1.2.3.4", Port: 8388, Method: "aes-128-gcm", Password: "pw", Enabled: true}},
		StrategyGroups: strats,
	})
	if rec := callAPI(t, "/api/strategy", `{"name":"extra-sg","type":"selector","node_ids":["n1"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when exceeding strategy limit, got %d %s", rec.Code, rec.Body.String())
	}

	// Verify validateStoreLimits catches maxStoreNodes+1 and allows maxStoreNodes.
	if err := validateStoreLimits(Store{Nodes: nodes}); err != nil {
		t.Fatalf("expected %d nodes to be allowed: %v", maxStoreNodes, err)
	}
	if err := validateStoreLimits(Store{Nodes: append(nodes, nodes[0])}); err == nil {
		t.Fatalf("expected %d nodes to be rejected", maxStoreNodes+1)
	}
}
