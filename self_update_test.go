package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestELF(arch string) []byte {
	buf := make([]byte, 64)
	copy(buf[:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	switch arch {
	case "amd64":
		buf[4] = byte(elf.ELFCLASS64)
		binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_X86_64))
		binary.LittleEndian.PutUint16(buf[52:54], 64)
	case "arm64":
		buf[4] = byte(elf.ELFCLASS64)
		binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_AARCH64))
		binary.LittleEndian.PutUint16(buf[52:54], 64)
	default:
		buf[4] = byte(elf.ELFCLASS32)
		binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_ARM))
		binary.LittleEndian.PutUint16(buf[40:42], 52)
	}
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	return buf
}

func makeTestTarGz(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	for name, content := range entries {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestSemVerComparison(t *testing.T) {
	ordered := []string{
		"v0.9.0-alpha.1",
		"v0.9.0-beta.1",
		"v0.9.0-beta.2",
		"v0.9.0-rc.1",
		"v0.9.0",
		"v0.9.1-beta.1",
		"v0.9.1-dev",
		"v0.9.1",
		"v0.10.0",
		"v1.0.0",
	}
	for i := 0; i < len(ordered); i++ {
		vi, ok := parseSemVer(ordered[i])
		if !ok {
			t.Fatalf("failed to parse %q", ordered[i])
		}
		if i > 0 {
			prev, _ := parseSemVer(ordered[i-1])
			if compareSemVer(prev, vi) >= 0 {
				t.Fatalf("expected %q < %q", ordered[i-1], ordered[i])
			}
			if !isNewerArmwallVersion(ordered[i-1], ordered[i]) {
				t.Fatalf("expected isNewer(%q, %q)=true", ordered[i-1], ordered[i])
			}
			if isNewerArmwallVersion(ordered[i], ordered[i-1]) {
				t.Fatalf("expected isNewer(%q, %q)=false", ordered[i], ordered[i-1])
			}
		}
	}
	if !isNewerArmwallVersion("dev", "v0.9.0") {
		t.Fatal("dev build must see v0.9.0 as newer")
	}
	if isNewerArmwallVersion("0.9.1-dev", "v0.9.0") {
		t.Fatal("0.9.1-dev must not treat older v0.9.0 as an update")
	}
	if isNewerArmwallVersion("0.9.0", "invalid") {
		t.Fatal("invalid remote version must not report an update")
	}
}

func TestSelectArmwallReleaseRespectsPrereleaseAndDraft(t *testing.T) {
	releases := []githubRelease{
		{TagName: "v0.9.2-alpha.1", Draft: true, Prerelease: true},
		{TagName: "v0.9.1-beta.2", Prerelease: true},
		{TagName: "v0.9.1-beta.1", Prerelease: true},
		{TagName: "v0.9.0", Prerelease: false},
		{TagName: "v0.8.0", Prerelease: false},
	}
	stable, ok, err := selectArmwallRelease(releases, false, "")
	if err != nil || !ok || stable.TagName != "v0.9.0" {
		t.Fatalf("stable pick got (%q, %v, %v), want v0.9.0", stable.TagName, ok, err)
	}
	pre, ok, err := selectArmwallRelease(releases, true, "")
	if err != nil || !ok || pre.TagName != "v0.9.1-beta.2" {
		t.Fatalf("prerelease pick got (%q, %v, %v), want v0.9.1-beta.2", pre.TagName, ok, err)
	}
	if _, _, err := selectArmwallRelease(releases, false, "v0.9.1-beta.2"); err == nil {
		t.Fatal("prerelease explicit tag must be rejected when include_prerelease=false")
	}
}

func setupSelfUpdateTestEnv(t *testing.T, releases []githubRelease, files map[string][]byte) (string, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	setupAPITest(t, Store{Mode: "bypass_cn", ProxyPort: 11080})

	dir := t.TempDir()
	oldVer := version
	oldAPI := armwallReleasesAPIURL
	oldClients := armwallUpdateHTTPClients
	oldHosts := armwallAllowedDownloadHosts
	oldBin := armwallBinaryPath
	oldBinDir := armwallBinDir
	oldSysd := armwallSystemdDir
	oldLogrotate := armwallLogrotatePath
	oldShare := armwallRulesShareDir
	oldState := armwallRulesStateDir
	oldBackup := armwallSelfBackupDir
	oldSkipExec := armwallSkipBinaryExecCheck
	oldPost := armwallPostInstallHook
	oldRestart := armwallRestartFunc
	oldTaskPath := armwallUpdateTaskPath
	oldRollbackPost := armwallRollbackPostHook
	oldWatchdog := armwallLaunchWatchdog
	oldCfg, oldMAC, oldNaive := configPath, macACLPath, naiveConfigDir

	var postCalls, restartCalls atomic.Int32
	var ts *httptest.Server
	ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			rels := make([]githubRelease, len(releases))
			copy(rels, releases)
			for i := range rels {
				for j := range rels[i].Assets {
					rels[i].Assets[j].BrowserDownloadURL = ts.URL + "/assets/" + rels[i].TagName + "/" + rels[i].Assets[j].Name
				}
			}
			_ = json.NewEncoder(w).Encode(rels)
		default:
			key := strings.TrimPrefix(r.URL.Path, "/assets/")
			data, ok := files[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		}
	}))

	version = "0.9.0"
	armwallReleasesAPIURL = ts.URL + "/releases"
	armwallUpdateHTTPClients = func(time.Duration) []*http.Client { return []*http.Client{ts.Client()} }
	armwallAllowedDownloadHosts = map[string]bool{"127.0.0.1": true, "localhost": true}
	armwallBinaryPath = filepath.Join(dir, "usr/local/bin/armwall")
	armwallBinDir = filepath.Join(dir, "usr/local/bin")
	armwallSystemdDir = filepath.Join(dir, "etc/systemd/system")
	armwallLogrotatePath = filepath.Join(dir, "etc/logrotate.d/armwall")
	armwallRulesShareDir = filepath.Join(dir, "usr/share/armwall/rules")
	armwallRulesStateDir = filepath.Join(dir, "var/lib/armwall/rules")
	armwallSelfBackupDir = filepath.Join(dir, "var/lib/armwall/backups")
	armwallSkipBinaryExecCheck = true
	armwallPostInstallHook = func() error {
		postCalls.Add(1)
		return nil
	}
	armwallRestartFunc = func() {
		restartCalls.Add(1)
	}
	armwallUpdateTaskPath = filepath.Join(dir, "var/lib/armwall/self-update-task.json")
	armwallRollbackPostHook = func() error { return nil }
	armwallLaunchWatchdog = func(armwallUpdateTask, string) error { return nil }
	configPath = filepath.Join(dir, "etc/armwall/sing-box.json")
	macACLPath = filepath.Join(dir, "etc/armwall/mac-acl.tsv")
	naiveConfigDir = filepath.Join(dir, "etc/armwall/naive")

	t.Cleanup(func() {
		ts.Close()
		version = oldVer
		armwallReleasesAPIURL = oldAPI
		armwallUpdateHTTPClients = oldClients
		armwallAllowedDownloadHosts = oldHosts
		armwallBinaryPath = oldBin
		armwallBinDir = oldBinDir
		armwallSystemdDir = oldSysd
		armwallLogrotatePath = oldLogrotate
		armwallRulesShareDir = oldShare
		armwallRulesStateDir = oldState
		armwallSelfBackupDir = oldBackup
		armwallSkipBinaryExecCheck = oldSkipExec
		armwallPostInstallHook = oldPost
		armwallRestartFunc = oldRestart
		armwallUpdateTaskPath = oldTaskPath
		armwallRollbackPostHook = oldRollbackPost
		armwallLaunchWatchdog = oldWatchdog
		configPath, macACLPath, naiveConfigDir = oldCfg, oldMAC, oldNaive
	})

	if err := writeAtomicFile(armwallBinaryPath, []byte("old-armwall-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	return dir, &postCalls, &restartCalls
}

func standardAssetsForArch(arch string) []githubReleaseAsset {
	return []githubReleaseAsset{
		{Name: "armwall-linux-" + arch},
		{Name: "armwall-install-files.tar.gz"},
		{Name: "SHA256SUMS"},
	}
}

func TestSystemUpdateCheckEndpoint(t *testing.T) {
	arch := armwallReleaseArch()
	releases := []githubRelease{
		{
			TagName:     "v0.9.2-beta.1",
			Name:        "ArmWall v0.9.2-beta.1",
			Prerelease:  true,
			PublishedAt: "2026-12-12T10:00:00Z",
			HTMLURL:     "https://github.com/rainsmen/armwall/releases/tag/v0.9.2-beta.1",
			Body:        "Beta release notes",
			Assets:      standardAssetsForArch(arch),
		},
		{
			TagName:     "v0.9.1",
			Name:        "ArmWall v0.9.1",
			Prerelease:  false,
			PublishedAt: "2026-12-11T10:00:00Z",
			HTMLURL:     "https://github.com/rainsmen/armwall/releases/tag/v0.9.1",
			Body:        "Stable release notes",
			Assets:      standardAssetsForArch(arch),
		},
	}
	setupSelfUpdateTestEnv(t, releases, map[string][]byte{})

	rec := callAPI(t, "/api/system/update/check", `{"include_prerelease":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var stable armwallUpdateCheckResult
	if err := json.Unmarshal(rec.Body.Bytes(), &stable); err != nil {
		t.Fatal(err)
	}
	if !stable.UpdateAvailable || stable.Tag != "v0.9.1" || stable.Prerelease || !stable.AssetReady {
		t.Fatalf("unexpected stable result: %+v", stable)
	}

	recPre := callAPI(t, "/api/system/update/check", `{"include_prerelease":true}`)
	if recPre.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recPre.Code, recPre.Body.String())
	}
	var pre armwallUpdateCheckResult
	if err := json.Unmarshal(recPre.Body.Bytes(), &pre); err != nil {
		t.Fatal(err)
	}
	if !pre.UpdateAvailable || pre.Tag != "v0.9.2-beta.1" || !pre.Prerelease || !pre.AssetReady {
		t.Fatalf("unexpected prerelease result: %+v", pre)
	}
}

func TestSystemUpdateApplySuccessAndSecurityGuards(t *testing.T) {
	arch := armwallReleaseArch()
	elfData := append(makeTestELF(arch), []byte("new-armwall-binary")...)
	tarData := makeTestTarGz(t, map[string]string{
		"gateway.sh":           "#!/bin/sh\necho gw\n",
		"armwall.service":      "[Unit]\nDescription=ArmWall\n",
		"armwall.logrotate":    "/var/log/armwall/*.log {}\n",
		"rules/geosite-cn.srs": "rule-bytes",
	})
	sums := fmt.Sprintf("%s  armwall-linux-%s\n%s  armwall-install-files.tar.gz\n",
		shaHex(elfData), arch, shaHex(tarData))

	releases := []githubRelease{
		{
			TagName:    "v0.9.2-beta.1",
			Prerelease: true,
			Assets:     standardAssetsForArch(arch),
		},
		{
			TagName:    "v0.9.1",
			Prerelease: false,
			Assets:     standardAssetsForArch(arch),
		},
	}
	files := map[string][]byte{
		"v0.9.1/armwall-linux-" + arch:        elfData,
		"v0.9.1/armwall-install-files.tar.gz": tarData,
		"v0.9.1/SHA256SUMS":                   []byte(sums),
	}
	dir, postCalls, restartCalls := setupSelfUpdateTestEnv(t, releases, files)

	// 1. Happy path apply v0.9.1
	rec := callAPI(t, "/api/system/update/apply", `{"include_prerelease":false,"tag":"v0.9.1"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("apply failed status=%d body=%s", rec.Code, rec.Body.String())
	}
	if task := waitUpdateTask(t); task.Stage != "restarting" || task.TargetVersion != "0.9.1" {
		t.Fatalf("unexpected final task: %+v", task)
	}
	gotBin, err := os.ReadFile(armwallBinaryPath)
	if err != nil || !bytes.Equal(gotBin, elfData) {
		t.Fatalf("binary was not replaced: err=%v len=%d", err, len(gotBin))
	}
	if _, err := os.Stat(filepath.Join(dir, "usr/local/bin/armwall-gateway")); err != nil {
		t.Fatalf("expected installed armwall-gateway script: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "etc/systemd/system/armwall.service")); err != nil {
		t.Fatalf("expected installed armwall.service: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "var/lib/armwall/rules/geosite-cn.srs")); err != nil {
		t.Fatalf("expected seeded geosite-cn.srs rule: %v", err)
	}
	backupEntries, err := os.ReadDir(armwallSelfBackupDir)
	if err != nil || len(backupEntries) == 0 {
		t.Fatalf("expected backup created in %s: err=%v", armwallSelfBackupDir, err)
	}
	if postCalls.Load() != 1 {
		t.Fatalf("expected postInstallHook called once, got %d", postCalls.Load())
	}
	deadline := time.Now().Add(time.Second)
	for restartCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if restartCalls.Load() != 1 {
		t.Fatalf("expected restartFunc called once, got %d", restartCalls.Load())
	}

	// 1b. A second apply while the first is still restarting is refused.
	if dup := callAPI(t, "/api/system/update/apply", `{"tag":"v0.9.1"}`); dup.Code != http.StatusConflict {
		t.Fatalf("concurrent apply must be 409, got %d %s", dup.Code, dup.Body.String())
	}

	// 2. Reject prerelease tag when include_prerelease=false
	recPre := callAPI(t, "/api/system/update/apply", `{"include_prerelease":false,"tag":"v0.9.2-beta.1"}`)
	if recPre.Code == http.StatusOK {
		t.Fatal("prerelease tag must be rejected when include_prerelease=false")
	}

	// 3. Reject SHA256 mismatch without altering binary
	files["v0.9.2-beta.1/armwall-linux-"+arch] = elfData
	files["v0.9.2-beta.1/armwall-install-files.tar.gz"] = tarData
	files["v0.9.2-beta.1/SHA256SUMS"] = []byte(strings.Repeat("0", 64) + "  armwall-linux-" + arch + "\n" + shaHex(tarData) + "  armwall-install-files.tar.gz\n")
	_ = os.Remove(armwallUpdateTaskPath) // the restarted process would have reconciled the previous task
	callAPI(t, "/api/system/update/apply", `{"include_prerelease":true,"tag":"v0.9.2-beta.1"}`)
	if task := waitUpdateTask(t); task.State != updateStateFailed {
		t.Fatalf("SHA256 mismatch must fail the task: %+v", task)
	}

	// 4. Reject wrong ELF architecture
	wrongArch := "arm64"
	if arch == "arm64" {
		wrongArch = "amd64"
	}
	wrongELF := makeTestELF(wrongArch)
	files["v0.9.2-beta.1/armwall-linux-"+arch] = wrongELF
	files["v0.9.2-beta.1/SHA256SUMS"] = []byte(shaHex(wrongELF) + "  armwall-linux-" + arch + "\n" + shaHex(tarData) + "  armwall-install-files.tar.gz\n")
	_ = os.Remove(armwallUpdateTaskPath) // the restarted process would have reconciled the previous task
	callAPI(t, "/api/system/update/apply", `{"include_prerelease":true,"tag":"v0.9.2-beta.1"}`)
	if task := waitUpdateTask(t); task.State != updateStateFailed {
		t.Fatalf("wrong ELF architecture must fail the task: %+v", task)
	}

	// 5. Reject tar path traversal
	evilTar := makeTestTarGz(t, map[string]string{"../evil": "pwned"})
	files["v0.9.2-beta.1/armwall-linux-"+arch] = elfData
	files["v0.9.2-beta.1/armwall-install-files.tar.gz"] = evilTar
	files["v0.9.2-beta.1/SHA256SUMS"] = []byte(shaHex(elfData) + "  armwall-linux-" + arch + "\n" + shaHex(evilTar) + "  armwall-install-files.tar.gz\n")
	_ = os.Remove(armwallUpdateTaskPath) // the restarted process would have reconciled the previous task
	callAPI(t, "/api/system/update/apply", `{"include_prerelease":true,"tag":"v0.9.2-beta.1"}`)
	if task := waitUpdateTask(t); task.State != updateStateFailed {
		t.Fatalf("path traversal in tarball must fail the task: %+v", task)
	}

	// 6. Reject untrusted download host
	if _, err := fetchArmwallUpdateBytes(t.Context(), "https://evil.example/armwall", "", 1024, time.Second); err == nil {
		t.Fatal("untrusted host must be rejected")
	}
	if _, err := resolveReleaseAssets(githubRelease{
		TagName: "v0.9.3",
		Assets: []githubReleaseAsset{
			{Name: "armwall-linux-" + arch, BrowserDownloadURL: "https://evil.example/bin"},
			{Name: "armwall-install-files.tar.gz", BrowserDownloadURL: "https://github.com/rainsmen/armwall/releases/download/v0.9.3/armwall-install-files.tar.gz"},
			{Name: "SHA256SUMS", BrowserDownloadURL: "https://github.com/rainsmen/armwall/releases/download/v0.9.3/SHA256SUMS"},
		},
	}, arch); err == nil {
		t.Fatal("untrusted asset URL in release must be rejected")
	}
}

// waitUpdateTask waits for the background worker to finish and returns the
// persisted task.
func waitUpdateTask(t *testing.T) armwallUpdateTask {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if armwallUpdateWorkerCount.Load() == 0 {
			armwallUpdateTaskMu.Lock()
			task, ok := readUpdateTaskLocked()
			armwallUpdateTaskMu.Unlock()
			if !ok {
				t.Fatal("no update task persisted")
			}
			return task
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("update worker did not finish")
	return armwallUpdateTask{}
}

func TestSystemUpdateInstallFailureRollsBackAllFiles(t *testing.T) {
	arch := armwallReleaseArch()
	elfData := append(makeTestELF(arch), []byte("new-armwall-binary")...)
	tarData := makeTestTarGz(t, map[string]string{
		"gateway.sh":      "#!/bin/sh\necho new\n",
		"armwall.service": "[Unit]\nDescription=New\n",
	})
	sums := fmt.Sprintf("%s  armwall-linux-%s\n%s  armwall-install-files.tar.gz\n", shaHex(elfData), arch, shaHex(tarData))
	releases := []githubRelease{{TagName: "v0.9.1", Assets: standardAssetsForArch(arch)}}
	files := map[string][]byte{
		"v0.9.1/armwall-linux-" + arch:        elfData,
		"v0.9.1/armwall-install-files.tar.gz": tarData,
		"v0.9.1/SHA256SUMS":                   []byte(sums),
	}
	dir, _, restartCalls := setupSelfUpdateTestEnv(t, releases, files)
	gateway := filepath.Join(dir, "usr/local/bin/armwall-gateway")
	if err := writeAtomicFile(gateway, []byte("old-gateway"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(configPath, []byte("old-config"), 0640); err != nil {
		t.Fatal(err)
	}
	rollbackPost := 0
	armwallRollbackPostHook = func() error { rollbackPost++; return nil }
	armwallPostInstallHook = func() error {
		// Simulates --write-config clobbering the config before failing.
		_ = os.WriteFile(configPath, []byte("new-broken-config"), 0640)
		return fmt.Errorf("write-config boom")
	}
	rec := callAPI(t, "/api/system/update/apply", `{"tag":"v0.9.1"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	task := waitUpdateTask(t)
	if task.State != updateStateRolledBack {
		t.Fatalf("expected rolled_back, got %+v", task)
	}
	if b, _ := os.ReadFile(armwallBinaryPath); string(b) != "old-armwall-binary" {
		t.Fatalf("binary not restored: %q", b)
	}
	if b, _ := os.ReadFile(gateway); string(b) != "old-gateway" {
		t.Fatalf("gateway not restored: %q", b)
	}
	if b, _ := os.ReadFile(configPath); string(b) != "old-config" {
		t.Fatalf("config not restored: %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "etc/systemd/system/armwall.service")); !os.IsNotExist(err) {
		t.Fatalf("newly created unit must be removed: %v", err)
	}
	if rollbackPost != 1 || restartCalls.Load() != 0 {
		t.Fatalf("rollbackPost=%d restarts=%d", rollbackPost, restartCalls.Load())
	}
	// Status endpoint reports the persisted outcome.
	st := callAPIGet(t, "/api/system/update/status?id="+task.TaskID)
	if st.Code != http.StatusOK || !strings.Contains(st.Body.String(), "rolled_back") {
		t.Fatalf("status=%d body=%s", st.Code, st.Body.String())
	}
}
