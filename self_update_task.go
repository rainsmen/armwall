package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	updateStateRunning    = "running"
	updateStateCompleted  = "completed"
	updateStateFailed     = "failed"
	updateStateRolledBack = "rolled_back"

	updateTaskStaleAfter = 30 * time.Minute
	updateTaskTimeout    = 15 * time.Minute
)

var (
	armwallUpdateTaskPath    = "/var/lib/armwall/self-update-task.json"
	armwallRollbackPostHook  = defaultArmwallRollbackPost
	armwallLaunchWatchdog    = defaultLaunchUpdateWatchdog
	errUpdateTaskActive      = errors.New("已有更新任务正在进行")
	armwallUpdateTaskMu      sync.Mutex
	armwallUpdateWorkerCount atomic.Int32
)

type armwallUpdateTask struct {
	TaskID            string   `json:"task_id"`
	State             string   `json:"state"`
	Stage             string   `json:"stage"`
	Message           string   `json:"message,omitempty"`
	Error             string   `json:"error,omitempty"`
	PreviousVersion   string   `json:"previous_version"`
	TargetVersion     string   `json:"target_version"`
	Tag               string   `json:"tag"`
	Prerelease        bool     `json:"prerelease"`
	PreActiveServices []string `json:"pre_active_services,omitempty"`
	StartedAt         string   `json:"started_at"`
	UpdatedAt         string   `json:"updated_at"`
}

func normalizeVersionTag(v string) string {
	v = strings.TrimSpace(v)
	return strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
}

func readUpdateTaskLocked() (armwallUpdateTask, bool) {
	data, err := os.ReadFile(armwallUpdateTaskPath)
	if err != nil {
		return armwallUpdateTask{}, false
	}
	var task armwallUpdateTask
	if json.Unmarshal(data, &task) != nil || task.TaskID == "" {
		return armwallUpdateTask{}, false
	}
	return task, true
}

func writeUpdateTaskLocked(task armwallUpdateTask) error {
	task.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	data, err := json.MarshalIndent(task, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(armwallUpdateTaskPath, data, 0640)
}

func updateTask(id string, mutate func(*armwallUpdateTask)) {
	armwallUpdateTaskMu.Lock()
	defer armwallUpdateTaskMu.Unlock()
	task, ok := readUpdateTaskLocked()
	if !ok || task.TaskID != id {
		return
	}
	mutate(&task)
	if err := writeUpdateTaskLocked(task); err != nil {
		log.Printf("self-update: persist task failed: %v", err)
	}
}

func setUpdateStage(id, stage, message string) {
	updateTask(id, func(t *armwallUpdateTask) {
		t.Stage = stage
		t.Message = message
	})
}

func finishUpdateTask(id, state, message string, cause error) {
	updateTask(id, func(t *armwallUpdateTask) {
		t.State = state
		t.Stage = state
		t.Message = message
		if cause != nil {
			t.Error = cause.Error()
		}
	})
}

// activeUpdateTask returns the persisted task if it is still in progress.
func activeUpdateTaskLocked() (armwallUpdateTask, bool) {
	task, ok := readUpdateTaskLocked()
	if !ok || task.State != updateStateRunning {
		return armwallUpdateTask{}, false
	}
	if armwallUpdateWorkerCount.Load() == 0 && task.Stage != "restarting" {
		// Worker vanished (process restart/crash) before the restart stage.
		task.State = updateStateFailed
		task.Stage = updateStateFailed
		task.Error = "更新任务被中断"
		_ = writeUpdateTaskLocked(task)
		return armwallUpdateTask{}, false
	}
	if updated, err := time.Parse(time.RFC3339Nano, task.UpdatedAt); err == nil && time.Since(updated) > updateTaskStaleAfter {
		return armwallUpdateTask{}, false
	}
	return task, true
}

func currentActiveUpdateTask() (armwallUpdateTask, bool) {
	armwallUpdateTaskMu.Lock()
	defer armwallUpdateTaskMu.Unlock()
	return activeUpdateTaskLocked()
}

func beginUpdateTask(rel githubRelease, prev string) (armwallUpdateTask, error) {
	armwallUpdateTaskMu.Lock()
	defer armwallUpdateTaskMu.Unlock()
	if _, active := activeUpdateTaskLocked(); active {
		return armwallUpdateTask{}, errUpdateTaskActive
	}
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return armwallUpdateTask{}, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	task := armwallUpdateTask{
		TaskID:          hex.EncodeToString(buf),
		State:           updateStateRunning,
		Stage:           "fetching_release",
		Message:         "正在准备更新",
		PreviousVersion: prev,
		TargetVersion:   normalizeVersionTag(rel.TagName),
		Tag:             rel.TagName,
		Prerelease:      releaseIsPrerelease(rel),
		StartedAt:       now,
	}
	// Count the worker before persisting so the task is never seen as orphaned.
	armwallUpdateWorkerCount.Add(1)
	if err := writeUpdateTaskLocked(task); err != nil {
		armwallUpdateWorkerCount.Add(-1)
		return armwallUpdateTask{}, err
	}
	return task, nil
}

func apiSystemUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	armwallUpdateTaskMu.Lock()
	task, ok := readUpdateTaskLocked()
	if ok && task.State == updateStateRunning {
		if armwallUpdateWorkerCount.Load() == 0 && task.Stage != "restarting" {
			task.State, task.Stage, task.Error = updateStateFailed, updateStateFailed, "更新任务被中断"
			_ = writeUpdateTaskLocked(task)
		} else if task.Stage == "restarting" && normalizeVersionTag(version) == task.TargetVersion {
			// The restarted process is the target version: the update is done.
			task.State, task.Stage, task.Message = updateStateCompleted, updateStateCompleted, "更新完成"
			_ = writeUpdateTaskLocked(task)
		}
	}
	armwallUpdateTaskMu.Unlock()
	if want := r.URL.Query().Get("id"); ok && want != "" && want != task.TaskID {
		ok = false
	}
	w.Header().Set("Content-Type", "application/json")
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "no update task"})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok": true, "task_id": task.TaskID, "state": task.State, "stage": task.Stage,
		"current_version": version, "task": task,
	})
}

// ---- transactional install -------------------------------------------------

type fileSnapshot struct {
	path    string
	existed bool
	mode    os.FileMode
	data    []byte
}

func snapshotFile(path string) (fileSnapshot, error) {
	snap := fileSnapshot{path: path}
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return snap, nil
	}
	if err != nil {
		return snap, err
	}
	if !info.Mode().IsRegular() {
		return snap, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return snap, err
	}
	snap.existed, snap.mode, snap.data = true, info.Mode().Perm(), data
	return snap, nil
}

// snapshotUpdateTargets records every file the update may touch.
func snapshotUpdateTargets(plan []plannedInstallWrite) ([]fileSnapshot, error) {
	seen := map[string]bool{}
	var paths []string
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	for _, w := range plan {
		add(w.path)
	}
	add(armwallBinaryPath)
	add(configPath)
	add(macACLPath)
	if entries, err := os.ReadDir(naiveConfigDir); err == nil {
		for _, e := range entries {
			if e.Type().IsRegular() {
				add(filepath.Join(naiveConfigDir, e.Name()))
			}
		}
	}
	snaps := make([]fileSnapshot, 0, len(paths))
	for _, p := range paths {
		s, err := snapshotFile(p)
		if err != nil {
			return nil, err
		}
		snaps = append(snaps, s)
	}
	return snaps, nil
}

func restoreFileSnapshots(snaps []fileSnapshot) error {
	var errs []string
	for _, s := range snaps {
		if s.existed {
			if err := writeAtomicFile(s.path, s.data, s.mode); err != nil {
				errs = append(errs, err.Error())
			} else if err := os.Chmod(s.path, s.mode); err != nil {
				errs = append(errs, err.Error())
			}
		} else if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("restore files: %s", strings.Join(errs, "; "))
	}
	return nil
}

func defaultArmwallRollbackPost() error {
	if out, err := runCommandTimeout(15*time.Second, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// applyUpdateTransaction installs support files and the binary; on any error it
// restores every touched file and reloads systemd.
func applyUpdateTransaction(tarFiles []stagedTarFile, binData []byte, snaps []fileSnapshot) (err error) {
	defer func() {
		if err == nil {
			return
		}
		if rErr := restoreFileSnapshots(snaps); rErr != nil {
			err = fmt.Errorf("%w (rollback failed: %v)", err, rErr)
			return
		}
		if pErr := armwallRollbackPostHook(); pErr != nil {
			err = fmt.Errorf("%w (rollback daemon-reload failed: %v)", err, pErr)
		}
	}()
	if err = installExtractedFiles(tarFiles); err != nil {
		return fmt.Errorf("更新配套文件失败: %w", err)
	}
	if err = writeAtomicFile(armwallBinaryPath, binData, 0755); err != nil {
		return fmt.Errorf("写入主程序失败: %w", err)
	}
	if err = armwallPostInstallHook(); err != nil {
		return fmt.Errorf("应用更新配套配置失败: %w", err)
	}
	return nil
}

// ---- restart watchdog ------------------------------------------------------

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// stageRollbackBundle writes the pre-update files, a manifest and the task
// documents a detached watchdog needs to roll back after a failed restart.
func stageRollbackBundle(task armwallUpdateTask, snaps []fileSnapshot) (string, error) {
	dir := filepath.Join(armwallSelfBackupDir, "self-update-rollback")
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0750); err != nil {
		return "", err
	}
	var manifest strings.Builder
	for i, s := range snaps {
		existed := 0
		if s.existed {
			existed = 1
			if err := writeAtomicFile(filepath.Join(dir, "files", fmt.Sprint(i)), s.data, 0600); err != nil {
				return "", err
			}
		}
		fmt.Fprintf(&manifest, "%o|%d|%d|%s\n", s.mode, existed, i, s.path)
	}
	if err := writeAtomicFile(filepath.Join(dir, "manifest"), []byte(manifest.String()), 0600); err != nil {
		return "", err
	}
	rolled := task
	rolled.State, rolled.Stage = updateStateRolledBack, updateStateRolledBack
	rolled.Message = "新版本启动失败，已自动回滚到旧版本"
	rolled.Error = "restart health check failed"
	done := task
	done.State, done.Stage, done.Message = updateStateCompleted, updateStateCompleted, "更新完成"
	for name, doc := range map[string]armwallUpdateTask{"rolled_back.json": rolled, "completed.json": done} {
		data, _ := json.MarshalIndent(doc, "", "  ")
		if err := writeAtomicFile(filepath.Join(dir, name), data, 0640); err != nil {
			return "", err
		}
	}
	services := []string{}
	for _, svc := range task.PreActiveServices {
		services = append(services, shellQuote(svc))
	}
	script := fmt.Sprintf(`#!/bin/sh
# ArmWall self-update watchdog: verifies the restart, rolls back on failure.
BUNDLE=%s
TASK_FILE=%s
SERVICES="%s"
sleep 8
ok=1
i=0
while [ $i -lt 12 ]; do
  if systemctl is-active --quiet armwall.service; then ok=0; break; fi
  i=$((i+1)); sleep 5
done
if [ $ok -eq 0 ]; then
  sleep 10
  systemctl is-active --quiet armwall.service || ok=1
fi
if [ $ok -eq 0 ]; then
  for s in $SERVICES; do
    k=0; good=1
    while [ $k -lt 6 ]; do
      if systemctl is-active --quiet "$s"; then good=0; break; fi
      k=$((k+1)); sleep 5
    done
    [ $good -eq 0 ] || ok=1
  done
fi
if [ $ok -eq 0 ]; then
  cp -f "$BUNDLE/completed.json" "$TASK_FILE" 2>/dev/null
  exit 0
fi
while IFS='|' read -r mode existed idx path; do
  [ -n "$path" ] || continue
  if [ "$existed" = 1 ]; then
    cp -f "$BUNDLE/files/$idx" "$path.rollback.$$" && chmod "$mode" "$path.rollback.$$" && mv -f "$path.rollback.$$" "$path"
  else
    rm -f "$path"
  fi
done < "$BUNDLE/manifest"
systemctl daemon-reload
for s in $SERVICES; do systemctl restart "$s"; done
systemctl restart armwall.service
cp -f "$BUNDLE/rolled_back.json" "$TASK_FILE" 2>/dev/null
exit 0
`, shellQuote(dir), shellQuote(armwallUpdateTaskPath), strings.Join(services, " "))
	scriptPath := filepath.Join(dir, "watchdog.sh")
	if err := writeAtomicFile(scriptPath, []byte(script), 0700); err != nil {
		return "", err
	}
	return scriptPath, nil
}

func defaultLaunchUpdateWatchdog(task armwallUpdateTask, scriptPath string) error {
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return fmt.Errorf("systemd-run unavailable: %w", err)
	}
	unit := "armwall-update-watchdog-" + task.TaskID
	out, err := runCommandTimeout(10*time.Second, "systemd-run", "--unit="+unit, "--collect", "--no-block", "/bin/sh", scriptPath)
	if err != nil {
		return fmt.Errorf("systemd-run failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func activeServicesAmong(names ...string) []string {
	var active []string
	for _, svc := range names {
		out, err := runCommandTimeout(5*time.Second, "systemctl", "is-active", svc)
		if err == nil && strings.TrimSpace(string(out)) == "active" {
			active = append(active, svc)
		}
	}
	return active
}

// ---- worker ----------------------------------------------------------------

func runArmwallUpdateTask(id string, rel githubRelease, assets selectedReleaseAssets, arch string) {
	defer armwallUpdateWorkerCount.Add(-1)
	coreOperationMu.Lock()
	defer coreOperationMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), updateTaskTimeout)
	defer cancel()
	fail := func(msg string, err error) {
		log.Printf("self-update %s: %s: %v", id, msg, err)
		finishUpdateTask(id, updateStateFailed, msg, err)
	}

	setUpdateStage(id, "downloading", "正在下载校验文件")
	sumsData, err := fetchArmwallUpdateBytes(ctx, assets.ChecksumURL, "", maxSHA256SumsBytes, 30*time.Second)
	if err != nil {
		fail("下载 SHA256SUMS 失败", err)
		return
	}
	sums, err := parseSHA256Sums(sumsData)
	if err != nil {
		fail("SHA256SUMS 无效", err)
		return
	}
	binAssetName := "armwall-linux-" + arch
	expectedBinSum, okBin := sums[binAssetName]
	expectedTarSum, okTar := sums["armwall-install-files.tar.gz"]
	if !okBin || !okTar {
		fail("SHA256SUMS 缺少必需的校验条目", errors.New("missing checksum entries"))
		return
	}
	setUpdateStage(id, "downloading", "正在下载主程序")
	binData, err := fetchArmwallUpdateBytes(ctx, assets.BinaryURL, "", maxArmwallBinarySize, 180*time.Second)
	if err != nil {
		fail("下载 "+binAssetName+" 失败", err)
		return
	}
	setUpdateStage(id, "verifying", "正在校验主程序")
	if err := verifySHA256Hex(binData, expectedBinSum, binAssetName); err != nil {
		fail(err.Error(), err)
		return
	}
	if err := verifyELFArch(binData, arch); err != nil {
		fail(err.Error(), err)
		return
	}
	setUpdateStage(id, "downloading", "正在下载配套文件")
	tarData, err := fetchArmwallUpdateBytes(ctx, assets.TarURL, "", maxInstallTarSize, 120*time.Second)
	if err != nil {
		fail("下载 armwall-install-files.tar.gz 失败", err)
		return
	}
	setUpdateStage(id, "verifying", "正在校验配套文件")
	if err := verifySHA256Hex(tarData, expectedTarSum, "armwall-install-files.tar.gz"); err != nil {
		fail(err.Error(), err)
		return
	}
	tarFiles, err := extractInstallFilesTar(tarData)
	if err != nil {
		fail(err.Error(), err)
		return
	}
	if err := stageVerifyArmwallBinary(binData); err != nil {
		fail(err.Error(), err)
		return
	}

	setUpdateStage(id, "installing", "正在备份并安装")
	if err := backupArmwallBinary(); err != nil {
		fail("备份当前程序失败", err)
		return
	}
	snaps, err := snapshotUpdateTargets(planInstallFiles(tarFiles))
	if err != nil {
		fail("记录回滚快照失败", err)
		return
	}
	preActive := activeServicesAmong("armwall-naive.service", "armwall-sing-box.service")
	updateTask(id, func(t *armwallUpdateTask) { t.PreActiveServices = preActive })
	if err := applyUpdateTransaction(tarFiles, binData, snaps); err != nil {
		log.Printf("self-update %s: install failed and was rolled back: %v", id, err)
		finishUpdateTask(id, updateStateRolledBack, "安装失败，已回滚到旧版本", err)
		return
	}

	task, _ := func() (armwallUpdateTask, bool) {
		armwallUpdateTaskMu.Lock()
		defer armwallUpdateTaskMu.Unlock()
		return readUpdateTaskLocked()
	}()
	if scriptPath, err := stageRollbackBundle(task, snaps); err != nil {
		log.Printf("self-update %s: cannot stage rollback bundle: %v", id, err)
	} else if err := armwallLaunchWatchdog(task, scriptPath); err != nil {
		log.Printf("self-update %s: restart watchdog not started: %v", id, err)
	}
	setUpdateStage(id, "restarting", fmt.Sprintf("ArmWall 已更新至 %s，正在重启服务...", rel.TagName))
	armwallRestartFunc()
}
