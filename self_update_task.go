package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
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

	updateStageRollbackFailed = "rollback_failed"

	updateTaskStaleAfter = 30 * time.Minute
	updateTaskTimeout    = 15 * time.Minute
	keepRollbackBundles  = 3
)

var (
	armwallUpdateTaskPath    = "/var/lib/armwall/self-update-task.json"
	armwallRollbackPostHook  = defaultArmwallRollbackPost
	armwallLaunchWatchdog    = defaultLaunchUpdateWatchdog
	errUpdateTaskActive      = errors.New("已有更新任务正在进行")
	armwallUpdateTaskMu      sync.Mutex
	armwallUpdateWorkerCount atomic.Int32
	armwallUpdateInstalling  atomic.Bool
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
	RollbackBundleDir string   `json:"rollback_bundle_dir,omitempty"`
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
	if ok && task.State == updateStateRunning && armwallUpdateWorkerCount.Load() == 0 && task.Stage != "restarting" {
		task.State, task.Stage, task.Error = updateStateFailed, updateStateFailed, "更新任务被中断"
		_ = writeUpdateTaskLocked(task)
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

type updateSnapshot struct {
	files         []fileSnapshot
	naiveManifest []string
	dbExisted     bool
	dbBackupPath  string
	bundleDir     string
}

func listNaiveManifest() []string {
	entries, err := os.ReadDir(naiveConfigDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

func removeExtraNaiveConfigs(manifest []string) error {
	entries, err := os.ReadDir(naiveConfigDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read naive dir: %w", err)
	}
	allowed := make(map[string]bool, len(manifest))
	for _, name := range manifest {
		allowed[name] = true
	}
	var errs []string
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if !allowed[e.Name()] {
			if err := os.Remove(filepath.Join(naiveConfigDir, e.Name())); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Sprintf("remove naive %s: %v", e.Name(), err))
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func pruneRollbackBundles(keepDir string, keepCount int) {
	if keepCount < 1 {
		keepCount = 1
	}
	entries, err := os.ReadDir(armwallSelfBackupDir)
	if err != nil {
		return
	}
	type bundleEntry struct {
		path    string
		modTime time.Time
	}
	var list []bundleEntry
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "self-update-rollback-") {
			continue
		}
		full := filepath.Join(armwallSelfBackupDir, e.Name())
		if filepath.Clean(full) == filepath.Clean(keepDir) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		list = append(list, bundleEntry{path: full, modTime: info.ModTime()})
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].modTime.After(list[j].modTime)
	})
	allowedOthers := keepCount - 1
	for i := allowedOthers; i < len(list); i++ {
		_ = os.RemoveAll(list[i].path)
	}
}

func fileSHA256Hex(path string) (string, bool, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), true, nil
}

func recordPostUpdateDBChecksum(bundleDir string) error {
	if err := withStoreFileLock(func() error {
		return checkpointSQLiteDB()
	}); err != nil {
		return err
	}
	sum, exists, err := fileSHA256Hex(dbPath)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	return writeAtomicFile(filepath.Join(bundleDir, "post_db.sha256"), []byte(sum+"\n"), 0600)
}

func rollbackInstall(snap updateSnapshot) error {
	var errs []string
	if err := restoreFileSnapshots(snap.files); err != nil {
		errs = append(errs, err.Error())
	}
	if err := removeExtraNaiveConfigs(snap.naiveManifest); err != nil {
		errs = append(errs, err.Error())
	}
	if snap.bundleDir != "" {
		if err := withStoreFileLock(func() error {
			return restoreSQLiteDB(snap.dbBackupPath, snap.dbExisted)
		}); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if err := armwallRollbackPostHook(); err != nil {
		errs = append(errs, "daemon-reload: "+err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// applyUpdateTransaction installs support files and the binary; on any error it
// performs a full rollback (files, newly created naive configs, SQLite DB, and
// daemon-reload) and returns installErr and rollbackErr separately.
func applyUpdateTransaction(tarFiles []stagedTarFile, binData []byte, snap updateSnapshot) (installErr error, rollbackErr error) {
	defer func() {
		if installErr == nil {
			return
		}
		rollbackErr = rollbackInstall(snap)
	}()
	if err := installExtractedFiles(tarFiles); err != nil {
		return fmt.Errorf("更新配套文件失败: %w", err), nil
	}
	if err := writeAtomicFile(armwallBinaryPath, binData, 0755); err != nil {
		return fmt.Errorf("写入主程序失败: %w", err), nil
	}
	if err := armwallPostInstallHook(); err != nil {
		return fmt.Errorf("应用更新配套配置失败: %w", err), nil
	}
	return nil, nil
}

// ---- restart watchdog ------------------------------------------------------

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// stageRollbackBundle writes the pre-update files, naive manifest, SQLite
// backup marker, raw services list, task documents, and detached watchdog.sh
// into a per-task directory BEFORE install mutates any file.
func stageRollbackBundle(task armwallUpdateTask, snap updateSnapshot) (string, error) {
	dir := snap.bundleDir
	if dir == "" {
		dir = filepath.Join(armwallSelfBackupDir, "self-update-rollback-"+task.TaskID)
	}
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0750); err != nil {
		return "", err
	}
	var manifest strings.Builder
	for i, s := range snap.files {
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
	var naiveList strings.Builder
	for _, name := range snap.naiveManifest {
		naiveList.WriteString(name)
		naiveList.WriteByte('\n')
	}
	if err := writeAtomicFile(filepath.Join(dir, "naive.manifest"), []byte(naiveList.String()), 0600); err != nil {
		return "", err
	}
	var svcList strings.Builder
	for _, svc := range task.PreActiveServices {
		svc = strings.TrimSpace(svc)
		if svc != "" {
			svcList.WriteString(svc)
			svcList.WriteByte('\n')
		}
	}
	if err := writeAtomicFile(filepath.Join(dir, "services.list"), []byte(svcList.String()), 0600); err != nil {
		return "", err
	}
	if !snap.dbExisted {
		if err := writeAtomicFile(filepath.Join(dir, "db.absent"), []byte("1\n"), 0600); err != nil {
			return "", err
		}
	}

	task.RollbackBundleDir = dir
	rolled := task
	rolled.State, rolled.Stage = updateStateRolledBack, updateStateRolledBack
	rolled.Message = "新版本启动失败，已自动回滚到旧版本"
	rolled.Error = "restart health check failed"
	rbFailed := task
	rbFailed.State, rbFailed.Stage = updateStateFailed, updateStageRollbackFailed
	rbFailed.Message = "新版本启动失败且回滚不完整，请检查回滚包"
	rbFailed.Error = "__ARMWALL_RB_ERR__"
	done := task
	done.State, done.Stage, done.Message = updateStateCompleted, updateStateCompleted, "更新完成"
	for name, doc := range map[string]armwallUpdateTask{
		"rolled_back.json":     rolled,
		"rollback_failed.json": rbFailed,
		"completed.json":       done,
	} {
		data, _ := json.MarshalIndent(doc, "", "  ")
		if err := writeAtomicFile(filepath.Join(dir, name), data, 0640); err != nil {
			return "", err
		}
	}
	script := fmt.Sprintf(`#!/bin/sh
# ArmWall self-update watchdog: sole completion authority after restart.
BUNDLE=%s
TASK_FILE=%s
ARMWALL_BIN=%s
DB_PATH=%s
NAIVE_DIR=%s
TARGET_VERSION=%s
OLD_PID=%s

write_task_json() {
  cp -f "$1" "$TASK_FILE.tmp.$$" && chmod 0640 "$TASK_FILE.tmp.$$" && mv -f "$TASK_FILE.tmp.$$" "$TASK_FILE"
}

norm_ver() {
  printf '%%s' "$1" | tr -d '\r' | awk '{print $NF}' | sed 's/^[vV]//'
}

check_armwall_pid() {
  MAIN_PID=$(systemctl show -p MainPID --value armwall.service 2>/dev/null | tr -d '[:space:]')
  case "$MAIN_PID" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "$MAIN_PID" -gt 0 ] || return 1
  [ "$MAIN_PID" != "$OLD_PID" ] || return 1
  if [ -L "/proc/$MAIN_PID/exe" ]; then
    EXE=$(readlink "/proc/$MAIN_PID/exe" 2>/dev/null || true)
    if [ -n "$EXE" ]; then
      case "$EXE" in
        *"(deleted)"*) return 1 ;;
      esac
      REAL_BIN=$(readlink -f "$ARMWALL_BIN" 2>/dev/null || printf '%%s' "$ARMWALL_BIN")
      [ "$EXE" = "$REAL_BIN" ] || return 1
    fi
  fi
  return 0
}

rb_errs=""
add_rb_err() {
  if [ -n "$rb_errs" ]; then
    rb_errs="$rb_errs; $1"
  else
    rb_errs="$1"
  fi
}

sleep 8
ok=1
i=0
while [ $i -lt 12 ]; do
  if systemctl is-active --quiet armwall.service && check_armwall_pid; then
    GOT_VER=$(norm_ver "$("$ARMWALL_BIN" --version 2>/dev/null || true)")
    if [ -n "$GOT_VER" ] && [ "$GOT_VER" = "$TARGET_VERSION" ]; then
      ok=0
      break
    fi
  fi
  i=$((i+1)); sleep 5
done
if [ $ok -eq 0 ]; then
  sleep 10
  if ! (systemctl is-active --quiet armwall.service && check_armwall_pid); then
    ok=1
  fi
fi
if [ $ok -eq 0 ] && [ -f "$BUNDLE/services.list" ]; then
  while IFS= read -r s; do
    [ -n "$s" ] || continue
    k=0; good=1
    while [ $k -lt 6 ]; do
      if systemctl is-active --quiet "$s"; then good=0; break; fi
      k=$((k+1)); sleep 5
    done
    [ $good -eq 0 ] || ok=1
  done < "$BUNDLE/services.list"
fi
if [ $ok -eq 0 ]; then
  write_task_json "$BUNDLE/completed.json" 2>/dev/null
  exit 0
fi

# Roll back files, newly added naive configs, and SQLite DB.
while IFS='|' read -r mode existed idx path; do
  [ -n "$path" ] || continue
  if [ "$existed" = 1 ]; then
    if ! (cp -f "$BUNDLE/files/$idx" "$path.rollback.$$" && chmod "$mode" "$path.rollback.$$" && mv -f "$path.rollback.$$" "$path"); then
      add_rb_err "restore $path"
    fi
  else
    rm -f "$path" || add_rb_err "remove $path"
  fi
done < "$BUNDLE/manifest"

if [ -d "$NAIVE_DIR" ] && [ -f "$BUNDLE/naive.manifest" ]; then
  for f in "$NAIVE_DIR"/*; do
    [ -f "$f" ] || continue
    base=$(basename "$f")
    if ! grep -Fxq "$base" "$BUNDLE/naive.manifest"; then
      rm -f "$f" || add_rb_err "remove naive $base"
    fi
  done
fi

if [ -f "$BUNDLE/db.sqlite" ]; then
  db_diverged=0
  if [ -f "$DB_PATH" ]; then
    if [ -s "$DB_PATH-wal" ]; then
      db_diverged=1
    elif [ -f "$BUNDLE/post_db.sha256" ] && command -v sha256sum >/dev/null 2>&1; then
      cur_sum=$(sha256sum "$DB_PATH" 2>/dev/null | awk '{print $1}')
      want_sum=$(tr -d '[:space:]' < "$BUNDLE/post_db.sha256")
      if [ -n "$want_sum" ] && [ "$cur_sum" != "$want_sum" ]; then
        db_diverged=1
      fi
    fi
  fi
  if [ $db_diverged -eq 1 ]; then
    if mkdir -p "$BUNDLE/post-update-db"; then
      for ext in "" "-wal" "-shm"; do
        if [ -f "$DB_PATH$ext" ]; then
          cp -f "$DB_PATH$ext" "$BUNDLE/post-update-db/$(basename "$DB_PATH$ext")" || add_rb_err "preserve post-update db$ext"
        fi
      done
    else
      add_rb_err "mkdir post-update-db"
    fi
  fi
  rm -f "$DB_PATH-wal" "$DB_PATH-shm" || add_rb_err "remove db wal/shm"
  if ! (cp -f "$BUNDLE/db.sqlite" "$DB_PATH.rollback.$$" && chmod 0600 "$DB_PATH.rollback.$$" && mv -f "$DB_PATH.rollback.$$" "$DB_PATH"); then
    add_rb_err "restore db"
  fi
elif [ -f "$BUNDLE/db.absent" ]; then
  rm -f "$DB_PATH" "$DB_PATH-wal" "$DB_PATH-shm" || add_rb_err "remove created db"
fi

systemctl daemon-reload || add_rb_err "systemctl daemon-reload"
if [ -f "$BUNDLE/services.list" ]; then
  while IFS= read -r s; do
    [ -n "$s" ] || continue
    systemctl restart "$s" || add_rb_err "restart $s"
  done < "$BUNDLE/services.list"
fi
systemctl restart armwall.service || add_rb_err "restart armwall.service"

if [ -z "$rb_errs" ]; then
  write_task_json "$BUNDLE/rolled_back.json" 2>/dev/null
else
  json_err=$(printf '%%s' "$rb_errs" | tr '\n\r\t' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g')
  awk -v rep="$json_err" '{ while ((p=index($0,"__ARMWALL_RB_ERR__"))>0) $0=substr($0,1,p-1) rep substr($0,p+18); print }' "$BUNDLE/rollback_failed.json" > "$BUNDLE/rollback_failed.runtime.json" 2>/dev/null || cp -f "$BUNDLE/rollback_failed.json" "$BUNDLE/rollback_failed.runtime.json" 2>/dev/null
  write_task_json "$BUNDLE/rollback_failed.runtime.json" 2>/dev/null
fi
exit 0
`, shellQuote(dir), shellQuote(armwallUpdateTaskPath), shellQuote(armwallBinaryPath), shellQuote(dbPath), shellQuote(naiveConfigDir), shellQuote(task.TargetVersion), shellQuote(strconv.Itoa(os.Getpid())))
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
	armwallUpdateInstalling.Store(true)
	defer armwallUpdateInstalling.Store(false)

	if err := backupArmwallBinary(); err != nil {
		fail("备份当前程序失败", err)
		return
	}
	bundleDir := filepath.Join(armwallSelfBackupDir, "self-update-rollback-"+id)
	if err := os.MkdirAll(bundleDir, 0750); err != nil {
		fail("创建回滚目录失败", err)
		return
	}
	pruneRollbackBundles(bundleDir, keepRollbackBundles)
	dbBackupPath := filepath.Join(bundleDir, "db.sqlite")
	var dbExisted bool
	if err := withStoreFileLock(func() error {
		var bErr error
		dbExisted, bErr = backupSQLiteDB(dbBackupPath)
		return bErr
	}); err != nil {
		fail("备份数据库失败", err)
		return
	}
	snaps, err := snapshotUpdateTargets(planInstallFiles(tarFiles))
	if err != nil {
		fail("记录回滚快照失败", err)
		return
	}
	snap := updateSnapshot{
		files:         snaps,
		naiveManifest: listNaiveManifest(),
		dbExisted:     dbExisted,
		dbBackupPath:  dbBackupPath,
		bundleDir:     bundleDir,
	}
	preActive := activeServicesAmong("armwall-naive.service", "armwall-sing-box.service")
	updateTask(id, func(t *armwallUpdateTask) {
		t.PreActiveServices = preActive
		t.RollbackBundleDir = bundleDir
	})
	task, _ := func() (armwallUpdateTask, bool) {
		armwallUpdateTaskMu.Lock()
		defer armwallUpdateTaskMu.Unlock()
		return readUpdateTaskLocked()
	}()
	scriptPath, err := stageRollbackBundle(task, snap)
	if err != nil {
		fail("生成回滚包失败", err)
		return
	}
	if installErr, rollbackErr := applyUpdateTransaction(tarFiles, binData, snap); installErr != nil {
		if rollbackErr != nil {
			combined := fmt.Errorf("%w (rollback failed: %v)", installErr, rollbackErr)
			log.Printf("self-update %s: install and rollback failed: %v", id, combined)
			updateTask(id, func(t *armwallUpdateTask) {
				t.State = updateStateFailed
				t.Stage = updateStageRollbackFailed
				t.Message = "安装失败且回滚不完整，请检查回滚包"
				t.Error = combined.Error()
			})
			return
		}
		log.Printf("self-update %s: install failed and was rolled back: %v", id, installErr)
		finishUpdateTask(id, updateStateRolledBack, "安装失败，已回滚到旧版本", installErr)
		return
	}
	if err := recordPostUpdateDBChecksum(bundleDir); err != nil {
		log.Printf("self-update %s: record post-update db checksum failed: %v", id, err)
	}
	if err := armwallLaunchWatchdog(task, scriptPath); err != nil {
		log.Printf("self-update %s: restart watchdog not started, rolling back: %v", id, err)
		if rErr := rollbackInstall(snap); rErr != nil {
			combined := fmt.Errorf("启动重启看门狗失败: %v (rollback failed: %v)", err, rErr)
			updateTask(id, func(t *armwallUpdateTask) {
				t.State = updateStateFailed
				t.Stage = updateStageRollbackFailed
				t.Message = "启动重启看门狗失败且回滚不完整，请检查回滚包"
				t.Error = combined.Error()
			})
			return
		}
		finishUpdateTask(id, updateStateRolledBack, "启动重启看门狗失败，已回滚到旧版本", err)
		return
	}
	setUpdateStage(id, "restarting", fmt.Sprintf("ArmWall 已更新至 %s，正在重启服务...", rel.TagName))
	armwallRestartFunc()
}
