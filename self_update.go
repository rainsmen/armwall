package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	maxReleaseAPIBytes   = 2 << 20
	maxSHA256SumsBytes   = 256 << 10
	maxReleaseNotesRunes = 8192
	maxArmwallBinarySize = 64 << 20
	maxInstallTarSize    = 32 << 20
	maxTarEntrySize      = 32 << 20
	maxTarTotalSize      = 64 << 20
	keepSelfBackups      = 3
)

var (
	armwallReleasesAPIURL       = "https://api.github.com/repos/rainsmen/armwall/releases?per_page=30"
	armwallUpdateHTTPClients    = outboundHTTPClients
	armwallAllowedDownloadHosts = map[string]bool{
		"github.com":                            true,
		"api.github.com":                        true,
		"objects.githubusercontent.com":         true,
		"release-assets.githubusercontent.com":  true,
		"github-releases.githubusercontent.com": true,
	}
	armwallBinaryPath          = "/usr/local/bin/armwall"
	armwallBinDir              = "/usr/local/bin"
	armwallSystemdDir          = "/etc/systemd/system"
	armwallLogrotatePath       = "/etc/logrotate.d/armwall"
	armwallRulesShareDir       = "/usr/share/armwall/rules"
	armwallRulesStateDir       = "/var/lib/armwall/rules"
	armwallSelfBackupDir       = "/var/lib/armwall/backups"
	armwallSkipBinaryExecCheck = false
	armwallPostInstallHook     = defaultArmwallPostInstall
	armwallRestartFunc         = defaultArmwallRestart
)

type githubReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

type githubRelease struct {
	TagName     string               `json:"tag_name"`
	Name        string               `json:"name"`
	Draft       bool                 `json:"draft"`
	Prerelease  bool                 `json:"prerelease"`
	PublishedAt string               `json:"published_at"`
	HTMLURL     string               `json:"html_url"`
	Body        string               `json:"body"`
	Assets      []githubReleaseAsset `json:"assets"`
}

type armwallUpdateCheckResult struct {
	CurrentVersion    string `json:"current_version"`
	Arch              string `json:"arch"`
	IncludePrerelease bool   `json:"include_prerelease"`
	UpdateAvailable   bool   `json:"update_available"`
	LatestVersion     string `json:"latest_version"`
	Tag               string `json:"tag"`
	Name              string `json:"name"`
	Prerelease        bool   `json:"prerelease"`
	PublishedAt       string `json:"published_at"`
	ReleaseURL        string `json:"release_url"`
	ReleaseNotes      string `json:"release_notes"`
	AssetReady        bool   `json:"asset_ready"`
	AssetError        string `json:"asset_error,omitempty"`
	CheckedAt         string `json:"checked_at"`
}

type armwallUpdateApplyResult struct {
	OK              bool   `json:"ok"`
	PreviousVersion string `json:"previous_version"`
	TargetVersion   string `json:"target_version"`
	Tag             string `json:"tag"`
	Prerelease      bool   `json:"prerelease"`
	Restarting      bool   `json:"restarting"`
	Message         string `json:"message"`
}

type semVer struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease []string
}

// armwallReleaseArch maps runtime architecture to release asset suffix.
func armwallReleaseArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "amd64"
	case "arm64":
		return "arm64"
	case "arm":
		var u syscall.Utsname
		if err := syscall.Uname(&u); err == nil {
			m := unameString(u.Machine[:])
			if strings.HasPrefix(m, "armv6") {
				return "armv6"
			}
			if strings.HasPrefix(m, "armv7") {
				return "armv7"
			}
		}
		return "armv7"
	default:
		return ""
	}
}

func unameString[T ~int8 | ~uint8](raw []T) string {
	buf := make([]byte, 0, len(raw))
	for _, b := range raw {
		if b == 0 {
			break
		}
		buf = append(buf, byte(b))
	}
	return strings.ToLower(strings.TrimSpace(string(buf)))
}

func parseSemVer(raw string) (semVer, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return semVer{}, false
	}
	var pre []string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		prePart := s[idx+1:]
		s = s[:idx]
		if prePart == "" {
			return semVer{}, false
		}
		pre = strings.Split(prePart, ".")
		for _, p := range pre {
			if p == "" {
				return semVer{}, false
			}
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return semVer{}, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 0 {
		return semVer{}, false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || minor < 0 {
		return semVer{}, false
	}
	patch := 0
	if len(parts) == 3 {
		patch, err = strconv.Atoi(parts[2])
		if err != nil || patch < 0 {
			return semVer{}, false
		}
	}
	return semVer{Major: major, Minor: minor, Patch: patch, Prerelease: pre}, true
}

func compareSemVer(a, b semVer) int {
	if a.Major != b.Major {
		return cmpInt(a.Major, b.Major)
	}
	if a.Minor != b.Minor {
		return cmpInt(a.Minor, b.Minor)
	}
	if a.Patch != b.Patch {
		return cmpInt(a.Patch, b.Patch)
	}
	if len(a.Prerelease) == 0 && len(b.Prerelease) == 0 {
		return 0
	}
	if len(a.Prerelease) == 0 {
		return 1
	}
	if len(b.Prerelease) == 0 {
		return -1
	}
	n := len(a.Prerelease)
	if len(b.Prerelease) < n {
		n = len(b.Prerelease)
	}
	for i := 0; i < n; i++ {
		if cmp := comparePrereleaseID(a.Prerelease[i], b.Prerelease[i]); cmp != 0 {
			return cmp
		}
	}
	return cmpInt(len(a.Prerelease), len(b.Prerelease))
}

func comparePrereleaseID(a, b string) int {
	ai, aErr := strconv.Atoi(a)
	bi, bErr := strconv.Atoi(b)
	aNum := aErr == nil && isDigits(a)
	bNum := bErr == nil && isDigits(b)
	if aNum && bNum {
		return cmpInt(ai, bi)
	}
	if aNum != bNum {
		if aNum {
			return -1
		}
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func isNewerArmwallVersion(current, latest string) bool {
	latestV, ok := parseSemVer(latest)
	if !ok {
		return false
	}
	curTrim := strings.TrimSpace(current)
	if curTrim == "" || strings.EqualFold(curTrim, "dev") {
		return true
	}
	curV, ok := parseSemVer(curTrim)
	if !ok {
		return true
	}
	return compareSemVer(latestV, curV) > 0
}

func isAllowedArmwallURL(raw string) bool {
	if !httpsURL(raw) {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return armwallAllowedDownloadHosts[host]
}

func fetchArmwallUpdateBytes(ctx context.Context, rawURL, accept string, limit int64, timeout time.Duration) ([]byte, error) {
	if !isAllowedArmwallURL(rawURL) {
		return nil, fmt.Errorf("download URL host is not trusted")
	}
	var lastErr error
	for _, baseClient := range armwallUpdateHTTPClients(timeout) {
		client := *baseClient
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if err := enforceHTTPSRedirect(req, via); err != nil {
				return err
			}
			if !armwallAllowedDownloadHosts[strings.ToLower(req.URL.Hostname())] {
				return fmt.Errorf("redirect host %q is not trusted", req.URL.Hostname())
			}
			return nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "armwall/"+version)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		if int64(len(body)) > limit {
			lastErr = fmt.Errorf("download exceeds %d bytes", limit)
			continue
		}
		return body, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("download failed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, lastErr
}

func fetchArmwallReleases(ctx context.Context) ([]githubRelease, error) {
	data, err := fetchArmwallUpdateBytes(ctx, armwallReleasesAPIURL, "application/vnd.github+json", maxReleaseAPIBytes, 20*time.Second)
	if err != nil {
		return nil, err
	}
	var releases []githubRelease
	if err := json.Unmarshal(data, &releases); err != nil {
		return nil, fmt.Errorf("invalid release metadata: %w", err)
	}
	return releases, nil
}

func releaseIsPrerelease(rel githubRelease) bool {
	if rel.Prerelease {
		return true
	}
	v, ok := parseSemVer(rel.TagName)
	return ok && len(v.Prerelease) > 0
}

type selectedReleaseAssets struct {
	BinaryURL   string
	TarURL      string
	ChecksumURL string
}

func resolveReleaseAssets(rel githubRelease, arch string) (selectedReleaseAssets, error) {
	if arch == "" {
		return selectedReleaseAssets{}, fmt.Errorf("unsupported CPU architecture: %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	binName := "armwall-linux-" + arch
	var assets selectedReleaseAssets
	for _, a := range rel.Assets {
		switch a.Name {
		case binName:
			assets.BinaryURL = a.BrowserDownloadURL
		case "armwall-install-files.tar.gz":
			assets.TarURL = a.BrowserDownloadURL
		case "SHA256SUMS":
			assets.ChecksumURL = a.BrowserDownloadURL
		}
	}
	if assets.BinaryURL == "" {
		return selectedReleaseAssets{}, fmt.Errorf("release %s does not include asset %s", rel.TagName, binName)
	}
	if assets.TarURL == "" {
		return selectedReleaseAssets{}, fmt.Errorf("release %s does not include armwall-install-files.tar.gz", rel.TagName)
	}
	if assets.ChecksumURL == "" {
		return selectedReleaseAssets{}, fmt.Errorf("release %s does not include SHA256SUMS", rel.TagName)
	}
	for _, u := range []string{assets.BinaryURL, assets.TarURL, assets.ChecksumURL} {
		if !isAllowedArmwallURL(u) {
			return selectedReleaseAssets{}, fmt.Errorf("release %s contains untrusted asset URL", rel.TagName)
		}
	}
	return assets, nil
}

func selectArmwallRelease(releases []githubRelease, includePrerelease bool, targetTag string) (githubRelease, bool, error) {
	var best githubRelease
	var bestVer semVer
	found := false
	target := strings.TrimSpace(targetTag)
	for _, rel := range releases {
		if rel.Draft {
			continue
		}
		isPre := releaseIsPrerelease(rel)
		if !includePrerelease && isPre {
			continue
		}
		if target != "" {
			if rel.TagName == target {
				return rel, true, nil
			}
			continue
		}
		v, ok := parseSemVer(rel.TagName)
		if !ok {
			continue
		}
		if !found || compareSemVer(v, bestVer) > 0 {
			best = rel
			bestVer = v
			found = true
		}
	}
	if target != "" {
		return githubRelease{}, false, fmt.Errorf("matching release %q not found (prerelease allowed=%v)", target, includePrerelease)
	}
	return best, found, nil
}

func trimReleaseNotes(notes string) string {
	s := strings.TrimSpace(notes)
	runes := []rune(s)
	if len(runes) > maxReleaseNotesRunes {
		return string(runes[:maxReleaseNotesRunes]) + "\n..."
	}
	return s
}

func buildUpdateCheckResult(releases []githubRelease, includePrerelease bool) armwallUpdateCheckResult {
	arch := armwallReleaseArch()
	res := armwallUpdateCheckResult{
		CurrentVersion:    version,
		Arch:              arch,
		IncludePrerelease: includePrerelease,
		CheckedAt:         time.Now().UTC().Format(time.RFC3339),
	}
	rel, ok, err := selectArmwallRelease(releases, includePrerelease, "")
	if err != nil {
		res.AssetError = err.Error()
		return res
	}
	if !ok {
		if includePrerelease {
			res.AssetError = "未找到可用的发布版本"
		} else {
			res.AssetError = "未找到正式发布版本（可尝试勾选 Beta / Pre-release）"
		}
		return res
	}
	res.LatestVersion = strings.TrimPrefix(strings.TrimPrefix(rel.TagName, "v"), "V")
	res.Tag = rel.TagName
	res.Name = rel.Name
	res.Prerelease = releaseIsPrerelease(rel)
	res.PublishedAt = rel.PublishedAt
	res.ReleaseURL = rel.HTMLURL
	res.ReleaseNotes = trimReleaseNotes(rel.Body)
	res.UpdateAvailable = isNewerArmwallVersion(version, rel.TagName)
	if _, assetErr := resolveReleaseAssets(rel, arch); assetErr != nil {
		res.AssetReady = false
		res.AssetError = assetErr.Error()
	} else {
		res.AssetReady = true
	}
	return res
}

func apiSystemUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	includePrerelease := false
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		v := strings.TrimSpace(q.Get("include_prerelease"))
		if v == "" {
			v = strings.TrimSpace(q.Get("prerelease"))
		}
		includePrerelease = v == "1" || strings.EqualFold(v, "true")
	} else if r.ContentLength != 0 {
		var body struct {
			IncludePrerelease bool `json:"include_prerelease"`
		}
		if err := decodeJSONBody(r, &body); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		includePrerelease = body.IncludePrerelease
	}
	releases, err := fetchArmwallReleases(r.Context())
	if err != nil {
		http.Error(w, fmt.Sprintf("检查更新失败: %v", err), http.StatusBadGateway)
		return
	}
	_ = json.NewEncoder(w).Encode(buildUpdateCheckResult(releases, includePrerelease))
}

func parseSHA256Sums(data []byte) (map[string]string, error) {
	out := map[string]string{}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		if len(sum) != 64 {
			continue
		}
		if _, err := hex.DecodeString(sum); err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		if name != "" {
			out[name] = sum
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("SHA256SUMS contains no valid checksums")
	}
	return out, nil
}

func verifySHA256Hex(data []byte, expectedHex, label string) error {
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, expectedHex) {
		return fmt.Errorf("%s SHA256 mismatch: got %s, want %s", label, got, expectedHex)
	}
	return nil
}

func verifyELFArch(data []byte, arch string) error {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("downloaded binary is not a valid ELF executable: %w", err)
	}
	_ = f.Close()
	switch arch {
	case "amd64":
		if f.Class != elf.ELFCLASS64 || f.Machine != elf.EM_X86_64 {
			return fmt.Errorf("ELF architecture mismatch: got %v/%v, want amd64", f.Class, f.Machine)
		}
	case "arm64":
		if f.Class != elf.ELFCLASS64 || f.Machine != elf.EM_AARCH64 {
			return fmt.Errorf("ELF architecture mismatch: got %v/%v, want arm64", f.Class, f.Machine)
		}
	case "armv6", "armv7":
		if f.Class != elf.ELFCLASS32 || f.Machine != elf.EM_ARM {
			return fmt.Errorf("ELF architecture mismatch: got %v/%v, want %s", f.Class, f.Machine, arch)
		}
	default:
		return fmt.Errorf("unsupported architecture %q", arch)
	}
	return nil
}

type stagedTarFile struct {
	name string
	data []byte
}

func extractInstallFilesTar(tarGz []byte) ([]stagedTarFile, error) {
	gz, err := gzip.NewReader(bytes.NewReader(tarGz))
	if err != nil {
		return nil, fmt.Errorf("invalid install archive: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var files []stagedTarFile
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid tar entry: %w", err)
		}
		rawName := strings.TrimPrefix(hdr.Name, "./")
		if rawName == "" || rawName == "." {
			continue
		}
		if strings.HasPrefix(rawName, "/") || strings.Contains(rawName, "\\") {
			return nil, fmt.Errorf("unsafe archive path %q", hdr.Name)
		}
		for _, seg := range strings.Split(rawName, "/") {
			if seg == ".." {
				return nil, fmt.Errorf("path traversal detected in archive %q", hdr.Name)
			}
		}
		cleanName := path.Clean(rawName)
		if cleanName == ".." || strings.HasPrefix(cleanName, "../") || path.IsAbs(cleanName) {
			return nil, fmt.Errorf("unsafe archive path %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg, tar.TypeRegA:
		default:
			return nil, fmt.Errorf("disallowed archive entry type %q for %s", string(hdr.Typeflag), cleanName)
		}
		if hdr.Size < 0 || hdr.Size > maxTarEntrySize {
			return nil, fmt.Errorf("archive entry %s exceeds size limit", cleanName)
		}
		totalBytes += hdr.Size
		if totalBytes > maxTarTotalSize {
			return nil, fmt.Errorf("archive total size exceeds limit")
		}
		content, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if err != nil {
			return nil, fmt.Errorf("reading archive entry %s: %w", cleanName, err)
		}
		if int64(len(content)) != hdr.Size {
			return nil, fmt.Errorf("truncated archive entry %s", cleanName)
		}
		files = append(files, stagedTarFile{name: cleanName, data: content})
	}
	return files, nil
}

type plannedInstallWrite struct {
	path          string
	data          []byte
	mode          os.FileMode
	onlyIfMissing bool
	label         string
}

// planInstallFiles maps extracted archive entries to destination files.
func planInstallFiles(files []stagedTarFile) []plannedInstallWrite {
	scriptTargets := map[string]string{
		"gateway.sh":          "armwall-gateway",
		"update-core.sh":      "armwall-update-core",
		"naive-supervisor.sh": "armwall-naive-supervisor",
		"uninstall.sh":        "armwall-uninstall",
	}
	systemdUnits := map[string]bool{
		"armwall.service":                     true,
		"armwall-sing-box.service":            true,
		"armwall-naive.service":               true,
		"armwall-gateway.service":             true,
		"armwall-subscription-update.service": true,
		"armwall-subscription-update.timer":   true,
		"armwall-rule-update.service":         true,
		"armwall-rule-update.timer":           true,
	}
	var plan []plannedInstallWrite
	for _, f := range files {
		if targetName, ok := scriptTargets[f.name]; ok {
			plan = append(plan, plannedInstallWrite{path: filepath.Join(armwallBinDir, targetName), data: f.data, mode: 0755, label: "install " + targetName})
			continue
		}
		if systemdUnits[f.name] {
			plan = append(plan, plannedInstallWrite{path: filepath.Join(armwallSystemdDir, f.name), data: f.data, mode: 0644, label: "install " + f.name})
			continue
		}
		if f.name == "armwall.logrotate" {
			plan = append(plan, plannedInstallWrite{path: armwallLogrotatePath, data: f.data, mode: 0644, label: "install logrotate"})
			continue
		}
		if strings.HasPrefix(f.name, "rules/") && strings.HasSuffix(f.name, ".srs") {
			base := path.Base(f.name)
			if path.Dir(f.name) != "rules" || base == "" || base == "." || base == ".." {
				continue
			}
			plan = append(plan,
				plannedInstallWrite{path: filepath.Join(armwallRulesShareDir, base), data: f.data, mode: 0640, label: "install rule " + base},
				plannedInstallWrite{path: filepath.Join(armwallRulesStateDir, base), data: f.data, mode: 0640, onlyIfMissing: true, label: "seed rule " + base},
			)
		}
	}
	return plan
}

func installExtractedFiles(files []stagedTarFile) error {
	for _, w := range planInstallFiles(files) {
		if w.onlyIfMissing {
			if _, statErr := os.Stat(w.path); !os.IsNotExist(statErr) {
				continue
			}
		}
		if err := writeAtomicFile(w.path, w.data, w.mode); err != nil {
			return fmt.Errorf("%s: %w", w.label, err)
		}
	}
	return nil
}

func backupArmwallBinary() error {
	data, err := os.ReadFile(armwallBinaryPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(armwallSelfBackupDir, 0750); err != nil {
		return err
	}
	name := fmt.Sprintf("armwall.%s", time.Now().UTC().Format("20060102-150405.000000000"))
	if err := writeAtomicFile(filepath.Join(armwallSelfBackupDir, name), data, 0755); err != nil {
		return err
	}
	entries, err := os.ReadDir(armwallSelfBackupDir)
	if err != nil {
		return nil
	}
	var backups []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), "armwall.") && !strings.HasPrefix(entry.Name(), "armwall-backup-") {
			backups = append(backups, entry.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(backups)))
	for i := keepSelfBackups; i < len(backups); i++ {
		_ = os.Remove(filepath.Join(armwallSelfBackupDir, backups[i]))
	}
	return nil
}

func stageVerifyArmwallBinary(data []byte) error {
	if armwallSkipBinaryExecCheck {
		return nil
	}
	if err := os.MkdirAll(coreUploadDir, 0750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(coreUploadDir, ".armwall-self-update-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if out, err := runCommandTimeout(10*time.Second, tmpPath, "--version"); err != nil {
		return fmt.Errorf("staged binary --version failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := runCommandTimeout(10*time.Second, tmpPath, "--check-config"); err != nil {
		return fmt.Errorf("staged binary --check-config failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func defaultArmwallPostInstall() error {
	if out, err := runCommandTimeout(20*time.Second, armwallBinaryPath, "--write-config"); err != nil {
		return fmt.Errorf("armwall --write-config failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := runCommandTimeout(15*time.Second, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func defaultArmwallRestart() {
	time.Sleep(800 * time.Millisecond)
	for _, svc := range []string{"armwall-naive.service", "armwall-sing-box.service"} {
		out, err := runCommandTimeout(5*time.Second, "systemctl", "is-active", svc)
		if err == nil && strings.TrimSpace(string(out)) == "active" {
			if rOut, rErr := runCommandTimeout(20*time.Second, "systemctl", "restart", svc); rErr != nil {
				log.Printf("self-update restart %s failed: %v (%s)", svc, rErr, strings.TrimSpace(string(rOut)))
			}
		}
	}
	cmd := exec.Command("systemctl", "restart", "--no-block", "armwall.service")
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("self-update restart armwall.service failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
}

func apiSystemUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IncludePrerelease bool   `json:"include_prerelease"`
		Tag               string `json:"tag"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSONBody(r, &req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
	}
	arch := armwallReleaseArch()
	if arch == "" {
		http.Error(w, fmt.Sprintf("unsupported CPU architecture: %s/%s", runtime.GOOS, runtime.GOARCH), http.StatusBadRequest)
		return
	}
	if active, ok := currentActiveUpdateTask(); ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "已有更新任务正在进行", "task": active})
		return
	}
	releases, err := fetchArmwallReleases(r.Context())
	if err != nil {
		http.Error(w, fmt.Sprintf("获取发布信息失败: %v", err), http.StatusBadGateway)
		return
	}
	rel, ok, err := selectArmwallRelease(releases, req.IncludePrerelease, req.Tag)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !ok {
		http.Error(w, "未找到可用的发布版本", http.StatusNotFound)
		return
	}
	if !isNewerArmwallVersion(version, rel.TagName) {
		http.Error(w, fmt.Sprintf("当前版本 (%s) 已是最新或高于目标版本 (%s)", version, rel.TagName), http.StatusConflict)
		return
	}
	assets, err := resolveReleaseAssets(rel, arch)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	task, err := beginUpdateTask(rel, version)
	if err != nil {
		if errors.Is(err, errUpdateTaskActive) {
			http.Error(w, err.Error(), http.StatusConflict)
		} else {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	go runArmwallUpdateTask(task.TaskID, rel, assets, arch)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":      true,
		"task_id": task.TaskID,
		"state":   task.State,
		"stage":   task.Stage,
		"task":    task,
		"message": fmt.Sprintf("更新任务已开始：%s", rel.TagName),
	})
}
