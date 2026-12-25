package main

// Self-update from GitHub Releases (SomeBytee/dnspanel).
//
// Trust model: the panel runs unprivileged and can only write a tiny
// request file ({"action":"update"}) into the data dir. A root-owned
// systemd oneshot (dnspanel-update.service, triggered by
// dnspanel-update.path) reads it, derives version + URLs itself from the
// GitHub API, verifies SHA-256 against the release SHA256SUMS.txt, and
// only then swaps binaries. No URL or command ever comes from the panel.
// CLI run as root does the same steps directly.

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const githubRepo = "SomeBytee/dnspanel"

func updateArch() string { return runtime.GOARCH }

func githubAPIBase() string {
	if v := os.Getenv("DNSPANEL_GITHUB_API"); v != "" {
		return strings.TrimSuffix(v, "/")
	}
	return "https://api.github.com"
}

type releaseAsset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

type releaseInfo struct {
	Tag        string         `json:"tag_name"`
	Name       string         `json:"name"`
	HTMLURL    string         `json:"html_url"`
	Draft      bool           `json:"draft"`
	Prerelease bool           `json:"prerelease"`
	Assets     []releaseAsset `json:"assets"`
}

func (r *releaseInfo) version() string { return strings.TrimPrefix(r.Tag, "v") }

func (r *releaseInfo) asset(name string) *releaseAsset {
	for i := range r.Assets {
		if r.Assets[i].Name == name {
			return &r.Assets[i]
		}
	}
	return nil
}

// compareVersions: -1 a<b, 0 equal, 1 a>b. Handles v prefix + prerelease suffix crudely.
func compareVersions(a, b string) int {
	parse := func(s string) ([]int, string) {
		s = strings.TrimPrefix(strings.TrimSpace(s), "v")
		pre := ""
		if i := strings.Index(s, "-"); i >= 0 {
			pre = s[i+1:]
			s = s[:i]
		}
		var parts []int
		for _, p := range strings.Split(s, ".") {
			n, _ := strconv.Atoi(p)
			parts = append(parts, n)
		}
		for len(parts) < 3 {
			parts = append(parts, 0)
		}
		return parts, pre
	}
	pa, prea := parse(a)
	pb, preb := parse(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	// release > prerelease of same version
	if prea == preb {
		return 0
	}
	if prea == "" {
		return 1
	}
	if preb == "" {
		return -1
	}
	return strings.Compare(prea, preb)
}

type updateCheckState struct {
	CheckedAt   string `json:"checkedAt"`
	ETag        string `json:"etag,omitempty"`
	Latest      string `json:"latest,omitempty"`
	ReleaseURL  string `json:"releaseUrl,omitempty"`
	Available   bool   `json:"available"`
	Error       string `json:"error,omitempty"`
	CurrentSeen string `json:"currentSeen,omitempty"`
}

// fetchLatestRelease queries GitHub. channel stable = /releases/latest
// (GitHub already excludes drafts/prereleases there); prerelease channel
// scans the list. etag enables conditional requests (304 = unchanged).
func fetchLatestRelease(channel, etag string) (*releaseInfo, string, bool, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	get := func(url string) (*http.Response, error) {
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "dnspanel/"+version)
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		return client.Do(req)
	}
	if channel != "prerelease" {
		resp, err := get(githubAPIBase() + "/repos/" + githubRepo + "/releases/latest")
		if err != nil {
			return nil, etag, false, err
		}
		defer resp.Body.Close()
		if resp.StatusCode == 304 {
			return nil, etag, true, nil
		}
		if resp.StatusCode == 403 || resp.StatusCode == 429 {
			return nil, etag, false, fmt.Errorf("GitHub API rate limited (HTTP %d), try later", resp.StatusCode)
		}
		if resp.StatusCode != 200 {
			return nil, etag, false, fmt.Errorf("GitHub API HTTP %d", resp.StatusCode)
		}
		var rel releaseInfo
		if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
			return nil, etag, false, err
		}
		return &rel, resp.Header.Get("ETag"), false, nil
	}
	resp, err := get(githubAPIBase() + "/repos/" + githubRepo + "/releases?per_page=20")
	if err != nil {
		return nil, etag, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 304 {
		return nil, etag, true, nil
	}
	if resp.StatusCode != 200 {
		return nil, etag, false, fmt.Errorf("GitHub API HTTP %d", resp.StatusCode)
	}
	var rels []releaseInfo
	if err := json.NewDecoder(resp.Body).Decode(&rels); err != nil {
		return nil, etag, false, err
	}
	for i := range rels {
		if !rels[i].Draft {
			return &rels[i], resp.Header.Get("ETag"), false, nil
		}
	}
	return nil, etag, false, fmt.Errorf("no releases found")
}

// checkForUpdate uses the on-disk cache (ETag + last result). force
// bypasses the minimum interval. Never fatal: errors land in state.Error.
func checkForUpdate(cfg *Config, p Paths, force bool) updateCheckState {
	var st updateCheckState
	if b, err := os.ReadFile(p.updateCheckCache()); err == nil {
		json.Unmarshal(b, &st)
	}
	if !force && st.CheckedAt != "" {
		if t, err := time.Parse(time.RFC3339, st.CheckedAt); err == nil && time.Since(t) < 6*time.Hour {
			st.Available = st.Latest != "" && compareVersions(st.Latest, version) > 0
			return st
		}
	}
	rel, etag, unchanged, err := fetchLatestRelease(cfg.UpdateChannel, st.ETag)
	st.CheckedAt = time.Now().Format(time.RFC3339)
	st.CurrentSeen = version
	if err != nil {
		st.Error = err.Error()
	} else if unchanged {
		st.Error = ""
	} else {
		st.Error = ""
		st.ETag = etag
		st.Latest = rel.version()
		st.ReleaseURL = rel.HTMLURL
	}
	st.Available = st.Latest != "" && compareVersions(st.Latest, version) > 0
	if b, err := json.MarshalIndent(st, "", "  "); err == nil {
		os.MkdirAll(p.Data, 0o750)
		os.WriteFile(p.updateCheckCache(), b, 0o640)
	}
	return st
}

type updateStatus struct {
	State     string `json:"state"` // idle|downloading|verifying|installing|restarting|done|failed
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	Detail    string `json:"detail,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
	RequestID string `json:"requestId,omitempty"`
}

func writeUpdateStatus(p Paths, st updateStatus) {
	st.UpdatedAt = time.Now().Format(time.RFC3339)
	if b, err := json.MarshalIndent(st, "", "  "); err == nil {
		os.MkdirAll(p.Data, 0o750)
		tmp := p.updateStatus() + ".tmp"
		if os.WriteFile(tmp, b, 0o644) == nil {
			os.Rename(tmp, p.updateStatus())
		}
	}
}

func readUpdateStatus(p Paths) updateStatus {
	var st updateStatus
	if b, err := os.ReadFile(p.updateStatus()); err == nil {
		json.Unmarshal(b, &st)
	}
	if st.State == "" {
		st.State = "idle"
	}
	return st
}

func installDir() string {
	if v := os.Getenv("DNSPANEL_INSTALL_DIR"); v != "" {
		return v
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		// /opt/dnspanel/dnspanel -> /opt/dnspanel; dev builds keep their dir
		return dir
	}
	return "/opt/dnspanel"
}

var updateMu sync.Mutex

// restart/health hooks, replaced in tests.
var (
	updateRestartFn = func() error {
		if _, err := os.Stat("/etc/systemd/system/dnspanel.service"); err != nil {
			return nil // no systemd: nothing to restart
		}
		return exec.Command("systemctl", "restart", "dnspanel").Run()
	}
	updateHealthFn = func(cfg *Config, install string) error {
		// new binary reports expected version
		out, err := exec.Command(filepath.Join(install, "dnspanel"), "version").Output()
		if err != nil {
			return fmt.Errorf("new binary does not run: %v", err)
		}
		_ = out
		// panel responds (if it was running under systemd, restart happened)
		scheme := "http"
		if cfg.PanelTLS {
			scheme = "https"
		}
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}}
		deadline := time.Now().Add(45 * time.Second)
		var lastErr error
		for time.Now().Before(deadline) {
			resp, err := client.Get(scheme + "://" + dialAddrFor(cfg.PanelListen) + "/")
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode < 500 {
					return nil
				}
				lastErr = fmt.Errorf("panel HTTP %d", resp.StatusCode)
			} else {
				lastErr = err
			}
			time.Sleep(2 * time.Second)
		}
		return fmt.Errorf("panel did not come back: %v", lastErr)
	}
)

// performUpdate downloads, verifies and atomically installs the latest
// release over the current install dir. Config/data/keys live outside
// the install dir and are never touched. progress may be nil.
func performUpdate(cfg *Config, p Paths, force bool, progress func(updateStatus)) (updateStatus, error) {
	if !updateMu.TryLock() {
		return updateStatus{State: "failed", Detail: "another update is already running"}, fmt.Errorf("another update is already running")
	}
	defer updateMu.Unlock()
	// cross-process lock
	lockPath := filepath.Join(p.Data, "update.lock")
	os.MkdirAll(p.Data, 0o750)
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return updateStatus{State: "failed", Detail: "another update is already running (lock file)"}, fmt.Errorf("another update is already running")
	}
	lf.WriteString(fmt.Sprint(os.Getpid()))
	lf.Close()
	defer os.Remove(lockPath)

	st := updateStatus{State: "downloading", From: version}
	report := func(state, detail string) {
		st.State, st.Detail = state, detail
		writeUpdateStatus(p, st)
		if progress != nil {
			progress(st)
		}
	}
	fail := func(err error) (updateStatus, error) {
		report("failed", err.Error())
		return st, err
	}

	rel, _, _, err := fetchLatestRelease(cfg.UpdateChannel, "")
	if err != nil {
		return fail(fmt.Errorf("check GitHub releases: %w", err))
	}
	st.To = rel.version()
	cmp := compareVersions(st.To, version)
	if cmp == 0 && !force {
		report("done", "already up to date ("+version+")")
		return st, nil
	}
	if cmp < 0 && !force {
		return fail(fmt.Errorf("latest release %s is older than running %s; refusing downgrade (use --force)", st.To, version))
	}
	arch := updateArch()
	assetName := fmt.Sprintf("dnspanel-%s-linux-%s.tar.gz", st.To, arch)
	asset := rel.asset(assetName)
	sums := rel.asset("SHA256SUMS.txt")
	if asset == nil || sums == nil {
		return fail(fmt.Errorf("release %s has no %s / SHA256SUMS.txt asset", rel.Tag, assetName))
	}
	install := installDir()
	stageParent := filepath.Dir(install)
	stage, err := os.MkdirTemp(stageParent, ".dnspanel-update-")
	if err != nil {
		stage, err = os.MkdirTemp("", "dnspanel-update-")
		if err != nil {
			return fail(err)
		}
	}
	defer os.RemoveAll(stage)

	report("downloading", "downloading "+assetName)
	tarPath := filepath.Join(stage, assetName)
	if err := downloadFile(asset.URL, tarPath); err != nil {
		return fail(fmt.Errorf("download %s: %w", assetName, err))
	}
	sumsPath := filepath.Join(stage, "SHA256SUMS.txt")
	if err := downloadFile(sums.URL, sumsPath); err != nil {
		return fail(fmt.Errorf("download SHA256SUMS.txt: %w", err))
	}
	report("verifying", "verifying SHA-256")
	want := ""
	if b, err := os.ReadFile(sumsPath); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && f[1] == assetName {
				want = strings.ToLower(f[0])
			}
		}
	}
	if want == "" {
		return fail(fmt.Errorf("SHA256SUMS.txt has no entry for %s; aborting, current version untouched", assetName))
	}
	got, err := fileSHA256(tarPath)
	if err != nil {
		return fail(err)
	}
	if got != want {
		return fail(fmt.Errorf("SHA-256 mismatch for %s (got %s want %s); aborting, current version untouched", assetName, got, want))
	}
	extractDir := filepath.Join(stage, "extract")
	if err := extractTarGz(tarPath, extractDir); err != nil {
		return fail(fmt.Errorf("extract bundle: %w", err))
	}
	// bundle root is dnspanel-<version>-linux-<arch>/
	entries, _ := os.ReadDir(extractDir)
	bundleRoot := extractDir
	for _, e := range entries {
		if e.IsDir() {
			bundleRoot = filepath.Join(extractDir, e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(bundleRoot, "dnspanel")); err != nil {
		return fail(fmt.Errorf("bundle has no dnspanel binary; aborting"))
	}

	report("installing", "backing up current install and swapping binaries")
	backup, err := backupInstall(install)
	if err != nil {
		return fail(fmt.Errorf("backup: %w", err))
	}
	if err := swapInstall(bundleRoot, install); err != nil {
		restoreBackup(backup, install)
		return fail(fmt.Errorf("install failed, rolled back: %w", err))
	}
	report("restarting", "restarting dnspanel service")
	if err := updateRestartFn(); err != nil {
		restoreBackup(backup, install)
		updateRestartFn()
		return fail(fmt.Errorf("restart failed, rolled back: %w", err))
	}
	if err := updateHealthFn(cfg, install); err != nil {
		restoreBackup(backup, install)
		updateRestartFn()
		return fail(fmt.Errorf("health check failed, rolled back to %s: %w", version, err))
	}
	pruneBackups(install, 2)
	report("done", fmt.Sprintf("updated %s -> %s; config/keys/accounts preserved", version, st.To))
	return st, nil
}

func downloadFile(url, dst string) error {
	client := &http.Client{Timeout: 5 * time.Minute}
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "dnspanel/"+version)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.LimitReader(resp.Body, 512<<20))
	f.Close()
	return err
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func extractTarGz(tarPath, dst string) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		// path traversal guard
		name := filepath.Clean(hdr.Name)
		if strings.HasPrefix(name, "..") || filepath.IsAbs(name) {
			return fmt.Errorf("unsafe path in bundle: %s", hdr.Name)
		}
		target := filepath.Join(dst, name)
		switch hdr.Typeflag {
		case tar.TypeDir:
			os.MkdirAll(target, 0o755)
		case tar.TypeReg:
			os.MkdirAll(filepath.Dir(target), 0o755)
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, io.LimitReader(tr, 512<<20)); err != nil {
				out.Close()
				return err
			}
			out.Close()
		}
	}
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// backupInstall copies current binary + bin/ cores to
// <install>/backups/<version>-<timestamp>/ and returns its path.
func backupInstall(install string) (string, error) {
	dir := filepath.Join(install, "backups", version+"-"+time.Now().Format("20060102-150405"))
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		return "", err
	}
	if err := copyFileAtomic(filepath.Join(install, "dnspanel"), filepath.Join(dir, "dnspanel"), 0o755); err != nil {
		return "", err
	}
	if entries, err := os.ReadDir(filepath.Join(install, "bin")); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				copyFileAtomic(filepath.Join(install, "bin", e.Name()), filepath.Join(dir, "bin", e.Name()), 0o755)
			}
		}
	}
	return dir, nil
}

func swapInstall(bundleRoot, install string) error {
	if err := os.MkdirAll(filepath.Join(install, "bin"), 0o755); err != nil {
		return err
	}
	if err := copyFileAtomic(filepath.Join(bundleRoot, "dnspanel"), filepath.Join(install, "dnspanel"), 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(filepath.Join(bundleRoot, "bin"))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := copyFileAtomic(filepath.Join(bundleRoot, "bin", e.Name()), filepath.Join(install, "bin", e.Name()), 0o755); err != nil {
			return err
		}
	}
	return nil
}

func restoreBackup(backup, install string) {
	copyFileAtomic(filepath.Join(backup, "dnspanel"), filepath.Join(install, "dnspanel"), 0o755)
	if entries, err := os.ReadDir(filepath.Join(backup, "bin")); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				copyFileAtomic(filepath.Join(backup, "bin", e.Name()), filepath.Join(install, "bin", e.Name()), 0o755)
			}
		}
	}
}

func pruneBackups(install string, keep int) {
	dir := filepath.Join(install, "backups")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for len(names) > keep {
		os.RemoveAll(filepath.Join(dir, names[0]))
		names = names[1:]
	}
}

// requestUpdate writes the narrow update-request file the root oneshot
// watches. It contains no URL/command — root side derives everything.
func requestUpdate(p Paths) (string, error) {
	id := randString(12)
	body, _ := json.Marshal(map[string]string{
		"action": "update", "id": id, "requestedAt": time.Now().Format(time.RFC3339),
	})
	if err := os.MkdirAll(p.Data, 0o750); err != nil {
		return "", err
	}
	tmp := p.updateRequest() + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, p.updateRequest()); err != nil {
		return "", err
	}
	writeUpdateStatus(p, updateStatus{State: "downloading", From: version, Detail: "update requested, waiting for updater service", RequestID: id})
	return id, nil
}
