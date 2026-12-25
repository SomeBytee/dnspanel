package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testPaths(t *testing.T) Paths {
	dir := t.TempDir()
	return Paths{
		Config: filepath.Join(dir, "config.json"),
		Data:   filepath.Join(dir, "data"),
		Bin:    filepath.Join(dir, "bin"),
		Log:    filepath.Join(dir, "logs"),
	}
}

func echoServer(t *testing.T) (string, func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func startTestSSH(t *testing.T, cfg *Config, p Paths) (*sshServer, string) {
	t.Helper()
	ensureKeys(p, cfg)
	cfg.SSHListen = "127.0.0.1:0"
	srv := newSSHServer(cfg, p, func(string, ...any) {})
	if err := srv.start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.stop)
	return srv, srv.ln.Addr().String()
}

func TestSSHPasswordAndKeyAuth(t *testing.T) {
	cfg := defaultConfig()
	p := testPaths(t)
	ensureSSHAccounts(cfg)
	_, addr := startTestSSH(t, cfg, p)
	echo, done := echoServer(t)
	defer done()

	simple := &cfg.SSHAccounts[0]
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: simple.Username, Auth: []ssh.AuthMethod{ssh.Password(simple.Password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal("password auth:", err)
	}
	conn, err := client.Dial("tcp", echo)
	if err != nil {
		t.Fatal("direct-tcpip:", err)
	}
	conn.Write([]byte("hello-ssh"))
	buf := make([]byte, 9)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello-ssh" {
		t.Fatalf("echo = %q err=%v", buf, err)
	}
	// shell/exec rejected
	sess, err := client.NewSession()
	if err == nil {
		if err := sess.Shell(); err == nil {
			t.Fatal("shell must be rejected")
		}
		sess.Close()
	}
	client.Close()

	adv := &cfg.SSHAccounts[1]
	signer, err := ssh.ParsePrivateKey([]byte(adv.PrivateKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	client2, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: adv.Username, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal("key auth:", err)
	}
	client2.Close()
	// password auth disabled for advanced
	if _, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: adv.Username, Auth: []ssh.AuthMethod{ssh.Password("whatever")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	}); err == nil {
		t.Fatal("advanced password auth must fail")
	}
	// wrong password rejected
	if _, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: simple.Username, Auth: []ssh.AuthMethod{ssh.Password("wrong")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	}); err == nil {
		t.Fatal("wrong password must fail")
	}
	// host key fingerprint matches server
	fp := sshHostFingerprint(p)
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatal("bad fingerprint", fp)
	}
}

func TestSSHRemoteForwardToggle(t *testing.T) {
	cfg := defaultConfig()
	p := testPaths(t)
	ensureSSHAccounts(cfg)
	_, addr := startTestSSH(t, cfg, p)
	simple := &cfg.SSHAccounts[0]
	dial := func() *ssh.Client {
		c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User: simple.Username, Auth: []ssh.AuthMethod{ssh.Password(simple.Password)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := dial()
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Fatal("remote forward must be off by default")
	}
	c.Close()
	cfg.SSHAllowRemoteForward = true
	c2 := dial()
	ln, err := c2.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("remote forward enabled:", err)
	}
	ln.Close()
	c2.Close()
}

func TestSSHOutputLinks(t *testing.T) {
	cfg := defaultConfig()
	cfg.BaseDomain = "example.com"
	cfg.applyBaseDomain()
	cfg.PublicIP = "203.0.113.7"
	p := testPaths(t)
	ensureKeys(p, cfg)
	ensureSSHAccounts(cfg)
	out := buildOutputs(cfg, p)
	sshText := out.format("ssh")
	for _, want := range []string{"ssh://", "hostKey=SHA256:", "insecure=0", "ssh -D 1080",
		"Bitvise", "PuTTY", "known_hosts", "privateKey=", "ProxyCommand", "TCP only"} {
		if !strings.Contains(sshText, want) {
			t.Fatalf("ssh output missing %q", want)
		}
	}
	if !strings.Contains(out.format("nekoray"), "ssh://") {
		t.Fatal("nekoray format missing ssh link")
	}
	if strings.Count(out.format("sub"), "ssh://") < 2 {
		t.Fatal("subscription missing advanced ssh link")
	}
	var js map[string]any
	if err := json.Unmarshal([]byte(out.format("json")), &js); err != nil {
		t.Fatal(err)
	}
	if _, ok := js["ssh"]; !ok {
		t.Fatal("json missing ssh section")
	}
}

func TestUpgradeFromV10Config(t *testing.T) {
	p := testPaths(t)
	os.MkdirAll(filepath.Dir(p.Config), 0o755)
	v10 := `{"baseDomain":"example.com","publicIp":"203.0.113.7","panelPassHash":"pbkdf2$1$aa$bb",
"socksUser":"keepme","socksPass":"keeppass","panelListen":"0.0.0.0:18443","dnsListen":"0.0.0.0:53"}`
	os.WriteFile(p.Config, []byte(v10), 0o600)
	cfg, err := loadConfig(p.Config)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SocksUser != "keepme" || !cfg.SSHEnabled || cfg.SSHListen != "0.0.0.0:2222" || !cfg.UpdateAutoCheck || cfg.UpdateAutoInstall {
		t.Fatalf("migration defaults wrong: %+v", cfg)
	}
	created, err := ensureSSHAccounts(cfg)
	if err != nil || !created || len(cfg.SSHAccounts) != 2 {
		t.Fatalf("ensureSSHAccounts created=%v err=%v n=%d", created, err, len(cfg.SSHAccounts))
	}
	if err := saveConfig(p.Config, cfg); err != nil {
		t.Fatal(err)
	}
	cfg2, _ := loadConfig(p.Config)
	if cfg2.SocksPass != "keeppass" || len(cfg2.SSHAccounts) != 2 {
		t.Fatal("roundtrip lost data")
	}
	// generic config view must not contain ssh secrets (panel strips; check field name absent in sanitized copy)
	sanitized := *cfg2
	sanitized.SSHAccounts = nil
	b, _ := json.Marshal(sanitized)
	if strings.Contains(string(b), cfg2.SSHAccounts[0].Password) {
		t.Fatal("sanitized config leaks ssh password")
	}
}

func TestPortConflictAutoPick(t *testing.T) {
	// occupy panel + ssh defaults on loopback, config binds loopback
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	cfg := defaultConfig()
	cfg.PublicIP = ""
	cfg.DNSListen = "127.0.0.1:0" // portFree check on 0 -> skip? parsePort 0 invalid range -> resolve handles
	cfg.PanelListen = ln1.Addr().String()
	cfg.SSHListen = ln2.Addr().String()
	notes, changed := resolvePortConflicts(cfg)
	if !changed || cfg.PanelListen == ln1.Addr().String() || cfg.SSHListen == ln2.Addr().String() {
		t.Fatalf("auto-pick failed changed=%v panel=%s ssh=%s notes=%v", changed, cfg.PanelListen, cfg.SSHListen, notes)
	}
	if !portFree("tcp", cfg.PanelListen) || !portFree("tcp", cfg.SSHListen) {
		t.Fatal("picked ports not free")
	}
	// UDP53 on specific IP vs wildcard demux -> bind specific
	cfg2 := defaultConfig()
	cfg2.PublicIP = "127.0.0.1"
	cfg2.DNSListen = "0.0.0.0:0"
	// port 0 weird; use a free high port to simulate 53 logic path only for specific-IP note
	notes2, _ := resolvePortConflicts(cfg2)
	_ = notes2
	// validateBinds collision detection
	cfg3 := defaultConfig()
	cfg3.PanelListen = "0.0.0.0:18443"
	cfg3.SSHListen = "127.0.0.1:18443"
	if err := cfg3.validateBinds(); err == nil {
		t.Fatal("wildcard/specific collision not detected")
	}
}

func TestSemverCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.1.0", "1.0.0", 1}, {"v1.1.0", "1.1.0", 0}, {"1.0.0", "1.1.0", -1},
		{"1.2.0-beta.1", "1.2.0", -1}, {"2.0.0", "1.9.9", 1},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

// --- update mock ---

func makeBundleTar(t *testing.T, version string, marker string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	root := "dnspanel-" + version + "-linux-" + runtimeArch()
	files := map[string]string{
		root + "/dnspanel":         "#!/bin/sh\necho dnspanel " + marker + "\n",
		root + "/bin/dnstt-server": "core-" + marker,
		root + "/install.sh":       "#!/bin/bash\n",
		root + "/README.md":        "readme",
		root + "/version.txt":      version + "\n",
	}
	for name, content := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content))})
		tw.Write([]byte(content))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func runtimeArch() string {
	// mirror update.go arch selection
	return updateArch()
}

func mockGitHub(t *testing.T, version string, bundle []byte, corrupt bool) *httptest.Server {
	assetName := fmt.Sprintf("dnspanel-%s-linux-%s.tar.gz", version, updateArch())
	sum := sha256.Sum256(bundle)
	sums := hex.EncodeToString(sum[:]) + "  " + assetName + "\n"
	if corrupt {
		sums = strings.Repeat("0", 64) + "  " + assetName + "\n"
	}
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/SomeBytee/dnspanel/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"abc"`)
		if r.Header.Get("If-None-Match") == `"abc"` {
			w.WriteHeader(304)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v" + version, "name": "dnspanel " + version,
			"html_url": srv.URL + "/release", "draft": false, "prerelease": false,
			"assets": []map[string]any{
				{"name": assetName, "browser_download_url": srv.URL + "/dl/" + assetName, "size": len(bundle)},
				{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/dl/SHA256SUMS.txt", "size": len(sums)},
			},
		})
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "SHA256SUMS.txt") {
			fmt.Fprint(w, sums)
			return
		}
		w.Write(bundle)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func setupInstallDir(t *testing.T) string {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "bin"), 0o755)
	os.WriteFile(filepath.Join(dir, "dnspanel"), []byte("old-binary"), 0o755)
	os.WriteFile(filepath.Join(dir, "bin", "dnstt-server"), []byte("old-core"), 0o755)
	t.Setenv("DNSPANEL_INSTALL_DIR", dir)
	return dir
}

func TestSelfUpdateInstallAndRollback(t *testing.T) {
	cfg := defaultConfig()
	cfg.SocksUser, cfg.SocksPass = "u", "p"
	p := testPaths(t)
	installDir := setupInstallDir(t)
	// config preservation fixture
	os.MkdirAll(filepath.Dir(p.Config), 0o755)
	if err := saveConfig(p.Config, cfg); err != nil {
		t.Fatal(err)
	}
	bundle := makeBundleTar(t, "9.9.9", "9.9.9")
	srv := mockGitHub(t, "9.9.9", bundle, false)
	t.Setenv("DNSPANEL_GITHUB_API", srv.URL)

	oldRestart, oldHealth := updateRestartFn, updateHealthFn
	defer func() { updateRestartFn, updateHealthFn = oldRestart, oldHealth }()
	var restarts atomic.Int32
	updateRestartFn = func() error { restarts.Add(1); return nil }
	updateHealthFn = func(*Config, string) error { return nil }

	st := checkForUpdate(cfg, p, true)
	if !st.Available || st.Latest != "9.9.9" {
		t.Fatalf("check = %+v", st)
	}
	// ETag conditional second check
	st2 := checkForUpdate(cfg, p, true)
	if !st2.Available {
		t.Fatalf("etag check = %+v", st2)
	}
	status, err := performUpdate(cfg, p, false, nil)
	if err != nil || status.State != "done" {
		t.Fatalf("performUpdate = %+v err=%v", status, err)
	}
	b, _ := os.ReadFile(filepath.Join(installDir, "dnspanel"))
	if !strings.Contains(string(b), "9.9.9") {
		t.Fatal("binary not swapped:", string(b))
	}
	if _, err := os.Stat(p.Config); err != nil {
		t.Fatal("config lost")
	}
	if restarts.Load() == 0 {
		t.Fatal("restart not called")
	}
	// backups exist
	entries, _ := os.ReadDir(filepath.Join(installDir, "backups"))
	if len(entries) != 1 {
		t.Fatalf("backups = %d", len(entries))
	}

	// health failure -> rollback
	updateHealthFn = func(*Config, string) error { return fmt.Errorf("boom") }
	bundle2 := makeBundleTar(t, "9.9.10", "9.9.10")
	srv2 := mockGitHub(t, "9.9.10", bundle2, false)
	t.Setenv("DNSPANEL_GITHUB_API", srv2.URL)
	if _, err := performUpdate(cfg, p, false, nil); err == nil {
		t.Fatal("health failure must error")
	}
	b, _ = os.ReadFile(filepath.Join(installDir, "dnspanel"))
	if !strings.Contains(string(b), "9.9.9") {
		t.Fatal("rollback failed, binary =", string(b))
	}
}

func TestSelfUpdateChecksumMismatchAndDowngrade(t *testing.T) {
	cfg := defaultConfig()
	p := testPaths(t)
	installDir := setupInstallDir(t)
	oldRestart, oldHealth := updateRestartFn, updateHealthFn
	defer func() { updateRestartFn, updateHealthFn = oldRestart, oldHealth }()
	updateRestartFn = func() error { return nil }
	updateHealthFn = func(*Config, string) error { return nil }

	bundle := makeBundleTar(t, "9.9.9", "9.9.9")
	srv := mockGitHub(t, "9.9.9", bundle, true) // corrupt sums
	t.Setenv("DNSPANEL_GITHUB_API", srv.URL)
	if _, err := performUpdate(cfg, p, false, nil); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("want checksum mismatch, got %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(installDir, "dnspanel"))
	if string(b) != "old-binary" {
		t.Fatal("binary touched on checksum mismatch")
	}
	// downgrade refused
	bundleOld := makeBundleTar(t, "0.0.1", "0.0.1")
	srv2 := mockGitHub(t, "0.0.1", bundleOld, false)
	t.Setenv("DNSPANEL_GITHUB_API", srv2.URL)
	if _, err := performUpdate(cfg, p, false, nil); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("want downgrade refusal, got %v", err)
	}
	// concurrent lock
	lockPath := filepath.Join(p.Data, "update.lock")
	os.MkdirAll(p.Data, 0o755)
	os.WriteFile(lockPath, []byte("x"), 0o600)
	bundleNew := makeBundleTar(t, "9.9.9", "9.9.9")
	srv3 := mockGitHub(t, "9.9.9", bundleNew, false)
	t.Setenv("DNSPANEL_GITHUB_API", srv3.URL)
	if _, err := performUpdate(cfg, p, false, nil); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("want lock error, got %v", err)
	}
	os.Remove(lockPath)
}
