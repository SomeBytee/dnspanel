package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func findCheck(checks []Check, substr string) *Check {
	for i := range checks {
		if strings.Contains(checks[i].Name, substr) {
			return &checks[i]
		}
	}
	return nil
}

func doctorTestConfig(t *testing.T) (*Config, Paths) {
	t.Helper()
	cfg := defaultConfig()
	cfg.UpdateAutoCheck = false // no network in tests
	if _, err := ensureSSHAccounts(cfg); err != nil {
		t.Fatal(err)
	}
	p := Paths{Data: t.TempDir(), Bin: t.TempDir(), Log: t.TempDir()}
	return cfg, p
}

func TestDoctorSSHChecksTempServer(t *testing.T) {
	cfg, p := doctorTestConfig(t)
	// Configured port is never bound by the temp server.
	cfg.SSHListen = "127.0.0.1:1"
	checks := sshDoctorChecks(cfg, p, nil)
	if len(checks) != 4 {
		t.Fatalf("got %d checks: %+v", len(checks), checks)
	}
	for _, c := range checks {
		if c.Status != "pass" {
			t.Errorf("%s = %s: %s", c.Name, c.Status, c.Detail)
		}
		if !strings.Contains(c.Detail, "temporary ssh server") {
			t.Errorf("%s detail should mention temporary server: %s", c.Name, c.Detail)
		}
	}
}

func TestDoctorSSHChecksRunningService(t *testing.T) {
	cfg, p := doctorTestConfig(t)
	cfg.SSHListen = "127.0.0.1:0"
	srv := newSSHServer(cfg, p, func(string, ...any) {})
	if err := srv.start(); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	cfg.SSHListen = srv.ln.Addr().String()
	ln := srv.ln
	srv.mu.Unlock()
	defer ln.Close() // not srv.stop(): see race note in doctor.go
	sup := &Supervisor{services: map[string]*Service{"ssh": {Name: "ssh", Running: true}}}
	checks := sshDoctorChecks(cfg, p, sup)
	if len(checks) != 4 {
		t.Fatalf("got %d checks: %+v", len(checks), checks)
	}
	for _, c := range checks {
		if c.Status != "pass" {
			t.Errorf("%s = %s: %s", c.Name, c.Status, c.Detail)
		}
		if !strings.Contains(c.Detail, "running ssh service") {
			t.Errorf("%s detail should mention running service: %s", c.Name, c.Detail)
		}
	}
}

func TestDoctorSSHChecksDisabledAndNoAccounts(t *testing.T) {
	cfg, p := doctorTestConfig(t)
	cfg.SSHEnabled = false
	if got := sshDoctorChecks(cfg, p, nil); got != nil {
		t.Errorf("disabled SSH should produce no checks, got %+v", got)
	}
	cfg.SSHEnabled = true
	cfg.SSHAccounts = nil
	got := sshDoctorChecks(cfg, p, nil)
	if len(got) != 1 || got[0].Status != "warn" {
		t.Errorf("no accounts should warn once, got %+v", got)
	}
}

func freeAddr(t *testing.T, proto string) string {
	t.Helper()
	if proto == "udp" {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestCoexistenceChecks(t *testing.T) {
	cfg, _ := doctorTestConfig(t)
	cfg.DnsttBackend = freeAddr(t, "udp")
	cfg.SlipBackend = freeAddr(t, "udp")
	cfg.SocksListen = freeAddr(t, "tcp")
	cfg.SSHListen = freeAddr(t, "tcp")

	// Occupy the demux UDP and panel TCP binds.
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	cfg.DNSListen = udp.LocalAddr().String()
	panelLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer panelLn.Close()
	cfg.PanelListen = panelLn.Addr().String()

	checks := coexistenceChecks(cfg, nil)
	demux := findCheck(checks, "demux bind")
	if demux == nil || demux.Status != "fail" ||
		!strings.Contains(demux.Detail, "delegation needs UDP/53 on the public IP") ||
		!strings.Contains(demux.Detail, "never touches other programs") {
		t.Errorf("demux occupied should fail with delegation explanation, got %+v", demux)
	}
	panel := findCheck(checks, "panel bind")
	if panel == nil || panel.Status != "warn" || !strings.Contains(panel.Detail, "auto-pick happens at start/install") {
		t.Errorf("panel occupied should warn about auto-pick, got %+v", panel)
	}
	for _, label := range []string{"dnstt backend bind", "slipstream backend bind", "socks bind", "ssh bind"} {
		c := findCheck(checks, label)
		if c == nil || c.Status != "pass" {
			t.Errorf("%s free should pass, got %+v", label, c)
		}
	}
	other := findCheck(checks, "other services detected (informational, dnspanel does not touch them)")
	if other == nil || other.Status != "info" {
		t.Errorf("other-services info check missing, got %+v", other)
	}

	// Running supervisor service passes even though the port is held
	// (by dnspanel itself in production; here by our test listener).
	sup := &Supervisor{services: map[string]*Service{
		"demux": {Name: "demux", Running: true},
		"panel": {Name: "panel", Running: true},
	}}
	checks = coexistenceChecks(cfg, sup)
	if c := findCheck(checks, "demux bind"); c == nil || c.Status != "pass" || !strings.Contains(c.Detail, cfg.DNSListen) {
		t.Errorf("running demux should pass with addr, got %+v", c)
	}
	if c := findCheck(checks, "panel bind"); c == nil || c.Status != "pass" {
		t.Errorf("running panel should pass, got %+v", c)
	}

	// SSH bind omitted when disabled.
	cfg.SSHEnabled = false
	if c := findCheck(coexistenceChecks(cfg, nil), "ssh bind"); c != nil {
		t.Errorf("ssh bind should be omitted when disabled, got %+v", c)
	}
}

func TestUpdateDoctorCheckGating(t *testing.T) {
	cfg, p := doctorTestConfig(t)
	// Auto-check off + no cache: no check, and crucially no network.
	if _, ok := updateDoctorCheck(cfg, p); ok {
		t.Error("update check should be skipped when auto-check off and no cache")
	}
	// Cached result is reported without network.
	cache := `{"checkedAt":"2026-01-01T00:00:00Z","latest":"99.0.0","releaseUrl":"https://example.invalid/r"}`
	if err := os.WriteFile(filepath.Join(p.Data, "update-check.json"), []byte(cache), 0o640); err != nil {
		t.Fatal(err)
	}
	c, ok := updateDoctorCheck(cfg, p)
	if !ok || c.Status != "warn" || !strings.Contains(c.Detail, version+" -> 99.0.0") {
		t.Errorf("cached update should warn current->latest, got ok=%v %+v", ok, c)
	}
}
