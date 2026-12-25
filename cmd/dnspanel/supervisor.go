package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type logRing struct {
	mu    sync.Mutex
	lines []string
	max   int
	file  *os.File
	path  string
	size  int64
}

func newLogRing(dir, name string) *logRing {
	lr := &logRing{max: 2000}
	if dir != "" {
		os.MkdirAll(dir, 0o750)
		lr.path = filepath.Join(dir, name+".log")
		if f, err := os.OpenFile(lr.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640); err == nil {
			lr.file = f
			if st, err := f.Stat(); err == nil {
				lr.size = st.Size()
			}
		}
	}
	return lr
}

func (l *logRing) add(line string) {
	line = time.Now().Format("2006-01-02 15:04:05") + " " + strings.TrimRight(line, "\n")
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
	if len(l.lines) > l.max {
		l.lines = l.lines[len(l.lines)-l.max:]
	}
	if l.file != nil {
		n, _ := l.file.WriteString(line + "\n")
		l.size += int64(n)
		if l.size > 5<<20 {
			l.file.Close()
			os.Rename(l.path, l.path+".1")
			l.file, _ = os.OpenFile(l.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
			l.size = 0
		}
	}
}

func (l *logRing) tail(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > len(l.lines) {
		n = len(l.lines)
	}
	out := make([]string, n)
	copy(out, l.lines[len(l.lines)-n:])
	return out
}

type Service struct {
	Name     string
	Desired  bool // should be running
	Running  bool
	PID      int
	Started  time.Time
	Restarts int
	LastErr  string
	cmd      *exec.Cmd
	stopCh   chan struct{}
}

type Supervisor struct {
	mu       sync.Mutex
	cfg      *Config
	paths    Paths
	services map[string]*Service
	logs     map[string]*logRing
	demux    *Demux
	socks    *SocksServer
	ssh      *sshServer
	panel    *Panel
	started  time.Time
}

func newSupervisor(cfg *Config, p Paths) *Supervisor {
	s := &Supervisor{cfg: cfg, paths: p, services: map[string]*Service{}, logs: map[string]*logRing{}, started: time.Now()}
	for _, n := range []string{"dnstt", "slipstream", "demux", "socks", "ssh", "panel"} {
		s.services[n] = &Service{Name: n}
		s.logs[n] = newLogRing(p.Log, n)
	}
	return s
}

func (s *Supervisor) logf(name string) func(string, ...any) {
	return func(format string, args ...any) {
		s.logs[name].add(fmt.Sprintf(format, args...))
	}
}

// tunnelTarget is what DNSTT/Slipstream forward to: the SOCKS5 server
// (default) or the built-in SSH server (SSH-inside-DNS-tunnel chain).
func (s *Supervisor) tunnelTarget() string {
	if s.cfg.TunnelBackend == "ssh" {
		return dialAddrFor(s.cfg.SSHListen)
	}
	return s.cfg.SocksListen
}

func (s *Supervisor) childArgs(name string) (string, []string) {
	c := s.cfg
	switch name {
	case "dnstt":
		return s.paths.bin("dnstt-server"), []string{
			"-udp", c.DnsttBackend, "-privkey-file", s.paths.dnsttPriv(),
			"-mtu", fmt.Sprint(c.MTU), c.DnsttDomain, s.tunnelTarget()}
	case "slipstream":
		host, port, _ := splitHostPort(c.SlipBackend)
		return s.paths.bin("slipstream-server"), []string{
			"--dns-listen-host", host, "--dns-listen-port", port,
			"--target-address", s.tunnelTarget(), "--domain", c.SlipDomain,
			"--cert", s.paths.slipCert(), "--key", s.paths.slipKey(),
			"--reset-seed", s.paths.slipSeed()}
	}
	return "", nil
}

func splitHostPort(a string) (string, string, error) {
	i := strings.LastIndex(a, ":")
	if i < 0 {
		return "", "", fmt.Errorf("bad addr %s", a)
	}
	return strings.Trim(a[:i], "[]"), a[i+1:], nil
}

// startAll starts demux+socks+panel always; cores only when configured+enabled.
func (s *Supervisor) startAll() {
	s.startService("socks")
	if s.cfg.SSHEnabled {
		s.startService("ssh")
	}
	s.startService("demux")
	if s.cfg.configured() {
		if s.cfg.EnableDnstt {
			s.startService("dnstt")
		}
		if s.cfg.EnableSlip {
			s.startService("slipstream")
		}
	} else {
		s.logf("panel")("domains not configured yet — set them in Setup, tunnels will start after save")
	}
}

func (s *Supervisor) startService(name string) error {
	s.mu.Lock()
	svc := s.services[name]
	if svc == nil {
		s.mu.Unlock()
		return fmt.Errorf("unknown service %s", name)
	}
	svc.Desired = true
	if svc.Running {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	switch name {
	case "demux":
		d := newDemux(s.cfg, s.logf("demux"))
		if err := d.start(); err != nil {
			s.setErr(name, err)
			return err
		}
		s.mu.Lock()
		s.demux = d
		svc.Running, svc.Started, svc.LastErr = true, time.Now(), ""
		s.mu.Unlock()
		s.logf(name)("listening on %s (dnstt=%s slipstream=%s)", s.cfg.DNSListen, s.cfg.DnsttDomain, s.cfg.SlipDomain)
	case "socks":
		sk := newSocks(s.cfg, s.logf("socks"))
		if err := sk.start(); err != nil {
			s.setErr(name, err)
			return err
		}
		s.mu.Lock()
		s.socks = sk
		svc.Running, svc.Started, svc.LastErr = true, time.Now(), ""
		s.mu.Unlock()
		s.logf(name)("listening on %s auth=%v", s.cfg.SocksListen, s.cfg.SocksAuth)
	case "ssh":
		if !s.cfg.SSHEnabled {
			err := fmt.Errorf("SSH is disabled in Setup")
			s.setErr(name, err)
			return err
		}
		if _, err := ensureSSHAccounts(s.cfg); err == nil {
			saveConfig(s.paths.Config, s.cfg)
		}
		srv := newSSHServer(s.cfg, s.paths, s.logf("ssh"))
		if err := srv.start(); err != nil {
			s.setErr(name, err)
			return err
		}
		s.mu.Lock()
		s.ssh = srv
		svc.Running, svc.Started, svc.LastErr = true, time.Now(), ""
		s.mu.Unlock()
		s.logf(name)("listening on %s accounts=%d remoteForward=%v hostKey=%s", s.cfg.SSHListen, len(s.cfg.SSHAccounts), s.cfg.SSHAllowRemoteForward, sshHostFingerprint(s.paths))
	case "dnstt", "slipstream":
		if !s.cfg.configured() {
			err := fmt.Errorf("domains not configured yet (Setup page)")
			s.setErr(name, err)
			return err
		}
		go s.runChild(name)
	default:
		return fmt.Errorf("service %s is managed internally", name)
	}
	return nil
}

func (s *Supervisor) setErr(name string, err error) {
	s.mu.Lock()
	s.services[name].LastErr = err.Error()
	s.mu.Unlock()
	s.logf(name)("ERROR: %v", err)
}

func (s *Supervisor) runChild(name string) {
	backoff := time.Second
	for {
		s.mu.Lock()
		svc := s.services[name]
		if !svc.Desired {
			s.mu.Unlock()
			return
		}
		bin, args := s.childArgs(name)
		cmd := exec.Command(bin, args...)
		stdout, _ := cmd.StdoutPipe()
		stderr, _ := cmd.StderrPipe()
		err := cmd.Start()
		if err != nil {
			svc.LastErr = err.Error()
			s.mu.Unlock()
			s.logf(name)("start failed: %v (retry in %s)", err, backoff)
			time.Sleep(backoff)
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		svc.cmd = cmd
		svc.Running = true
		svc.PID = cmd.Process.Pid
		svc.Started = time.Now()
		svc.LastErr = ""
		s.mu.Unlock()
		s.logf(name)("started pid=%d: %s %s", cmd.Process.Pid, bin, strings.Join(args, " "))
		go pipeLog(stdout, s.logs[name])
		go pipeLog(stderr, s.logs[name])
		start := time.Now()
		werr := cmd.Wait()
		s.mu.Lock()
		svc.Running = false
		svc.PID = 0
		desired := svc.Desired
		if desired {
			svc.Restarts++
			if werr != nil {
				svc.LastErr = werr.Error()
			}
		}
		s.mu.Unlock()
		if !desired {
			s.logf(name)("stopped")
			return
		}
		if time.Since(start) > 60*time.Second {
			backoff = time.Second
		}
		s.logf(name)("exited (%v), restarting in %s", werr, backoff)
		time.Sleep(backoff)
		backoff = min(backoff*2, 30*time.Second)
	}
}

func pipeLog(r io.Reader, lr *logRing) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		lr.add(sc.Text())
	}
}

func (s *Supervisor) stopService(name string) error {
	s.mu.Lock()
	svc := s.services[name]
	if svc == nil {
		s.mu.Unlock()
		return fmt.Errorf("unknown service %s", name)
	}
	svc.Desired = false
	cmd := svc.cmd
	s.mu.Unlock()
	switch name {
	case "demux":
		s.mu.Lock()
		d := s.demux
		s.demux = nil
		s.mu.Unlock()
		if d != nil {
			d.stop()
		}
	case "socks":
		s.mu.Lock()
		sk := s.socks
		s.socks = nil
		s.mu.Unlock()
		if sk != nil {
			sk.stop()
		}
	case "ssh":
		s.mu.Lock()
		srv := s.ssh
		s.ssh = nil
		s.mu.Unlock()
		if srv != nil {
			srv.stop()
		}
	case "dnstt", "slipstream":
		if cmd != nil && cmd.Process != nil {
			cmd.Process.Signal(os.Interrupt)
			done := make(chan struct{})
			go func() { cmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				cmd.Process.Kill()
			}
		}
		// give runChild a moment to observe Desired=false
		for i := 0; i < 50; i++ {
			s.mu.Lock()
			r := svc.Running
			s.mu.Unlock()
			if !r {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	s.mu.Lock()
	svc.Running = false
	svc.PID = 0
	s.mu.Unlock()
	s.logf(name)("stopped by request")
	return nil
}

func (s *Supervisor) restartService(name string) error {
	if err := s.stopService(name); err != nil {
		return err
	}
	time.Sleep(200 * time.Millisecond)
	return s.startService(name)
}

// applyConfig restarts tunnel services after a settings change.
func (s *Supervisor) applyConfig() {
	for _, n := range []string{"dnstt", "slipstream", "demux", "socks", "ssh"} {
		s.stopService(n)
	}
	time.Sleep(300 * time.Millisecond)
	s.startAll()
}

func (s *Supervisor) shutdown() {
	for _, n := range []string{"dnstt", "slipstream", "demux", "socks", "ssh"} {
		s.stopService(n)
	}
}

type ServiceStatus struct {
	Name     string `json:"name"`
	Desired  bool   `json:"desired"`
	Running  bool   `json:"running"`
	PID      int    `json:"pid,omitempty"`
	Uptime   string `json:"uptime,omitempty"`
	Restarts int    `json:"restarts"`
	LastErr  string `json:"lastErr,omitempty"`
}

func (s *Supervisor) status() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	var svcs []ServiceStatus
	for _, n := range []string{"dnstt", "slipstream", "demux", "socks", "ssh", "panel"} {
		svc := s.services[n]
		st := ServiceStatus{Name: n, Desired: svc.Desired, Running: svc.Running, PID: svc.PID, Restarts: svc.Restarts, LastErr: svc.LastErr}
		if svc.Running && !svc.Started.IsZero() {
			st.Uptime = time.Since(svc.Started).Round(time.Second).String()
		}
		svcs = append(svcs, st)
	}
	out := map[string]any{
		"version": version, "configured": s.cfg.configured(),
		"uptime": time.Since(s.started).Round(time.Second).String(), "services": svcs,
	}
	if s.demux != nil {
		out["demux"] = map[string]any{
			"dnsttQueries": s.demux.stats["dnstt"].queries.Load(), "dnsttResponses": s.demux.stats["dnstt"].responses.Load(),
			"slipQueries": s.demux.stats["slipstream"].queries.Load(), "slipResponses": s.demux.stats["slipstream"].responses.Load(),
			"unknown": s.demux.unknown.Load(),
		}
	}
	if s.ssh != nil {
		out["ssh"] = map[string]any{
			"connections": s.ssh.stats.conns.Load(), "active": s.ssh.stats.active.Load(),
			"authOk": s.ssh.stats.authOK.Load(), "authFailures": s.ssh.stats.authFail.Load(),
			"channels": s.ssh.stats.channels.Load(), "bytes": s.ssh.stats.bytes.Load(),
			"listen": s.cfg.SSHListen, "hostKeyFingerprint": sshHostFingerprint(s.paths),
		}
	}
	if s.socks != nil {
		out["socks"] = map[string]any{
			"connections": s.socks.conns.Load(), "active": s.socks.active.Load(),
			"bytes": s.socks.bytes.Load(), "authFailures": s.socks.authFail.Load(),
		}
	}
	return out
}
