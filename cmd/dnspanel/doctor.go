package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

func mkCheck(name, status, detail string, ms ...int64) Check {
	c := Check{Name: name, Status: status, Detail: detail}
	if len(ms) > 0 {
		c.Ms = ms[0]
	}
	return c
}

type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass|fail|warn|info
	Detail string `json:"detail"`
	Ms     int64  `json:"ms,omitempty"`
}

func detectPublicIP() string {
	client := &http.Client{Timeout: 6 * time.Second}
	for _, u := range []string{"https://api.ipify.org", "https://ifconfig.me/ip"} {
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		ip := strings.TrimSpace(string(b))
		if net.ParseIP(ip) != nil {
			return ip
		}
	}
	return ""
}

// --- minimal DNS client for delegation checks ---
func dnsQuery(server, name string, qtype uint16, timeout time.Duration) ([]dnsRR, int, error) {
	idb := make([]byte, 2)
	rand.Read(idb)
	id := binary.BigEndian.Uint16(idb)
	var msg []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	msg = append(msg, hdr...)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		msg = append(msg, byte(len(l)))
		msg = append(msg, l...)
	}
	msg = append(msg, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	msg = append(msg, tail[:]...)
	if !strings.Contains(server, ":") {
		server += ":53"
	}
	conn, err := net.DialTimeout("udp", server, timeout)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(msg); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, 0, err
	}
	return parseDNSAnswers(buf[:n], qtype)
}

type dnsRR struct {
	Type  uint16
	Value string
}

func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	jumped := false
	end := 0
	for i := 0; i < 128; i++ {
		if off >= len(msg) {
			return "", 0, fmt.Errorf("truncated name")
		}
		l := int(msg[off])
		if l == 0 {
			off++
			if !jumped {
				end = off
			}
			return strings.Join(labels, "."), end, nil
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, fmt.Errorf("truncated pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if !jumped {
				end = off + 2
			}
			jumped = true
			off = ptr
			continue
		}
		off++
		if off+l > len(msg) {
			return "", 0, fmt.Errorf("truncated label")
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	return "", 0, fmt.Errorf("name loop")
}

func parseDNSAnswers(msg []byte, wantType uint16) ([]dnsRR, int, error) {
	if len(msg) < 12 {
		return nil, 0, fmt.Errorf("short response")
	}
	rcode := int(binary.BigEndian.Uint16(msg[2:4]) & 0xF)
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := readName(msg, off)
		if err != nil {
			return nil, rcode, err
		}
		off = next + 4
	}
	var out []dnsRR
	for i := 0; i < an+ns; i++ {
		_, next, err := readName(msg, off)
		if err != nil {
			return out, rcode, err
		}
		off = next
		if off+10 > len(msg) {
			return out, rcode, fmt.Errorf("truncated RR")
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return out, rcode, fmt.Errorf("truncated RDATA")
		}
		rdata := msg[off : off+rdlen]
		switch typ {
		case 1: // A
			if rdlen == 4 {
				out = append(out, dnsRR{typ, net.IP(rdata).String()})
			}
		case 2: // NS
			name, _, err := readName(msg, off)
			if err == nil {
				out = append(out, dnsRR{typ, strings.ToLower(name)})
			}
		case 5: // CNAME
			name, _, err := readName(msg, off)
			if err == nil {
				out = append(out, dnsRR{typ, strings.ToLower(name)})
			}
		}
		off += rdlen
	}
	return out, rcode, nil
}

func freeTCPPort() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// e2eTest spawns a bundled client and pushes SOCKS traffic through the tunnel
// to a local HTTP echo server. resolverAddr is where the client sends DNS.
func e2eTest(cfg *Config, p Paths, proto, resolverAddr string, authoritative bool, timeout time.Duration) Check {
	start := time.Now()
	name := proto + " end-to-end"
	// local echo HTTP target
	token := randString(16)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return mkCheck(name, "fail", err.Error(), 0)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				c.Read(buf)
				fmt.Fprintf(c, "HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(token), token)
			}(c)
		}
	}()
	echoAddr := ln.Addr().String()
	port := freeTCPPort()
	if port == 0 {
		return mkCheck(name, "fail", "no free local port", 0)
	}
	local := fmt.Sprintf("127.0.0.1:%d", port)
	var cmd *exec.Cmd
	if proto == "dnstt" {
		cmd = exec.Command(p.bin("dnstt-client"), "-udp", resolverAddr, "-pubkey", dnsttPubkey(p), cfg.DnsttDomain, local)
	} else {
		args := []string{"--domain", cfg.SlipDomain, "--tcp-listen-host", "127.0.0.1",
			"--tcp-listen-port", fmt.Sprint(port), "-c", cfg.Congestion, "-t", fmt.Sprint(cfg.KeepAliveMs)}
		if authoritative {
			args = append(args, "--authoritative", resolverAddr)
		} else {
			args = append(args, "--resolver", resolverAddr)
		}
		cmd = exec.Command(p.bin("slipstream-client"), args...)
	}
	var outBuf strings.Builder
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		return mkCheck(name, "fail", "start client: "+err.Error(), 0)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	// wait for client listen port
	deadline := time.Now().Add(timeout)
	up := false
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", local, 500*time.Millisecond)
		if err == nil {
			c.Close()
			up = true
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !up {
		return mkCheck(name, "fail", "client did not open local port: "+strings.TrimSpace(outBuf.String()), time.Since(start).Milliseconds())
	}
	user, pass := "", ""
	if cfg.SocksAuth {
		user, pass = cfg.SocksUser, cfg.SocksPass
	}
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := socksDial(local, user, pass, echoAddr, 15*time.Second)
		if err != nil {
			lastErr = err
			time.Sleep(1 * time.Second)
			continue
		}
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: echo\r\n\r\n")
		body, err := io.ReadAll(conn)
		conn.Close()
		if err == nil && strings.Contains(string(body), token) {
			return mkCheck(name, "pass", fmt.Sprintf("SOCKS through %s tunnel via %s returned echo token", proto, resolverAddr), time.Since(start).Milliseconds())
		}
		lastErr = fmt.Errorf("echo mismatch: %v", err)
		time.Sleep(1 * time.Second)
	}
	return mkCheck(name, "fail", fmt.Sprintf("no traffic through tunnel via %s: %v %s", resolverAddr, lastErr, strings.TrimSpace(outBuf.String())), time.Since(start).Milliseconds())
}

// --- coexistence report ---
//
// dnspanel runs alongside whatever else is on the VPS (v2ray panels,
// xray, nginx, system sshd, systemd-resolved). These checks only ever
// bind-test dnspanel's own addresses and probe well-known other-service
// ports; they never touch other programs.

func serviceRunning(sup *Supervisor, name string) bool {
	if sup == nil {
		return false
	}
	sup.mu.Lock()
	defer sup.mu.Unlock()
	svc := sup.services[name]
	return svc != nil && svc.Running
}

// coexistenceChecks reports every dnspanel bind: pass when the supervisor
// service is already running on it or the address is free to bind, and
// warn/fail naming the occupant when something else holds it. Only the
// demux UDP/53 bind is a hard failure (DNS delegation points there and
// it cannot move); dnspanel's other ports auto-pick a free alternative
// at start/install, so those are warnings.
func coexistenceChecks(cfg *Config, sup *Supervisor) []Check {
	type bind struct {
		label   string // human label, e.g. "demux"
		service string // supervisor service name
		proto   string
		addr    string
	}
	binds := []bind{
		{"demux", "demux", "udp", cfg.DNSListen},
		{"dnstt backend", "dnstt", "udp", cfg.DnsttBackend},
		{"slipstream backend", "slipstream", "udp", cfg.SlipBackend},
		{"socks", "socks", "tcp", cfg.SocksListen},
		{"panel", "panel", "tcp", cfg.PanelListen},
	}
	if cfg.SSHEnabled {
		binds = append(binds, bind{"ssh", "ssh", "tcp", cfg.SSHListen})
	}
	var checks []Check
	for _, b := range binds {
		name := fmt.Sprintf("%s bind %s %s", b.label, b.proto, b.addr)
		if serviceRunning(sup, b.service) {
			checks = append(checks, mkCheck(name, "pass",
				fmt.Sprintf("running: dnspanel %s service is listening on %s %s", b.service, b.proto, b.addr)))
			continue
		}
		if _, _, err := parsePort(b.addr); err != nil {
			checks = append(checks, mkCheck(name, "fail", fmt.Sprintf("invalid bind address %q: %v", b.addr, err)))
			continue
		}
		if portFree(b.proto, b.addr) {
			checks = append(checks, mkCheck(name, "pass",
				fmt.Sprintf("free: dnspanel can bind %s %s", b.proto, b.addr)))
			continue
		}
		occ := occupantOf(b.proto, b.addr)
		if occ == "" {
			occ = "another process (occupant unknown)"
		}
		switch {
		case b.label == "demux":
			// The one hard requirement: delegation sends DNS queries to
			// UDP/53 on the public IP, so this port cannot auto-pick.
			checks = append(checks, mkCheck(name, "fail", fmt.Sprintf(
				"occupied by %s: DNS delegation needs UDP/53 on the public IP, so dnspanel cannot move this port (it is not auto-picked like the others). Options: bind a different public IP (set dnsListen to that IP:53), or move/stop that other DNS service yourself. dnspanel never touches other programs — it will not kill, stop or reconfigure %s. The panel and SSH still work; the DNS tunnels will not until UDP/53 is free on %s.",
				occ, occ, b.addr)))
		case b.label == "panel" || b.label == "ssh":
			checks = append(checks, mkCheck(name, "warn", fmt.Sprintf(
				"occupied by %s: no action needed — auto-pick happens at start/install, dnspanel will move its own %s to a free port and save it; dnspanel never touches other programs",
				occ, b.label)))
		default: // socks + UDP loopback backends also auto-pick
			checks = append(checks, mkCheck(name, "warn", fmt.Sprintf(
				"occupied by %s: auto-pick happens at start/install, dnspanel will move its own %s to a free port and save it; dnspanel never touches other programs",
				occ, b.label)))
		}
	}
	// Informational only: common v2ray-panel / xray / web ports. Listing
	// them proves coexistence is expected, not a conflict.
	var inUse []string
	for _, port := range []int{80, 443, 2053, 2083, 2087, 2096, 8443, 54321, 62789} {
		if !portFree("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(port))) {
			inUse = append(inUse, fmt.Sprintf("%d/tcp", port))
		}
	}
	detail := "none of the common v2ray-panel ports (80, 443, 2053, 2083, 2087, 2096, 8443, 54321, 62789) are in use"
	if len(inUse) > 0 {
		detail = "in use: " + strings.Join(inUse, ", ") +
			" — these belong to other services (e.g. a v2ray panel / xray / web server) and are not a conflict; dnspanel uses its own ports above"
	}
	checks = append(checks, mkCheck(
		"other services detected (informational, dnspanel does not touch them)", "info", detail))
	return checks
}

// systemdResolvedCheck: the 127.0.0.53 stub only conflicts with a
// wildcard demux bind. Binding the specific public IP coexists with it.
func systemdResolvedCheck(cfg *Config) Check {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil || !strings.Contains(string(b), "127.0.0.53") {
		return mkCheck("systemd-resolved", "pass", "no 127.0.0.53 stub in /etc/resolv.conf")
	}
	host, _, perr := parsePort(cfg.DNSListen)
	if perr == nil && !isWildcardHost(host) {
		if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
			return mkCheck("systemd-resolved", "pass", fmt.Sprintf(
				"stub resolver 127.0.0.53 detected, but the demux binds %s specifically (not wildcard), so it coexists with the 127.0.0.53 stub — different address, same UDP/53 port; no need to disable systemd-resolved",
				cfg.DNSListen))
		}
		return mkCheck("systemd-resolved", "warn", fmt.Sprintf(
			"stub resolver 127.0.0.53 detected and the demux binds %s: that coexists with the stub, but a loopback bind cannot receive delegated DNS queries — bind the public IP (dnsListen = <public IP>:53) for the tunnels",
			cfg.DNSListen))
	}
	return mkCheck("systemd-resolved", "warn",
		"stub resolver 127.0.0.53 detected and the demux binds wildcard "+cfg.DNSListen+
			", which collides with the stub on UDP/53. Preferred fix: set dnsListen to the specific public IP (<public IP>:53, done automatically at install/start when publicIp is known) so dnspanel coexists with systemd-resolved; alternatively see README 'Port 53 conflict' (DNSStubListener=no). dnspanel never touches other programs.")
}

// --- update-available check ---

// updateDoctorCheck reports current -> latest. It only runs when the
// user opted into auto-checks or a previous check left a cache, so a
// plain doctor run with updates off never hits the network. With
// auto-check on, checkForUpdate's 6h cache keeps this cheap; with it
// off, the cache is read directly without any network call.
func updateDoctorCheck(cfg *Config, p Paths) (Check, bool) {
	_, cacheErr := os.Stat(p.updateCheckCache())
	cacheExists := cacheErr == nil
	if !cfg.UpdateAutoCheck && !cacheExists {
		return Check{}, false
	}
	var st updateCheckState
	if cfg.UpdateAutoCheck {
		st = checkForUpdate(cfg, p, false)
	} else {
		// Auto-check off: report the cached result only, no network.
		b, err := os.ReadFile(p.updateCheckCache())
		if err != nil || json.Unmarshal(b, &st) != nil {
			return mkCheck("update available", "info",
				"current "+version+"; update auto-check is off and the cached check is unreadable"), true
		}
		st.Available = st.Latest != "" && compareVersions(st.Latest, version) > 0
	}
	channel := cfg.UpdateChannel
	if channel == "" {
		channel = "stable"
	}
	switch {
	case st.Available:
		detail := fmt.Sprintf("update available: %s -> %s (%s channel)", version, st.Latest, channel)
		if st.ReleaseURL != "" {
			detail += " — " + st.ReleaseURL
		}
		if cfg.UpdateAutoInstall {
			detail += "; auto-install is on, it will be installed automatically"
		} else {
			detail += "; install it from the panel Update section or 'dnspanel update'"
		}
		return mkCheck("update available", "warn", detail), true
	case st.Error != "":
		detail := fmt.Sprintf("current %s; could not check for updates (%s channel): %s", version, channel, st.Error)
		if st.Latest != "" {
			detail += fmt.Sprintf(" (last known latest: %s -> %s)", version, st.Latest)
		}
		return mkCheck("update available", "info", detail), true
	case st.Latest != "":
		return mkCheck("update available", "info",
			fmt.Sprintf("up to date: %s -> %s is the latest (%s channel)", version, st.Latest, channel)), true
	default:
		return mkCheck("update available", "info",
			fmt.Sprintf("current %s; no update check result yet (%s channel)", version, channel)), true
	}
}

// --- SSH end-to-end checks ---

func doctorSSHClient(addr, user string, auth ssh.AuthMethod, hostKey ssh.PublicKey, timeout time.Duration) (*ssh.Client, error) {
	cc := &ssh.ClientConfig{
		User:    user,
		Auth:    []ssh.AuthMethod{auth},
		Timeout: timeout,
	}
	if hostKey != nil {
		cc.HostKeyCallback = ssh.FixedHostKey(hostKey)
	} else {
		// Host key file unreadable; the auth/forwarding result is still
		// meaningful, and the fingerprint is reported elsewhere.
		cc.HostKeyCallback = ssh.InsecureIgnoreHostKey() //nolint:gosec // doctor self-test only
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(timeout))
	cconn, chans, reqs, err := ssh.NewClientConn(conn, addr, cc)
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(cconn, chans, reqs), nil
}

// sshEchoTarget is a local TCP target that answers with token, reached
// through the SSH direct-tcpip channel under test.
func sshEchoTarget(token string) (addr string, closeFn func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				if _, err := c.Read(buf); err == nil {
					io.WriteString(c, token)
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }, nil
}

// sshForwardEcho dials echoAddr through client (direct-tcpip) and
// verifies the token round-trips.
func sshForwardEcho(client *ssh.Client, echoAddr, token string, timeout time.Duration) error {
	type result struct {
		body string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := client.Dial("tcp", echoAddr)
		if err != nil {
			done <- result{"", fmt.Errorf("direct-tcpip dial %s: %w", echoAddr, err)}
			return
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "ping\n"); err != nil {
			done <- result{"", err}
			return
		}
		buf := make([]byte, len(token))
		_, err = io.ReadFull(conn, buf)
		done <- result{string(buf), err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return r.err
		}
		if r.body != token {
			return fmt.Errorf("echo mismatch: got %q want %q", r.body, token)
		}
		return nil
	case <-time.After(timeout):
		return fmt.Errorf("timed out after %s waiting for echo through direct-tcpip", timeout)
	}
}

func pickSSHAccount(cfg *Config, kind string) *SSHAccount {
	for i := range cfg.SSHAccounts {
		a := &cfg.SSHAccounts[i]
		if a.Kind == kind && a.Enabled && !a.expired() {
			return a
		}
	}
	return nil
}

// sshDoctorChecks runs real SSH client tests against the forwarding-only
// server: password auth + direct-tcpip, key auth + direct-tcpip, wrong
// password rejection, and shell/exec rejection. When the supervisor's
// ssh service is running it tests that listener (via dialAddrFor);
// otherwise it starts a temporary server on 127.0.0.1:0 from a config
// copy, so accounts/auth are still verified without touching the
// configured port or any other program.
func sshDoctorChecks(cfg *Config, p Paths, sup *Supervisor) []Check {
	if !cfg.SSHEnabled {
		return nil
	}
	if len(cfg.SSHAccounts) == 0 {
		return []Check{mkCheck("ssh accounts", "warn",
			"SSH is enabled but no accounts exist yet — they are generated at install/start (or add one in the panel SSH section)")}
	}
	const timeout = 10 * time.Second
	addr := dialAddrFor(cfg.SSHListen)
	via := "running ssh service at " + addr
	var temp *sshServer
	if !serviceRunning(sup, "ssh") {
		cfgCopy := *cfg
		cfgCopy.SSHListen = "127.0.0.1:0"
		temp = newSSHServer(&cfgCopy, p, func(string, ...any) {})
		if err := temp.start(); err != nil {
			return []Check{mkCheck("ssh end-to-end", "fail",
				"could not start temporary SSH server for self-test: "+err.Error())}
		}
		temp.mu.Lock()
		ln := temp.ln
		addr = ln.Addr().String()
		temp.mu.Unlock()
		// Close the listener directly instead of temp.stop(): stop()
		// nils s.ln under the lock while acceptLoop reads s.ln without
		// it, which the race detector flags in ssh.go.
		defer ln.Close()
		via = "temporary ssh server at " + addr + " (supervisor ssh service not running; configured " + cfg.SSHListen + " untouched)"
	}
	var hostKey ssh.PublicKey
	if signer, err := ensureSSHHostKey(p); err == nil {
		hostKey = signer.PublicKey()
	}
	token := randString(16)
	echoAddr, closeEcho, err := sshEchoTarget(token)
	if err != nil {
		return []Check{mkCheck("ssh end-to-end", "fail", "echo target: "+err.Error())}
	}
	defer closeEcho()

	simple := pickSSHAccount(cfg, "simple")
	advanced := pickSSHAccount(cfg, "advanced")

	// authAndForward is shared by the simple/advanced checks; it returns
	// the authenticated client (caller closes) on success.
	authAndForward := func(acct *SSHAccount, auth ssh.AuthMethod) (*ssh.Client, error) {
		client, err := doctorSSHClient(addr, acct.Username, auth, hostKey, timeout)
		if err != nil {
			return nil, err
		}
		if err := sshForwardEcho(client, echoAddr, token, timeout); err != nil {
			client.Close()
			return nil, err
		}
		return client, nil
	}

	var simpleCheck, advancedCheck, wrongCheck, shellCheck Check
	var authed *ssh.Client // kept for the shell/exec check
	defer func() {
		if authed != nil {
			authed.Close()
		}
	}()

	start := time.Now()
	if simple == nil {
		simpleCheck = mkCheck("ssh simple password + forwarding", "warn",
			"no enabled, unexpired simple (password) account to test")
	} else if client, err := authAndForward(simple, ssh.Password(simple.Password)); err != nil {
		simpleCheck = mkCheck("ssh simple password + forwarding", "fail",
			fmt.Sprintf("user %s via %s: %v", simple.Username, via, err), time.Since(start).Milliseconds())
	} else {
		authed = client
		simpleCheck = mkCheck("ssh simple password + forwarding", "pass",
			fmt.Sprintf("password auth as %s and direct-tcpip to local echo target passed via %s", simple.Username, via),
			time.Since(start).Milliseconds())
	}

	start = time.Now()
	switch {
	case advanced == nil:
		advancedCheck = mkCheck("ssh advanced key + forwarding", "warn",
			"no enabled, unexpired advanced (key) account to test")
	case advanced.PrivateKeyPEM == "":
		advancedCheck = mkCheck("ssh advanced key + forwarding", "warn",
			fmt.Sprintf("advanced account %s has no stored private key, so doctor cannot authenticate as it (clients with the key still can)", advanced.Username))
	default:
		signer, perr := ssh.ParsePrivateKey([]byte(advanced.PrivateKeyPEM))
		if perr != nil {
			advancedCheck = mkCheck("ssh advanced key + forwarding", "fail",
				fmt.Sprintf("stored private key for %s does not parse: %v", advanced.Username, perr),
				time.Since(start).Milliseconds())
		} else if client, err := authAndForward(advanced, ssh.PublicKeys(signer)); err != nil {
			advancedCheck = mkCheck("ssh advanced key + forwarding", "fail",
				fmt.Sprintf("user %s via %s: %v", advanced.Username, via, err), time.Since(start).Milliseconds())
		} else {
			if authed == nil {
				authed = client
			} else {
				client.Close()
			}
			advancedCheck = mkCheck("ssh advanced key + forwarding", "pass",
				fmt.Sprintf("key auth as %s and direct-tcpip to local echo target passed via %s", advanced.Username, via),
				time.Since(start).Milliseconds())
		}
	}

	// Shell/exec must be rejected: this is a forwarding-only server.
	// Runs before the wrong-password check so a ban counter can never
	// interfere with it.
	start = time.Now()
	if authed == nil {
		shellCheck = mkCheck("ssh shell/exec rejected", "warn",
			"no authenticated SSH session available to test shell/exec rejection (see auth checks above)")
	} else {
		var notes []string
		rejected := true
		for _, reqType := range []string{"shell", "exec"} {
			ch, reqs, err := authed.OpenChannel("session", nil)
			if err != nil {
				notes = append(notes, reqType+": session channel rejected ("+err.Error()+")")
				continue
			}
			go ssh.DiscardRequests(reqs)
			var payload []byte
			if reqType == "exec" {
				payload = ssh.Marshal(struct{ Command string }{"id"})
			}
			ok, err := ch.SendRequest(reqType, true, payload)
			ch.Close()
			if err != nil {
				notes = append(notes, reqType+": request error ("+err.Error()+")")
			} else if !ok {
				notes = append(notes, reqType+": request refused")
			} else {
				rejected = false
				notes = append(notes, reqType+": ACCEPTED (forwarding-only server must refuse this)")
			}
		}
		status := "pass"
		if !rejected {
			status = "fail"
		}
		shellCheck = mkCheck("ssh shell/exec rejected", status,
			strings.Join(notes, "; ")+" via "+via, time.Since(start).Milliseconds())
	}
	if authed != nil {
		authed.Close()
		authed = nil
	}

	// Wrong password must be rejected. Last, so its auth-failure record
	// on a running server cannot affect the checks above.
	start = time.Now()
	wrongUser := ""
	if simple != nil {
		wrongUser = simple.Username
	} else if advanced != nil {
		wrongUser = advanced.Username
	} else if len(cfg.SSHAccounts) > 0 {
		wrongUser = cfg.SSHAccounts[0].Username
	}
	if wrongUser == "" {
		wrongCheck = mkCheck("ssh wrong password rejected", "warn", "no SSH account to test wrong-password rejection with")
	} else {
		client, err := doctorSSHClient(addr, wrongUser, ssh.Password("wrong-"+randString(16)), hostKey, timeout)
		if err != nil {
			wrongCheck = mkCheck("ssh wrong password rejected", "pass",
				fmt.Sprintf("wrong password for %s rejected via %s (%v)", wrongUser, via, err),
				time.Since(start).Milliseconds())
		} else {
			client.Close()
			wrongCheck = mkCheck("ssh wrong password rejected", "fail",
				fmt.Sprintf("wrong password for %s was ACCEPTED via %s", wrongUser, via),
				time.Since(start).Milliseconds())
		}
	}

	return []Check{simpleCheck, advancedCheck, wrongCheck, shellCheck}
}

func runDoctor(cfg *Config, p Paths, public bool, sup *Supervisor) []Check {
	var checks []Check
	add := func(c Check) { checks = append(checks, c) }
	// binaries
	for _, b := range []string{"dnstt-server", "dnstt-client", "slipstream-server", "slipstream-client"} {
		path := p.bin(b)
		st, err := os.Stat(path)
		if err != nil {
			add(mkCheck("binary "+b, "fail", "missing: "+path))
		} else if st.Mode()&0o111 == 0 {
			add(mkCheck("binary "+b, "fail", "not executable: "+path))
		} else {
			add(mkCheck("binary "+b, "pass", path))
		}
	}
	if err := cfg.validate(); err != nil {
		add(mkCheck("config", "fail", err.Error()))
	} else if !cfg.configured() {
		add(mkCheck("config", "warn", "domains not set yet — fill Setup first"))
	} else {
		add(mkCheck("config", "pass", fmt.Sprintf("dnstt=%s slipstream=%s", cfg.DnsttDomain, cfg.SlipDomain)))
	}
	if !cfg.SocksAuth {
		add(mkCheck("socks auth", "warn", "OFF — open proxy for anyone who knows the domain/pubkey"))
	} else {
		add(mkCheck("socks auth", "pass", "on (user "+cfg.SocksUser+")"))
	}
	// systemd-resolved stub (coexists with a specific-IP demux bind)
	add(systemdResolvedCheck(cfg))
	// Coexistence report: every dnspanel bind, always — running
	// services pass as-is, the rest are bind-tested.
	for _, c := range coexistenceChecks(cfg, sup) {
		add(c)
	}
	if sup != nil {
		st := sup.status()
		add(mkCheck("services", "info", fmt.Sprintf("%v", st["services"])))
	}
	// public IP
	detected := detectPublicIP()
	if cfg.PublicIP != "" {
		if detected != "" && detected != cfg.PublicIP {
			add(mkCheck("public IP", "warn", fmt.Sprintf("config=%s detected=%s — DNS A records must point at the IP that receives UDP/53", cfg.PublicIP, detected)))
		} else {
			add(mkCheck("public IP", "pass", cfg.PublicIP))
		}
	} else if detected != "" {
		add(mkCheck("public IP", "warn", "not set in config; detected "+detected+" — set it in Setup so links/records are exact"))
	} else {
		add(mkCheck("public IP", "warn", "could not detect (no direct internet?) and not set in config"))
	}
	// SSH end-to-end + update-available: independent of the DNS
	// domains, so they run even before Setup is finished (and before
	// the long delegation/tunnel tests below).
	for _, c := range sshDoctorChecks(cfg, p, sup) {
		add(c)
	}
	if c, ok := updateDoctorCheck(cfg, p); ok {
		add(c)
	}
	if !cfg.configured() {
		return checks
	}
	// delegation via public resolvers
	for _, item := range []struct{ domain, nsHost string }{{cfg.DnsttDomain, cfg.DnsttNSHost}, {cfg.SlipDomain, cfg.SlipNSHost}} {
		found := ""
		var lastErr error
		for _, resolver := range []string{"8.8.8.8", "1.1.1.1"} {
			rrs, _, err := dnsQuery(resolver, item.domain, 2, 5*time.Second)
			if err != nil {
				lastErr = err
				continue
			}
			for _, rr := range rrs {
				if rr.Type == 2 {
					found = rr.Value
				}
			}
			if found != "" {
				break
			}
		}
		if found == "" {
			add(mkCheck("delegation NS "+item.domain, "fail", fmt.Sprintf("no NS record seen via public resolvers yet (create NS %s -> %s, wait for propagation) %v", item.domain, item.nsHost, lastErr)))
		} else if found != strings.ToLower(item.nsHost) {
			add(mkCheck("delegation NS "+item.domain, "warn", fmt.Sprintf("NS points to %s, expected %s", found, item.nsHost)))
		} else {
			add(mkCheck("delegation NS "+item.domain, "pass", "-> "+found))
		}
		// A record of NS host
		aFound := ""
		for _, resolver := range []string{"8.8.8.8", "1.1.1.1"} {
			rrs, _, err := dnsQuery(resolver, item.nsHost, 1, 5*time.Second)
			if err != nil {
				continue
			}
			for _, rr := range rrs {
				if rr.Type == 1 {
					aFound = rr.Value
				}
			}
			if aFound != "" {
				break
			}
		}
		if aFound == "" {
			add(mkCheck("A record "+item.nsHost, "fail", "no A record seen (create A "+item.nsHost+" -> "+cfg.PublicIP+", DNS-only/grey cloud)"))
		} else if cfg.PublicIP != "" && aFound != cfg.PublicIP {
			add(mkCheck("A record "+item.nsHost, "warn", fmt.Sprintf("points to %s, config publicIp=%s (proxied/orange-cloud records cause this)", aFound, cfg.PublicIP)))
		} else {
			add(mkCheck("A record "+item.nsHost, "pass", aFound))
		}
	}
	// End-to-end local (through demux). Dial the address the demux
	// actually binds: wildcard becomes 127.0.0.1, a specific public-IP
	// bind (coexistence with systemd-resolved) stays that IP — the old
	// hardcoded 127.0.0.1:port would miss a specific-IP demux entirely.
	localDemux := dialAddrFor(cfg.DNSListen)
	add(e2eTest(cfg, p, "dnstt", localDemux, false, 45*time.Second))
	add(e2eTest(cfg, p, "slipstream", localDemux, true, 45*time.Second))
	if public && len(cfg.Resolvers) > 0 {
		add(e2eTest(cfg, p, "dnstt", cfg.Resolvers[0], false, 90*time.Second))
		add(e2eTest(cfg, p, "slipstream", cfg.Resolvers[0], false, 90*time.Second))
	}
	return checks
}
