package main

// Built-in forwarding-only SSH server (v1.1.0).
//
// This is NOT system sshd: no system users, no /etc/ssh, no shell. It
// only accepts direct-tcpip channels (what `ssh -D`, Bitvise dynamic
// forwarding and Nekoray's SSH profile use). Shell/exec/pty/agent/X11/
// subsystem requests are rejected. Remote forwarding is off unless the
// advanced toggle is enabled. TCP only — SSH cannot carry UDP.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	sshDefaultMaxSessions = 8
	sshGlobalMaxSessions  = 128
	sshMaxChannelsPerConn = 64
	sshIdleTimeout        = 30 * time.Minute
	sshAuthFailBanAfter   = 8
	sshAuthFailWindow     = 5 * time.Minute
	sshAuthBanDuration    = 10 * time.Minute
)

// --- host key ---

func ensureSSHHostKey(p Paths) (ssh.Signer, error) {
	if b, err := os.ReadFile(p.sshHostKey()); err == nil {
		return ssh.ParsePrivateKey(b)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "dnspanel-ssh-host")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(p.Data, 0o750); err != nil {
		return nil, err
	}
	if err := os.WriteFile(p.sshHostKey(), pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

func regenSSHHostKey(p Paths) error {
	os.Remove(p.sshHostKey())
	_, err := ensureSSHHostKey(p)
	return err
}

func sshHostFingerprint(p Paths) string {
	signer, err := ensureSSHHostKey(p)
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(signer.PublicKey())
}

// sshKnownHostsLine: "[host]:port ssh-ed25519 AAAA..." (port omitted for 22).
func sshKnownHostsLine(cfg *Config, p Paths) string {
	signer, err := ensureSSHHostKey(p)
	if err != nil {
		return ""
	}
	host := cfg.PublicIP
	if host == "" {
		host = "<SERVER_IP>"
	}
	_, port, _ := parsePort(cfg.SSHListen)
	name := host
	if port != 22 {
		name = fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s %s", name, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))))
}

// --- accounts ---

func genSSHKeypair(username string) (pubLine, privPEM string, err error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, username+"@dnspanel")
	if err != nil {
		return "", "", err
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return "", "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + username + "@dnspanel",
		string(pem.EncodeToMemory(block)), nil
}

func newSimpleAccount(name, username string) SSHAccount {
	if username == "" {
		username = "ssh" + strings.ToLower(randString(6))
	}
	return SSHAccount{Name: name, Kind: "simple", Username: username,
		Password: randString(24), Enabled: true, MaxSessions: sshDefaultMaxSessions,
		Created: time.Now().Format("2006-01-02")}
}

func newAdvancedAccount(name, username string) (SSHAccount, error) {
	if username == "" {
		username = "sshkey" + strings.ToLower(randString(6))
	}
	pub, priv, err := genSSHKeypair(username)
	if err != nil {
		return SSHAccount{}, err
	}
	return SSHAccount{Name: name, Kind: "advanced", Username: username,
		PublicKey: pub, PrivateKeyPEM: priv, Enabled: true,
		MaxSessions: sshDefaultMaxSessions, Created: time.Now().Format("2006-01-02")}, nil
}

// ensureSSHAccounts generates the default simple+advanced accounts when
// SSH is enabled and none exist (fresh install AND 1.0.0 upgrade).
// Returns true if accounts were created.
func ensureSSHAccounts(cfg *Config) (bool, error) {
	if !cfg.SSHEnabled || len(cfg.SSHAccounts) > 0 {
		return false, nil
	}
	adv, err := newAdvancedAccount("advanced", "")
	if err != nil {
		return false, err
	}
	cfg.SSHAccounts = []SSHAccount{newSimpleAccount("simple", ""), adv}
	return true, nil
}

func (a *SSHAccount) expired() bool {
	if a.Expires == "" {
		return false
	}
	return time.Now().Format("2006-01-02") > a.Expires
}

func (a *SSHAccount) maxSessions() int {
	if a.MaxSessions <= 0 {
		return sshDefaultMaxSessions
	}
	return a.MaxSessions
}

func (c *Config) findSSHAccount(username string) *SSHAccount {
	for i := range c.SSHAccounts {
		if c.SSHAccounts[i].Username == username {
			return &c.SSHAccounts[i]
		}
	}
	return nil
}

var sshUsernameRe = strings.NewReplacer()

func (c *Config) validateSSHAccounts() error {
	seen := map[string]bool{}
	for _, a := range c.SSHAccounts {
		if a.Username == "" || strings.ContainsAny(a.Username, " \t\n\r:@/") || len(a.Username) > 64 {
			return fmt.Errorf("ssh account username %q is invalid", a.Username)
		}
		if seen[a.Username] {
			return fmt.Errorf("duplicate ssh username %q", a.Username)
		}
		seen[a.Username] = true
		switch a.Kind {
		case "simple":
			if a.Password == "" {
				return fmt.Errorf("ssh account %s (simple) has no password", a.Username)
			}
		case "advanced":
			if a.PublicKey == "" {
				return fmt.Errorf("ssh account %s (advanced) has no public key", a.Username)
			}
			if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(a.PublicKey)); err != nil {
				return fmt.Errorf("ssh account %s public key does not parse: %v", a.Username, err)
			}
		default:
			return fmt.Errorf("ssh account %s kind must be simple or advanced", a.Username)
		}
		if a.Expires != "" {
			if _, err := time.Parse("2006-01-02", a.Expires); err != nil {
				return fmt.Errorf("ssh account %s expires must be YYYY-MM-DD", a.Username)
			}
		}
		if a.MaxSessions < 0 || a.MaxSessions > 1000 {
			return fmt.Errorf("ssh account %s maxSessions out of range", a.Username)
		}
	}
	return nil
}

// --- server ---

type sshServer struct {
	cfg   *Config
	paths Paths
	logf  func(string, ...any)

	mu       sync.Mutex
	ln       net.Listener
	sessions map[string]int // username -> active conns
	global   int
	bans     map[string]*sshBan
	stats    sshStats
}

type sshBan struct {
	fails   int
	firstAt time.Time
	until   time.Time
}

type sshStats struct {
	conns       atomic.Int64
	active      atomic.Int64
	authOK      atomic.Int64
	authFail    atomic.Int64
	channels    atomic.Int64
	bytes       atomic.Int64
	rejectedReq atomic.Int64
}

func newSSHServer(cfg *Config, p Paths, logf func(string, ...any)) *sshServer {
	return &sshServer{cfg: cfg, paths: p, logf: logf,
		sessions: map[string]int{}, bans: map[string]*sshBan{}}
}

func (s *sshServer) banned(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.bans[ip]
	return b != nil && time.Now().Before(b.until)
}

func (s *sshServer) recordAuthFailure(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.bans[ip]
	now := time.Now()
	if b == nil || now.Sub(b.firstAt) > sshAuthFailWindow {
		b = &sshBan{firstAt: now}
		s.bans[ip] = b
	}
	b.fails++
	if b.fails >= sshAuthFailBanAfter {
		b.until = now.Add(sshAuthBanDuration)
		s.logf("ssh: banned %s for %s after %d failed auths", ip, sshAuthBanDuration, b.fails)
	}
}

func (s *sshServer) serverConfig() (*ssh.ServerConfig, error) {
	signer, err := ensureSSHHostKey(s.paths)
	if err != nil {
		return nil, err
	}
	sc := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-dnspanel",
		PasswordCallback: func(md ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			ip, _, _ := net.SplitHostPort(md.RemoteAddr().String())
			if s.banned(ip) {
				return nil, fmt.Errorf("temporarily banned")
			}
			acct := s.cfg.findSSHAccount(md.User())
			if acct == nil || !acct.Enabled || acct.expired() || acct.Kind != "simple" ||
				subtle.ConstantTimeCompare([]byte(acct.Password), password) != 1 {
				s.stats.authFail.Add(1)
				s.recordAuthFailure(ip)
				s.logf("ssh: password auth failed user=%s from %s", md.User(), ip)
				return nil, fmt.Errorf("invalid credentials")
			}
			s.stats.authOK.Add(1)
			return &ssh.Permissions{Extensions: map[string]string{"username": acct.Username}}, nil
		},
		PublicKeyCallback: func(md ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			ip, _, _ := net.SplitHostPort(md.RemoteAddr().String())
			if s.banned(ip) {
				return nil, fmt.Errorf("temporarily banned")
			}
			acct := s.cfg.findSSHAccount(md.User())
			if acct == nil || !acct.Enabled || acct.expired() || acct.Kind != "advanced" {
				s.stats.authFail.Add(1)
				s.recordAuthFailure(ip)
				return nil, fmt.Errorf("invalid credentials")
			}
			want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(acct.PublicKey))
			if err != nil || !bytes.Equal(want.Marshal(), key.Marshal()) {
				s.stats.authFail.Add(1)
				s.recordAuthFailure(ip)
				s.logf("ssh: key auth failed user=%s from %s", md.User(), ip)
				return nil, fmt.Errorf("invalid credentials")
			}
			s.stats.authOK.Add(1)
			return &ssh.Permissions{Extensions: map[string]string{"username": acct.Username}}, nil
		},
	}
	sc.AddHostKey(signer)
	return sc, nil
}

func (s *sshServer) start() error {
	sc, err := s.serverConfig()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", s.cfg.SSHListen)
	if err != nil {
		occ := occupantOf("tcp", s.cfg.SSHListen)
		if occ != "" {
			return fmt.Errorf("ssh listen %s: %w (held by %s — dnspanel will not touch it; change sshListen or free the port)", s.cfg.SSHListen, err, occ)
		}
		return fmt.Errorf("ssh listen %s: %w", s.cfg.SSHListen, err)
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	go s.acceptLoop(ln, sc)
	return nil
}

func (s *sshServer) stop() {
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	s.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
}

func (s *sshServer) acceptLoop(ln net.Listener, sc *ssh.ServerConfig) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn, sc)
	}
}

func (s *sshServer) acquireSession(username string, max int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.global >= sshGlobalMaxSessions || s.sessions[username] >= max {
		return false
	}
	s.global++
	s.sessions[username]++
	return true
}

func (s *sshServer) releaseSession(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.global--
	if s.sessions[username] > 0 {
		s.sessions[username]--
	}
}

func (s *sshServer) handleConn(nconn net.Conn, sc *ssh.ServerConfig) {
	ip, _, _ := net.SplitHostPort(nconn.RemoteAddr().String())
	if s.banned(ip) {
		nconn.Close()
		return
	}
	nconn.SetDeadline(time.Now().Add(30 * time.Second)) // handshake deadline
	sconn, chans, reqs, err := ssh.NewServerConn(nconn, sc)
	if err != nil {
		s.logf("ssh: handshake failed from %s: %v", ip, err)
		return
	}
	nconn.SetDeadline(time.Time{})
	username := sconn.User()
	acct := s.cfg.findSSHAccount(username)
	max := sshDefaultMaxSessions
	if acct != nil {
		max = acct.maxSessions()
	}
	if !s.acquireSession(username, max) {
		s.logf("ssh: session limit for %s from %s", username, ip)
		sconn.Close()
		return
	}
	s.stats.conns.Add(1)
	s.stats.active.Add(1)
	s.logf("ssh: connected user=%s from %s", username, ip)
	defer func() {
		s.releaseSession(username)
		s.stats.active.Add(-1)
		sconn.Close()
		s.logf("ssh: disconnected user=%s from %s", username, ip)
	}()
	// idle timeout: close if no channel activity
	lastActivity := &atomic.Int64{}
	lastActivity.Store(time.Now().Unix())
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for range t.C {
			if time.Since(time.Unix(lastActivity.Load(), 0)) > sshIdleTimeout {
				sconn.Close()
				return
			}
		}
	}()
	go s.handleGlobalRequests(sconn, reqs, username, ip)
	chanCount := 0
	for ch := range chans {
		lastActivity.Store(time.Now().Unix())
		if ch.ChannelType() != "direct-tcpip" {
			s.stats.rejectedReq.Add(1)
			s.logf("ssh: rejected channel %q user=%s from %s (forwarding-only server)", ch.ChannelType(), username, ip)
			ch.Reject(ssh.UnknownChannelType, "forwarding only: no shell/exec")
			continue
		}
		chanCount++
		if chanCount > sshMaxChannelsPerConn {
			ch.Reject(ssh.ResourceShortage, "too many channels")
			continue
		}
		go s.handleDirectTCPIP(ch, username, ip, lastActivity)
	}
}

type directTCPIPPayload struct {
	Host       string
	Port       uint32
	OriginHost string
	OriginPort uint32
}

func (s *sshServer) handleDirectTCPIP(ch ssh.NewChannel, username, ip string, lastActivity *atomic.Int64) {
	var payload directTCPIPPayload
	if err := ssh.Unmarshal(ch.ExtraData(), &payload); err != nil {
		ch.Reject(ssh.ConnectionFailed, "bad direct-tcpip payload")
		return
	}
	target := net.JoinHostPort(payload.Host, strconv.Itoa(int(payload.Port)))
	dst, err := net.DialTimeout("tcp", target, 15*time.Second)
	if err != nil {
		ch.Reject(ssh.ConnectionFailed, "dial target failed")
		s.logf("ssh: user=%s from %s dial %s failed: %v", username, ip, target, err)
		return
	}
	channel, reqs, err := ch.Accept()
	if err != nil {
		dst.Close()
		return
	}
	s.stats.channels.Add(1)
	s.logf("ssh: user=%s from %s -> %s", username, ip, target)
	go func() {
		for r := range reqs {
			// No pty/shell/exec/env/agent/X11 on forwarding channels either.
			s.stats.rejectedReq.Add(1)
			if r.WantReply {
				r.Reply(false, nil)
			}
		}
	}()
	done := make(chan struct{}, 2)
	proxy := func(dst io.Writer, src io.Reader) {
		n, _ := io.Copy(dst, src)
		s.stats.bytes.Add(n)
		lastActivity.Store(time.Now().Unix())
		done <- struct{}{}
	}
	go proxy(channel, dst)
	go proxy(dst, channel)
	<-done
	channel.Close()
	dst.Close()
}

type remoteForward struct {
	ln   net.Listener
	addr string
	port uint32
}

func (s *sshServer) handleGlobalRequests(sconn *ssh.ServerConn, reqs <-chan *ssh.Request, username, ip string) {
	var forwards []*remoteForward
	defer func() {
		for _, f := range forwards {
			f.ln.Close()
		}
	}()
	for r := range reqs {
		switch r.Type {
		case "keepalive@openssh.com":
			if r.WantReply {
				r.Reply(true, nil)
			}
		case "tcpip-forward", "cancel-tcpip-forward":
			if s.cfg.SSHAllowRemoteForward && r.Type == "tcpip-forward" {
				if f := s.startRemoteForward(sconn, r, username, ip); f != nil {
					forwards = append(forwards, f)
				}
			} else if s.cfg.SSHAllowRemoteForward && r.Type == "cancel-tcpip-forward" {
				var payload struct {
					BindAddr string
					BindPort uint32
				}
				ssh.Unmarshal(r.Payload, &payload)
				for i, f := range forwards {
					if f.port == payload.BindPort {
						f.ln.Close()
						forwards = append(forwards[:i], forwards[i+1:]...)
						break
					}
				}
				if r.WantReply {
					r.Reply(true, nil)
				}
			} else {
				s.stats.rejectedReq.Add(1)
				s.logf("ssh: rejected %s user=%s from %s (remote forwarding %s)", r.Type, username, ip,
					map[bool]string{true: "enabled but unsupported here", false: "disabled"}[s.cfg.SSHAllowRemoteForward])
				if r.WantReply {
					r.Reply(false, nil)
				}
			}
		default:
			if r.WantReply {
				r.Reply(false, nil)
			}
		}
	}
}

// startRemoteForward implements -R forwarding when explicitly enabled.
// Bind is forced to loopback (GatewayPorts=no semantics): the forwarded
// port is reachable only from the VPS itself, never publicly.
func (s *sshServer) startRemoteForward(sconn *ssh.ServerConn, r *ssh.Request, username, ip string) *remoteForward {
	var payload struct {
		BindAddr string
		BindPort uint32
	}
	if err := ssh.Unmarshal(r.Payload, &payload); err != nil {
		if r.WantReply {
			r.Reply(false, nil)
		}
		return nil
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(payload.BindPort))))
	if err != nil {
		s.logf("ssh: remote-forward listen %d failed user=%s: %v", payload.BindPort, username, err)
		if r.WantReply {
			r.Reply(false, nil)
		}
		return nil
	}
	allocPort := uint32(ln.Addr().(*net.TCPAddr).Port)
	if r.WantReply {
		if payload.BindPort == 0 {
			r.Reply(true, ssh.Marshal(struct{ Port uint32 }{allocPort}))
		} else {
			r.Reply(true, nil)
		}
	}
	s.logf("ssh: remote-forward 127.0.0.1:%d user=%s from %s", allocPort, username, ip)
	f := &remoteForward{ln: ln, addr: payload.BindAddr, port: allocPort}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				originHost, originPortStr, _ := net.SplitHostPort(conn.RemoteAddr().String())
				originPort, _ := strconv.Atoi(originPortStr)
				channel, reqs, err := sconn.OpenChannel("forwarded-tcpip", ssh.Marshal(struct {
					Host       string
					Port       uint32
					OriginHost string
					OriginPort uint32
				}{payload.BindAddr, allocPort, originHost, uint32(originPort)}))
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				done := make(chan struct{}, 2)
				go func() { n, _ := io.Copy(channel, conn); s.stats.bytes.Add(n); done <- struct{}{} }()
				go func() { n, _ := io.Copy(conn, channel); s.stats.bytes.Add(n); done <- struct{}{} }()
				<-done
				channel.Close()
			}(conn)
		}
	}()
	return f
}
