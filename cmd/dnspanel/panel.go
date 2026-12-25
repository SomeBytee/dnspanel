package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type Panel struct {
	sup    *Supervisor
	cfg    *Config
	paths  Paths
	auth   *authStore
	server *http.Server
	ln     net.Listener
	mu     sync.Mutex
}

func newPanel(sup *Supervisor, cfg *Config, p Paths) *Panel {
	return &Panel{sup: sup, cfg: cfg, paths: p, auth: newAuthStore()}
}

func (pn *Panel) start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", pn.handleIndex)
	mux.HandleFunc("/api/login", pn.handleLogin)
	mux.HandleFunc("/api/logout", pn.requireAuth(pn.handleLogout))
	mux.HandleFunc("/api/status", pn.requireAuth(pn.handleStatus))
	mux.HandleFunc("/api/config", pn.requireAuth(pn.handleConfig))
	mux.HandleFunc("/api/output", pn.requireAuth(pn.handleOutput))
	mux.HandleFunc("/api/service", pn.requireAuth(pn.handleService))
	mux.HandleFunc("/api/logs", pn.requireAuth(pn.handleLogs))
	mux.HandleFunc("/api/test", pn.requireAuth(pn.handleTest))
	mux.HandleFunc("/api/password", pn.requireAuth(pn.handlePassword))
	mux.HandleFunc("/api/regen", pn.requireAuth(pn.handleRegen))
	mux.HandleFunc("/api/subscription", pn.requireAuth(pn.handleSubscription))
	mux.HandleFunc("/api/ssh", pn.requireAuth(pn.handleSSH))
	mux.HandleFunc("/api/ssh/key", pn.requireAuth(pn.handleSSHKeyDownload))
	mux.HandleFunc("/api/update", pn.requireAuth(pn.handleUpdate))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", pn.cfg.PanelListen)
	if err != nil {
		return fmt.Errorf("panel listen %s: %w", pn.cfg.PanelListen, err)
	}
	pn.mu.Lock()
	pn.server, pn.ln = srv, ln
	pn.mu.Unlock()
	svc := pn.sup.services["panel"]
	pn.sup.mu.Lock()
	svc.Running, svc.Desired, svc.Started = true, true, time.Now()
	pn.sup.mu.Unlock()
	go func() {
		var err error
		if pn.cfg.PanelTLS {
			cert, cerr := tls.LoadX509KeyPair(pn.paths.panelCert(), pn.paths.panelKey())
			if cerr != nil {
				pn.sup.logf("panel")("TLS cert load failed: %v", cerr)
				return
			}
			tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			err = srv.Serve(tlsLn)
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && err != http.ErrServerClosed {
			pn.sup.logf("panel")("serve error: %v", err)
		}
	}()
	scheme := "https"
	if !pn.cfg.PanelTLS {
		scheme = "http"
	}
	pn.sup.logf("panel")("WebUI on %s://%s", scheme, pn.cfg.PanelListen)
	return nil
}

func (pn *Panel) restart() error {
	pn.mu.Lock()
	srv := pn.server
	pn.mu.Unlock()
	if srv != nil {
		srv.Close()
	}
	time.Sleep(300 * time.Millisecond)
	return pn.start()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (pn *Panel) isInternal(r *http.Request) bool {
	ip := net.ParseIP(clientIP(r))
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	tok := r.Header.Get("X-Internal-Token")
	if tok == "" {
		return false
	}
	b, err := os.ReadFile(pn.paths.tokenFile())
	return err == nil && strings.TrimSpace(string(b)) == tok
}

func (pn *Panel) requireAuth(fn func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if pn.isInternal(r) {
			fn(w, r)
			return
		}
		cookie, err := r.Cookie("dnspanel_session")
		if err != nil {
			writeJSON(w, 401, map[string]string{"error": "login required"})
			return
		}
		sess := pn.auth.get(cookie.Value)
		if sess == nil {
			writeJSON(w, 401, map[string]string{"error": "session expired"})
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-CSRF") != sess.csrf {
			writeJSON(w, 403, map[string]string{"error": "bad CSRF token"})
			return
		}
		fn(w, r)
	}
}

func (pn *Panel) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST only"})
		return
	}
	ip := clientIP(r)
	if pn.auth.rateLimited(ip) {
		writeJSON(w, 429, map[string]string{"error": "too many failed logins, wait 5 minutes"})
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	json.NewDecoder(r.Body).Decode(&body)
	if pn.cfg.PanelPassHash == "" || !verifyPassword(body.Password, pn.cfg.PanelPassHash) {
		pn.auth.recordFailure(ip)
		writeJSON(w, 401, map[string]string{"error": "wrong password"})
		return
	}
	id, sess := pn.auth.create()
	http.SetCookie(w, &http.Cookie{Name: "dnspanel_session", Value: id, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: pn.cfg.PanelTLS, MaxAge: 12 * 3600})
	writeJSON(w, 200, map[string]string{"csrf": sess.csrf})
}

func (pn *Panel) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("dnspanel_session"); err == nil {
		pn.auth.destroy(c.Value)
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (pn *Panel) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := pn.sup.status()
	st["publicIp"] = pn.cfg.PublicIP
	st["dnsttDomain"] = pn.cfg.DnsttDomain
	st["slipDomain"] = pn.cfg.SlipDomain
	fp, _ := certFingerprint(pn.paths.panelCert())
	st["panelCertSha256"] = fp
	st["sshListen"] = pn.cfg.SSHListen
	st["sshHostKeyFingerprint"] = sshHostFingerprint(pn.paths)
	st["update"] = checkForUpdate(pn.cfg, pn.paths, false)
	st["updateStatus"] = readUpdateStatus(pn.paths)
	writeJSON(w, 200, st)
}

func (pn *Panel) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		c := *pn.cfg
		c.PanelPassHash = "" // never expose hash
		c.SSHAccounts = nil  // managed via /api/ssh, secrets never in generic config
		writeJSON(w, 200, c)
		return
	}
	var c Config
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	c.PanelPassHash = pn.cfg.PanelPassHash
	c.SSHAccounts = pn.cfg.SSHAccounts // accounts managed via /api/ssh only
	if err := c.validate(); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	oldPanel := pn.cfg.PanelListen
	oldTLS := pn.cfg.PanelTLS
	*pn.cfg = c
	if err := saveConfig(pn.paths.Config, pn.cfg); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	ensureKeys(pn.paths, pn.cfg)
	go pn.sup.applyConfig()
	resp := map[string]any{"ok": true, "note": "tunnel services restarting with new settings"}
	if c.PanelListen != oldPanel || c.PanelTLS != oldTLS {
		resp["note"] = "settings saved; panel restarting on " + c.PanelListen + " — reconnect there"
		go func() { time.Sleep(500 * time.Millisecond); pn.restart() }()
	}
	writeJSON(w, 200, resp)
}

func (pn *Panel) handleOutput(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, buildOutputs(pn.cfg, pn.paths))
}

func (pn *Panel) handleSubscription(w http.ResponseWriter, r *http.Request) {
	out := buildOutputs(pn.cfg, pn.paths)
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Disposition", "attachment; filename=dnspanel-subscription.txt")
	if r.URL.Query().Get("b64") == "1" {
		fmt.Fprint(w, out.SubscriptionB64)
	} else {
		fmt.Fprint(w, out.Subscription)
	}
}

func (pn *Panel) handleService(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   string `json:"name"`
		Action string `json:"action"`
	}
	json.NewDecoder(r.Body).Decode(&body)
	var err error
	switch body.Action {
	case "start":
		err = pn.sup.startService(body.Name)
	case "stop":
		err = pn.sup.stopService(body.Name)
	case "restart":
		err = pn.sup.restartService(body.Name)
	default:
		err = fmt.Errorf("unknown action %s", body.Action)
	}
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (pn *Panel) handleLogs(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("service")
	if name == "" {
		name = "panel"
	}
	lr := pn.sup.logs[name]
	if lr == nil {
		writeJSON(w, 400, map[string]string{"error": "unknown service"})
		return
	}
	writeJSON(w, 200, map[string]any{"service": name, "lines": lr.tail(300)})
}

func (pn *Panel) handleTest(w http.ResponseWriter, r *http.Request) {
	public := r.URL.Query().Get("public") == "1"
	checks := runDoctor(pn.cfg, pn.paths, public, pn.sup)
	writeJSON(w, 200, map[string]any{"checks": checks})
}

func (pn *Panel) handlePassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	json.NewDecoder(r.Body).Decode(&body)
	if !pn.isInternal(r) && !verifyPassword(body.Current, pn.cfg.PanelPassHash) {
		writeJSON(w, 401, map[string]string{"error": "current password wrong"})
		return
	}
	if len(body.New) < 8 {
		writeJSON(w, 400, map[string]string{"error": "new password must be at least 8 characters"})
		return
	}
	pn.cfg.PanelPassHash = hashPassword(body.New)
	if err := saveConfig(pn.paths.Config, pn.cfg); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (pn *Panel) handleRegen(w http.ResponseWriter, r *http.Request) {
	var body struct {
		What string `json:"what"`
	}
	json.NewDecoder(r.Body).Decode(&body)
	switch body.What {
	case "dnstt-key":
		if err := genDnsttKeys(pn.paths); err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		go pn.sup.restartService("dnstt")
	case "slipstream-cert":
		os.Remove(pn.paths.slipCert())
		os.Remove(pn.paths.slipKey())
		if err := ensureKeys(pn.paths, pn.cfg); err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		go pn.sup.restartService("slipstream")
	case "socks-creds":
		pn.cfg.SocksUser = "user" + randString(6)
		pn.cfg.SocksPass = randString(20)
		pn.cfg.SocksAuth = true
		if err := saveConfig(pn.paths.Config, pn.cfg); err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		go pn.sup.applyConfig()
	case "ssh-host-key":
		if err := regenSSHHostKey(pn.paths); err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		go pn.sup.restartService("ssh")
	default:
		writeJSON(w, 400, map[string]string{"error": "unknown regen target"})
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (pn *Panel) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fmt.Fprint(w, indexHTML)
}
