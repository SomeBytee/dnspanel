package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// SSH account management + self-update API (authenticated, CSRF via requireAuth).

type sshAccountView struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Username    string `json:"username"`
	Enabled     bool   `json:"enabled"`
	Expires     string `json:"expires,omitempty"`
	Expired     bool   `json:"expired"`
	MaxSessions int    `json:"maxSessions"`
	Created     string `json:"created,omitempty"`
	PublicKey   string `json:"publicKey,omitempty"`
	// Password is shown to the authenticated panel user because simple
	// profiles are copy-paste configs; same trust level as SOCKS creds
	// already shown in Setup. Private keys are NOT included here; they
	// are in Output links / key download only.
	Password string `json:"password,omitempty"`
}

func (pn *Panel) handleSSH(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		var views []sshAccountView
		for _, a := range pn.cfg.SSHAccounts {
			views = append(views, sshAccountView{a.Name, a.Kind, a.Username, a.Enabled,
				a.Expires, a.expired(), a.maxSessions(), a.Created, a.PublicKey, a.Password})
		}
		out := buildOutputs(pn.cfg, pn.paths)
		var sshGroups []LinkGroup
		for _, g := range out.Groups[3:] {
			sshGroups = append(sshGroups, g)
		}
		writeJSON(w, 200, map[string]any{
			"enabled": pn.cfg.SSHEnabled, "listen": pn.cfg.SSHListen,
			"allowRemoteForward": pn.cfg.SSHAllowRemoteForward,
			"tunnelBackend":      pn.cfg.TunnelBackend,
			"hostKeyFingerprint": sshHostFingerprint(pn.paths),
			"knownHosts":         sshKnownHostsLine(pn.cfg, pn.paths),
			"accounts":           views, "groups": sshGroups,
		})
		return
	}
	var body struct {
		Action      string `json:"action"` // add-simple|add-advanced|remove|toggle|regen|set-expiry|set-max-sessions
		Username    string `json:"username"`
		Name        string `json:"name"`
		Expires     string `json:"expires"`
		MaxSessions int    `json:"maxSessions"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	cfg := pn.cfg
	switch body.Action {
	case "add-simple":
		name := body.Name
		if name == "" {
			name = "simple"
		}
		acct := newSimpleAccount(name, strings.TrimSpace(body.Username))
		if cfg.findSSHAccount(acct.Username) != nil {
			writeJSON(w, 400, map[string]string{"error": "username already exists"})
			return
		}
		cfg.SSHAccounts = append(cfg.SSHAccounts, acct)
	case "add-advanced":
		name := body.Name
		if name == "" {
			name = "advanced"
		}
		acct, err := newAdvancedAccount(name, strings.TrimSpace(body.Username))
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		if cfg.findSSHAccount(acct.Username) != nil {
			writeJSON(w, 400, map[string]string{"error": "username already exists"})
			return
		}
		cfg.SSHAccounts = append(cfg.SSHAccounts, acct)
	case "remove":
		found := false
		var kept []SSHAccount
		for _, a := range cfg.SSHAccounts {
			if a.Username == body.Username {
				found = true
				continue
			}
			kept = append(kept, a)
		}
		if !found {
			writeJSON(w, 404, map[string]string{"error": "no such account"})
			return
		}
		cfg.SSHAccounts = kept
	case "toggle":
		acct := cfg.findSSHAccount(body.Username)
		if acct == nil {
			writeJSON(w, 404, map[string]string{"error": "no such account"})
			return
		}
		acct.Enabled = !acct.Enabled
	case "regen":
		acct := cfg.findSSHAccount(body.Username)
		if acct == nil {
			writeJSON(w, 404, map[string]string{"error": "no such account"})
			return
		}
		if acct.Kind == "simple" {
			acct.Password = randString(24)
		} else {
			pub, priv, err := genSSHKeypair(acct.Username)
			if err != nil {
				writeJSON(w, 500, map[string]string{"error": err.Error()})
				return
			}
			acct.PublicKey, acct.PrivateKeyPEM = pub, priv
		}
	case "set-expiry":
		acct := cfg.findSSHAccount(body.Username)
		if acct == nil {
			writeJSON(w, 404, map[string]string{"error": "no such account"})
			return
		}
		if body.Expires != "" {
			if _, err := time.Parse("2006-01-02", body.Expires); err != nil {
				writeJSON(w, 400, map[string]string{"error": "expires must be YYYY-MM-DD or empty"})
				return
			}
		}
		acct.Expires = body.Expires
	case "set-max-sessions":
		acct := cfg.findSSHAccount(body.Username)
		if acct == nil {
			writeJSON(w, 404, map[string]string{"error": "no such account"})
			return
		}
		acct.MaxSessions = body.MaxSessions
	default:
		writeJSON(w, 400, map[string]string{"error": "unknown action " + body.Action})
		return
	}
	if err := saveConfig(pn.paths.Config, cfg); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if cfg.SSHEnabled {
		go pn.sup.restartService("ssh")
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (pn *Panel) handleSSHKeyDownload(w http.ResponseWriter, r *http.Request) {
	acct := pn.cfg.findSSHAccount(r.URL.Query().Get("username"))
	if acct == nil || acct.Kind != "advanced" || acct.PrivateKeyPEM == "" {
		writeJSON(w, 404, map[string]string{"error": "no private key for that account"})
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=dnspanel_%s.pem", acct.Username))
	fmt.Fprint(w, acct.PrivateKeyPEM)
}

func (pn *Panel) handleUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		force := r.URL.Query().Get("check") == "1"
		writeJSON(w, 200, map[string]any{
			"current": version, "check": checkForUpdate(pn.cfg, pn.paths, force),
			"status":    readUpdateStatus(pn.paths),
			"autoCheck": pn.cfg.UpdateAutoCheck, "autoInstall": pn.cfg.UpdateAutoInstall,
			"channel": pn.cfg.UpdateChannel,
		})
		return
	}
	var body struct {
		Action string `json:"action"` // check|install
	}
	json.NewDecoder(r.Body).Decode(&body)
	switch body.Action {
	case "check":
		writeJSON(w, 200, map[string]any{"current": version, "check": checkForUpdate(pn.cfg, pn.paths, true)})
	case "install":
		// Panel is unprivileged: write the narrow request file; the root
		// oneshot (systemd.path) performs the verified update. In dev /
		// no-systemd setups where install dir is writable, do it inline.
		if _, err := os.Stat("/etc/systemd/system/dnspanel-update.path"); err == nil && os.Geteuid() != 0 {
			id, err := requestUpdate(pn.paths)
			if err != nil {
				writeJSON(w, 500, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true, "requestId": id,
				"note": "update requested; panel will restart, this page reconnects automatically"})
			return
		}
		go func() {
			performUpdate(pn.cfg, pn.paths, false, nil)
		}()
		writeJSON(w, 200, map[string]any{"ok": true, "note": "update started; panel will restart, this page reconnects automatically"})
	default:
		writeJSON(w, 400, map[string]string{"error": "unknown action"})
	}
}

// autoUpdateLoop: periodic check (+ optional auto-install) from serve.
func autoUpdateLoop(cfg *Config, p Paths, logf func(string, ...any)) {
	// first check shortly after start, then every 6h
	time.Sleep(2 * time.Minute)
	for {
		if cfg.UpdateAutoCheck {
			st := checkForUpdate(cfg, p, false)
			if st.Error != "" {
				logf("update check failed: %s", st.Error)
			} else if st.Available {
				logf("update available: %s -> %s (%s)", version, st.Latest, st.ReleaseURL)
				if cfg.UpdateAutoInstall {
					logf("auto-install enabled: requesting update")
					if _, err := os.Stat("/etc/systemd/system/dnspanel-update.path"); err == nil && os.Geteuid() != 0 {
						requestUpdate(p)
					} else {
						go performUpdate(cfg, p, false, nil)
					}
				}
			}
		}
		time.Sleep(6 * time.Hour)
	}
}
