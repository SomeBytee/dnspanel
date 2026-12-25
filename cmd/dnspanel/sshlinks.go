package main

import (
	"fmt"
	"net/url"
	"strings"
)

// SSH client config outputs: simple (password) and advanced (key) profiles
// for Nekoray, OpenSSH, Bitvise and PuTTY. TCP only — SSH cannot carry UDP.

func sshHost(cfg *Config) string {
	if cfg.PublicIP != "" {
		return cfg.PublicIP
	}
	return "<SERVER_IP>"
}

func sshPort(cfg *Config) int {
	_, p, _ := parsePort(cfg.SSHListen)
	return p
}

// sshNekorayLink builds a Nekoray-mod ssh:// link. For advanced accounts
// withKeyPEM embeds the private key PEM (URL-encoded; sshcore accepts PEM
// text), otherwise a placeholder key-file path is used.
func sshNekorayLink(cfg *Config, p Paths, a SSHAccount, withKeyPEM bool, remark string) string {
	host := sshHost(cfg)
	port := sshPort(cfg)
	fp := sshHostFingerprint(p)
	name := frag(remark + " SSH " + a.Name)
	if a.Kind == "simple" {
		return fmt.Sprintf("ssh://%s:%s@%s:%d/?hostKey=%s&insecure=0#%s",
			url.QueryEscape(a.Username), url.QueryEscape(a.Password), host, port, esc(fp), name)
	}
	key := "C:/Users/YOU/.ssh/dnspanel_" + a.Username + ".pem"
	if withKeyPEM {
		key = a.PrivateKeyPEM
	}
	return fmt.Sprintf("ssh://%s@%s:%d/?privateKey=%s&hostKey=%s&insecure=0#%s",
		url.QueryEscape(a.Username), host, port, esc(key), esc(fp), name)
}

func sshAccountOutputs(cfg *Config, p Paths, a SSHAccount, remark string) (group LinkGroup, raw []string, nekLink string) {
	host, port := sshHost(cfg), sshPort(cfg)
	fp := sshHostFingerprint(p)
	knownHosts := sshKnownHostsLine(cfg, p)
	title := fmt.Sprintf("SSH %s (%s, user %s) — TCP only, no UDP", a.Name, a.Kind, a.Username)
	var links []string
	if a.Kind == "simple" {
		nekLink = sshNekorayLink(cfg, p, a, false, remark)
		links = append(links,
			nekLink,
			fmt.Sprintf("ssh -D 1080 -N -p %d %s@%s   # then SOCKS5 proxy = 127.0.0.1:1080 (password: %s)", port, a.Username, host, a.Password),
			fmt.Sprintf("# Bitvise: Host %s, Port %d, Username %s, Password %s; Services tab: SOCKS/HTTP proxy forwarding Listen 127.0.0.1:1080", host, port, a.Username, a.Password),
			fmt.Sprintf("# PuTTY: Host %s, Port %d, Connection > SSH > Tunnels: Source port 1080, Dynamic, Add; login %s / %s", host, port, a.Username, a.Password),
		)
		raw = append(raw,
			fmt.Sprintf("# --- SSH simple (%s) ---", a.Username),
			fmt.Sprintf("ssh -D 1080 -N -p %d %s@%s", port, a.Username, host),
			"# ~/.ssh/config:",
			"Host dnspanel-ssh",
			"    HostName "+host,
			fmt.Sprintf("    Port %d", port),
			"    User "+a.Username,
			"    DynamicForward 1080",
			"    ServerAliveInterval 30",
			"    ServerAliveCountMax 3",
		)
	} else {
		nekLink = sshNekorayLink(cfg, p, a, true, remark)
		links = append(links,
			nekLink,
			sshNekorayLink(cfg, p, a, false, remark)+"   # same profile but key from file (download the .pem from the SSH page first)",
			fmt.Sprintf("ssh -i dnspanel_%s.pem -D 1080 -N -p %d -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes %s@%s", a.Username, port, a.Username, host),
			fmt.Sprintf("# Bitvise: Host %s, Port %d, Username %s, Initial method: publickey (import dnspanel_%s.pem in Client key manager); Services tab: SOCKS/HTTP proxy forwarding Listen 127.0.0.1:1080", host, port, a.Username, a.Username),
			fmt.Sprintf("# PuTTY: Host %s, Port %d, Connection > SSH > Auth > Credentials: private key file (convert .pem with PuTTYgen); Tunnels: Source port 1080, Dynamic, Add; login %s", host, port, a.Username),
		)
		raw = append(raw,
			fmt.Sprintf("# --- SSH advanced (%s, key auth) ---", a.Username),
			"# 1) Save the private key from the SSH page as dnspanel_"+a.Username+".pem, then:",
			"#    chmod 600 dnspanel_"+a.Username+".pem",
			fmt.Sprintf("ssh -i dnspanel_%s.pem -D 1080 -N -p %d -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes %s@%s", a.Username, port, a.Username, host),
			"# ~/.ssh/config (advanced, with multiplexing on Linux/macOS):",
			"Host dnspanel-ssh-advanced",
			"    HostName "+host,
			fmt.Sprintf("    Port %d", port),
			"    User "+a.Username,
			"    IdentityFile ~/.ssh/dnspanel_"+a.Username+".pem",
			"    IdentitiesOnly yes",
			"    DynamicForward 1080",
			"    ServerAliveInterval 30",
			"    ServerAliveCountMax 3",
			"    ExitOnForwardFailure yes",
			"    TCPKeepAlive yes",
			"    Compression no  # yes can help on very slow DNS-tunnel chains",
			"    ControlMaster auto",
			"    ControlPath ~/.ssh/cm-%r@%h:%p",
			"    ControlPersist 10m",
			"# Local-forward example (reach a service on the VPS as localhost:8080):",
			fmt.Sprintf("#   ssh -i dnspanel_%s.pem -N -p %d -L 8080:127.0.0.1:8080 %s@%s", a.Username, port, a.Username, host),
		)
	}
	links = append(links,
		"# Host key fingerprint: "+fp,
		"# known_hosts line (add to ~/.ssh/known_hosts to pin the host key):",
		knownHosts,
	)
	raw = append(raw,
		"# Host key fingerprint: "+fp,
		"# known_hosts line:",
		knownHosts,
	)
	return LinkGroup{title, links}, raw, nekLink
}

// sshChainOutputs explains SSH-inside-DNS-tunnel and port-443 guidance.
func sshChainOutputs(cfg *Config, p Paths) LinkGroup {
	host, port := sshHost(cfg), sshPort(cfg)
	lines := []string{
		"# SSH is TCP-only (no UDP). Two ways to combine SSH + DNS tunnels:",
		"# A) Side by side (default): DNSTT/Slipstream profiles and SSH profiles are independent — use whichever works.",
		"# B) SSH inside DNS tunnel: set Setup > Tunnel backend = ssh. DNSTT/Slipstream then forward to this SSH server",
		"#    instead of SOCKS, so the DNS-tunnel client's local port speaks SSH. Then run SSH through it:",
		"#    1. Start the DNSTT or Slipstream profile/client (local port e.g. 7000).",
		"#    2. ssh -o ProxyCommand=\"nc -X 5 -x 127.0.0.1:7000 %h %p\" -D 1080 -N -p " + fmt.Sprint(port) + " <ssh-user>@" + host,
		"#       (when backend=ssh the local port is a raw TCP forward to sshd, so plain: ssh -p 7000 <ssh-user>@127.0.0.1 also works)",
		"#    In Nekoray: put the SSH profile in a chain after the DNSTT/Slipstream profile.",
		"# C) Stealth port: if TCP 443 is free on the VPS (no v2ray/nginx on it), set SSH listen to 0.0.0.0:443 in Setup —",
		"#    SSH then looks like HTTPS to port-based filters. If 443 is taken, dnspanel auto-picks another port instead",
		"#    of fighting the program that owns it.",
		"# Keepalive: ServerAliveInterval 30 + ServerAliveCountMax 3 (in the configs above) keeps idle tunnels alive;",
		"# the server also answers keepalive@openssh.com and drops connections idle >30m.",
	}
	if cfg.TunnelBackend == "ssh" {
		lines = append([]string{"# ACTIVE: tunnel backend is currently SSH — DNSTT/Slipstream local ports speak SSH, not SOCKS5. SOCKS-auth links above will not work until you switch back."}, lines...)
	}
	return LinkGroup{"SSH advanced modifications (chain / 443 / keepalive)", lines}
}

func sshJSON(cfg *Config, p Paths) map[string]any {
	var accts []map[string]any
	for _, a := range cfg.SSHAccounts {
		m := map[string]any{"name": a.Name, "kind": a.Kind, "username": a.Username,
			"enabled": a.Enabled, "expires": a.Expires, "maxSessions": a.maxSessions()}
		if a.Kind == "simple" {
			m["password"] = a.Password
		} else {
			m["publicKey"] = a.PublicKey
			m["privateKeyPem"] = a.PrivateKeyPEM
		}
		accts = append(accts, m)
	}
	return map[string]any{
		"enabled": cfg.SSHEnabled, "host": sshHost(cfg), "port": sshPort(cfg),
		"hostKeyFingerprint": sshHostFingerprint(p), "knownHosts": sshKnownHostsLine(cfg, p),
		"remoteForward": cfg.SSHAllowRemoteForward, "accounts": accts,
		"note": strings.TrimSpace("forwarding-only, TCP only, no shell"),
	}
}
