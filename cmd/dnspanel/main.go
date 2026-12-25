package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func defaultPaths() Paths {
	p := Paths{
		Config: envOr("DNSPANEL_CONFIG", "/etc/dnspanel/config.json"),
		Data:   envOr("DNSPANEL_DATA", "/var/lib/dnspanel"),
		Bin:    envOr("DNSPANEL_BIN", "/opt/dnspanel/bin"),
		Log:    envOr("DNSPANEL_LOG", "/var/log/dnspanel"),
	}
	// Local/dev fallback: if system config doesn't exist but ./config.json does, use local layout.
	if os.Getenv("DNSPANEL_CONFIG") == "" {
		if _, err := os.Stat(p.Config); err != nil {
			if _, err := os.Stat("config.json"); err == nil {
				p.Config = "config.json"
				p.Data = envOr("DNSPANEL_DATA", "data")
				p.Log = envOr("DNSPANEL_LOG", "logs")
				if os.Getenv("DNSPANEL_BIN") == "" {
					if exe, err := os.Executable(); err == nil {
						p.Bin = filepath.Join(filepath.Dir(exe), "bin")
					}
				}
			}
		}
	}
	return p
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func addPathFlags(fs *flag.FlagSet, p *Paths) {
	fs.StringVar(&p.Config, "config", p.Config, "config file")
	fs.StringVar(&p.Data, "data-dir", p.Data, "data directory (keys/certs)")
	fs.StringVar(&p.Bin, "bin-dir", p.Bin, "directory with dnstt/slipstream binaries")
	fs.StringVar(&p.Log, "log-dir", p.Log, "log directory")
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func mustLoad(p Paths) *Config {
	cfg, err := loadConfig(p.Config)
	if err != nil {
		fatal("cannot load config %s: %v\nRun `dnspanel init` first (or ./install.sh).", p.Config, err)
	}
	return cfg
}

func main() {
	if len(os.Args) < 2 {
		usage()
		return
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "init":
		cmdInit(args)
	case "serve":
		cmdServe(args)
	case "install":
		cmdInstall(args)
	case "uninstall":
		cmdUninstall(args)
	case "start", "stop", "restart":
		cmdServiceControl(cmd, args)
	case "status":
		cmdStatus(args)
	case "output", "show":
		cmdOutput(args)
	case "dns-records":
		p := defaultPaths()
		fs := flag.NewFlagSet("dns-records", flag.ExitOnError)
		addPathFlags(fs, &p)
		fs.Parse(args)
		printDNSRecords(mustLoad(p))
	case "test", "doctor":
		cmdTest(args)
	case "logs":
		cmdLogs(args)
	case "passwd":
		cmdPasswd(args)
	case "config":
		cmdConfig(args)
	case "ssh":
		cmdSSH(args)
	case "update":
		cmdUpdate(args)
	case "ports":
		p := defaultPaths()
		fs := flag.NewFlagSet("ports", flag.ExitOnError)
		addPathFlags(fs, &p)
		fs.Parse(args)
		for _, fp := range firewallPorts(mustLoad(p)) {
			fmt.Println(fp)
		}
	case "version", "--version", "-v":
		fmt.Println("dnspanel", version)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Print(`dnspanel — DNSTT + Slipstream server panel (both tunnels on one UDP/53)

Usage: dnspanel <command> [flags]

  init          first-time setup (interactive, or flags for unattended)
  serve         run supervisor + demux + SOCKS + WebUI in foreground
  install       install systemd unit (run via install.sh normally)
  uninstall     remove systemd unit [--purge also deletes config/data]
  start|stop|restart [dnstt|slipstream|demux|socks|ssh]
                whole service via systemd, or one tunnel service via panel API
  status        service status [--json]
  output        copy-paste client links [--format all|nekoray|slipstreamplus|dnst|raw|json|sub|sub64]
  dns-records   exact DNS records to create at your provider
  test          doctor + end-to-end self-test [--public] [--json]
  logs          show logs [service] [-n 100]
  passwd        change panel password
  config        show | path | set <key> <value>
  ssh           list | add-simple [user] | add-advanced [user] | remove <user> |
                enable|disable <user> | regen <user> | output | hostkey
  update        check GitHub for a new release and install it [--check] [--force]
  ports         public ports to open in firewall (53/udp style, one per line)
  version

Common flags: --config --data-dir --bin-dir --log-dir
`)
}

func cmdInit(args []string) {
	p := defaultPaths()
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	addPathFlags(fs, &p)
	domain := fs.String("domain", "", "base domain, e.g. example.com")
	ip := fs.String("ip", "", "server public IP (auto-detected if empty)")
	password := fs.String("password", "", "panel password (generated + printed once if empty)")
	panelPort := fs.Int("panel-port", 18443, "panel port")
	nonInteractive := fs.Bool("non-interactive", false, "never prompt")
	force := fs.Bool("force", false, "overwrite existing config (keys/creds regenerated)")
	fs.Parse(args)
	if _, err := os.Stat(p.Config); err == nil && !*force {
		fmt.Println("Config already exists at", p.Config, "— keeping it (use --force to regenerate).")
		cfg := mustLoad(p)
		ensureKeys(p, cfg)
		// v1.1.0 upgrade migration: SSH accounts + coexistence port picks.
		// Existing config/keys/credentials are preserved.
		created, _ := ensureSSHAccounts(cfg)
		notes, changed := resolvePortConflicts(cfg)
		for _, n := range notes {
			fmt.Println("coexistence:", n)
		}
		if created || changed {
			if err := saveConfig(p.Config, cfg); err != nil {
				fatal("save migrated config: %v", err)
			}
		}
		if created {
			fmt.Println("\nSSH tunnel enabled with new accounts (also in panel SSH page / `dnspanel ssh output`):")
			printSSHAccounts(cfg, p)
		}
		printNextSteps(cfg, p, "")
		return
	}
	cfg := defaultConfig()
	cfg.PanelListen = fmt.Sprintf("0.0.0.0:%d", *panelPort)
	reader := bufio.NewReader(os.Stdin)
	ask := func(label, def string) string {
		if *nonInteractive {
			return def
		}
		fmt.Printf("%s [%s]: ", label, def)
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}
	cfg.BaseDomain = *domain
	if cfg.BaseDomain == "" {
		cfg.BaseDomain = ask("Base domain for tunnels (separate cheap domain, e.g. example.com; empty = set later in WebUI)", "")
	}
	cfg.PublicIP = *ip
	if cfg.PublicIP == "" {
		detected := detectPublicIP()
		cfg.PublicIP = ask("Server public IP", detected)
	}
	cfg.SocksUser = "user" + randString(6)
	cfg.SocksPass = randString(20)
	pw := *password
	generated := false
	if pw == "" && !*nonInteractive {
		pw = ask("Panel password (empty = generate)", "")
	}
	if pw == "" {
		pw = randString(16)
		generated = true
	}
	cfg.PanelPassHash = hashPassword(pw)
	cfg.applyBaseDomain()
	if err := cfg.validate(); err != nil {
		fatal("%v", err)
	}
	if err := saveConfig(p.Config, cfg); err != nil {
		fatal("save config: %v", err)
	}
	if err := ensureKeys(p, cfg); err != nil {
		fatal("generate keys: %v", err)
	}
	created, _ := ensureSSHAccounts(cfg)
	notes, changed := resolvePortConflicts(cfg)
	for _, n := range notes {
		fmt.Println("coexistence:", n)
	}
	if created || changed {
		saveConfig(p.Config, cfg)
	}
	fmt.Println("Config written to", p.Config)
	if created {
		fmt.Println("\nSSH tunnel enabled (simple + advanced accounts; details in panel SSH page):")
		printSSHAccounts(cfg, p)
	}
	if generated {
		fmt.Println("\n==================================================")
		fmt.Println("PANEL PASSWORD (shown once, save it now):", pw)
		fmt.Println("==================================================")
	}
	printNextSteps(cfg, p, pw)
}

func printNextSteps(cfg *Config, p Paths, pw string) {
	_, port, _ := splitHostPort(cfg.PanelListen)
	ip := cfg.PublicIP
	if ip == "" {
		ip = "<SERVER_IP>"
	}
	fmt.Printf("\nPanel:  https://%s:%s  (self-signed cert — browser warning is expected)\n", ip, port)
	if fp, _ := certFingerprint(p.panelCert()); fp != "" {
		fmt.Println("Panel cert SHA-256:", fp)
	}
	if cfg.configured() {
		fmt.Println("\nCreate these DNS records at your provider (Cloudflare A records: DNS only / grey cloud):")
		printDNSRecords(cfg)
		fmt.Println("\nThen: dnspanel test --public   and copy links with: dnspanel output")
	} else {
		fmt.Println("\nNext: open the panel, fill Setup (domain + public IP), create the DNS records it shows, then run the Test page.")
	}
}

func printDNSRecords(cfg *Config) {
	for _, r := range dnsRecords(cfg) {
		fmt.Printf("  %-4s %-28s -> %-28s TTL %s  (%s)\n", r.Type, r.Name, r.Value, r.TTL, r.Note)
	}
}

func cmdServe(args []string) {
	p := defaultPaths()
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addPathFlags(fs, &p)
	fs.Parse(args)
	cfg := mustLoad(p)
	if err := ensureKeys(p, cfg); err != nil {
		fatal("keys: %v", err)
	}
	if created, _ := ensureSSHAccounts(cfg); created {
		saveConfig(p.Config, cfg)
		fmt.Println("SSH accounts generated (panel SSH page / dnspanel ssh output)")
	}
	if notes, changed := resolvePortConflicts(cfg); len(notes) > 0 {
		for _, n := range notes {
			fmt.Println("coexistence:", n)
		}
		if changed {
			saveConfig(p.Config, cfg)
		}
	}
	sup := newSupervisor(cfg, p)
	panel := newPanel(sup, cfg, p)
	sup.panel = panel
	sup.startAll()
	if err := panel.start(); err != nil {
		fatal("%v", err)
	}
	fmt.Println("dnspanel", version, "running. Panel:", cfg.PanelListen, "DNS demux:", cfg.DNSListen, "SSH:", cfg.SSHListen)
	go autoUpdateLoop(cfg, p, sup.logf("panel"))
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	fmt.Println("shutting down…")
	sup.shutdown()
}

// internal API client (CLI -> running panel, loopback + token)
func apiCall(p Paths, cfg *Config, method, path string, body any) (map[string]any, error) {
	tok, err := os.ReadFile(p.tokenFile())
	if err != nil {
		return nil, fmt.Errorf("panel not reachable (no internal token): %v", err)
	}
	scheme := "http"
	if cfg.PanelTLS {
		scheme = "https"
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, fmt.Sprintf("%s://%s%s", scheme, dialAddrFor(cfg.PanelListen), path), rd)
	req.Header.Set("X-Internal-Token", strings.TrimSpace(string(tok)))
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 180 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // loopback + token; self-signed by design
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode >= 300 {
		return out, fmt.Errorf("panel API %s: %v", resp.Status, out["error"])
	}
	return out, nil
}

func systemdAvailable() bool {
	if _, err := os.Stat("/etc/systemd/system/dnspanel.service"); err != nil {
		return false
	}
	_, err := exec.LookPath("systemctl")
	return err == nil
}

func cmdServiceControl(action string, args []string) {
	p := defaultPaths()
	fs := flag.NewFlagSet(action, flag.ExitOnError)
	addPathFlags(fs, &p)
	fs.Parse(args)
	if fs.NArg() == 0 {
		if systemdAvailable() {
			c := exec.Command("systemctl", action, "dnspanel")
			c.Stdout, c.Stderr = os.Stdout, os.Stderr
			if err := c.Run(); err != nil {
				fatal("systemctl %s dnspanel: %v", action, err)
			}
			fmt.Println("dnspanel service", action, "done")
			return
		}
		fatal("no systemd unit found. Run foreground with `dnspanel serve`, or install with ./install.sh. Per-service control needs the panel running: dnspanel %s dnstt", action)
	}
	cfg := mustLoad(p)
	_, err := apiCall(p, cfg, "POST", "/api/service", map[string]string{"name": fs.Arg(0), "action": action})
	if err != nil {
		fatal("%v", err)
	}
	fmt.Println(fs.Arg(0), action, "done")
}

func cmdStatus(args []string) {
	p := defaultPaths()
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	addPathFlags(fs, &p)
	asJSON := fs.Bool("json", false, "JSON output")
	fs.Parse(args)
	cfg := mustLoad(p)
	st, err := apiCall(p, cfg, "GET", "/api/status", nil)
	if err != nil {
		if *asJSON {
			fmt.Println(`{"running":false,"error":` + strconv.Quote(err.Error()) + `}`)
			return
		}
		fmt.Println("Panel API not reachable — service may be stopped.")
		fmt.Println("Try: systemctl status dnspanel   or   dnspanel serve")
		fmt.Println("Detail:", err)
		if systemdAvailable() {
			c := exec.Command("systemctl", "status", "dnspanel", "--no-pager")
			c.Stdout, c.Stderr = os.Stdout, os.Stderr
			c.Run()
		}
		return
	}
	if *asJSON {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("dnspanel %s  uptime %s  configured=%v  publicIp=%s\n", st["version"], st["uptime"], st["configured"], st["publicIp"])
	fmt.Printf("dnstt domain: %s   slipstream domain: %s\n", st["dnsttDomain"], st["slipDomain"])
	if svcs, ok := st["services"].([]any); ok {
		for _, s := range svcs {
			m := s.(map[string]any)
			state := "stopped"
			if m["running"] == true {
				state = "running"
			}
			fmt.Printf("  %-12s %-8s uptime=%v restarts=%v %v\n", m["name"], state, m["uptime"], m["restarts"], m["lastErr"])
		}
	}
	if d, ok := st["demux"]; ok {
		fmt.Println("demux:", d)
	}
	if s, ok := st["socks"]; ok {
		fmt.Println("socks:", s)
	}
}

func cmdOutput(args []string) {
	p := defaultPaths()
	fs := flag.NewFlagSet("output", flag.ExitOnError)
	addPathFlags(fs, &p)
	format := fs.String("format", "all", "all|nekoray|slipstreamplus|dnst|raw|json|sub|sub64")
	fs.Parse(args)
	cfg := mustLoad(p)
	ensureKeys(p, cfg)
	fmt.Print(buildOutputs(cfg, p).format(*format))
}

func cmdTest(args []string) {
	p := defaultPaths()
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	addPathFlags(fs, &p)
	public := fs.Bool("public", false, "also test through first public resolver")
	asJSON := fs.Bool("json", false, "JSON output")
	fs.Parse(args)
	cfg := mustLoad(p)
	ensureKeys(p, cfg)
	// Prefer running panel's doctor (services up); fall back to local checks.
	path := "/api/test"
	if *public {
		path += "?public=1"
	}
	var checks []Check
	if res, err := apiCall(p, cfg, "GET", path, nil); err == nil {
		b, _ := json.Marshal(res["checks"])
		json.Unmarshal(b, &checks)
	} else {
		fmt.Println("(panel not reachable — running local checks; end-to-end needs services running)")
		checks = runDoctor(cfg, p, *public, nil)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(checks, "", "  ")
		fmt.Println(string(b))
		return
	}
	failed := 0
	for _, c := range checks {
		mark := map[string]string{"pass": "PASS", "fail": "FAIL", "warn": "WARN", "info": "INFO"}[c.Status]
		if c.Status == "fail" {
			failed++
		}
		ms := ""
		if c.Ms > 0 {
			ms = fmt.Sprintf(" (%d ms)", c.Ms)
		}
		fmt.Printf("[%s] %s%s\n       %s\n", mark, c.Name, ms, c.Detail)
	}
	if failed > 0 {
		fmt.Printf("\n%d check(s) failed. See README troubleshooting.\n", failed)
		os.Exit(1)
	}
	fmt.Println("\nAll critical checks passed.")
}

func cmdLogs(args []string) {
	p := defaultPaths()
	fs := flag.NewFlagSet("logs", flag.ExitOnError)
	addPathFlags(fs, &p)
	n := fs.Int("n", 100, "lines")
	fs.Parse(args)
	name := "panel"
	if fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	cfg := mustLoad(p)
	if res, err := apiCall(p, cfg, "GET", "/api/logs?service="+name, nil); err == nil {
		if lines, ok := res["lines"].([]any); ok {
			start := 0
			if len(lines) > *n {
				start = len(lines) - *n
			}
			for _, l := range lines[start:] {
				fmt.Println(l)
			}
			return
		}
	}
	// fallback: log file
	b, err := os.ReadFile(filepath.Join(p.Log, name+".log"))
	if err != nil {
		fatal("no logs for %s: %v", name, err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > *n {
		lines = lines[len(lines)-*n:]
	}
	fmt.Println(strings.Join(lines, "\n"))
}

func cmdPasswd(args []string) {
	p := defaultPaths()
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	addPathFlags(fs, &p)
	pw := fs.String("password", "", "new password (prompt if empty)")
	fs.Parse(args)
	cfg := mustLoad(p)
	newPw := *pw
	if newPw == "" {
		fmt.Print("New panel password: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		newPw = strings.TrimSpace(line)
	}
	if len(newPw) < 8 {
		fatal("password must be at least 8 characters")
	}
	cfg.PanelPassHash = hashPassword(newPw)
	if err := saveConfig(p.Config, cfg); err != nil {
		fatal("%v", err)
	}
	fmt.Println("Panel password changed. Restart service to apply everywhere: dnspanel restart")
}

func cmdConfig(args []string) {
	p := defaultPaths()
	if len(args) == 0 {
		fatal("usage: dnspanel config show|path|set <key> <value>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("config", flag.ExitOnError)
	addPathFlags(fs, &p)
	fs.Parse(rest)
	switch sub {
	case "path":
		fmt.Println(p.Config)
	case "show":
		cfg := mustLoad(p)
		c := *cfg
		c.PanelPassHash = "(hidden)"
		b, _ := json.MarshalIndent(c, "", "  ")
		fmt.Println(string(b))
	case "set":
		if fs.NArg() < 2 {
			fatal("usage: dnspanel config set <key> <value>  (keys are the JSON field names, e.g. baseDomain, publicIp, mtu, congestion)")
		}
		cfg := mustLoad(p)
		key, val := fs.Arg(0), fs.Arg(1)
		b, _ := json.Marshal(cfg)
		var m map[string]any
		json.Unmarshal(b, &m)
		if _, ok := m[key]; !ok {
			fatal("unknown config key %q (see `dnspanel config show`)", key)
		}
		// type-coerce based on existing value
		switch m[key].(type) {
		case bool:
			m[key] = val == "true" || val == "1" || val == "yes"
		case float64:
			n, err := strconv.Atoi(val)
			if err != nil {
				fatal("%s must be a number", key)
			}
			m[key] = n
		case []any:
			var parts []string
			for _, s := range strings.Split(val, ",") {
				parts = append(parts, strings.TrimSpace(s))
			}
			m[key] = parts
		default:
			m[key] = val
		}
		nb, _ := json.Marshal(m)
		var nc Config
		if err := json.Unmarshal(nb, &nc); err != nil {
			fatal("%v", err)
		}
		// changing baseDomain re-derives empty fields only if domains still derived from old base: clear them
		if key == "baseDomain" {
			nc.DnsttDomain, nc.SlipDomain, nc.DnsttNSHost, nc.SlipNSHost = "", "", "", ""
		}
		if err := saveConfig(p.Config, &nc); err != nil {
			fatal("%v", err)
		}
		fmt.Println(key, "=", val, "saved. Apply with: dnspanel restart")
	default:
		fatal("usage: dnspanel config show|path|set <key> <value>")
	}
}

const systemdUnit = `[Unit]
Description=dnspanel (DNSTT + Slipstream panel)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=dnspanel
Group=dnspanel
ExecStart=/opt/dnspanel/dnspanel serve --config /etc/dnspanel/config.json --data-dir /var/lib/dnspanel --bin-dir /opt/dnspanel/bin --log-dir /var/log/dnspanel
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/etc/dnspanel /var/lib/dnspanel /var/log/dnspanel
LimitNOFILE=65535
# Coexistence: never starve other services (v2ray panel etc.) on the box
MemoryHigh=384M
MemoryMax=512M
CPUQuota=200%
TasksMax=1024
Nice=5

[Install]
WantedBy=multi-user.target
`

const updateServiceUnit = `[Unit]
Description=dnspanel self-update (root helper, triggered by panel request file)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=root
ExecStart=/opt/dnspanel/dnspanel update --root-helper --config /etc/dnspanel/config.json --data-dir /var/lib/dnspanel --bin-dir /opt/dnspanel/bin --log-dir /var/log/dnspanel
Nice=5
MemoryMax=512M
CPUQuota=200%
`

const updatePathUnit = `[Unit]
Description=Watch for dnspanel panel update requests

[Path]
PathChanged=/var/lib/dnspanel/update-request.json
Unit=dnspanel-update.service

[Install]
WantedBy=multi-user.target
`

func cmdInstall(args []string) {
	unitPath := "/etc/systemd/system/dnspanel.service"
	if os.Geteuid() != 0 {
		fatal("install must run as root (sudo)")
	}
	for path, content := range map[string]string{
		unitPath: systemdUnit,
		"/etc/systemd/system/dnspanel-update.service": updateServiceUnit,
		"/etc/systemd/system/dnspanel-update.path":    updatePathUnit,
	} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			fatal("write unit %s: %v", path, err)
		}
		fmt.Println("Wrote", path)
	}
	for _, c := range [][]string{{"systemctl", "daemon-reload"}, {"systemctl", "enable", "dnspanel"}, {"systemctl", "enable", "--now", "dnspanel-update.path"}} {
		cmd := exec.Command(c[0], c[1:]...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			fatal("%v: %v", c, err)
		}
	}
	fmt.Println("Enabled. Start with: systemctl start dnspanel")
}

func cmdUninstall(args []string) {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	purge := fs.Bool("purge", false, "also delete config, keys and logs")
	fs.Parse(args)
	if os.Geteuid() != 0 {
		fatal("uninstall must run as root (sudo)")
	}
	for _, c := range [][]string{{"systemctl", "disable", "--now", "dnspanel"}} {
		cmd := exec.Command(c[0], c[1:]...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.Run()
	}
	exec.Command("systemctl", "disable", "--now", "dnspanel-update.path").Run()
	os.Remove("/etc/systemd/system/dnspanel.service")
	os.Remove("/etc/systemd/system/dnspanel-update.service")
	os.Remove("/etc/systemd/system/dnspanel-update.path")
	exec.Command("systemctl", "daemon-reload").Run()
	os.Remove("/usr/local/bin/dnspanel")
	fmt.Println("Service removed. Program files remain in /opt/dnspanel (delete manually if wanted).")
	if *purge {
		for _, d := range []string{"/etc/dnspanel", "/var/lib/dnspanel", "/var/log/dnspanel", "/opt/dnspanel"} {
			os.RemoveAll(d)
			fmt.Println("deleted", d)
		}
	} else {
		fmt.Println("Config/keys kept in /etc/dnspanel and /var/lib/dnspanel (use --purge to delete).")
	}
}
