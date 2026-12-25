package main

import (
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// --- coexistence: port validation, occupancy, auto-pick ---
//
// dnspanel is designed to run alongside anything else on the VPS (v2ray
// panels like 3x-ui, xray inbounds, nginx, system sshd, systemd-resolved).
// It never kills, stops or reconfigures other programs. When one of its
// own TCP ports is already taken it picks a free alternative and persists
// it; the only hard requirement is UDP/53 on the public IP, because DNS
// delegation points there.

func parsePort(addr string) (string, int, error) {
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("port %q out of range 1..65535", ps)
	}
	return host, port, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isWildcardHost(host string) bool {
	return host == "" || host == "0.0.0.0" || host == "::"
}

// validateBinds checks port ranges, collisions between dnspanel's own
// binds, and that internal backends stay on loopback.
func (c *Config) validateBinds() error {
	type bind struct{ name, addr, proto string }
	binds := []bind{
		{"dnsListen", c.DNSListen, "udp"},
		{"dnsttBackend", c.DnsttBackend, "udp"},
		{"slipBackend", c.SlipBackend, "udp"},
		{"socksListen", c.SocksListen, "tcp"},
		{"panelListen", c.PanelListen, "tcp"},
	}
	if c.SSHEnabled || c.SSHListen != "" {
		binds = append(binds, bind{"sshListen", c.SSHListen, "tcp"})
	}
	seen := map[string]string{}
	for _, b := range binds {
		host, port, err := parsePort(b.addr)
		if err != nil {
			return fmt.Errorf("%s %q: %v", b.name, b.addr, err)
		}
		key := fmt.Sprintf("%s/%s:%d", b.proto, host, port)
		if prev, dup := seen[key]; dup {
			return fmt.Errorf("%s and %s both bind %s — change one of them", prev, b.name, b.addr)
		}
		seen[key] = b.name
		// Wildcard vs specific-IP on same proto+port also collides.
		for k, prev := range seen {
			if prev == b.name {
				continue
			}
			parts := strings.SplitN(k, "/", 2)
			if parts[0] != b.proto {
				continue
			}
			ph, pp, _ := parsePort(parts[1])
			if pp == port && (isWildcardHost(ph) || isWildcardHost(host)) {
				return fmt.Errorf("%s (%s) and %s (%s) collide on %s/%d — change one of them", prev, parts[1], b.name, b.addr, b.proto, port)
			}
		}
	}
	for _, b := range binds {
		if b.name == "dnsttBackend" || b.name == "slipBackend" {
			host, _, _ := parsePort(b.addr)
			if !isLoopbackHost(host) {
				return fmt.Errorf("%s must be loopback (127.0.0.1) — the demux is the only public DNS entry point; a public backend would bypass it and can clash with other services", b.name)
			}
		}
	}
	return nil
}

// portFree reports whether proto addr can be bound right now.
func portFree(proto, addr string) bool {
	if proto == "udp" {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return false
		}
		c, err := net.ListenUDP("udp", ua)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

var ssUsersRe = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)

// occupantOf best-effort identifies the process holding proto addr via
// `ss -tulpnH`. Returns "" when unknown (no ss, no permission, not found).
func occupantOf(proto, addr string) string {
	host, port, err := parsePort(addr)
	if err != nil {
		return ""
	}
	flag := "-tlnpH"
	if proto == "udp" {
		flag = "-ulnpH"
	}
	out, err := exec.Command("ss", flag).Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		local := fields[4]
		lh, lp, err := parsePort(local)
		if err != nil || lp != port {
			continue
		}
		if !(isWildcardHost(lh) || isWildcardHost(host) || lh == host) {
			continue
		}
		if m := ssUsersRe.FindStringSubmatch(line); m != nil {
			return fmt.Sprintf("%s (pid %s)", m[1], m[2])
		}
		return "another process"
	}
	return ""
}

// pickFreeTCP returns addr with a free port: the preferred port if free,
// else the first free candidate, else a scan upward from preferred.
func pickFreeTCP(host string, preferred int, candidates ...int) (string, bool) {
	try := func(p int) (string, bool) {
		a := net.JoinHostPort(host, strconv.Itoa(p))
		if portFree("tcp", a) {
			return a, p != preferred
		}
		return "", false
	}
	if a, changed := try(preferred); a != "" {
		return a, changed
	}
	for _, p := range candidates {
		if a, _ := try(p); a != "" {
			return a, true
		}
	}
	for p := preferred + 1; p < preferred+200 && p <= 65535; p++ {
		if a, _ := try(p); a != "" {
			return a, true
		}
	}
	// Last resort: ephemeral port on the same host.
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err == nil {
		defer ln.Close()
		return ln.Addr().String(), true
	}
	return net.JoinHostPort(host, strconv.Itoa(preferred)), false
}

func pickFreeUDP(host string, preferred int) (string, bool) {
	for p := preferred; p < preferred+200 && p <= 65535; p++ {
		a := net.JoinHostPort(host, strconv.Itoa(p))
		if portFree("udp", a) {
			return a, p != preferred
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(preferred)), false
}

// resolvePortConflicts makes dnspanel coexist with whatever already runs
// on the box. It only ever changes dnspanel's OWN configured ports, never
// touches other programs, and returns human-readable notes about every
// change/problem. Caller persists cfg if notes mention a change.
//
//   - Demux: wildcard bind + known public IP -> bind the public IP
//     specifically (coexists with systemd-resolved stub 127.0.0.53 and
//     loopback/private DNS). UDP/53 itself cannot move (delegation), so a
//     remaining conflict is reported with the occupant named.
//   - Panel / SSH / SOCKS / backends: auto-pick a free port if taken.
func resolvePortConflicts(cfg *Config) (notes []string, changed bool) {
	// Demux specific-IP bind.
	if host, port, err := parsePort(cfg.DNSListen); err == nil && port == 53 && isWildcardHost(host) && cfg.PublicIP != "" {
		candidate := net.JoinHostPort(cfg.PublicIP, "53")
		if portFree("udp", candidate) {
			cfg.DNSListen = candidate
			changed = true
			notes = append(notes, fmt.Sprintf("DNS demux binds %s specifically (not wildcard) so it coexists with systemd-resolved/other local DNS", candidate))
		}
	}
	if !portFree("udp", cfg.DNSListen) {
		occ := occupantOf("udp", cfg.DNSListen)
		if occ == "" {
			occ = "another process"
		}
		notes = append(notes, fmt.Sprintf("WARNING: UDP %s is already held by %s. DNS delegation needs UDP/53 on the public IP, so dnspanel cannot move this port. Options: bind a different public IP (dnsListen), or move/stop that other DNS service yourself — dnspanel will not touch it. The panel and SSH still work; DNS tunnels will not until UDP/53 is free on %s.", cfg.DNSListen, occ, cfg.DNSListen))
	}
	// TCP services: auto-pick.
	tcpFix := func(name string, addr *string, candidates ...int) {
		host, port, err := parsePort(*addr)
		if err != nil || portFree("tcp", *addr) {
			return
		}
		occ := occupantOf("tcp", *addr)
		if occ == "" {
			occ = "another process"
		}
		na, _ := pickFreeTCP(host, port, candidates...)
		notes = append(notes, fmt.Sprintf("%s port %s was taken by %s — dnspanel moved itself to %s (other program untouched)", name, *addr, occ, na))
		*addr = na
		changed = true
	}
	tcpFix("panel", &cfg.PanelListen, 18444, 18445, 28443, 38443)
	if cfg.SSHEnabled {
		tcpFix("ssh", &cfg.SSHListen, 2223, 22022, 2022, 22222)
	}
	tcpFix("socks", &cfg.SocksListen, 18081, 18082, 28080)
	// UDP backends (loopback): auto-pick.
	udpFix := func(name string, addr *string) {
		host, port, err := parsePort(*addr)
		if err != nil || portFree("udp", *addr) {
			return
		}
		occ := occupantOf("udp", *addr)
		if occ == "" {
			occ = "another process"
		}
		na, _ := pickFreeUDP(host, port+1)
		notes = append(notes, fmt.Sprintf("%s backend %s was taken by %s — dnspanel moved itself to %s", name, *addr, occ, na))
		*addr = na
		changed = true
	}
	udpFix("dnstt", &cfg.DnsttBackend)
	udpFix("slipstream", &cfg.SlipBackend)
	return notes, changed
}

// firewallPorts lists public binds as "53/udp" style strings for ufw.
// Loopback-only binds are excluded.
func firewallPorts(cfg *Config) []string {
	var out []string
	add := func(proto, addr string) {
		host, port, err := parsePort(addr)
		if err != nil || isLoopbackHost(host) {
			return
		}
		out = append(out, fmt.Sprintf("%d/%s", port, proto))
	}
	add("udp", cfg.DNSListen)
	add("tcp", cfg.PanelListen)
	if cfg.SSHEnabled {
		add("tcp", cfg.SSHListen)
	}
	return out
}

// dialAddrFor returns a locally-dialable address for a listen addr:
// wildcard becomes 127.0.0.1, specific IP stays as-is.
func dialAddrFor(listen string) string {
	host, port, err := parsePort(listen)
	if err != nil {
		return listen
	}
	if isWildcardHost(host) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}
