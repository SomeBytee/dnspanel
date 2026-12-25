package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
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
	// systemd-resolved stub
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil && strings.Contains(string(b), "127.0.0.53") {
		add(mkCheck("systemd-resolved", "warn", "stub resolver 127.0.0.53 detected; if demux cannot bind :53 see README 'Port 53 conflict' (DNSStubListener=no)"))
	} else {
		add(mkCheck("systemd-resolved", "pass", "no 127.0.0.53 stub in /etc/resolv.conf"))
	}
	// ports (only meaningful when supervisor not running them)
	if sup == nil {
		for _, a := range []struct{ name, addr, proto string }{
			{"dns port", cfg.DNSListen, "udp"}, {"panel port", cfg.PanelListen, "tcp"}} {
			if a.proto == "udp" {
				ua, _ := net.ResolveUDPAddr("udp", a.addr)
				c, err := net.ListenUDP("udp", ua)
				if err != nil {
					add(mkCheck(a.name+" "+a.addr, "warn", "in use (may be dnspanel itself): "+err.Error()))
				} else {
					c.Close()
					add(mkCheck(a.name+" "+a.addr, "pass", "free"))
				}
			} else {
				ln, err := net.Listen("tcp", a.addr)
				if err != nil {
					add(mkCheck(a.name+" "+a.addr, "warn", "in use (may be dnspanel itself): "+err.Error()))
				} else {
					ln.Close()
					add(mkCheck(a.name+" "+a.addr, "pass", "free"))
				}
			}
		}
	} else {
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
	// end-to-end local (through demux)
	_, dnsPort, _ := splitHostPort(cfg.DNSListen)
	localDemux := "127.0.0.1:" + dnsPort
	add(e2eTest(cfg, p, "dnstt", localDemux, false, 45*time.Second))
	add(e2eTest(cfg, p, "slipstream", localDemux, true, 45*time.Second))
	if public && len(cfg.Resolvers) > 0 {
		add(e2eTest(cfg, p, "dnstt", cfg.Resolvers[0], false, 90*time.Second))
		add(e2eTest(cfg, p, "slipstream", cfg.Resolvers[0], false, 90*time.Second))
	}
	_ = filepath.Join // keep import if unused on some builds
	return checks
}
