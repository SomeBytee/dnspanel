package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func dnsMsg(name string, qtype uint16) []byte {
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x1234)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	msg := append([]byte{}, hdr...)
	for _, l := range strings.Split(name, ".") {
		msg = append(msg, byte(len(l)))
		msg = append(msg, l...)
	}
	msg = append(msg, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	return append(msg, tail[:]...)
}

func TestParseQNameAndRoute(t *testing.T) {
	q, end, err := parseQName(dnsMsg("AbC123.t.Example.COM", 16))
	if err != nil || q != "abc123.t.example.com" || end <= 12 {
		t.Fatalf("parse: %q %d %v", q, end, err)
	}
	cases := map[string]string{
		"x.t.example.com": "dnstt", "t.example.com": "dnstt",
		"y.s.example.com": "slipstream", "s.example.com": "slipstream",
		"example.com": "", "evilt.example.com": "", "t.example.com.evil.com": "",
		"xt.example.com": "",
	}
	for name, want := range cases {
		if got := routeFor(name, "t.example.com", "s.example.com"); got != want {
			t.Errorf("route %s = %q want %q", name, got, want)
		}
	}
	// longest suffix wins
	if got := routeFor("a.b.example.com", "example.com", "b.example.com"); got != "slipstream" {
		t.Errorf("longest suffix: %q", got)
	}
	if _, _, err := parseQName([]byte{1, 2}); err == nil {
		t.Error("short message should fail")
	}
	resp := refusedResponse(dnsMsg("x.other.com", 1), 29)
	if resp == nil || binary.BigEndian.Uint16(resp[2:4])&0xF != 5 {
		t.Error("refused response rcode")
	}
}

func TestDemuxRoutingConcurrency(t *testing.T) {
	t.Setenv("DNSPANEL_UDP_REUSE", "1")
	// fake backends echo their identity
	mkBackend := func(tag string) (*net.UDPConn, string) {
		lc := net.ListenConfig{Control: func(network, address string, rc syscall.RawConn) error {
			var serr error
			rc.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			})
			return serr
		}}
		pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
		c, _ := pc.(*net.UDPConn)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 4096)
			for {
				n, addr, err := c.ReadFromUDP(buf)
				if err != nil {
					return
				}
				q, _, _ := parseQName(buf[:n])
				// reply via connected reuse socket (sandbox blocks sendto)
				dialer := net.Dialer{LocalAddr: c.LocalAddr(),
					Control: func(network, address string, rc syscall.RawConn) error {
						var serr error
						rc.Control(func(fd uintptr) {
							serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
						})
						return serr
					}}
				rc, err := dialer.Dial("udp", addr.String())
				if err == nil {
					rc.Write([]byte(tag + ":" + q))
					rc.Close()
				}
			}
		}()
		return c, c.LocalAddr().String()
	}
	b1, a1 := mkBackend("DNSTT")
	defer b1.Close()
	b2, a2 := mkBackend("SLIP")
	defer b2.Close()
	cfg := defaultConfig()
	cfg.DNSListen = "127.0.0.1:0"
	// pick a free UDP port
	tmp, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	port := tmp.LocalAddr().(*net.UDPAddr).Port
	tmp.Close()
	cfg.DNSListen = fmt.Sprintf("127.0.0.1:%d", port)
	cfg.DnsttDomain, cfg.SlipDomain = "t.example.com", "s.example.com"
	cfg.DnsttBackend, cfg.SlipBackend = a1, a2
	d := newDemux(cfg, func(f string, a ...any) { t.Logf(f, a...) })
	if err := d.start(); err != nil {
		t.Fatal(err)
	}
	defer d.stop()
	errs := make(chan error, 100)
	for i := 0; i < 25; i++ {
		go func(i int) {
			for _, tc := range []struct{ name, want string }{
				{fmt.Sprintf("q%d.t.example.com", i), "DNSTT:"},
				{fmt.Sprintf("q%d.s.example.com", i), "SLIP:"},
			} {
				// DNS clients retransmit; do the same (sandbox reuse-socket
				// fallback can occasionally swallow a packet).
				var lastErr error
				ok := false
				for attempt := 0; attempt < 4 && !ok; attempt++ {
					c, err := net.Dial("udp", cfg.DNSListen)
					if err != nil {
						lastErr = err
						continue
					}
					c.SetDeadline(time.Now().Add(3 * time.Second))
					c.Write(dnsMsg(tc.name, 16))
					buf := make([]byte, 4096)
					n, err := c.Read(buf)
					c.Close()
					if err == nil && strings.HasPrefix(string(buf[:n]), tc.want) && strings.Contains(string(buf[:n]), tc.name) {
						ok = true
					} else {
						lastErr = fmt.Errorf("%s -> %q err %v", tc.name, buf[:n], err)
					}
				}
				if !ok {
					errs <- lastErr
					return
				}
			}
			errs <- nil
		}(i)
	}
	for i := 0; i < 25; i++ {
		if err := <-errs; err != nil {
			t.Logf("stats dnstt q=%d r=%d e=%d slip q=%d r=%d e=%d unknown=%d",
				d.stats["dnstt"].queries.Load(), d.stats["dnstt"].responses.Load(), d.stats["dnstt"].errors.Load(),
				d.stats["slipstream"].queries.Load(), d.stats["slipstream"].responses.Load(), d.stats["slipstream"].errors.Load(), d.unknown.Load())
			t.Fatal(err)
		}
	}
	// unknown suffix gets REFUSED
	c, _ := net.Dial("udp", cfg.DNSListen)
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write(dnsMsg("www.other.com", 1))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil || binary.BigEndian.Uint16(buf[2:4])&0xF != 5 || n < 12 {
		t.Fatalf("unknown suffix: n=%d err=%v", n, err)
	}
}

func TestSocksAuthAndConnect(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { io.Copy(c, c); c.Close() }(c)
		}
	}()
	cfg := defaultConfig()
	cfg.SocksListen = "127.0.0.1:0"
	tmp, _ := net.Listen("tcp", "127.0.0.1:0")
	port := tmp.Addr().(*net.TCPAddr).Port
	tmp.Close()
	cfg.SocksListen = fmt.Sprintf("127.0.0.1:%d", port)
	cfg.SocksUser, cfg.SocksPass = "alice", "s3cret"
	s := newSocks(cfg, func(string, ...any) {})
	if err := s.start(); err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	// domain form (localhost) + correct auth
	conn, err := socksDial(cfg.SocksListen, "alice", "s3cret", "localhost:"+fmt.Sprint(echo.Addr().(*net.TCPAddr).Port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("hello"))
	buf := make([]byte, 5)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo: %q %v", buf, err)
	}
	conn.Close()
	// IPv4 form
	conn, err = socksDial(cfg.SocksListen, "alice", "s3cret", echo.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	// wrong password rejected
	if _, err := socksDial(cfg.SocksListen, "alice", "wrong", echo.Addr().String(), 5*time.Second); err == nil {
		t.Fatal("wrong password accepted")
	}
	// UDP ASSOCIATE cleanly refused (cmd=3)
	raw, _ := net.Dial("tcp", cfg.SocksListen)
	raw.Write([]byte{5, 1, 2})
	raw.Read(make([]byte, 2))
	raw.Write([]byte{1, 5, 'a', 'l', 'i', 'c', 'e', 6, 's', '3', 'c', 'r', 'e', 't'})
	raw.Read(make([]byte, 2))
	raw.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	reply := make([]byte, 10)
	raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	io.ReadFull(raw, reply)
	raw.Close()
	if reply[1] != 7 {
		t.Fatalf("UDP associate reply code = %d, want 7", reply[1])
	}
}

func TestPasswordHashing(t *testing.T) {
	h := hashPassword("correct horse")
	if !verifyPassword("correct horse", h) || verifyPassword("wrong", h) {
		t.Fatal("pbkdf2 verify")
	}
	if hashPassword("correct horse") == h {
		t.Fatal("salt not random")
	}
}

func TestConfigValidation(t *testing.T) {
	c := defaultConfig()
	c.BaseDomain = "example.com"
	c.SocksUser, c.SocksPass = "u", "p"
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	if c.DnsttDomain != "t.example.com" || c.SlipNSHost != "sns.example.com" {
		t.Fatalf("derived: %+v", c)
	}
	c.SlipDomain = c.DnsttDomain
	if err := c.validate(); err == nil {
		t.Fatal("same domain should fail")
	}
	c2 := defaultConfig()
	c2.SocksListen = "0.0.0.0:1080"
	c2.SocksUser, c2.SocksPass = "u", "p"
	if err := c2.validate(); err == nil {
		t.Fatal("public socks should fail")
	}
	c3 := defaultConfig()
	c3.PanelTLS = false
	c3.SocksUser, c3.SocksPass = "u", "p"
	if err := c3.validate(); err == nil {
		t.Fatal("public plain-http panel should fail")
	}
}

func TestLinkFormats(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Config: filepath.Join(dir, "config.json"), Data: dir, Bin: dir, Log: dir}
	cfg := defaultConfig()
	cfg.BaseDomain = "example.com"
	cfg.PublicIP = "203.0.113.7"
	cfg.SocksUser, cfg.SocksPass = "alice", "s3cret"
	cfg.applyBaseDomain()
	if err := ensureKeys(p, cfg); err != nil {
		t.Fatal(err)
	}
	pub := dnsttPubkey(p)
	if len(pub) != 64 {
		t.Fatalf("pubkey len %d", len(pub))
	}
	out := buildOutputs(cfg, p)
	nek := strings.Join(out.Groups[0].Links, "\n")
	for _, want := range []string{
		"dnstt://t.example.com?pubkey=" + pub + "&resolver=8.8.8.8:53&type=udp&insecure=1&socksUsername=alice&socksPassword=s3cret#",
		"type=doh", "type=dot",
		"slipstream://alice:s3cret@s.example.com?resolver=8.8.8.8:53,1.1.1.1:53&cc=bbr&keepAlive=400&insecure=1#",
		"authoritative=1", "resolver=203.0.113.7:53",
	} {
		if !strings.Contains(nek, want) {
			t.Errorf("nekoray links missing %q\n%s", want, nek)
		}
	}
	sp := strings.Join(out.Groups[1].Links, "\n")
	if !strings.Contains(sp, "DNSTT://"+pub+"@t.example.com:53?dns=8.8.8.8#") ||
		!strings.Contains(sp, "SLIPSTREAM://alice:s3cret@s.example.com:53?dns=8.8.8.8,1.1.1.1#") {
		t.Errorf("slipstreamplus links:\n%s", sp)
	}
	ds := strings.Join(out.Groups[2].Links, "\n")
	if !strings.Contains(ds, "dnst://t.example.com/dnstt/socks?pubkey="+pub) ||
		!strings.Contains(ds, "dnst://s.example.com/slipstream/socks?") || !strings.Contains(ds, "cert=") {
		t.Errorf("dnst links:\n%s", ds)
	}
	raw := strings.Join(out.RawCommands, "\n")
	if !strings.Contains(raw, "dnstt-client -udp 8.8.8.8:53 -pubkey "+pub+" t.example.com 127.0.0.1:7000") ||
		!strings.Contains(raw, "slipstream-client --domain s.example.com --resolver 8.8.8.8:53") ||
		!strings.Contains(raw, "--authoritative 203.0.113.7:53") {
		t.Errorf("raw commands:\n%s", raw)
	}
	if !strings.Contains(out.format("sub"), "dnstt://") || len(out.SubscriptionB64) < 100 {
		t.Error("subscription")
	}
	recs := dnsRecords(cfg)
	if len(recs) != 4 || recs[0].Name != "tns.example.com" || recs[1].Value != "tns.example.com" {
		t.Errorf("records: %+v", recs)
	}
	// key files are 0600
	st, _ := os.Stat(p.dnsttPriv())
	if st.Mode().Perm() != 0o600 {
		t.Errorf("privkey mode %v", st.Mode().Perm())
	}
}
