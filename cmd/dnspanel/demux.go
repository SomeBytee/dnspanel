package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// parseQName extracts the first question name from a DNS message.
func parseQName(msg []byte) (string, int, error) {
	if len(msg) < 12 {
		return "", 0, fmt.Errorf("short DNS message")
	}
	qd := binary.BigEndian.Uint16(msg[4:6])
	if qd < 1 {
		return "", 0, fmt.Errorf("no question")
	}
	off := 12
	var labels []string
	for {
		if off >= len(msg) {
			return "", 0, fmt.Errorf("truncated qname")
		}
		l := int(msg[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 != 0 {
			return "", 0, fmt.Errorf("compression pointer in question")
		}
		off++
		if off+l > len(msg) {
			return "", 0, fmt.Errorf("truncated label")
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
		if len(labels) > 64 {
			return "", 0, fmt.Errorf("too many labels")
		}
	}
	return strings.ToLower(strings.Join(labels, ".")), off + 4, nil // +qtype+qclass
}

func suffixMatch(qname, domain string) bool {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	return qname == domain || strings.HasSuffix(qname, "."+domain)
}

// routeFor returns "dnstt", "slipstream" or "" using longest-suffix match.
func routeFor(qname, dnsttDomain, slipDomain string) string {
	best, bestLen := "", -1
	if dnsttDomain != "" && suffixMatch(qname, dnsttDomain) && len(dnsttDomain) > bestLen {
		best, bestLen = "dnstt", len(dnsttDomain)
	}
	if slipDomain != "" && suffixMatch(qname, slipDomain) && len(slipDomain) > bestLen {
		best, bestLen = "slipstream", len(slipDomain)
	}
	return best
}

func refusedResponse(query []byte, qEnd int) []byte {
	if len(query) < 12 || qEnd > len(query) {
		return nil
	}
	resp := make([]byte, qEnd)
	copy(resp, query[:qEnd])
	flags := binary.BigEndian.Uint16(resp[2:4])
	flags |= 0x8000 // QR
	flags &^= 0x000F
	flags |= 5 // REFUSED
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

type Demux struct {
	cfg      *Config
	conn     *net.UDPConn
	logf     func(string, ...any)
	sem      chan struct{}
	wg       sync.WaitGroup
	loopDone chan struct{}
	closed   atomic.Bool
	stats    map[string]*protoStats
	unknown  atomic.Uint64
}

type protoStats struct {
	queries   atomic.Uint64
	responses atomic.Uint64
	bytesIn   atomic.Uint64
	bytesOut  atomic.Uint64
	errors    atomic.Uint64
}

func newDemux(cfg *Config, logf func(string, ...any)) *Demux {
	return &Demux{cfg: cfg, logf: logf, sem: make(chan struct{}, 4096),
		stats: map[string]*protoStats{"dnstt": {}, "slipstream": {}}}
}

func (d *Demux) start() error {
	addr, err := net.ResolveUDPAddr("udp", d.cfg.DNSListen)
	if err != nil {
		return err
	}
	lc := net.ListenConfig{}
	if os.Getenv("DNSPANEL_UDP_REUSE") == "1" {
		// Only for restricted sandboxes where sendto() is blocked and the
		// connected-socket reply fallback needs to rebind the listen port.
		lc.Control = func(network, address string, c syscall.RawConn) error {
			var serr error
			c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			})
			return serr
		}
	}
	pc, err := lc.ListenPacket(context.Background(), "udp", addr.String())
	var conn *net.UDPConn
	if err == nil {
		conn = pc.(*net.UDPConn)
	}
	if err != nil {
		return fmt.Errorf("demux listen %s: %w (if port 53 is taken by systemd-resolved, see README 'Port 53 conflict')", d.cfg.DNSListen, err)
	}
	conn.SetReadBuffer(8 << 20)
	d.conn = conn
	d.loopDone = make(chan struct{})
	go func() { defer close(d.loopDone); d.loop() }()
	return nil
}

func (d *Demux) stop() {
	d.closed.Store(true)
	if d.conn != nil {
		d.conn.Close()
	}
	if d.loopDone != nil {
		<-d.loopDone // handlers finish on their own deadlines; don't block shutdown
	}
}

func (d *Demux) loop() {
	buf := make([]byte, 65535)
	for {
		n, client, err := d.conn.ReadFromUDP(buf)
		if err != nil {
			if !d.closed.Load() {
				d.logf("demux read error: %v", err)
			}
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case d.sem <- struct{}{}:
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				defer func() { <-d.sem }()
				d.handle(pkt, client)
			}()
		default:
			d.logf("demux overloaded, dropping query from %s", client)
		}
	}
}

func (d *Demux) handle(pkt []byte, client *net.UDPAddr) {
	qname, qEnd, err := parseQName(pkt)
	if err != nil {
		d.unknown.Add(1)
		return
	}
	route := routeFor(qname, d.cfg.DnsttDomain, d.cfg.SlipDomain)
	if route == "" {
		d.unknown.Add(1)
		if d.cfg.UnknownSuffix == "refused" {
			if resp := refusedResponse(pkt, qEnd); resp != nil {
				d.replyTo(resp, client)
			}
		}
		return
	}
	backend := d.cfg.DnsttBackend
	if route == "slipstream" {
		backend = d.cfg.SlipBackend
	}
	st := d.stats[route]
	st.queries.Add(1)
	st.bytesIn.Add(uint64(len(pkt)))
	// Per-flow connected socket: response can only come from the right backend
	// and goes back to the original sender — no cross-talk under concurrency.
	baddr, err := net.ResolveUDPAddr("udp", backend)
	if err != nil {
		st.errors.Add(1)
		return
	}
	up, err := net.DialUDP("udp", nil, baddr)
	if err != nil {
		st.errors.Add(1)
		d.logf("demux dial %s backend %s: %v", route, backend, err)
		return
	}
	defer up.Close()
	up.SetReadBuffer(1 << 20)
	up.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := up.Write(pkt); err != nil {
		st.errors.Add(1)
		return
	}
	rbuf := make([]byte, 65535)
	n, err := up.Read(rbuf)
	if err != nil {
		st.errors.Add(1)
		return // backend chose not to answer (normal for some tunnel polls)
	}
	st.responses.Add(1)
	st.bytesOut.Add(uint64(n))
	d.replyTo(rbuf[:n], client)
}

// replyTo sends a DNS response back to the original sender. Primary path is
// WriteToUDP on the listen socket. Some restricted sandboxes block sendto()
// with EPERM while allowing connected sockets; fall back to a short-lived
// connected socket bound (SO_REUSEADDR) to the same local address so the
// source address still matches. On a normal VPS the primary path is used.
func (d *Demux) replyTo(pkt []byte, client *net.UDPAddr) {
	if _, err := d.conn.WriteToUDP(pkt, client); err == nil {
		return
	}
	local := d.conn.LocalAddr().(*net.UDPAddr)
	ip := local.IP
	if ip == nil || ip.IsUnspecified() {
		probe, err := net.DialUDP("udp", nil, client)
		if err != nil {
			return
		}
		ip = probe.LocalAddr().(*net.UDPAddr).IP
		probe.Close()
	}
	dialer := net.Dialer{
		LocalAddr: &net.UDPAddr{IP: ip, Port: local.Port},
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			})
			return serr
		},
	}
	conn, err := dialer.DialContext(context.Background(), "udp", client.String())
	if err != nil {
		d.logf("demux reply fallback dial %s: %v", client, err)
		return
	}
	defer conn.Close()
	if _, err := conn.Write(pkt); err != nil {
		d.logf("demux reply fallback write %s: %v", client, err)
	}
}
