package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type SocksServer struct {
	cfg      *Config
	ln       net.Listener
	logf     func(string, ...any)
	closed   atomic.Bool
	conns    atomic.Uint64
	active   atomic.Int64
	bytes    atomic.Uint64
	authFail atomic.Uint64
	wg       sync.WaitGroup
}

func newSocks(cfg *Config, logf func(string, ...any)) *SocksServer {
	return &SocksServer{cfg: cfg, logf: logf}
}

func (s *SocksServer) start() error {
	ln, err := net.Listen("tcp", s.cfg.SocksListen)
	if err != nil {
		return fmt.Errorf("socks listen %s: %w", s.cfg.SocksListen, err)
	}
	s.ln = ln
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				if !s.closed.Load() {
					s.logf("socks accept error: %v", err)
				}
				return
			}
			s.wg.Add(1)
			go func() { defer s.wg.Done(); s.handle(c) }()
		}
	}()
	return nil
}

func (s *SocksServer) stop() {
	s.closed.Store(true)
	if s.ln != nil {
		s.ln.Close()
	}
}

func (s *SocksServer) handle(c net.Conn) {
	defer c.Close()
	s.conns.Add(1)
	s.active.Add(1)
	defer s.active.Add(-1)
	c.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(c)
	// Greeting: VER NMETHODS METHODS
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return
	}
	want := byte(0x00)
	if s.cfg.SocksAuth {
		want = 0x02
	}
	ok := false
	for _, m := range methods {
		if m == want {
			ok = true
		}
	}
	if !ok {
		c.Write([]byte{5, 0xFF})
		return
	}
	c.Write([]byte{5, want})
	if s.cfg.SocksAuth {
		// RFC1929: VER ULEN UNAME PLEN PASSWD
		h := make([]byte, 2)
		if _, err := io.ReadFull(r, h); err != nil || h[0] != 1 {
			return
		}
		user := make([]byte, int(h[1]))
		if _, err := io.ReadFull(r, user); err != nil {
			return
		}
		pl := make([]byte, 1)
		if _, err := io.ReadFull(r, pl); err != nil {
			return
		}
		pass := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(r, pass); err != nil {
			return
		}
		if string(user) != s.cfg.SocksUser || string(pass) != s.cfg.SocksPass {
			s.authFail.Add(1)
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
	}
	// Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(r, req); err != nil || req[0] != 5 {
		return
	}
	cmd, atyp := req[1], req[3]
	var host string
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		s.reply(c, 8) // address type not supported
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb)
	if cmd != 1 { // CONNECT only; UDP ASSOCIATE (3) and BIND (2) unsupported — tunnels are TCP-only
		s.reply(c, 7)
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	up, err := net.DialTimeout("tcp", target, 15*time.Second)
	if err != nil {
		s.reply(c, 5)
		return
	}
	defer up.Close()
	s.reply(c, 0)
	c.SetDeadline(time.Time{})
	done := make(chan struct{}, 2)
	go func() {
		n, _ := io.Copy(up, r)
		s.bytes.Add(uint64(n))
		if tc, ok := up.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(c, up)
		s.bytes.Add(uint64(n))
		if tc, ok := c.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (s *SocksServer) reply(c net.Conn, code byte) {
	c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
}

// socksDial is a client used by self-tests: CONNECT via SOCKS5 (optional auth).
func socksDial(proxyAddr, user, pass, target string, timeout time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(timeout))
	fail := func(e error) (net.Conn, error) { c.Close(); return nil, e }
	if user != "" {
		c.Write([]byte{5, 1, 2})
	} else {
		c.Write([]byte{5, 1, 0})
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil {
		return fail(err)
	}
	if buf[0] != 5 || buf[1] == 0xFF {
		return fail(fmt.Errorf("socks: no acceptable auth method"))
	}
	if buf[1] == 2 {
		msg := []byte{1, byte(len(user))}
		msg = append(msg, user...)
		msg = append(msg, byte(len(pass)))
		msg = append(msg, pass...)
		c.Write(msg)
		if _, err := io.ReadFull(c, buf); err != nil {
			return fail(err)
		}
		if buf[1] != 0 {
			return fail(fmt.Errorf("socks: authentication failed (wrong username/password)"))
		}
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fail(err)
	}
	port, _ := strconv.Atoi(portStr)
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 1)
			req = append(req, ip4...)
		} else {
			req = append(req, 4)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	c.Write(req)
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return fail(err)
	}
	if head[1] != 0 {
		return fail(fmt.Errorf("socks: connect failed, reply code %d", head[1]))
	}
	var skip int
	switch head[3] {
	case 1:
		skip = 4
	case 3:
		lb := make([]byte, 1)
		io.ReadFull(c, lb)
		skip = int(lb[0])
	case 4:
		skip = 16
	}
	io.ReadFull(c, make([]byte, skip+2))
	c.SetDeadline(time.Time{})
	return c, nil
}
