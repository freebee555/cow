package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSocksUDPPacketCodec(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		port    uint16
		payload []byte
	}{
		{"IPv4", "8.8.8.8", 53, []byte("dns-query")},
		{"IPv6", "2001:4860:4860::8888", 443, []byte("quic-initial")},
		{"Domain", "dns.google", 853, []byte("hello-udp")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkt, err := encodeSocksUDPPacket(tc.host, tc.port, tc.payload)
			if err != nil {
				t.Fatalf("encode failed: %v", err)
			}
			host, port, payload, err := parseSocksUDPPacket(pkt)
			if err != nil {
				t.Fatalf("parse failed: %v", err)
			}
			if host != tc.host || port != tc.port || !bytes.Equal(payload, tc.payload) {
				t.Fatalf("roundtrip = (%q, %d, %q), want (%q, %d, %q)",
					host, port, payload, tc.host, tc.port, tc.payload)
			}
		})
	}

	invalid := [][]byte{
		{0, 0, 0},                             // too short
		{1, 0, 0, 1, 1, 2, 3, 4, 0, 53},       // bad RSV
		{0, 0, 1, 1, 1, 2, 3, 4, 0, 53},       // non-zero FRAG
		{0, 0, 0, 1, 1, 2, 3, 4, 0, 0},        // zero port
		{0, 0, 0, 3, 0, 0, 53},                // empty domain
		{0, 0, 0, 9, 1, 2, 3, 4, 0, 53},       // bad ATYP
		{0, 0, 0, 4, 0, 0, 0, 0, 0, 53},       // truncated IPv6
		{0, 0, 0, 3, 5, 'a', 'b', 'c', 0, 53}, // truncated domain
		{0, 0, 0, 1, 127, 0, 0, 1},            // truncated IPv4
	}
	for i, pkt := range invalid {
		if _, _, _, err := parseSocksUDPPacket(pkt); err == nil {
			t.Errorf("invalid case %d unexpectedly succeeded", i)
		}
	}
}

func TestSocksParentUDPAssociateHandshake(t *testing.T) {
	t.Run("substitutes wildcard 0.0.0.0 with parent host", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		go func() {
			buf := make([]byte, 3)
			io.ReadFull(s, buf)
			s.Write([]byte{0x05, 0x00})
			req := make([]byte, 10)
			io.ReadFull(s, req)
			if req[1] != 0x03 {
				return
			}
			// Reply 0.0.0.0:19001
			s.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0x4a, 0x39})
		}()

		sp := newSocksParent("10.20.30.40:1080")
		host, port, err := socksParentUDPAssociateHandshake(c, sp)
		if err != nil {
			t.Fatalf("handshake failed: %v", err)
		}
		if host != "10.20.30.40" || port != 19001 {
			t.Fatalf("got (%q, %d), want (10.20.30.40, 19001)", host, port)
		}
	})

	t.Run("RFC 1929 auth + IPv6 BND.ADDR", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		go func() {
			buf := make([]byte, 4)
			io.ReadFull(s, buf)
			s.Write([]byte{0x05, 0x02})
			var hdr [2]byte
			io.ReadFull(s, hdr[:])
			u := make([]byte, hdr[1])
			io.ReadFull(s, u)
			var plen [1]byte
			io.ReadFull(s, plen[:])
			p := make([]byte, plen[0])
			io.ReadFull(s, p)
			if string(u) == "u" && string(p) == "p" {
				s.Write([]byte{0x01, 0x00})
			} else {
				s.Write([]byte{0x01, 0x01})
				return
			}
			req := make([]byte, 10)
			io.ReadFull(s, req)
			ip6 := net.ParseIP("2001:db8::1").To16()
			rep := append([]byte{0x05, 0x00, 0x00, 0x04}, ip6...)
			rep = append(rep, 0x10, 0x00) // port 4096
			s.Write(rep)
		}()

		sp := newSocksParentWithAuth("127.0.0.1:1080", "u", "p")
		host, port, err := socksParentUDPAssociateHandshake(c, sp)
		if err != nil {
			t.Fatalf("handshake failed: %v", err)
		}
		if host != "2001:db8::1" || port != 4096 {
			t.Fatalf("got (%q, %d), want (2001:db8::1, 4096)", host, port)
		}
	})
}

// In-memory PacketConn network for race-tested UDP Associate tests without loopback TCP/UDP perms.
type memDatagram struct {
	data []byte
	from *net.UDPAddr
}

type memUDPNet struct {
	mu    sync.Mutex
	conns map[string]*memPacketConn
	next  int
}

func newMemUDPNet() *memUDPNet {
	return &memUDPNet{conns: make(map[string]*memPacketConn)}
}

func (m *memUDPNet) bind(ip string, port int) *memPacketConn {
	m.mu.Lock()
	defer m.mu.Unlock()
	if port == 0 {
		m.next++
		port = 30000 + m.next
	}
	if ip == "" {
		ip = "127.0.0.1"
	}
	addr := &net.UDPAddr{IP: net.ParseIP(ip), Port: port}
	pc := &memPacketConn{
		net:     m,
		addr:    addr,
		recvCh:  make(chan memDatagram, 16),
		closeCh: make(chan struct{}),
	}
	m.conns[addr.String()] = pc
	return pc
}

type memPacketConn struct {
	net     *memUDPNet
	addr    *net.UDPAddr
	recvCh  chan memDatagram
	closeCh chan struct{}
	closed  atomic.Bool
	once    sync.Once
}

func (c *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closeCh:
		return 0, nil, net.ErrClosed
	case dg := <-c.recvCh:
		n := copy(p, dg.data)
		return n, dg.from, nil
	}
}

func (c *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.net.mu.Lock()
	dst := c.net.conns[addr.String()]
	c.net.mu.Unlock()
	if dst == nil || dst.closed.Load() {
		return len(p), nil
	}
	cp := append([]byte(nil), p...)
	select {
	case dst.recvCh <- memDatagram{data: cp, from: c.addr}:
	case <-dst.closeCh:
	}
	return len(p), nil
}

func (c *memPacketConn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
		c.net.mu.Lock()
		delete(c.net.conns, c.addr.String())
		c.net.mu.Unlock()
	})
	return nil
}

func (c *memPacketConn) LocalAddr() net.Addr              { return c.addr }
func (c *memPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *memPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestSocksUDPSessionRelay(t *testing.T) {
	origParent := parentProxy
	origSS := siteStat
	origConfig := config
	defer func() {
		parentProxy = origParent
		siteStat = origSS
		config = origConfig
	}()

	initConfig("")
	siteStat = newSiteStat()
	siteStat.load("")

	mnet := newMemUDPNet()
	clientCtrlSrv, clientCtrlCli := net.Pipe()
	proxyClientUDP := mnet.bind("127.0.0.1", 0)
	clientAppUDP := mnet.bind("192.168.10.2", 40001)
	rogueUDP := mnet.bind("192.168.10.99", 40002)
	directTargetUDP := mnet.bind("93.184.216.34", 5353)
	upstreamRelayUDP := mnet.bind("10.0.0.2", 10800)

	// Echo direct UDP target
	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := directTargetUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			directTargetUDP.WriteTo(append([]byte("direct:"), buf[:n]...), from)
		}
	}()

	// Mock upstream SOCKS5 UDP relay
	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := upstreamRelayUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			host, port, payload, err := parseSocksUDPPacket(buf[:n])
			if err != nil {
				continue
			}
			replyPkt, _ := encodeSocksUDPPacket(host, port, append([]byte("proxy:"), payload...))
			upstreamRelayUDP.WriteTo(replyPkt, from)
		}
	}()

	upstreamCtrlSrv, upstreamCtrlCli := net.Pipe()
	defer upstreamCtrlCli.Close()
	parentProxy = &backupParentPool{
		parent: []ParentWithFail{{ParentProxy: newSocksParent("10.0.0.2:1080")}},
	}

	sess := newSocksUDPSession(clientCtrlSrv, proxyClientUDP, net.ParseIP("192.168.10.2"))
	sess.listenPacket = func(network, address string) (net.PacketConn, error) {
		return mnet.bind("127.0.0.1", 0), nil
	}
	sess.resolveUDP = func(host string, port uint16) (net.Addr, error) {
		ip := net.ParseIP(host)
		if ip == nil {
			return nil, fmt.Errorf("unexpected non-IP in test: %s", host)
		}
		return &net.UDPAddr{IP: ip, Port: int(port)}, nil
	}
	sess.associateParent = func() (*socksUDPAssoc, error) {
		return &socksUDPAssoc{
			ctrlConn:  upstreamCtrlSrv,
			relayAddr: upstreamRelayUDP.addr,
			parent:    newSocksParent("10.0.0.2:1080"),
		}, nil
	}

	sessDone := make(chan struct{})
	go func() {
		defer close(sessDone)
		sess.run()
	}()

	// 1. Rogue IP packet should be dropped (does not hijack clientAddr or reach target)
	roguePkt, _ := encodeSocksUDPPacket("93.184.216.34", 5353, []byte("spoof"))
	rogueUDP.WriteTo(roguePkt, proxyClientUDP.addr)

	// 2. Direct UDP relay
	pkt1, _ := encodeSocksUDPPacket("93.184.216.34", 5353, []byte("ping"))
	if _, err := clientAppUDP.WriteTo(pkt1, proxyClientUDP.addr); err != nil {
		t.Fatalf("client write direct: %v", err)
	}
	buf := make([]byte, 1024)
	n, _, err := clientAppUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client read direct: %v", err)
	}
	h, p, pay, err := parseSocksUDPPacket(buf[:n])
	if err != nil || h != "93.184.216.34" || p != 5353 || string(pay) != "direct:ping" {
		t.Fatalf("direct reply = (%q, %d, %q, %v)", h, p, string(pay), err)
	}

	// 3. Blocked domain UDP relay -> routed through upstream SOCKS5 UDP relay
	pkt2, _ := encodeSocksUDPPacket("youtube.com", 443, []byte("quic"))
	if _, err := clientAppUDP.WriteTo(pkt2, proxyClientUDP.addr); err != nil {
		t.Fatalf("client write blocked: %v", err)
	}
	n, _, err = clientAppUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client read blocked: %v", err)
	}
	h, p, pay, err = parseSocksUDPPacket(buf[:n])
	if err != nil || h != "youtube.com" || p != 443 || string(pay) != "proxy:quic" {
		t.Fatalf("proxy reply = (%q, %d, %q, %v)", h, p, string(pay), err)
	}

	// 4. Closing TCP control connection shuts down the entire UDP session cleanly
	clientCtrlCli.Close()
	select {
	case <-sessDone:
	case <-time.After(2 * time.Second):
		t.Fatal("socksUDPSession did not exit after TCP control connection closed")
	}

	// Verify upstream control conn was closed on teardown
	if _, err := upstreamCtrlCli.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("expected upstream ctrl conn closed, got %v", err)
	}

	clientAppUDP.Close()
	rogueUDP.Close()
	directTargetUDP.Close()
	upstreamRelayUDP.Close()
	_ = strconv.Itoa(0)
}
