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

	sess := newSocksUDPSession(clientCtrlSrv, proxyClientUDP, net.ParseIP("192.168.10.2"), 0)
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

func TestSocksUDPPortRestrictionAndAlwaysProxy(t *testing.T) {
	origParent := parentProxy
	origSS := siteStat
	origConfig := config
	defer func() {
		parentProxy = origParent
		siteStat = origSS
		config = origConfig
	}()

	initConfig("")
	configParser{}.ParseUDPAllowedPort("53, 443")
	siteStat = newSiteStat()
	siteStat.load("")

	mnet := newMemUDPNet()
	clientCtrlSrv, clientCtrlCli := net.Pipe()
	defer clientCtrlCli.Close()

	proxyClientUDP := mnet.bind("127.0.0.1", 0)
	clientAppUDP := mnet.bind("192.168.10.2", 40010)
	forbiddenDirectTarget := mnet.bind("93.184.216.34", 11211)
	allowedDirectTarget := mnet.bind("93.184.216.34", 53)
	upstreamRelayUDP := mnet.bind("10.0.0.2", 10800)

	var dnsLookups atomic.Int32
	var upstreamInits atomic.Int32
	var forbiddenReceived atomic.Int32

	go func() {
		buf := make([]byte, 1024)
		for {
			_, _, err := forbiddenDirectTarget.ReadFrom(buf)
			if err != nil {
				return
			}
			forbiddenReceived.Add(1)
		}
	}()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := allowedDirectTarget.ReadFrom(buf)
			if err != nil {
				return
			}
			allowedDirectTarget.WriteTo(append([]byte("ok:"), buf[:n]...), from)
		}
	}()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := upstreamRelayUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			h, p, pay, err := parseSocksUDPPacket(buf[:n])
			if err != nil {
				continue
			}
			rep, _ := encodeSocksUDPPacket(h, p, append([]byte("up:"), pay...))
			upstreamRelayUDP.WriteTo(rep, from)
		}
	}()

	upstreamCtrlSrv, upstreamCtrlCli := net.Pipe()
	defer upstreamCtrlCli.Close()
	parentProxy = &backupParentPool{
		parent: []ParentWithFail{{ParentProxy: newSocksParent("10.0.0.2:1080")}},
	}

	sess := newSocksUDPSession(clientCtrlSrv, proxyClientUDP, net.ParseIP("192.168.10.2"), 0)
	sess.listenPacket = func(network, address string) (net.PacketConn, error) {
		return mnet.bind("127.0.0.1", 0), nil
	}
	sess.resolveUDP = func(host string, port uint16) (net.Addr, error) {
		dnsLookups.Add(1)
		return &net.UDPAddr{IP: net.ParseIP(host), Port: int(port)}, nil
	}
	sess.associateParent = func() (*socksUDPAssoc, error) {
		upstreamInits.Add(1)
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

	// 1. Disallowed port on direct target -> dropped BEFORE DNS/direct send
	pktDeniedDirect, _ := encodeSocksUDPPacket("93.184.216.34", 11211, []byte("stats"))
	clientAppUDP.WriteTo(pktDeniedDirect, proxyClientUDP.addr)

	// 2. Disallowed port on blocked site -> dropped BEFORE upstream associate/send
	pktDeniedProxy, _ := encodeSocksUDPPacket("youtube.com", 8080, []byte("blocked-udp"))
	clientAppUDP.WriteTo(pktDeniedProxy, proxyClientUDP.addr)

	// 3. Allowed port 53 -> works cleanly (proves previous packets were already processed sequentially)
	pktAllowed, _ := encodeSocksUDPPacket("93.184.216.34", 53, []byte("dns"))
	clientAppUDP.WriteTo(pktAllowed, proxyClientUDP.addr)

	buf := make([]byte, 1024)
	n, _, err := clientAppUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read allowed reply: %v", err)
	}
	_, p, pay, err := parseSocksUDPPacket(buf[:n])
	if err != nil || p != 53 || string(pay) != "ok:dns" {
		t.Fatalf("unexpected reply: port=%d pay=%q err=%v", p, string(pay), err)
	}

	if dnsLookups.Load() != 1 {
		t.Errorf("expected exactly 1 DNS lookup (for allowed port 53), got %d", dnsLookups.Load())
	}
	if upstreamInits.Load() != 0 {
		t.Errorf("expected 0 upstream associations for denied port, got %d", upstreamInits.Load())
	}
	if forbiddenReceived.Load() != 0 {
		t.Errorf("expected 0 packets to forbidden port 11211, got %d", forbiddenReceived.Load())
	}

	// 4. alwaysProxy = true with empty parentProxy -> NEVER fall back to direct!
	config.AlwaysProxy = true
	parentProxy = &backupParentPool{}
	dnsBefore := dnsLookups.Load()

	pktAlwaysProxyNoParent, _ := encodeSocksUDPPacket("93.184.216.34", 53, []byte("must-not-leak-direct"))
	clientAppUDP.WriteTo(pktAlwaysProxyNoParent, proxyClientUDP.addr)

	// Wait briefly to confirm nothing arrived on direct target
	replyCh := make(chan struct{}, 1)
	go func() {
		b := make([]byte, 1024)
		if n, _, err := clientAppUDP.ReadFrom(b); err == nil && n > 0 {
			replyCh <- struct{}{}
		}
	}()
	select {
	case <-replyCh:
		t.Fatal("alwaysProxy with empty parent leaked packet to direct UDP")
	case <-time.After(60 * time.Millisecond):
	}
	if dnsLookups.Load() != dnsBefore {
		t.Errorf("expected no DNS resolution when alwaysProxy has no parent proxy, got %d lookups", dnsLookups.Load()-dnsBefore)
	}

	clientCtrlCli.Close()
	<-sessDone
	clientAppUDP.Close()
	forbiddenDirectTarget.Close()
	allowedDirectTarget.Close()
	upstreamRelayUDP.Close()
}

func TestSocksUDPClientPortPinningAndSourceValidation(t *testing.T) {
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
	defer clientCtrlCli.Close()

	proxyClientUDP := mnet.bind("127.0.0.1", 0)
	clientPort1 := mnet.bind("192.168.10.5", 41001)
	clientPort2 := mnet.bind("192.168.10.5", 41002) // same IP, different port!
	directTarget := mnet.bind("93.184.216.34", 443)
	unsolicitedDirect := mnet.bind("93.184.216.99", 443)
	wrongPortDirect := mnet.bind("93.184.216.34", 9999)
	upstreamRelay := mnet.bind("10.0.0.2", 10800)
	wrongPortUpstream := mnet.bind("10.0.0.2", 10899)

	var directRelayPC, upstreamRelayPC atomic.Value

	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := directTarget.ReadFrom(buf)
			if err != nil {
				return
			}
			directTarget.WriteTo(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := upstreamRelay.ReadFrom(buf)
			if err != nil {
				return
			}
			h, p, pay, err := parseSocksUDPPacket(buf[:n])
			if err != nil {
				continue
			}
			rep, _ := encodeSocksUDPPacket(h, p, append([]byte("up:"), pay...))
			upstreamRelay.WriteTo(rep, from)
		}
	}()

	upstreamCtrlSrv, upstreamCtrlCli := net.Pipe()
	defer upstreamCtrlCli.Close()
	parentProxy = &backupParentPool{
		parent: []ParentWithFail{{ParentProxy: newSocksParent("10.0.0.2:1080")}},
	}

	// Session with dynamic port pinning (reqPort = 0)
	sess := newSocksUDPSession(clientCtrlSrv, proxyClientUDP, net.ParseIP("192.168.10.5"), 0)
	var listenCnt atomic.Int32
	sess.listenPacket = func(network, address string) (net.PacketConn, error) {
		pc := mnet.bind("127.0.0.1", 0)
		if listenCnt.Add(1) == 1 {
			directRelayPC.Store(pc)
		} else {
			upstreamRelayPC.Store(pc)
		}
		return pc, nil
	}
	sess.resolveUDP = func(host string, port uint16) (net.Addr, error) {
		return &net.UDPAddr{IP: net.ParseIP(host), Port: int(port)}, nil
	}
	sess.associateParent = func() (*socksUDPAssoc, error) {
		return &socksUDPAssoc{
			ctrlConn:  upstreamCtrlSrv,
			relayAddr: upstreamRelay.addr,
			parent:    newSocksParent("10.0.0.2:1080"),
		}, nil
	}

	sessDone := make(chan struct{})
	go func() {
		defer close(sessDone)
		sess.run()
	}()

	// 1. clientPort1 pins 192.168.10.5:41001
	pkt, _ := encodeSocksUDPPacket("93.184.216.34", 443, []byte("first"))
	clientPort1.WriteTo(pkt, proxyClientUDP.addr)
	buf := make([]byte, 1024)
	n, _, err := clientPort1.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read pinned reply: %v", err)
	}
	_, _, pay, _ := parseSocksUDPPacket(buf[:n])
	if string(pay) != "echo:first" {
		t.Fatalf("got %q, want echo:first", string(pay))
	}

	// 2. Same IP different port (41002) must NOT overwrite clientAddr or relay
	pktHijack, _ := encodeSocksUDPPacket("93.184.216.34", 443, []byte("second"))
	clientPort2.WriteTo(pktHijack, proxyClientUDP.addr)

	gotPort2 := make(chan string, 1)
	go func() {
		b := make([]byte, 1024)
		if n, _, err := clientPort2.ReadFrom(b); err == nil {
			gotPort2 <- string(b[:n])
		}
	}()
	select {
	case msg := <-gotPort2:
		t.Fatalf("same-IP alternate port hijacked clientAddr and received %q", msg)
	case <-time.After(50 * time.Millisecond):
	}

	// 3. Unsolicited direct packets from unvisited IP or wrong port must be dropped
	pcDirect := directRelayPC.Load().(*memPacketConn)
	unsolicitedDirect.WriteTo([]byte("spoof-ip"), pcDirect.addr)
	wrongPortDirect.WriteTo([]byte("spoof-port"), pcDirect.addr)

	// Verify direct relay still delivers legitimate target reply to clientPort1 (and not spoofed ones)
	pktLegit, _ := encodeSocksUDPPacket("93.184.216.34", 443, []byte("clean"))
	clientPort1.WriteTo(pktLegit, proxyClientUDP.addr)
	n, _, err = clientPort1.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read clean direct reply: %v", err)
	}
	_, _, pay, _ = parseSocksUDPPacket(buf[:n])
	if string(pay) != "echo:clean" {
		t.Fatalf("got %q (expected spoofed direct packets dropped)", string(pay))
	}

	// 4. Trigger upstream relay init via blocked domain, then spoof upstream same-IP wrong-port
	pktProxy, _ := encodeSocksUDPPacket("youtube.com", 443, []byte("u1"))
	clientPort1.WriteTo(pktProxy, proxyClientUDP.addr)
	n, _, err = clientPort1.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read upstream reply: %v", err)
	}

	pcUp := upstreamRelayPC.Load().(*memPacketConn)
	spoofUpPkt, _ := encodeSocksUDPPacket("youtube.com", 443, []byte("spoof-upstream-port"))
	wrongPortUpstream.WriteTo(spoofUpPkt, pcUp.addr)

	// Send another valid upstream packet and ensure spoofed packet wasn't delivered
	pktProxy2, _ := encodeSocksUDPPacket("youtube.com", 443, []byte("u2"))
	clientPort1.WriteTo(pktProxy2, proxyClientUDP.addr)
	n, _, err = clientPort1.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read second upstream reply: %v", err)
	}
	_, _, pay, _ = parseSocksUDPPacket(buf[:n])
	if string(pay) != "up:u2" {
		t.Fatalf("got %q (expected upstream same-IP wrong-port packet dropped)", string(pay))
	}

	clientCtrlCli.Close()
	<-sessDone
	clientPort1.Close()
	clientPort2.Close()
	directTarget.Close()
	unsolicitedDirect.Close()
	wrongPortDirect.Close()
	upstreamRelay.Close()
	wrongPortUpstream.Close()
}

func TestSocksUDPUpstreamRecoveryOnCtrlClose(t *testing.T) {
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
	defer clientCtrlCli.Close()

	proxyClientUDP := mnet.bind("127.0.0.1", 0)
	clientAppUDP := mnet.bind("192.168.10.2", 42001)
	relay1 := mnet.bind("10.0.0.2", 10801)
	relay2 := mnet.bind("10.0.0.2", 10802)

	serveRelay := func(relay *memPacketConn, prefix string) {
		buf := make([]byte, 1024)
		for {
			n, from, err := relay.ReadFrom(buf)
			if err != nil {
				return
			}
			h, p, pay, err := parseSocksUDPPacket(buf[:n])
			if err != nil {
				continue
			}
			rep, _ := encodeSocksUDPPacket(h, p, append([]byte(prefix), pay...))
			relay.WriteTo(rep, from)
		}
	}
	go serveRelay(relay1, "r1:")
	go serveRelay(relay2, "r2:")

	ctrl1Srv, ctrl1Cli := net.Pipe()
	ctrl2Srv, ctrl2Cli := net.Pipe()
	defer ctrl1Cli.Close()
	defer ctrl2Cli.Close()

	parentProxy = &backupParentPool{
		parent: []ParentWithFail{{ParentProxy: newSocksParent("10.0.0.2:1080")}},
	}

	sess := newSocksUDPSession(clientCtrlSrv, proxyClientUDP, net.ParseIP("192.168.10.2"), 42001)
	sess.listenPacket = func(network, address string) (net.PacketConn, error) {
		return mnet.bind("127.0.0.1", 0), nil
	}

	var assocCalls atomic.Int32
	sess.associateParent = func() (*socksUDPAssoc, error) {
		n := assocCalls.Add(1)
		if n == 1 {
			return &socksUDPAssoc{
				ctrlConn:  ctrl1Srv,
				relayAddr: relay1.addr,
				parent:    newSocksParent("10.0.0.2:1080"),
			}, nil
		}
		return &socksUDPAssoc{
			ctrlConn:  ctrl2Srv,
			relayAddr: relay2.addr,
			parent:    newSocksParent("10.0.0.2:1080"),
		}, nil
	}

	sessDone := make(chan struct{})
	go func() {
		defer close(sessDone)
		sess.run()
	}()

	// 1. First datagram goes through relay 1
	pkt1, _ := encodeSocksUDPPacket("youtube.com", 443, []byte("hello"))
	clientAppUDP.WriteTo(pkt1, proxyClientUDP.addr)
	buf := make([]byte, 1024)
	n, _, err := clientAppUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read from relay1: %v", err)
	}
	_, _, pay, _ := parseSocksUDPPacket(buf[:n])
	if string(pay) != "r1:hello" {
		t.Fatalf("got %q, want r1:hello", string(pay))
	}

	// 2. Simulate upstream restart: close upstream control connection #1
	ctrl1Cli.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sess.upstreamMu.Lock()
		cleared := sess.upstreamAssoc == nil
		sess.upstreamMu.Unlock()
		if cleared {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 3. Client sends next UDP datagram on SAME session -> must auto-recover via relay 2!
	pkt2, _ := encodeSocksUDPPacket("youtube.com", 443, []byte("after-restart"))
	clientAppUDP.WriteTo(pkt2, proxyClientUDP.addr)
	n, _, err = clientAppUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read after upstream recovery: %v", err)
	}
	_, _, pay, _ = parseSocksUDPPacket(buf[:n])
	if string(pay) != "r2:after-restart" {
		t.Fatalf("got %q, want r2:after-restart", string(pay))
	}
	if assocCalls.Load() != 2 {
		t.Errorf("expected 2 upstream associations after recovery, got %d", assocCalls.Load())
	}

	clientCtrlCli.Close()
	<-sessDone
	clientAppUDP.Close()
	relay1.Close()
	relay2.Close()
}

func TestSocksUDPSessionLimitAndIdleTimeout(t *testing.T) {
	// 1. Session limit enforcement
	origMax := maxSocksUDPSessions
	maxSocksUDPSessions = 1
	defer func() { maxSocksUDPSessions = origMax }()

	if !acquireSocksUDPSessionSlot() {
		t.Fatal("expected first slot acquisition to succeed")
	}
	defer releaseSocksUDPSessionSlot()

	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		// atyp 0x01 with 0.0.0.0:0
		handleSocksUDPAssociate(s, 0x01)
	}()

	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatalf("write addr: %v", err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatalf("read rejection reply: %v", err)
	}
	if rep[1] != 0x01 {
		t.Fatalf("expected SOCKS reply 0x01 when session limit reached, got 0x%02x", rep[1])
	}
	c.Close()
	<-done

	// 2. Idle timeout automatic teardown
	mnet := newMemUDPNet()
	ctrlSrv, ctrlCli := net.Pipe()
	defer ctrlCli.Close()
	clientUDP := mnet.bind("127.0.0.1", 0)

	sess := newSocksUDPSession(ctrlSrv, clientUDP, net.ParseIP("127.0.0.1"), 0)
	sess.idleTimeout = 60 * time.Millisecond

	sessDone := make(chan struct{})
	go func() {
		defer close(sessDone)
		sess.run()
	}()

	select {
	case <-sessDone:
	case <-time.After(2 * time.Second):
		t.Fatal("expected idle UDP session to close automatically")
	}
}

func TestSocksUDPUpstreamReconnectCooldown(t *testing.T) {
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
	defer clientCtrlCli.Close()

	proxyClientUDP := mnet.bind("127.0.0.1", 0)
	clientAppUDP := mnet.bind("192.168.10.2", 43001)
	directTarget := mnet.bind("93.184.216.34", 5353)
	upstreamRelay := mnet.bind("10.0.0.2", 10820)

	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := directTarget.ReadFrom(buf)
			if err != nil {
				return
			}
			directTarget.WriteTo(append([]byte("ok:"), buf[:n]...), from)
		}
	}()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := upstreamRelay.ReadFrom(buf)
			if err != nil {
				return
			}
			h, p, pay, err := parseSocksUDPPacket(buf[:n])
			if err != nil {
				continue
			}
			rep, _ := encodeSocksUDPPacket(h, p, append([]byte("up:"), pay...))
			upstreamRelay.WriteTo(rep, from)
		}
	}()

	parentProxy = &backupParentPool{
		parent: []ParentWithFail{{ParentProxy: newSocksParent("10.0.0.2:1080")}},
	}

	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}
	advanceNow := func(d time.Duration) {
		clockMu.Lock()
		fakeNow = fakeNow.Add(d)
		clockMu.Unlock()
	}

	sess := newSocksUDPSession(clientCtrlSrv, proxyClientUDP, net.ParseIP("192.168.10.2"), 43001)
	sess.now = getNow
	sess.idleTimeout = 0
	sess.upstreamRetryBase = 100 * time.Millisecond
	sess.upstreamRetryMax = 400 * time.Millisecond
	sess.listenPacket = func(network, address string) (net.PacketConn, error) {
		return mnet.bind("127.0.0.1", 0), nil
	}
	sess.resolveUDP = func(host string, port uint16) (net.Addr, error) {
		return &net.UDPAddr{IP: net.ParseIP(host), Port: int(port)}, nil
	}

	var shouldFail atomic.Bool
	shouldFail.Store(true)
	var assocCalls atomic.Int32
	var ctrlMu sync.Mutex
	var activeCtrlCli net.Conn

	sess.associateParent = func() (*socksUDPAssoc, error) {
		assocCalls.Add(1)
		if shouldFail.Load() {
			return nil, errors.New("upstream refused")
		}
		srv, cli := net.Pipe()
		ctrlMu.Lock()
		activeCtrlCli = cli
		ctrlMu.Unlock()
		return &socksUDPAssoc{
			ctrlConn:  srv,
			relayAddr: upstreamRelay.addr,
			parent:    newSocksParent("10.0.0.2:1080"),
		}, nil
	}

	sessDone := make(chan struct{})
	go func() {
		defer close(sessDone)
		sess.run()
	}()

	syncDirect := func(tag string) {
		t.Helper()
		pkt, _ := encodeSocksUDPPacket("93.184.216.34", 5353, []byte(tag))
		if _, err := clientAppUDP.WriteTo(pkt, proxyClientUDP.addr); err != nil {
			t.Fatalf("write direct %s: %v", tag, err)
		}
		buf := make([]byte, 1024)
		n, _, err := clientAppUDP.ReadFrom(buf)
		if err != nil {
			t.Fatalf("read direct %s: %v", tag, err)
		}
		_, _, pay, err := parseSocksUDPPacket(buf[:n])
		if err != nil || string(pay) != "ok:"+tag {
			t.Fatalf("direct barrier %s got (%q, %v)", tag, string(pay), err)
		}
	}

	blockedPkt, _ := encodeSocksUDPPacket("youtube.com", 443, []byte("probe"))

	// 1. Send 3 blocked packets while upstream fails -> only 1 associateParent call due to 100ms cooldown;
	// direct traffic on the same session continues unaffected.
	clientAppUDP.WriteTo(blockedPkt, proxyClientUDP.addr)
	clientAppUDP.WriteTo(blockedPkt, proxyClientUDP.addr)
	clientAppUDP.WriteTo(blockedPkt, proxyClientUDP.addr)
	syncDirect("barrier1")
	if got := assocCalls.Load(); got != 1 {
		t.Fatalf("expected 1 associateParent call under cooldown, got %d", got)
	}

	// 2. Advance 100ms -> 2nd probe allowed, fails again -> backoff doubles to 200ms
	advanceNow(100 * time.Millisecond)
	clientAppUDP.WriteTo(blockedPkt, proxyClientUDP.addr)
	clientAppUDP.WriteTo(blockedPkt, proxyClientUDP.addr)
	syncDirect("barrier2")
	if got := assocCalls.Load(); got != 2 {
		t.Fatalf("expected 2 associateParent calls after first backoff, got %d", got)
	}

	// 3. Advance 150ms (< 200ms) -> still in cooldown
	advanceNow(150 * time.Millisecond)
	clientAppUDP.WriteTo(blockedPkt, proxyClientUDP.addr)
	syncDirect("barrier3")
	if got := assocCalls.Load(); got != 2 {
		t.Fatalf("expected cooldown to block 3rd probe at 150ms < 200ms, got %d", got)
	}

	// 4. Advance another 60ms (>= 200ms) and allow upstream to succeed -> succeeds and resets backoff
	advanceNow(60 * time.Millisecond)
	shouldFail.Store(false)
	clientAppUDP.WriteTo(blockedPkt, proxyClientUDP.addr)
	buf := make([]byte, 1024)
	n, _, err := clientAppUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read recovered upstream reply: %v", err)
	}
	_, _, pay, _ := parseSocksUDPPacket(buf[:n])
	if string(pay) != "up:probe" {
		t.Fatalf("got %q, want up:probe", string(pay))
	}
	if got := assocCalls.Load(); got != 3 {
		t.Fatalf("expected 3 associateParent calls after recovery, got %d", got)
	}

	// 5. Simulate upstream disconnect and immediate failure -> backoff starts back at base (100ms)
	ctrlMu.Lock()
	cli := activeCtrlCli
	ctrlMu.Unlock()
	cli.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sess.upstreamMu.Lock()
		cleared := sess.upstreamAssoc == nil
		sess.upstreamMu.Unlock()
		if cleared {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	shouldFail.Store(true)
	clientAppUDP.WriteTo(blockedPkt, proxyClientUDP.addr)
	syncDirect("barrier4")
	sess.upstreamMu.Lock()
	gotBackoff := sess.upstreamBackoff
	sess.upstreamMu.Unlock()
	if gotBackoff != 100*time.Millisecond {
		t.Fatalf("expected backoff reset to base 100ms after prior success, got %v", gotBackoff)
	}

	clientCtrlCli.Close()
	<-sessDone
	clientAppUDP.Close()
	directTarget.Close()
	upstreamRelay.Close()
}

type writeFaultPacketConn struct {
	net.PacketConn
	failWrite func() error
	onWrite   func()
}

func (w *writeFaultPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if w.onWrite != nil {
		w.onWrite()
	}
	if w.failWrite != nil {
		if err := w.failWrite(); err != nil {
			return 0, err
		}
	}
	return w.PacketConn.WriteTo(p, addr)
}

func TestSocksUDPDirectRecoveryAndWriteError(t *testing.T) {
	origParent := parentProxy
	origSS := siteStat
	origConfig := config
	origEvents := routeEvents
	defer func() {
		parentProxy = origParent
		siteStat = origSS
		config = origConfig
		routeEvents = origEvents
	}()

	initConfig("")
	siteStat = newSiteStat()
	siteStat.load("")

	t.Run("rebuilds direct socket after read loop exits", func(t *testing.T) {
		routeEvents = newEventRing(50)
		mnet := newMemUDPNet()
		clientCtrlSrv, clientCtrlCli := net.Pipe()
		defer clientCtrlCli.Close()

		proxyClientUDP := mnet.bind("127.0.0.1", 0)
		clientAppUDP := mnet.bind("192.168.10.2", 44001)
		directTarget := mnet.bind("93.184.216.34", 5353)

		go func() {
			buf := make([]byte, 1024)
			for {
				n, from, err := directTarget.ReadFrom(buf)
				if err != nil {
					return
				}
				directTarget.WriteTo(append([]byte("ok:"), buf[:n]...), from)
			}
		}()

		sess := newSocksUDPSession(clientCtrlSrv, proxyClientUDP, net.ParseIP("192.168.10.2"), 44001)
		var listenCalls atomic.Int32
		var firstSocket atomic.Value
		sess.listenPacket = func(network, address string) (net.PacketConn, error) {
			pc := mnet.bind("127.0.0.1", 0)
			if listenCalls.Add(1) == 1 {
				firstSocket.Store(pc)
			}
			return pc, nil
		}
		sess.resolveUDP = func(host string, port uint16) (net.Addr, error) {
			return &net.UDPAddr{IP: net.ParseIP(host), Port: int(port)}, nil
		}

		sessDone := make(chan struct{})
		go func() {
			defer close(sessDone)
			sess.run()
		}()

		pkt1, _ := encodeSocksUDPPacket("93.184.216.34", 5353, []byte("p1"))
		clientAppUDP.WriteTo(pkt1, proxyClientUDP.addr)
		buf := make([]byte, 1024)
		n, _, err := clientAppUDP.ReadFrom(buf)
		if err != nil {
			t.Fatalf("read p1: %v", err)
		}
		_, _, pay, _ := parseSocksUDPPacket(buf[:n])
		if string(pay) != "ok:p1" {
			t.Fatalf("got %q, want ok:p1", string(pay))
		}

		// Force-close first direct socket -> pumpDirectReplies exits and clears s.directUDP
		firstSocket.Load().(*memPacketConn).Close()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			sess.directMu.Lock()
			cleared := sess.directUDP == nil
			sess.directMu.Unlock()
			if cleared {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		pkt2, _ := encodeSocksUDPPacket("93.184.216.34", 5353, []byte("p2"))
		clientAppUDP.WriteTo(pkt2, proxyClientUDP.addr)
		n, _, err = clientAppUDP.ReadFrom(buf)
		if err != nil {
			t.Fatalf("read p2 after rebuild: %v", err)
		}
		_, _, pay, _ = parseSocksUDPPacket(buf[:n])
		if string(pay) != "ok:p2" {
			t.Fatalf("got %q, want ok:p2", string(pay))
		}
		if got := listenCalls.Load(); got != 2 {
			t.Fatalf("expected 2 direct sockets after read-loop exit, got %d", got)
		}

		clientCtrlCli.Close()
		<-sessDone
		clientAppUDP.Close()
		directTarget.Close()
	})

	t.Run("handles WriteTo errors with rebuild and failed event", func(t *testing.T) {
		routeEvents = newEventRing(50)
		mnet := newMemUDPNet()
		clientCtrlSrv, clientCtrlCli := net.Pipe()
		defer clientCtrlCli.Close()

		proxyClientUDP := mnet.bind("127.0.0.1", 0)
		clientAppUDP := mnet.bind("192.168.10.2", 44002)
		directTarget := mnet.bind("93.184.216.34", 5353)

		go func() {
			buf := make([]byte, 1024)
			for {
				n, from, err := directTarget.ReadFrom(buf)
				if err != nil {
					return
				}
				directTarget.WriteTo(append([]byte("ok:"), buf[:n]...), from)
			}
		}()

		var sockNum atomic.Int32
		var failAll atomic.Bool
		var writeCalls atomic.Int32
		write2Done := make(chan struct{}, 1)

		sess := newSocksUDPSession(clientCtrlSrv, proxyClientUDP, net.ParseIP("192.168.10.2"), 44002)
		sess.listenPacket = func(network, address string) (net.PacketConn, error) {
			id := sockNum.Add(1)
			inner := mnet.bind("127.0.0.1", 0)
			return &writeFaultPacketConn{
				PacketConn: inner,
				onWrite: func() {
					if failAll.Load() && writeCalls.Add(1) >= 2 {
						select {
						case write2Done <- struct{}{}:
						default:
						}
					}
				},
				failWrite: func() error {
					if failAll.Load() || id == 1 {
						return errors.New("simulated udp write error")
					}
					return nil
				},
			}, nil
		}
		sess.resolveUDP = func(host string, port uint16) (net.Addr, error) {
			return &net.UDPAddr{IP: net.ParseIP(host), Port: int(port)}, nil
		}

		sessDone := make(chan struct{})
		go func() {
			defer close(sessDone)
			sess.run()
		}()

		// Case A: Socket #1 WriteTo fails transiently -> sendViaDirect resets and succeeds on socket #2
		pktA, _ := encodeSocksUDPPacket("93.184.216.34", 5353, []byte("transient"))
		clientAppUDP.WriteTo(pktA, proxyClientUDP.addr)
		buf := make([]byte, 1024)
		n, _, err := clientAppUDP.ReadFrom(buf)
		if err != nil {
			t.Fatalf("read transient recovery reply: %v", err)
		}
		_, _, pay, _ := parseSocksUDPPacket(buf[:n])
		if string(pay) != "ok:transient" {
			t.Fatalf("got %q, want ok:transient", string(pay))
		}
		if got := sockNum.Load(); got != 2 {
			t.Fatalf("expected socket rebuild on WriteTo failure (sockNum=%d)", got)
		}

		// Case B: Persistent WriteTo failure on a new target -> records "failed", NOT "direct"
		failAll.Store(true)
		pktB, _ := encodeSocksUDPPacket("93.184.216.35", 5353, []byte("fail-all"))
		clientAppUDP.WriteTo(pktB, proxyClientUDP.addr)
		select {
		case <-write2Done:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for direct write retry")
		}

		clientCtrlCli.Close()
		<-sessDone
		clientAppUDP.Close()
		directTarget.Close()

		events := routeEvents.List("", "")
		var sawDirectSuccess, sawFailed bool
		for _, ev := range events {
			if ev.HostPort == "93.184.216.35:5353" {
				if ev.Action == "direct" {
					sawDirectSuccess = true
				}
				if ev.Action == "failed" && ev.Reason == "direct-write-failed" {
					sawFailed = true
				}
			}
		}
		if sawDirectSuccess {
			t.Fatal("unexpected Action=direct recorded when WriteTo persistently failed")
		}
		if !sawFailed {
			t.Fatalf("expected Action=failed Reason=direct-write-failed in events: %+v", events)
		}
	})
}

func TestSocksUDPNamedRuleProxyNoFallback(t *testing.T) {
	origParent := parentProxy
	origSS := siteStat
	origConfig := config
	origEvents := routeEvents
	origRM := ruleManager
	defer func() {
		parentProxy = origParent
		siteStat = origSS
		config = origConfig
		routeEvents = origEvents
		ruleManager = origRM
		namedParentProxies.reset()
	}()

	initConfig("")
	siteStat = newSiteStat()
	siteStat.load("")
	routeEvents = newEventRing(50)
	namedParentProxies.reset()

	r1, _, err := parseRuleSetBytes([]byte(`{"version":2,"rules":[{"domain_suffix":"udp1.test"}]}`), "json")
	if err != nil {
		t.Fatalf("parseRuleSetBytes r1: %v", err)
	}
	r2, _, err := parseRuleSetBytes([]byte(`{"version":2,"rules":[{"domain_suffix":"udp2.test"}]}`), "json")
	if err != nil {
		t.Fatalf("parseRuleSetBytes r2: %v", err)
	}
	rm := newRuleManager()
	rm.snapshot.Store(&ruleSnapshot{
		sets: []*compiledRuleSet{
			{cfg: RuleSetConfig{Name: "udp-p1", Action: "proxy1"}, actualFmt: "json", rules: r1, loaded: true},
			{cfg: RuleSetConfig{Name: "udp-p2", Action: "proxy2"}, actualFmt: "json", rules: r2, loaded: true},
		},
	})
	ruleManager = rm

	mnet := newMemUDPNet()
	clientCtrlSrv, clientCtrlCli := net.Pipe()
	defer clientCtrlCli.Close()

	proxyClientUDP := mnet.bind("127.0.0.1", 0)
	clientAppUDP := mnet.bind("192.168.10.2", 45001)
	upstream1Relay := mnet.bind("10.0.0.2", 10810)
	upstream1CtrlSrv, upstream1CtrlCli := net.Pipe()
	defer upstream1CtrlCli.Close()

	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := upstream1Relay.ReadFrom(buf)
			if err != nil {
				return
			}
			host, port, pay, err := parseSocksUDPPacket(buf[:n])
			if err != nil {
				continue
			}
			replyPkt, _ := encodeSocksUDPPacket(host, port, append([]byte("via-proxy1:"), pay...))
			upstream1Relay.WriteTo(replyPkt, from)
		}
	}()

	sess := newSocksUDPSession(clientCtrlSrv, proxyClientUDP, net.ParseIP("192.168.10.2"), 45001)
	sess.listenPacket = func(network, address string) (net.PacketConn, error) {
		return mnet.bind("127.0.0.1", 0), nil
	}
	sess.resolveUDP = func(host string, port uint16) (net.Addr, error) {
		t.Fatalf("direct resolveUDP unexpectedly called for %s:%d", host, port)
		return nil, errors.New("no direct resolve")
	}
	var defaultAssocCalls, p1Calls, p2Calls atomic.Int32
	sess.associateParent = func() (*socksUDPAssoc, error) {
		defaultAssocCalls.Add(1)
		return nil, errors.New("default associate must not be called")
	}
	sess.associateNamedParent = func(name string) (*socksUDPAssoc, error) {
		switch name {
		case "proxy1":
			p1Calls.Add(1)
			return &socksUDPAssoc{
				ctrlConn:  upstream1CtrlSrv,
				relayAddr: upstream1Relay.addr,
				parent:    &socksParent{name: "proxy1", server: "10.0.0.2:1081"},
			}, nil
		case "proxy2":
			p2Calls.Add(1)
			return nil, errors.New("proxy2 udp associate refused")
		default:
			return nil, errors.New("unexpected proxy name: " + name)
		}
	}

	sessDone := make(chan struct{})
	go func() {
		defer close(sessDone)
		sess.run()
	}()

	// 1. udp1.test routes through named proxy1 and receives echo
	pkt1, _ := encodeSocksUDPPacket("sub.udp1.test", 443, []byte("hello-p1"))
	clientAppUDP.WriteTo(pkt1, proxyClientUDP.addr)
	buf := make([]byte, 1024)
	_ = clientAppUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := clientAppUDP.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read proxy1 UDP reply: %v", err)
	}
	_, _, pay, _ := parseSocksUDPPacket(buf[:n])
	if string(pay) != "via-proxy1:hello-p1" {
		t.Fatalf("got %q, want via-proxy1:hello-p1", string(pay))
	}

	// 2. udp2.test uses failing proxy2 -> must NOT fall back to proxy1, default, or direct
	pkt2, _ := encodeSocksUDPPacket("sub.udp2.test", 443, []byte("fail-p2"))
	clientAppUDP.WriteTo(pkt2, proxyClientUDP.addr)
	deadline := time.Now().Add(2 * time.Second)
	for p2Calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	clientCtrlCli.Close()
	<-sessDone
	clientAppUDP.Close()
	upstream1Relay.Close()

	if p1Calls.Load() != 1 || p2Calls.Load() != 1 || defaultAssocCalls.Load() != 0 {
		t.Fatalf("unexpected UDP associate calls: p1=%d p2=%d default=%d", p1Calls.Load(), p2Calls.Load(), defaultAssocCalls.Load())
	}

	events := routeEvents.List("", "")
	var sawP1, sawP2Fail bool
	for _, ev := range events {
		if ev.Reason == "ruleset:udp-p1" && ev.Action == "proxy" && ev.Upstream == "proxy1 (10.0.0.2:1081)" {
			sawP1 = true
		}
		if ev.Reason == "ruleset:udp-p2" && ev.Action == "failed" {
			sawP2Fail = true
		}
	}
	if !sawP1 || !sawP2Fail {
		t.Fatalf("expected UDP events for proxy1 ok and proxy2 failed, got %+v", events)
	}
}
