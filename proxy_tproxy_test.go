package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTProxyConfigAndHelpers(t *testing.T) {
	origListen := listenProxy
	origConfig := config
	defer func() {
		listenProxy = origListen
		config = origConfig
	}()

	listenProxy = nil
	initConfig("")

	var cp configParser
	cp.ParseListen("tproxy://0.0.0.0:7893")
	cp.ParseListen("TPROXY://127.0.0.1:7894")
	cp.ParseTproxyMark("0xff")
	cp.ParseTproxySniff("false")
	cp.ParseTproxySniffTimeout("250ms")

	if len(listenProxy) != 2 {
		t.Fatalf("expected 2 listenProxy entries, got %d", len(listenProxy))
	}
	tp, ok := listenProxy[0].(*tproxyProxy)
	if !ok || tp.Addr() != "0.0.0.0:7893" || tp.genConfig() != "listen = tproxy://0.0.0.0:7893" {
		t.Fatalf("unexpected first tproxyProxy: %#v", listenProxy[0])
	}
	if config.TProxyMark != 255 || config.TProxySniff || config.TProxySniffTimeout != 250*time.Millisecond {
		t.Fatalf("unexpected tproxy config: mark=%d sniff=%v timeout=%v",
			config.TProxyMark, config.TProxySniff, config.TProxySniffTimeout)
	}

	// Self-target detection
	if !isTProxySelfTarget(netip.MustParseAddrPort("127.0.0.1:7893"), "0.0.0.0:7893") {
		t.Fatal("expected loopback target on listen port to be flagged as self-target")
	}
	if !isTProxySelfTarget(netip.MustParseAddrPort("192.168.10.2:7894"), "192.168.10.2:7894") {
		t.Fatal("expected exact listen IP:port to be flagged as self-target")
	}
	if isTProxySelfTarget(netip.MustParseAddrPort("1.1.1.1:7893"), "192.168.10.2:7894") {
		t.Fatal("did not expect external IP on different port to match self-target")
	}

	// Skip sniff ports
	if !shouldSkipTCPSniffPort(22) || !shouldSkipTCPSniffPort(3306) {
		t.Fatal("expected server-speaks-first ports to skip sniff")
	}
	if shouldSkipTCPSniffPort(443) || shouldSkipTCPSniffPort(8443) {
		t.Fatal("did not expect TLS/HTTP ports to skip sniff")
	}

	// parseOrigDstSockaddr (IPv4 + IPv6 + IPv4-mapped IPv6)
	raw4 := make([]byte, 16)
	binary.BigEndian.PutUint16(raw4[2:4], 443)
	copy(raw4[4:8], []byte{1, 2, 3, 4})
	ap4, ok := parseOrigDstSockaddr(false, raw4)
	if !ok || ap4 != netip.MustParseAddrPort("1.2.3.4:443") {
		t.Fatalf("expected 1.2.3.4:443, got %v ok=%v", ap4, ok)
	}

	raw6 := make([]byte, 28)
	binary.BigEndian.PutUint16(raw6[2:4], 8443)
	copy(raw6[8:24], net.ParseIP("2001:db8::1").To16())
	ap6, ok := parseOrigDstSockaddr(true, raw6)
	if !ok || ap6 != netip.MustParseAddrPort("[2001:db8::1]:8443") {
		t.Fatalf("expected [2001:db8::1]:8443, got %v ok=%v", ap6, ok)
	}

	// IPv4-mapped IPv6 must unmap cleanly
	copy(raw6[8:24], net.ParseIP("9.8.7.6").To16())
	apMapped, ok := parseOrigDstSockaddr(true, raw6)
	if !ok || apMapped != netip.MustParseAddrPort("9.8.7.6:8443") {
		t.Fatalf("expected unmapped 9.8.7.6:8443, got %v ok=%v", apMapped, ok)
	}
	if _, ok := parseOrigDstSockaddr(false, raw4[:4]); ok {
		t.Fatal("expected short sockaddr_in to fail")
	}
}

func TestTProxyTCPConnSniffAndRouting(t *testing.T) {
	origParent := parentProxy
	origNamed := namedParentProxies
	origDirect := directDialer
	origSS := siteStat
	origConfig := config
	origRM := ruleManager
	defer func() {
		parentProxy = origParent
		namedParentProxies = origNamed
		directDialer = origDirect
		siteStat = origSS
		config = origConfig
		ruleManager = origRM
	}()

	initConfig("")
	config.TProxySniff = true
	config.TProxySniffTimeout = 300 * time.Millisecond
	siteStat = newSiteStat()
	siteStat.load("")

	rm := newRuleManager()
	proxyRules, _, _ := parseRuleSetBytes([]byte(`{"version":2,"rules":[{"domain":"tproxy-sni.example.com"}]}`), "json")
	namedRules, _, _ := parseRuleSetBytes([]byte(`{"version":2,"rules":[{"domain":"tproxy-http.example.org"}]}`), "json")
	blockRules, _, _ := parseRuleSetBytes([]byte(`{"version":2,"rules":[{"domain":"tproxy-block.example.net"}]}`), "json")
	rm.snapshot.Store(&ruleSnapshot{
		sets: []*compiledRuleSet{
			{cfg: RuleSetConfig{Name: "p1", Action: RuleAction("proxy1")}, rules: namedRules, loaded: true},
			{cfg: RuleSetConfig{Name: "prx", Action: RuleActionProxy}, rules: proxyRules, loaded: true},
			{cfg: RuleSetConfig{Name: "blk", Action: RuleActionBlock}, rules: blockRules, loaded: true},
		},
	})
	ruleManager = rm

	var defaultTarget string
	var defaultDials, namedDials, directDials atomic.Int32
	parentProxy = &mockParentPoolForRetry{
		dial: func(u *URL) (net.Conn, error) {
			defaultDials.Add(1)
			defaultTarget = u.HostPort
			up, down := net.Pipe()
			go func() {
				defer up.Close()
				_, _ = io.Copy(up, up)
			}()
			return socksConn{Conn: down, parent: newSocksParent("127.0.0.1:1080")}, nil
		},
	}

	origDialer := socksParentDialer
	defer func() { socksParentDialer = origDialer }()
	namedParentProxies = newNamedParentStore()
	_ = namedParentProxies.add("proxy1", 1, newSocksParent("127.0.0.1:1081"))
	var namedHost atomic.Value
	socksParentDialer = func(network, address string, timeout time.Duration) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			var ver [3]byte
			_, _ = io.ReadFull(c2, ver[:])
			_, _ = c2.Write([]byte{0x05, 0x00})
			var hdr [4]byte
			_, _ = io.ReadFull(c2, hdr[:])
			var dlen [1]byte
			_, _ = io.ReadFull(c2, dlen[:])
			rest := make([]byte, int(dlen[0])+2)
			_, _ = io.ReadFull(c2, rest)
			namedHost.Store(string(rest[:dlen[0]]))
			namedDials.Add(1)
			_, _ = c2.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			_, _ = io.Copy(c2, c2)
		}()
		return c1, nil
	}
	directDialer = func(u *URL, si *VisitCnt) (net.Conn, error) {
		directDials.Add(1)
		up, down := net.Pipe()
		go func() {
			defer up.Close()
			_, _ = up.Write([]byte("SSH-2.0-Banner\r\n"))
		}()
		return directConn{down}, nil
	}

	// 1. TLS SNI on non-standard port 8443 routes to proxy with sniffed domain & replays intact prefix
	cli, srv := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		handleTProxyTCPConn(srv, netip.MustParseAddrPort("93.184.216.34:8443"))
	}()
	hello := buildTestTLSRecord(buildTestClientHelloHandshake("tproxy-sni.example.com"))
	if _, err := cli.Write(hello); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	echo := make([]byte, len(hello))
	if _, err := io.ReadFull(cli, echo); err != nil {
		t.Fatalf("read echoed hello: %v", err)
	}
	cli.Close()
	<-done1
	if defaultDials.Load() != 1 || defaultTarget != "tproxy-sni.example.com:8443" || !bytes.Equal(echo, hello) {
		t.Fatalf("unexpected TLS TPROXY result: dials=%d target=%q equal=%v",
			defaultDials.Load(), defaultTarget, bytes.Equal(echo, hello))
	}

	// 2. HTTP Host routes via proxy1 without hitting default proxy
	cli2, srv2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		handleTProxyTCPConn(srv2, netip.MustParseAddrPort("1.2.3.4:8080"))
	}()
	httpReq := []byte("GET / HTTP/1.1\r\nHost: tproxy-http.example.org\r\n\r\n")
	if _, err := cli2.Write(httpReq); err != nil {
		t.Fatalf("write httpReq: %v", err)
	}
	echo2 := make([]byte, len(httpReq))
	if _, err := io.ReadFull(cli2, echo2); err != nil {
		t.Fatalf("read echoed httpReq: %v", err)
	}
	cli2.Close()
	<-done2
	if namedDials.Load() != 1 || namedHost.Load() != "tproxy-http.example.org" || !bytes.Equal(echo2, httpReq) {
		t.Fatalf("expected proxy1 dial for tproxy-http.example.org with full HTTP echo, namedDials=%d host=%v", namedDials.Load(), namedHost.Load())
	}

	// 3. Blocked SNI never dials direct or proxy
	cli3, srv3 := net.Pipe()
	done3 := make(chan struct{})
	go func() {
		defer close(done3)
		handleTProxyTCPConn(srv3, netip.MustParseAddrPort("5.6.7.8:443"))
	}()
	_, _ = cli3.Write(buildTestTLSRecord(buildTestClientHelloHandshake("tproxy-block.example.net")))
	<-done3
	cli3.Close()
	if directDials.Load() != 0 || defaultDials.Load() != 1 {
		t.Fatalf("blocked SNI should not dial upstream/direct: direct=%d default=%d", directDials.Load(), defaultDials.Load())
	}

	// 4. Server-speaks-first port 22 skips sniff wait and relays direct server banner
	cli4, srv4 := net.Pipe()
	done4 := make(chan struct{})
	go func() {
		defer close(done4)
		handleTProxyTCPConn(srv4, netip.MustParseAddrPort("10.0.0.50:22"))
	}()
	banner := make([]byte, len("SSH-2.0-Banner\r\n"))
	if _, err := io.ReadFull(cli4, banner); err != nil {
		t.Fatalf("read SSH banner: %v", err)
	}
	cli4.Close()
	<-done4
	if string(banner) != "SSH-2.0-Banner\r\n" || directDials.Load() != 1 {
		t.Fatalf("unexpected SSH port 22 direct relay: banner=%q directDials=%d", string(banner), directDials.Load())
	}
}

type recordedTProxyReply struct {
	origDst    netip.AddrPort
	clientAddr netip.AddrPort
	payload    []byte
}

type mockTProxyReplyWriter struct {
	ch     chan recordedTProxyReply
	closed atomic.Bool
}

func (w *mockTProxyReplyWriter) SendReply(origDst, clientAddr netip.AddrPort, payload []byte) error {
	cp := append([]byte(nil), payload...)
	w.ch <- recordedTProxyReply{origDst: origDst, clientAddr: clientAddr, payload: cp}
	return nil
}

func (w *mockTProxyReplyWriter) Close() {
	w.closed.Store(true)
}

type mockTProxyUDPPacket struct {
	data []byte
	addr net.Addr
}

type mockTProxyPacketConn struct {
	readCh  chan mockTProxyUDPPacket
	writeCh chan mockTProxyUDPPacket
	closed  atomic.Bool
	once    sync.Once
	done    chan struct{}
}

func newMockTProxyPacketConn() *mockTProxyPacketConn {
	return &mockTProxyPacketConn{
		readCh:  make(chan mockTProxyUDPPacket, 16),
		writeCh: make(chan mockTProxyUDPPacket, 16),
		done:    make(chan struct{}),
	}
}

func (m *mockTProxyPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-m.done:
		return 0, nil, net.ErrClosed
	case pkt := <-m.readCh:
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	}
}

func (m *mockTProxyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if m.closed.Load() {
		return 0, net.ErrClosed
	}
	cp := append([]byte(nil), p...)
	m.writeCh <- mockTProxyUDPPacket{data: cp, addr: addr}
	return len(p), nil
}

func (m *mockTProxyPacketConn) Close() error {
	m.once.Do(func() {
		m.closed.Store(true)
		close(m.done)
	})
	return nil
}

func (m *mockTProxyPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}
}
func (m *mockTProxyPacketConn) SetDeadline(t time.Time) error      { return nil }
func (m *mockTProxyPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *mockTProxyPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func TestTProxyUDPManagerQUICRoutingAndReplies(t *testing.T) {
	origParent := parentProxy
	origSS := siteStat
	origConfig := config
	origRM := ruleManager
	defer func() {
		parentProxy = origParent
		siteStat = origSS
		config = origConfig
		ruleManager = origRM
	}()

	initConfig("")
	config.TProxySniff = true
	siteStat = newSiteStat()
	siteStat.load("")
	parentProxy = &mockParentPoolForRetry{
		dial: func(u *URL) (net.Conn, error) {
			return nil, errors.New("unused tcp dial")
		},
	}

	rm := newRuleManager()
	quicProxyRules, _, _ := parseRuleSetBytes([]byte(`{"version":2,"rules":[{"domain":"quic-proxy.example.com"}]}`), "json")
	namedRules, _, _ := parseRuleSetBytes([]byte(`{"version":2,"rules":[{"domain":"quic-p1.example.org"}]}`), "json")
	blockRules, _, _ := parseRuleSetBytes([]byte(`{"version":2,"rules":[{"domain":"quic-block.example.net"}]}`), "json")
	rm.snapshot.Store(&ruleSnapshot{
		sets: []*compiledRuleSet{
			{cfg: RuleSetConfig{Name: "p1", Action: RuleAction("proxy1")}, rules: namedRules, loaded: true},
			{cfg: RuleSetConfig{Name: "prx", Action: RuleActionProxy}, rules: quicProxyRules, loaded: true},
			{cfg: RuleSetConfig{Name: "blk", Action: RuleActionBlock}, rules: blockRules, loaded: true},
		},
	})
	ruleManager = rm

	replyWriter := &mockTProxyReplyWriter{ch: make(chan recordedTProxyReply, 16)}
	mgr := newTProxyUDPManager("0.0.0.0:7893", replyWriter)
	mgr.maxFlows = 2
	mgr.idleTimeout = time.Hour
	mgr.dnsTimeout = time.Hour

	relayAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}
	upstreamPC := newMockTProxyPacketConn()
	directPC := newMockTProxyPacketConn()

	var sockIdx atomic.Int32
	mgr.listenPacket = func(network, address string) (net.PacketConn, error) {
		if sockIdx.Add(1) == 1 {
			return upstreamPC, nil
		}
		return directPC, nil
	}
	ctrlC1, ctrlC2 := net.Pipe()
	defer ctrlC1.Close()
	defer ctrlC2.Close()
	mgr.associateParent = func() (*socksUDPAssoc, error) {
		return &socksUDPAssoc{ctrlConn: ctrlC2, relayAddr: relayAddr, parent: newSocksParent("127.0.0.1:1080")}, nil
	}
	var namedCalls atomic.Int32
	mgr.associateNamedParent = func(proxyName string) (*socksUDPAssoc, error) {
		if proxyName == string(RuleActionProxy) {
			return mgr.associateParent()
		}
		namedCalls.Add(1)
		return nil, errors.New("proxy1 down")
	}

	clientAddr := netip.MustParseAddrPort("192.168.1.50:54321")
	origDst := netip.MustParseAddrPort("93.184.216.34:443")

	// 1. QUIC Initial packet sniffs quic-proxy.example.com and sends domain SOCKS5 UDP packet to upstream
	dcid := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	quicPkt := buildTestQUICInitialPacket(t, quicVersionV1, dcid, 1, appendCryptoFrame(nil, 0, buildTestClientHelloHandshake("quic-proxy.example.com")))
	mgr.handlePacket(clientAddr, origDst, quicPkt)

	sent1 := <-upstreamPC.writeCh
	host1, port1, data1, err := parseSocksUDPPacket(sent1.data)
	if err != nil || host1 != "quic-proxy.example.com" || port1 != 443 || !bytes.Equal(data1, quicPkt) {
		t.Fatalf("unexpected upstream SOCKS5 UDP packet: host=%q port=%d err=%v", host1, port1, err)
	}

	// 2. Subsequent opaque 1-RTT short-header packet in same flow reuses cached SNI
	shortPkt := []byte{0x40, 0x01, 0x02, 0x03, 0xde, 0xad, 0xbe, 0xef}
	mgr.handlePacket(clientAddr, origDst, shortPkt)
	sent2 := <-upstreamPC.writeCh
	host2, port2, data2, err := parseSocksUDPPacket(sent2.data)
	if err != nil || host2 != "quic-proxy.example.com" || port2 != 443 || !bytes.Equal(data2, shortPkt) {
		t.Fatalf("expected 1-RTT packet to keep SNI domain route, got host=%q port=%d err=%v", host2, port2, err)
	}

	// 3. Upstream reply with different remote IP still returns to client spoofing origDst
	upstreamReply, _ := encodeSocksUDPPacket("104.16.1.1", 443, []byte("quic-server-reply"))
	upstreamPC.readCh <- mockTProxyUDPPacket{data: upstreamReply, addr: relayAddr}
	rep := <-replyWriter.ch
	if rep.origDst != origDst || rep.clientAddr != clientAddr || string(rep.payload) != "quic-server-reply" {
		t.Fatalf("unexpected spoofed TPROXY reply: %+v", rep)
	}

	// 4. Direct flow sends direct and spoofs reply back
	directDst := netip.MustParseAddrPort("8.8.8.8:53")
	mgr.handlePacket(clientAddr, directDst, []byte("dns-query"))
	dSent := <-directPC.writeCh
	if dSent.addr.String() != "8.8.8.8:53" || string(dSent.data) != "dns-query" {
		t.Fatalf("unexpected direct UDP send: addr=%v data=%q", dSent.addr, string(dSent.data))
	}
	directPC.readCh <- mockTProxyUDPPacket{data: []byte("dns-reply"), addr: net.UDPAddrFromAddrPort(directDst)}
	rep2 := <-replyWriter.ch
	if rep2.origDst != directDst || rep2.clientAddr != clientAddr || string(rep2.payload) != "dns-reply" {
		t.Fatalf("unexpected direct TPROXY reply: %+v", rep2)
	}

	// 5. Blocked SNI must NOT dial direct or upstream
	blockedDst := netip.MustParseAddrPort("7.7.7.7:443")
	quicBlocked := buildTestQUICInitialPacket(t, quicVersionV1, dcid, 2, appendCryptoFrame(nil, 0, buildTestClientHelloHandshake("quic-block.example.net")))
	mgr.handlePacket(clientAddr, blockedDst, quicBlocked)
	// Eviction check: we already have 3 flows touched vs maxFlows=2, so map count stays <= 2
	if mgr.flowCount() > 2 {
		t.Fatalf("expected flowCount <= maxFlows(2), got %d", mgr.flowCount())
	}

	// 6. Named rule proxy1 fails without direct fallback
	namedDst := netip.MustParseAddrPort("6.6.6.6:443")
	quicNamed := buildTestQUICInitialPacket(t, quicVersionV1, dcid, 3, appendCryptoFrame(nil, 0, buildTestClientHelloHandshake("quic-p1.example.org")))
	mgr.handlePacket(clientAddr, namedDst, quicNamed)
	if namedCalls.Load() != 1 {
		t.Fatalf("expected associateNamedParent called once, got %d", namedCalls.Load())
	}
	select {
	case unexpected := <-directPC.writeCh:
		t.Fatalf("proxy1 named rule must not fallback to direct: %v", unexpected)
	case <-time.After(30 * time.Millisecond):
	}

	mgr.Close()
	if !replyWriter.closed.Load() || mgr.flowCount() != 0 {
		t.Fatalf("expected clean manager Close(), closed=%v flows=%d", replyWriter.closed.Load(), mgr.flowCount())
	}
}

func TestTProxyUDPManagerSharedUpstreamAndCollisionFallback(t *testing.T) {
	origParent := parentProxy
	origSS := siteStat
	origConfig := config
	origRM := ruleManager
	defer func() {
		parentProxy = origParent
		siteStat = origSS
		config = origConfig
		ruleManager = origRM
	}()

	initConfig("")
	config.AlwaysProxy = true
	config.TProxySniff = false
	siteStat = newSiteStat()
	siteStat.load("")
	parentProxy = &mockParentPoolForRetry{
		dial: func(u *URL) (net.Conn, error) {
			return nil, errors.New("unused")
		},
	}
	ruleManager = newRuleManager()

	replyWriter := &mockTProxyReplyWriter{ch: make(chan recordedTProxyReply, 16)}
	mgr := newTProxyUDPManager("0.0.0.0:7893", replyWriter)
	defer mgr.Close()
	mgr.idleTimeout = time.Hour
	mgr.dnsTimeout = time.Hour

	relayAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}
	sharedPC := newMockTProxyPacketConn()
	dedicatedPC := newMockTProxyPacketConn()
	c1, c2 := net.Pipe()
	c3, c4 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	defer c3.Close()
	defer c4.Close()

	var assocCalls atomic.Int32
	mgr.associateParent = func() (*socksUDPAssoc, error) {
		n := assocCalls.Add(1)
		if n == 1 {
			return &socksUDPAssoc{ctrlConn: c2, relayAddr: relayAddr, parent: newSocksParent("127.0.0.1:1080")}, nil
		}
		return &socksUDPAssoc{ctrlConn: c4, relayAddr: relayAddr, parent: newSocksParent("127.0.0.1:1080")}, nil
	}
	var sockCalls atomic.Int32
	mgr.listenPacket = func(network, address string) (net.PacketConn, error) {
		if sockCalls.Add(1) == 1 {
			return sharedPC, nil
		}
		return dedicatedPC, nil
	}

	client1 := netip.MustParseAddrPort("192.168.1.10:11111")
	client2 := netip.MustParseAddrPort("192.168.1.20:22222")
	dstA := netip.MustParseAddrPort("1.1.1.1:53")
	dstB := netip.MustParseAddrPort("8.8.8.8:53")

	// Flow 1 (client1 -> 1.1.1.1:53) initializes shared upstream #1
	mgr.handlePacket(client1, dstA, []byte("qA"))
	sentA := <-sharedPC.writeCh
	hA, pA, dA, err := parseSocksUDPPacket(sentA.data)
	if err != nil || hA != "1.1.1.1" || pA != 53 || string(dA) != "qA" {
		t.Fatalf("unexpected shared pkt A: host=%q port=%d err=%v", hA, pA, err)
	}

	// Flow 2 (client1 -> 8.8.8.8:53) reuses the SAME shared upstream (assocCalls still 1!)
	mgr.handlePacket(client1, dstB, []byte("qB"))
	sentB := <-sharedPC.writeCh
	hB, pB, dB, err := parseSocksUDPPacket(sentB.data)
	if err != nil || hB != "8.8.8.8" || pB != 53 || string(dB) != "qB" {
		t.Fatalf("unexpected shared pkt B: host=%q port=%d err=%v", hB, pB, err)
	}
	if assocCalls.Load() != 1 || mgr.sharedUpstreamCount() != 1 {
		t.Fatalf("expected 1 shared UDP associate session, got assocCalls=%d sharedCount=%d",
			assocCalls.Load(), mgr.sharedUpstreamCount())
	}

	// Replies from shared upstream demux back to the exact matching origDst
	repB, _ := encodeSocksUDPPacket("8.8.8.8", 53, []byte("rB"))
	repA, _ := encodeSocksUDPPacket("1.1.1.1", 53, []byte("rA"))
	sharedPC.readCh <- mockTProxyUDPPacket{data: repB, addr: relayAddr}
	sharedPC.readCh <- mockTProxyUDPPacket{data: repA, addr: relayAddr}

	got1 := <-replyWriter.ch
	got2 := <-replyWriter.ch
	if got1.origDst != dstB || string(got1.payload) != "rB" || got2.origDst != dstA || string(got2.payload) != "rA" {
		t.Fatalf("demuxed replies mismatch: got1=%+v got2=%+v", got1, got2)
	}

	// Flow 3 (client2 -> 1.1.1.1:53) collides on origDst, so falls back seamlessly to dedicated assocCalls == 2
	mgr.handlePacket(client2, dstA, []byte("qA2"))
	sentA2 := <-dedicatedPC.writeCh
	hA2, pA2, dA2, err := parseSocksUDPPacket(sentA2.data)
	if err != nil || hA2 != "1.1.1.1" || pA2 != 53 || string(dA2) != "qA2" {
		t.Fatalf("unexpected fallback dedicated pkt: host=%q port=%d err=%v", hA2, pA2, err)
	}
	if assocCalls.Load() != 2 {
		t.Fatalf("expected collision fallback to open 2nd associate session, got %d", assocCalls.Load())
	}

	repA2, _ := encodeSocksUDPPacket("1.1.1.1", 53, []byte("rA2"))
	dedicatedPC.readCh <- mockTProxyUDPPacket{data: repA2, addr: relayAddr}
	got3 := <-replyWriter.ch
	if got3.origDst != dstA || got3.clientAddr != client2 || string(got3.payload) != "rA2" {
		t.Fatalf("expected dedicated reply delivered strictly to client2, got %+v", got3)
	}

	mgr.Close()
	if snap := runtimeHealth.Snapshot(); snap.ActiveTProxyUDPFlows != 0 || snap.ActiveTProxySharedUpstreams != 0 {
		t.Fatalf("expected TPROXY active gauges at 0 after mgr.Close(), got flows=%d shared=%d",
			snap.ActiveTProxyUDPFlows, snap.ActiveTProxySharedUpstreams)
	}
}

type failingTProxyReplyWriter struct{}

func (failingTProxyReplyWriter) SendReply(origDst, clientAddr netip.AddrPort, payload []byte) error {
	return errors.New("simulated EPERM reply failure")
}
func (failingTProxyReplyWriter) Close() {}

func TestTProxyUDPReplyFailureAndDropCounters(t *testing.T) {
	origParent := parentProxy
	origSS := siteStat
	origConfig := config
	origRM := ruleManager
	defer func() {
		parentProxy = origParent
		siteStat = origSS
		config = origConfig
		ruleManager = origRM
		runtimeHealth.ResetCounters()
	}()

	initConfig("")
	config.TProxySniff = false
	siteStat = newSiteStat()
	siteStat.load("")
	parentProxy = &mockParentPoolForRetry{}
	ruleManager = newRuleManager()
	runtimeHealth.ResetCounters()

	directPC := newMockTProxyPacketConn()
	mgr := newTProxyUDPManager("0.0.0.0:7893", failingTProxyReplyWriter{})
	mgr.listenPacket = func(network, address string) (net.PacketConn, error) {
		return directPC, nil
	}
	defer mgr.Close()

	client := netip.MustParseAddrPort("192.168.1.33:33333")
	dst := netip.MustParseAddrPort("8.8.8.8:53")

	// Self-target triggers drop counter
	mgr.handlePacket(client, netip.MustParseAddrPort("127.0.0.1:7893"), []byte("self"))
	if snap := runtimeHealth.Snapshot(); snap.UDPDroppedPackets < 1 {
		t.Fatalf("expected UDP drop counter >= 1, got %+v", snap)
	}

	// Reply writer error triggers reply failure counter + fault recording
	mgr.handlePacket(client, dst, []byte("q"))
	_ = <-directPC.writeCh
	directPC.readCh <- mockTProxyUDPPacket{data: []byte("r"), addr: net.UDPAddrFromAddrPort(dst)}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtimeHealth.Snapshot().UDPReplyFailures >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if runtimeHealth.Snapshot().UDPReplyFailures < 1 {
		t.Fatalf("expected UDPReplyFailures >= 1, got %+v", runtimeHealth.Snapshot())
	}
}
