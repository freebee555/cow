package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxSocksUDPPacketSize            = 65535
	defaultMaxSocksUDPSessions       = 256
	defaultSocksUDPIdleTimeout       = 5 * time.Minute
	defaultSocksUDPTargetTTL         = 3 * time.Minute
	maxSocksUDPTargets               = 512
	maxSocksUDPLoggedDst             = 256
	deniedUDPLogInterval             = 5 * time.Second
	defaultSocksUDPUpstreamRetryBase = 500 * time.Millisecond
	defaultSocksUDPUpstreamRetryMax  = 15 * time.Second
)

var (
	activeSocksUDPSessions atomic.Int64
	maxSocksUDPSessions    int64 = defaultMaxSocksUDPSessions
	udpBufPool                   = sync.Pool{
		New: func() any { return make([]byte, maxSocksUDPPacketSize) },
	}
)

func acquireSocksUDPSessionSlot() bool {
	for {
		cur := activeSocksUDPSessions.Load()
		if maxSocksUDPSessions > 0 && cur >= maxSocksUDPSessions {
			return false
		}
		if activeSocksUDPSessions.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func releaseSocksUDPSessionSlot() {
	activeSocksUDPSessions.Add(-1)
}

// parseSocksUDPPacket parses an RFC 1928 §7 UDP request/response datagram:
// RSV(2) + FRAG(1) + ATYP(1) + DST.ADDR + DST.PORT(2) + DATA.
func parseSocksUDPPacket(pkt []byte) (dstHost string, dstPort uint16, payload []byte, err error) {
	if len(pkt) < 4 {
		return "", 0, nil, errors.New("socks5 udp: packet too short")
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 {
		return "", 0, nil, errors.New("socks5 udp: invalid reserved bytes")
	}
	if pkt[2] != 0x00 {
		return "", 0, nil, errors.New("socks5 udp: fragmented datagrams not supported")
	}

	switch pkt[3] {
	case 0x01:
		if len(pkt) < 4+4+2 {
			return "", 0, nil, errors.New("socks5 udp: truncated IPv4 header")
		}
		dstHost = net.IP(pkt[4:8]).String()
		dstPort = binary.BigEndian.Uint16(pkt[8:10])
		payload = pkt[10:]
	case 0x03:
		if len(pkt) < 5 {
			return "", 0, nil, errors.New("socks5 udp: truncated domain length")
		}
		dlen := int(pkt[4])
		if dlen == 0 || len(pkt) < 5+dlen+2 {
			return "", 0, nil, errors.New("socks5 udp: invalid domain header")
		}
		dstHost = string(pkt[5 : 5+dlen])
		dstPort = binary.BigEndian.Uint16(pkt[5+dlen : 5+dlen+2])
		payload = pkt[5+dlen+2:]
	case 0x04:
		if len(pkt) < 4+16+2 {
			return "", 0, nil, errors.New("socks5 udp: truncated IPv6 header")
		}
		dstHost = net.IP(pkt[4:20]).String()
		dstPort = binary.BigEndian.Uint16(pkt[20:22])
		payload = pkt[22:]
	default:
		return "", 0, nil, fmt.Errorf("socks5 udp: unsupported ATYP 0x%02x", pkt[3])
	}

	if dstPort == 0 {
		return "", 0, nil, errors.New("socks5 udp: destination port is 0")
	}
	return dstHost, dstPort, payload, nil
}

// encodeSocksUDPPacket wraps payload with an RFC 1928 §7 UDP header.
func encodeSocksUDPPacket(dstHost string, dstPort uint16, payload []byte) ([]byte, error) {
	trimmed := strings.TrimSuffix(strings.TrimPrefix(dstHost, "["), "]")
	if ip := net.ParseIP(trimmed); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			pkt := make([]byte, 4+4+2+len(payload))
			pkt[3] = 0x01
			copy(pkt[4:8], ip4)
			binary.BigEndian.PutUint16(pkt[8:10], dstPort)
			copy(pkt[10:], payload)
			return pkt, nil
		}
		ip16 := ip.To16()
		pkt := make([]byte, 4+16+2+len(payload))
		pkt[3] = 0x04
		copy(pkt[4:20], ip16)
		binary.BigEndian.PutUint16(pkt[20:22], dstPort)
		copy(pkt[22:], payload)
		return pkt, nil
	}

	if len(dstHost) == 0 || len(dstHost) > 255 {
		return nil, fmt.Errorf("socks5 udp: host length %d out of range", len(dstHost))
	}
	pkt := make([]byte, 5+len(dstHost)+2+len(payload))
	pkt[3] = 0x03
	pkt[4] = byte(len(dstHost))
	copy(pkt[5:], dstHost)
	binary.BigEndian.PutUint16(pkt[5+len(dstHost):], dstPort)
	copy(pkt[5+len(dstHost)+2:], payload)
	return pkt, nil
}

func sendSocksAddrReply(conn net.Conn, rep byte, ip net.IP, port uint16) error {
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf := []byte{0x05, rep, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(port >> 8), byte(port)}
			_, err := conn.Write(buf)
			return err
		}
		if ip16 := ip.To16(); ip16 != nil {
			buf := make([]byte, 22)
			buf[0] = 0x05
			buf[1] = rep
			buf[3] = 0x04
			copy(buf[4:20], ip16)
			binary.BigEndian.PutUint16(buf[20:22], port)
			_, err := conn.Write(buf)
			return err
		}
	}
	buf := []byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, byte(port >> 8), byte(port)}
	_, err := conn.Write(buf)
	return err
}

func extractAddrIPPort(addr net.Addr) (net.IP, uint16) {
	if addr == nil {
		return nil, 0
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.IP, uint16(a.Port)
	case *net.TCPAddr:
		return a.IP, uint16(a.Port)
	default:
		host, portStr, err := net.SplitHostPort(addr.String())
		if err != nil {
			return net.ParseIP(addr.String()), 0
		}
		port, _ := strconv.Atoi(portStr)
		return net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")), uint16(port)
	}
}

func addrToAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	ip, port := extractAddrIPPort(addr)
	if ip == nil || port == 0 {
		return netip.AddrPort{}, false
	}
	na, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(na.Unmap(), port), true
}

func handleSocksUDPAssociate(clientConn net.Conn, atyp byte) {
	_, reqPort, ok := readSocksAddr(clientConn, atyp, true)
	if !ok {
		sendSocksReply(clientConn, 0x08)
		return
	}

	if !acquireSocksUDPSessionSlot() {
		runtimeHealth.IncUDPDrop()
		faultStore.Record("socks-udp", remoteHost(clientConn.RemoteAddr()), "", fmt.Sprintf("active sessions reached limit (%d)", maxSocksUDPSessions))
		errl.Printf("socks5 udp associate rejected: active sessions reached limit (%d)\n", maxSocksUDPSessions)
		sendSocksReply(clientConn, 0x01)
		return
	}
	defer releaseSocksUDPSessionSlot()

	localIP, _ := extractAddrIPPort(clientConn.LocalAddr())
	bindAddr := ":0"
	if localIP != nil && !localIP.IsUnspecified() {
		bindAddr = net.JoinHostPort(localIP.String(), "0")
	}

	clientUDP, err := net.ListenPacket("udp", bindAddr)
	if err != nil {
		errl.Printf("socks5 udp listen failed on %s: %v\n", bindAddr, err)
		sendSocksReply(clientConn, 0x01)
		return
	}

	boundIP, boundPort := extractAddrIPPort(clientUDP.LocalAddr())
	if boundIP == nil || boundIP.IsUnspecified() {
		boundIP = localIP
	}

	clientConn.SetDeadline(zeroTime)
	if tc, ok := clientConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	if err := sendSocksAddrReply(clientConn, 0x00, boundIP, boundPort); err != nil {
		clientUDP.Close()
		return
	}

	expectedIP, _ := extractAddrIPPort(clientConn.RemoteAddr())
	sess := newSocksUDPSession(clientConn, clientUDP, expectedIP, reqPort)
	sess.run()
}

type udpTargetSet struct {
	mu         sync.Mutex
	entries    map[netip.AddrPort]time.Time
	ttl        time.Duration
	maxEntries int
}

func newUDPTargetSet(ttl time.Duration, maxEntries int) *udpTargetSet {
	return &udpTargetSet{
		entries:    make(map[netip.AddrPort]time.Time),
		ttl:        ttl,
		maxEntries: maxEntries,
	}
}

func (ts *udpTargetSet) record(addr net.Addr, now time.Time) {
	ap, ok := addrToAddrPort(addr)
	if !ok {
		return
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.entries == nil {
		ts.entries = make(map[netip.AddrPort]time.Time)
	}
	if _, exists := ts.entries[ap]; !exists && ts.maxEntries > 0 && len(ts.entries) >= ts.maxEntries {
		if ts.ttl > 0 {
			for k, t := range ts.entries {
				if now.Sub(t) > ts.ttl {
					delete(ts.entries, k)
				}
			}
		}
		if len(ts.entries) >= ts.maxEntries {
			var oldestKey netip.AddrPort
			var oldestTime time.Time
			first := true
			for k, t := range ts.entries {
				if first || t.Before(oldestTime) {
					oldestKey = k
					oldestTime = t
					first = false
				}
			}
			if !first {
				delete(ts.entries, oldestKey)
			}
		}
	}
	ts.entries[ap] = now
}

func (ts *udpTargetSet) contains(addr net.Addr, now time.Time) bool {
	ap, ok := addrToAddrPort(addr)
	if !ok {
		return false
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.entries == nil {
		return false
	}
	t, exists := ts.entries[ap]
	if !exists {
		return false
	}
	if ts.ttl > 0 && now.Sub(t) > ts.ttl {
		delete(ts.entries, ap)
		return false
	}
	ts.entries[ap] = now
	return true
}

type socksUDPUpstreamSlot struct {
	assoc      *socksUDPAssoc
	udp        net.PacketConn
	backoff    time.Duration
	retryAfter time.Time
}

type socksUDPSession struct {
	clientConn         net.Conn
	clientUDP          net.PacketConn
	expectedClientIP   net.IP
	expectedClientPort uint16

	listenPacket         func(network, address string) (net.PacketConn, error)
	associateParent      func() (*socksUDPAssoc, error)
	associateNamedParent func(name string) (*socksUDPAssoc, error)
	resolveUDP           func(host string, port uint16) (net.Addr, error)
	now                  func() time.Time

	idleTimeout       time.Duration
	upstreamRetryBase time.Duration
	upstreamRetryMax  time.Duration

	clientAddrMu sync.RWMutex
	clientAddr   net.Addr

	directMu      sync.Mutex
	directUDP     net.PacketConn
	directTargets *udpTargetSet

	upstreamMu         sync.Mutex
	upstreamAssoc      *socksUDPAssoc
	upstreamUDP        net.PacketConn
	upstreamBackoff    time.Duration
	upstreamRetryAfter time.Time
	namedUpstreams     map[string]*socksUDPUpstreamSlot

	loggedMu  sync.Mutex
	loggedDst map[string]bool

	deniedLogMu   sync.Mutex
	lastDeniedLog time.Time

	lastActivity atomic.Int64

	closeOnce sync.Once
	done      chan struct{}
	wg        sync.WaitGroup
}

func defaultResolveUDPAddr(host string, port uint16) (net.Addr, error) {
	return resolveOutboundUDPAddr(host, port)
}

func newSocksUDPSession(clientConn net.Conn, clientUDP net.PacketConn, expectedClientIP net.IP, expectedClientPort uint16) *socksUDPSession {
	s := &socksUDPSession{
		clientConn:           clientConn,
		clientUDP:            clientUDP,
		expectedClientIP:     expectedClientIP,
		expectedClientPort:   expectedClientPort,
		listenPacket:         listenOutboundPacket,
		associateParent:      parentProxy.associateUDP,
		associateNamedParent: associateRuleProxyUDP,
		resolveUDP:           defaultResolveUDPAddr,
		now:                  time.Now,
		idleTimeout:          defaultSocksUDPIdleTimeout,
		upstreamRetryBase:    defaultSocksUDPUpstreamRetryBase,
		upstreamRetryMax:     defaultSocksUDPUpstreamRetryMax,
		directTargets:        newUDPTargetSet(defaultSocksUDPTargetTTL, maxSocksUDPTargets),
		namedUpstreams:       make(map[string]*socksUDPUpstreamSlot),
		loggedDst:            make(map[string]bool),
		done:                 make(chan struct{}),
	}
	s.touch()
	return s
}

func (s *socksUDPSession) touch() {
	nowFn := s.now
	if nowFn == nil {
		nowFn = time.Now
	}
	s.lastActivity.Store(nowFn().UnixNano())
}

func (s *socksUDPSession) isClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *socksUDPSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
		if s.clientConn != nil {
			s.clientConn.Close()
		}
		if s.clientUDP != nil {
			s.clientUDP.Close()
		}
		s.directMu.Lock()
		directPC := s.directUDP
		s.directUDP = nil
		s.directMu.Unlock()
		if directPC != nil {
			directPC.Close()
		}

		s.upstreamMu.Lock()
		upUDP := s.upstreamUDP
		upAssoc := s.upstreamAssoc
		s.upstreamUDP = nil
		s.upstreamAssoc = nil
		var namedClose []*socksUDPUpstreamSlot
		for _, slot := range s.namedUpstreams {
			if slot != nil && (slot.udp != nil || slot.assoc != nil) {
				namedClose = append(namedClose, &socksUDPUpstreamSlot{
					udp:   slot.udp,
					assoc: slot.assoc,
				})
				slot.udp = nil
				slot.assoc = nil
			}
		}
		s.namedUpstreams = nil
		s.upstreamMu.Unlock()

		if upUDP != nil {
			upUDP.Close()
		}
		if upAssoc != nil {
			upAssoc.Close()
		}
		for _, slot := range namedClose {
			if slot.udp != nil {
				slot.udp.Close()
			}
			if slot.assoc != nil {
				slot.assoc.Close()
			}
		}
	})
}

func (s *socksUDPSession) getClientAddr() net.Addr {
	s.clientAddrMu.RLock()
	a := s.clientAddr
	s.clientAddrMu.RUnlock()
	return a
}

func (s *socksUDPSession) isAllowedClientSource(srcAddr net.Addr) bool {
	srcIP, srcPort := extractAddrIPPort(srcAddr)
	if srcPort == 0 {
		return false
	}
	if s.expectedClientIP != nil && (srcIP == nil || !srcIP.Equal(s.expectedClientIP)) {
		return false
	}
	if s.expectedClientPort != 0 && srcPort != s.expectedClientPort {
		return false
	}

	s.clientAddrMu.RLock()
	pinned := s.clientAddr
	s.clientAddrMu.RUnlock()
	if pinned == nil {
		return true
	}
	pinnedIP, pinnedPort := extractAddrIPPort(pinned)
	if srcPort != pinnedPort {
		return false
	}
	if pinnedIP != nil && (srcIP == nil || !srcIP.Equal(pinnedIP)) {
		return false
	}
	return true
}

func (s *socksUDPSession) pinClientAddr(srcAddr net.Addr) bool {
	srcIP, srcPort := extractAddrIPPort(srcAddr)
	if srcPort == 0 {
		return false
	}
	s.clientAddrMu.Lock()
	defer s.clientAddrMu.Unlock()
	if s.clientAddr == nil {
		s.clientAddr = srcAddr
		return true
	}
	pinnedIP, pinnedPort := extractAddrIPPort(s.clientAddr)
	if srcPort != pinnedPort {
		return false
	}
	if pinnedIP != nil && (srcIP == nil || !srcIP.Equal(pinnedIP)) {
		return false
	}
	return true
}

func (s *socksUDPSession) recordEventOnce(url *URL, action, reason, upstream string) {
	key := url.HostPort + "|" + action
	s.loggedMu.Lock()
	if s.loggedDst[key] {
		s.loggedMu.Unlock()
		return
	}
	if len(s.loggedDst) >= maxSocksUDPLoggedDst {
		s.loggedMu.Unlock()
		return
	}
	s.loggedDst[key] = true
	s.loggedMu.Unlock()

	routeEvents.Record(RouteEvent{
		Protocol: "SOCKS5-UDP",
		Host:     url.Host,
		HostPort: url.HostPort,
		Domain:   url.Domain,
		Client:   remoteHost(s.clientConn.RemoteAddr()),
		Action:   action,
		Reason:   reason,
		Upstream: upstream,
	})
}

func (s *socksUDPSession) recordRateLimitedEvent(dstHost string, dstPort uint16, action, reason, errMsg string) {
	now := s.now()
	s.deniedLogMu.Lock()
	if !s.lastDeniedLog.IsZero() && now.Sub(s.lastDeniedLog) < deniedUDPLogInterval {
		s.deniedLogMu.Unlock()
		return
	}
	s.lastDeniedLog = now
	s.deniedLogMu.Unlock()

	hostPort := net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort)))
	routeEvents.Record(RouteEvent{
		Protocol: "SOCKS5-UDP",
		Host:     dstHost,
		HostPort: hostPort,
		Domain:   host2Domain(dstHost),
		Client:   remoteHost(s.clientConn.RemoteAddr()),
		Action:   action,
		Reason:   reason,
		Error:    errMsg,
	})
}

func (s *socksUDPSession) resetDirect(target net.PacketConn) {
	s.directMu.Lock()
	if s.directUDP == nil || (target != nil && s.directUDP != target) {
		s.directMu.Unlock()
		return
	}
	pc := s.directUDP
	s.directUDP = nil
	s.directMu.Unlock()

	_ = pc.Close()
}

func (s *socksUDPSession) getOrInitDirect() (net.PacketConn, error) {
	s.directMu.Lock()
	defer s.directMu.Unlock()
	if s.isClosed() {
		return nil, errors.New("socks5 udp session closed")
	}
	if s.directUDP != nil {
		return s.directUDP, nil
	}
	pc, err := s.listenPacket("udp", ":0")
	if err != nil {
		return nil, err
	}
	s.directUDP = pc
	s.wg.Add(1)
	go s.pumpDirectReplies(pc)
	return pc, nil
}

func (s *socksUDPSession) nextUpstreamBackoff(cur time.Duration) time.Duration {
	base := s.upstreamRetryBase
	if base <= 0 {
		base = defaultSocksUDPUpstreamRetryBase
	}
	maxDelay := s.upstreamRetryMax
	if maxDelay < base {
		maxDelay = base
	}
	if cur <= 0 {
		return base
	}
	next := cur * 2
	if next > maxDelay {
		next = maxDelay
	}
	return next
}

func (s *socksUDPSession) noteUpstreamFailureLocked(now time.Time) {
	s.upstreamBackoff = s.nextUpstreamBackoff(s.upstreamBackoff)
	s.upstreamRetryAfter = now.Add(s.upstreamBackoff)
}

func (s *socksUDPSession) noteUpstreamFailure() {
	s.upstreamMu.Lock()
	s.noteUpstreamFailureLocked(s.now())
	s.upstreamMu.Unlock()
}

func (s *socksUDPSession) resetUpstreamBackoff() {
	s.upstreamMu.Lock()
	s.upstreamBackoff = 0
	s.upstreamRetryAfter = time.Time{}
	s.upstreamMu.Unlock()
}

func (s *socksUDPSession) getOrCreateNamedSlotLocked(proxyName string) *socksUDPUpstreamSlot {
	if s.namedUpstreams == nil {
		s.namedUpstreams = make(map[string]*socksUDPUpstreamSlot)
	}
	slot := s.namedUpstreams[proxyName]
	if slot == nil {
		slot = &socksUDPUpstreamSlot{}
		s.namedUpstreams[proxyName] = slot
	}
	return slot
}

func (s *socksUDPSession) noteNamedUpstreamFailure(proxyName string) {
	now := s.now()
	s.upstreamMu.Lock()
	slot := s.getOrCreateNamedSlotLocked(proxyName)
	slot.backoff = s.nextUpstreamBackoff(slot.backoff)
	slot.retryAfter = now.Add(slot.backoff)
	s.upstreamMu.Unlock()
}

func (s *socksUDPSession) resetNamedUpstreamBackoff(proxyName string) {
	s.upstreamMu.Lock()
	if slot := s.namedUpstreams[proxyName]; slot != nil {
		slot.backoff = 0
		slot.retryAfter = time.Time{}
	}
	s.upstreamMu.Unlock()
}

func (s *socksUDPSession) resetNamedUpstream(proxyName string, target *socksUDPAssoc) {
	s.upstreamMu.Lock()
	slot := s.namedUpstreams[proxyName]
	if slot == nil || slot.assoc == nil || (target != nil && slot.assoc != target) {
		s.upstreamMu.Unlock()
		return
	}
	assoc := slot.assoc
	pc := slot.udp
	slot.assoc = nil
	slot.udp = nil
	s.upstreamMu.Unlock()

	if pc != nil {
		_ = pc.Close()
	}
	if assoc != nil {
		_ = assoc.Close()
	}
}

func (s *socksUDPSession) resetUpstream(target *socksUDPAssoc) {
	s.upstreamMu.Lock()
	if s.upstreamAssoc == nil || (target != nil && s.upstreamAssoc != target) {
		s.upstreamMu.Unlock()
		return
	}
	assoc := s.upstreamAssoc
	pc := s.upstreamUDP
	s.upstreamAssoc = nil
	s.upstreamUDP = nil
	s.upstreamMu.Unlock()

	if pc != nil {
		_ = pc.Close()
	}
	if assoc != nil {
		_ = assoc.Close()
	}
}

func (s *socksUDPSession) getOrInitUpstream() (net.PacketConn, net.Addr, string, *socksUDPAssoc, error) {
	s.upstreamMu.Lock()
	if s.isClosed() {
		s.upstreamMu.Unlock()
		return nil, nil, "", nil, errors.New("socks5 udp session closed")
	}
	if s.upstreamUDP != nil && s.upstreamAssoc != nil {
		pc := s.upstreamUDP
		assoc := s.upstreamAssoc
		s.upstreamMu.Unlock()
		srv := ""
		if assoc.parent != nil {
			srv = assoc.parent.server
		}
		return pc, assoc.relayAddr, srv, assoc, nil
	}
	now := s.now()
	if !s.upstreamRetryAfter.IsZero() && now.Before(s.upstreamRetryAfter) {
		wait := s.upstreamRetryAfter.Sub(now)
		s.upstreamMu.Unlock()
		return nil, nil, "", nil, fmt.Errorf("socks5 udp upstream in reconnect cooldown (%v remaining)", wait.Round(time.Millisecond))
	}
	s.upstreamMu.Unlock()

	assoc, err := s.associateParent()
	if err != nil {
		s.noteUpstreamFailure()
		return nil, nil, "", nil, err
	}
	pc, err := s.listenPacket("udp", ":0")
	if err != nil {
		assoc.Close()
		s.noteUpstreamFailure()
		return nil, nil, "", nil, err
	}

	s.upstreamMu.Lock()
	if s.isClosed() {
		s.upstreamMu.Unlock()
		_ = pc.Close()
		_ = assoc.Close()
		return nil, nil, "", nil, errors.New("socks5 udp session closed")
	}
	if s.upstreamUDP != nil && s.upstreamAssoc != nil {
		existingPC := s.upstreamUDP
		existingAssoc := s.upstreamAssoc
		s.upstreamMu.Unlock()
		_ = pc.Close()
		_ = assoc.Close()
		srv := ""
		if existingAssoc.parent != nil {
			srv = existingAssoc.parent.server
		}
		return existingPC, existingAssoc.relayAddr, srv, existingAssoc, nil
	}
	s.upstreamAssoc = assoc
	s.upstreamUDP = pc
	s.wg.Add(1)
	if assoc.ctrlConn != nil {
		s.wg.Add(1)
	}
	s.upstreamMu.Unlock()

	go s.pumpUpstreamReplies(pc, assoc.relayAddr, assoc, "")
	if assoc.ctrlConn != nil {
		go func(a *socksUDPAssoc) {
			defer s.wg.Done()
			_, _ = io.Copy(io.Discard, a.ctrlConn)
			s.resetUpstream(a)
		}(assoc)
	}

	srv := socksParentLabel(assoc.parent)
	return pc, assoc.relayAddr, srv, assoc, nil
}

func (s *socksUDPSession) getOrInitNamedUpstream(proxyName string) (net.PacketConn, net.Addr, string, *socksUDPAssoc, error) {
	s.upstreamMu.Lock()
	if s.isClosed() {
		s.upstreamMu.Unlock()
		return nil, nil, "", nil, errors.New("socks5 udp session closed")
	}
	slot := s.getOrCreateNamedSlotLocked(proxyName)
	if slot.udp != nil && slot.assoc != nil {
		pc := slot.udp
		assoc := slot.assoc
		s.upstreamMu.Unlock()
		return pc, assoc.relayAddr, socksParentLabel(assoc.parent), assoc, nil
	}
	now := s.now()
	if !slot.retryAfter.IsZero() && now.Before(slot.retryAfter) {
		wait := slot.retryAfter.Sub(now)
		s.upstreamMu.Unlock()
		return nil, nil, "", nil, fmt.Errorf("socks5 udp upstream (%s) in reconnect cooldown (%v remaining)", proxyName, wait.Round(time.Millisecond))
	}
	s.upstreamMu.Unlock()

	assocFn := s.associateNamedParent
	if assocFn == nil {
		assocFn = associateRuleProxyUDP
	}
	assoc, err := assocFn(proxyName)
	if err != nil {
		s.noteNamedUpstreamFailure(proxyName)
		return nil, nil, "", nil, err
	}
	pc, err := s.listenPacket("udp", ":0")
	if err != nil {
		assoc.Close()
		s.noteNamedUpstreamFailure(proxyName)
		return nil, nil, "", nil, err
	}

	s.upstreamMu.Lock()
	if s.isClosed() {
		s.upstreamMu.Unlock()
		_ = pc.Close()
		_ = assoc.Close()
		return nil, nil, "", nil, errors.New("socks5 udp session closed")
	}
	slot = s.getOrCreateNamedSlotLocked(proxyName)
	if slot.udp != nil && slot.assoc != nil {
		existingPC := slot.udp
		existingAssoc := slot.assoc
		s.upstreamMu.Unlock()
		_ = pc.Close()
		_ = assoc.Close()
		return existingPC, existingAssoc.relayAddr, socksParentLabel(existingAssoc.parent), existingAssoc, nil
	}
	slot.assoc = assoc
	slot.udp = pc
	s.wg.Add(1)
	if assoc.ctrlConn != nil {
		s.wg.Add(1)
	}
	s.upstreamMu.Unlock()

	go s.pumpUpstreamReplies(pc, assoc.relayAddr, assoc, proxyName)
	if assoc.ctrlConn != nil {
		go func(name string, a *socksUDPAssoc) {
			defer s.wg.Done()
			_, _ = io.Copy(io.Discard, a.ctrlConn)
			s.resetNamedUpstream(name, a)
		}(proxyName, assoc)
	}

	return pc, assoc.relayAddr, socksParentLabel(assoc.parent), assoc, nil
}

func (s *socksUDPSession) sendViaNamedUpstream(proxyName string, pkt []byte) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		upPC, relayAddr, srvLabel, assoc, err := s.getOrInitNamedUpstream(proxyName)
		if err != nil {
			return "", err
		}
		if _, err = upPC.WriteTo(pkt, relayAddr); err == nil {
			s.resetNamedUpstreamBackoff(proxyName)
			return srvLabel, nil
		}
		lastErr = err
		s.resetNamedUpstream(proxyName, assoc)
		if s.isClosed() {
			return "", err
		}
	}
	s.noteNamedUpstreamFailure(proxyName)
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("socks5 udp named upstream relay write failed")
}

func (s *socksUDPSession) sendViaUpstream(pkt []byte) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		upPC, relayAddr, srvLabel, assoc, err := s.getOrInitUpstream()
		if err != nil {
			return "", err
		}
		if _, err = upPC.WriteTo(pkt, relayAddr); err == nil {
			s.resetUpstreamBackoff()
			return srvLabel, nil
		}
		lastErr = err
		s.resetUpstream(assoc)
		if s.isClosed() {
			return "", err
		}
	}
	s.noteUpstreamFailure()
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("socks5 udp upstream relay write failed")
}

func (s *socksUDPSession) sendViaDirect(payload []byte, dstAddr net.Addr) error {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		directPC, err := s.getOrInitDirect()
		if err != nil {
			return err
		}
		s.directTargets.record(dstAddr, s.now())
		if _, err = directPC.WriteTo(payload, dstAddr); err == nil {
			return nil
		}
		lastErr = err
		s.resetDirect(directPC)
		if s.isClosed() {
			return err
		}
	}
	return lastErr
}

func (s *socksUDPSession) pumpDirectReplies(pc net.PacketConn) {
	defer s.wg.Done()
	defer s.resetDirect(pc)
	buf := udpBufPool.Get().([]byte)
	defer udpBufPool.Put(buf)

	for {
		n, remoteAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if !s.directTargets.contains(remoteAddr, s.now()) {
			continue
		}
		cliAddr := s.getClientAddr()
		if cliAddr == nil {
			continue
		}
		ip, port := extractAddrIPPort(remoteAddr)
		if ip == nil || port == 0 {
			continue
		}
		pkt, err := encodeSocksUDPPacket(ip.String(), port, buf[:n])
		if err != nil {
			continue
		}
		trafficStats.Add("direct", true, 0, int64(n))
		s.touch()
		if _, werr := s.clientUDP.WriteTo(pkt, cliAddr); werr != nil {
			runtimeHealth.IncUDPReplyFail()
			faultStore.Record("socks-udp", remoteAddr.String(), "direct", werr.Error())
		}
	}
}

func (s *socksUDPSession) pumpUpstreamReplies(pc net.PacketConn, expectedRelay net.Addr, assoc *socksUDPAssoc, proxyName string) {
	defer s.wg.Done()
	defer func() {
		if proxyName != "" {
			s.resetNamedUpstream(proxyName, assoc)
		} else {
			s.resetUpstream(assoc)
		}
	}()

	buf := udpBufPool.Get().([]byte)
	defer udpBufPool.Put(buf)

	expIP, expPort := extractAddrIPPort(expectedRelay)
	for {
		n, fromAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		fromIP, fromPort := extractAddrIPPort(fromAddr)
		if expIP != nil && (fromIP == nil || !fromIP.Equal(expIP)) {
			continue
		}
		if expPort != 0 && fromPort != expPort {
			continue
		}
		cliAddr := s.getClientAddr()
		if cliAddr == nil {
			continue
		}
		_, _, replyPayload, err := parseSocksUDPPacket(buf[:n])
		if err != nil {
			continue
		}
		upstream := ""
		if assoc != nil && assoc.parent != nil {
			upstream = socksParentLabel(assoc.parent)
		}
		trafficStats.Add(upstream, false, 0, int64(len(replyPayload)))
		s.touch()
		if _, werr := s.clientUDP.WriteTo(buf[:n], cliAddr); werr != nil {
			runtimeHealth.IncUDPReplyFail()
			faultStore.Record("socks-udp", cliAddr.String(), upstream, werr.Error())
		}
	}
}

func (s *socksUDPSession) run() {
	defer recoverGoroutine("socksUDPSession.run")
	// RFC 1928 §6: UDP association terminates when the TCP control connection closes.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_, _ = io.Copy(io.Discard, s.clientConn)
		s.close()
	}()

	if s.idleTimeout > 0 {
		tickInterval := s.idleTimeout / 2
		if tickInterval > 30*time.Second {
			tickInterval = 30 * time.Second
		}
		if tickInterval < 10*time.Millisecond {
			tickInterval = 10 * time.Millisecond
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			ticker := time.NewTicker(tickInterval)
			defer ticker.Stop()
			for {
				select {
				case <-s.done:
					return
				case now := <-ticker.C:
					last := time.Unix(0, s.lastActivity.Load())
					if now.Sub(last) >= s.idleTimeout {
						debug.Printf("socks5 udp session idle for %v, closing\n", s.idleTimeout)
						s.close()
						return
					}
				}
			}
		}()
	}

	buf := udpBufPool.Get().([]byte)
	defer udpBufPool.Put(buf)

	for {
		n, srcAddr, err := s.clientUDP.ReadFrom(buf)
		if err != nil {
			break
		}
		if !s.isAllowedClientSource(srcAddr) {
			runtimeHealth.IncUDPDrop()
			continue
		}

		dstHost, dstPort, payload, err := parseSocksUDPPacket(buf[:n])
		if err != nil {
			runtimeHealth.IncUDPDrop()
			continue
		}
		if !s.pinClientAddr(srcAddr) {
			runtimeHealth.IncUDPDrop()
			continue
		}

		if !isUDPPortAllowed(dstPort) {
			runtimeHealth.IncUDPDrop()
			s.recordRateLimitedEvent(dstHost, dstPort, "failed", "udp-port-denied", "port not allowed by udpAllowedPort")
			continue
		}

		s.touch()

		var url URL
		url.ParseHostPort(net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort))))
		siteInfo := siteStat.GetVisitCnt(&url)

		hasParent := !parentProxy.empty()
		decision := decideInitialRouteForURL(&url, siteInfo, hasParent, "udp")
		if decision.mode == routeBlock {
			runtimeHealth.IncUDPDrop()
			trafficStats.IncBlocked()
			s.recordRateLimitedEvent(dstHost, dstPort, "blocked", decision.reason, "")
			continue
		}
		fallbackFromProxy := false
		if decision.mode == routeProxyOnly && decision.proxyName != "" {
			if srvLabel, uerr := s.sendViaNamedUpstream(decision.proxyName, buf[:n]); uerr == nil {
				trafficStats.Add(srvLabel, false, int64(len(payload)), 0)
				s.recordEventOnce(&url, "proxy", decision.reason, srvLabel)
			} else {
				runtimeHealth.IncUDPDrop()
				faultStore.Record("socks-udp", url.HostPort, decision.proxyName, uerr.Error())
				s.recordRateLimitedEvent(dstHost, dstPort, "failed", decision.reason, uerr.Error())
			}
			continue
		}
		if decision.mode == routeProxyOnly || decision.mode == routeProxyWithDirectFallback {
			if hasParent {
				if srvLabel, uerr := s.sendViaUpstream(buf[:n]); uerr == nil {
					trafficStats.Add(srvLabel, false, int64(len(payload)), 0)
					s.recordEventOnce(&url, "proxy", decision.reason, srvLabel)
					continue
				} else if decision.mode == routeProxyOnly {
					runtimeHealth.IncUDPDrop()
					faultStore.Record("socks-udp", url.HostPort, "proxy", uerr.Error())
					s.recordRateLimitedEvent(dstHost, dstPort, "failed", decision.reason, uerr.Error())
					continue
				}
				fallbackFromProxy = true
			} else if decision.mode == routeProxyOnly {
				runtimeHealth.IncUDPDrop()
				s.recordRateLimitedEvent(dstHost, dstPort, "failed", decision.reason, "no parent proxy")
				continue
			}
		}

		dstAddr, err := s.resolveUDP(dstHost, dstPort)
		if err != nil {
			runtimeHealth.IncUDPDrop()
			faultStore.Record("socks-udp", url.HostPort, "direct", err.Error())
			s.recordRateLimitedEvent(dstHost, dstPort, "failed", "direct-resolve-failed", err.Error())
			continue
		}
		if err := s.sendViaDirect(payload, dstAddr); err != nil {
			runtimeHealth.IncUDPDrop()
			faultStore.Record("socks-udp", url.HostPort, "direct", err.Error())
			s.recordRateLimitedEvent(dstHost, dstPort, "failed", "direct-write-failed", err.Error())
			continue
		}
		trafficStats.Add("direct", true, int64(len(payload)), 0)
		reason := decision.reason
		if reason == "" {
			reason = "direct"
		}
		if fallbackFromProxy {
			reason = "blocked-fallback-direct"
		}
		s.recordEventOnce(&url, "direct", reason, "direct")
	}

	s.close()
	s.wg.Wait()
}
