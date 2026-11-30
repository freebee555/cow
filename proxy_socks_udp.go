package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
)

const maxSocksUDPPacketSize = 65535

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

func handleSocksUDPAssociate(clientConn net.Conn, atyp byte) {
	if _, _, ok := readSocksAddr(clientConn, atyp, true); !ok {
		sendSocksReply(clientConn, 0x08)
		return
	}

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
	if err := sendSocksAddrReply(clientConn, 0x00, boundIP, boundPort); err != nil {
		clientUDP.Close()
		return
	}

	expectedIP, _ := extractAddrIPPort(clientConn.RemoteAddr())
	sess := newSocksUDPSession(clientConn, clientUDP, expectedIP)
	sess.run()
}

type socksUDPSession struct {
	clientConn       net.Conn
	clientUDP        net.PacketConn
	expectedClientIP net.IP

	listenPacket    func(network, address string) (net.PacketConn, error)
	associateParent func() (*socksUDPAssoc, error)
	resolveUDP      func(host string, port uint16) (net.Addr, error)

	clientAddrMu sync.RWMutex
	clientAddr   net.Addr

	directMu  sync.Mutex
	directUDP net.PacketConn

	upstreamMu    sync.Mutex
	upstreamAssoc *socksUDPAssoc
	upstreamUDP   net.PacketConn

	loggedMu  sync.Mutex
	loggedDst map[string]bool

	closeOnce sync.Once
	done      chan struct{}
	wg        sync.WaitGroup
}

func defaultResolveUDPAddr(host string, port uint16) (net.Addr, error) {
	return net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}

func newSocksUDPSession(clientConn net.Conn, clientUDP net.PacketConn, expectedClientIP net.IP) *socksUDPSession {
	return &socksUDPSession{
		clientConn:       clientConn,
		clientUDP:        clientUDP,
		expectedClientIP: expectedClientIP,
		listenPacket:     net.ListenPacket,
		associateParent:  parentProxy.associateUDP,
		resolveUDP:       defaultResolveUDPAddr,
		loggedDst:        make(map[string]bool),
		done:             make(chan struct{}),
	}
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
		if s.directUDP != nil {
			s.directUDP.Close()
		}
		s.directMu.Unlock()

		s.upstreamMu.Lock()
		if s.upstreamUDP != nil {
			s.upstreamUDP.Close()
		}
		if s.upstreamAssoc != nil {
			s.upstreamAssoc.Close()
		}
		s.upstreamMu.Unlock()
	})
}

func (s *socksUDPSession) getClientAddr() net.Addr {
	s.clientAddrMu.RLock()
	a := s.clientAddr
	s.clientAddrMu.RUnlock()
	return a
}

func (s *socksUDPSession) setClientAddr(a net.Addr) {
	s.clientAddrMu.Lock()
	s.clientAddr = a
	s.clientAddrMu.Unlock()
}

func (s *socksUDPSession) recordEventOnce(url *URL, action, reason, upstream string) {
	key := url.HostPort + "|" + action
	s.loggedMu.Lock()
	if s.loggedDst[key] {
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

func (s *socksUDPSession) getOrInitUpstream() (net.PacketConn, net.Addr, string, error) {
	s.upstreamMu.Lock()
	defer s.upstreamMu.Unlock()
	if s.isClosed() {
		return nil, nil, "", errors.New("socks5 udp session closed")
	}
	if s.upstreamUDP != nil && s.upstreamAssoc != nil {
		srv := ""
		if s.upstreamAssoc.parent != nil {
			srv = s.upstreamAssoc.parent.server
		}
		return s.upstreamUDP, s.upstreamAssoc.relayAddr, srv, nil
	}
	assoc, err := s.associateParent()
	if err != nil {
		return nil, nil, "", err
	}
	pc, err := s.listenPacket("udp", ":0")
	if err != nil {
		assoc.Close()
		return nil, nil, "", err
	}
	s.upstreamAssoc = assoc
	s.upstreamUDP = pc
	s.wg.Add(1)
	go s.pumpUpstreamReplies(pc, assoc.relayAddr)
	srv := ""
	if assoc.parent != nil {
		srv = assoc.parent.server
	}
	return pc, assoc.relayAddr, srv, nil
}

func (s *socksUDPSession) pumpDirectReplies(pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, maxSocksUDPPacketSize)
	for {
		n, remoteAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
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
		_, _ = s.clientUDP.WriteTo(pkt, cliAddr)
	}
}

func (s *socksUDPSession) pumpUpstreamReplies(pc net.PacketConn, expectedRelay net.Addr) {
	defer s.wg.Done()
	buf := make([]byte, maxSocksUDPPacketSize)
	expIP, _ := extractAddrIPPort(expectedRelay)
	for {
		n, fromAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if expIP != nil {
			fromIP, _ := extractAddrIPPort(fromAddr)
			if fromIP != nil && !fromIP.Equal(expIP) {
				continue
			}
		}
		cliAddr := s.getClientAddr()
		if cliAddr == nil {
			continue
		}
		if _, _, _, err := parseSocksUDPPacket(buf[:n]); err != nil {
			continue
		}
		_, _ = s.clientUDP.WriteTo(buf[:n], cliAddr)
	}
}

func (s *socksUDPSession) run() {
	// RFC 1928 §6: UDP association terminates when the TCP control connection closes.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_, _ = io.Copy(io.Discard, s.clientConn)
		s.close()
	}()

	buf := make([]byte, maxSocksUDPPacketSize)
	for {
		n, srcAddr, err := s.clientUDP.ReadFrom(buf)
		if err != nil {
			break
		}
		if s.expectedClientIP != nil {
			srcIP, _ := extractAddrIPPort(srcAddr)
			if srcIP == nil || !srcIP.Equal(s.expectedClientIP) {
				continue
			}
		}
		s.setClientAddr(srcAddr)

		dstHost, dstPort, payload, err := parseSocksUDPPacket(buf[:n])
		if err != nil {
			continue
		}

		var url URL
		url.ParseHostPort(net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort))))
		siteInfo := siteStat.GetVisitCnt(&url)

		useProxy := !parentProxy.empty() && (config.AlwaysProxy || siteInfo.AsBlocked())
		if useProxy {
			upPC, relayAddr, srvLabel, err := s.getOrInitUpstream()
			if err == nil {
				reason := blockedReason(siteInfo)
				if config.AlwaysProxy {
					reason = "always-proxy"
				}
				s.recordEventOnce(&url, "proxy", reason, srvLabel)
				_, _ = upPC.WriteTo(buf[:n], relayAddr)
				continue
			}
			if config.AlwaysProxy || siteInfo.AlwaysBlocked() || siteInfo.AsTempBlocked() {
				continue
			}
		}

		directPC, err := s.getOrInitDirect()
		if err != nil {
			continue
		}
		dstAddr, err := s.resolveUDP(dstHost, dstPort)
		if err != nil {
			continue
		}
		reason := "direct"
		if siteInfo.AlwaysDirect() {
			reason = "always-direct"
		}
		s.recordEventOnce(&url, "direct", reason, "direct")
		_, _ = directPC.WriteTo(payload, dstAddr)
	}

	s.close()
	s.wg.Wait()
}
