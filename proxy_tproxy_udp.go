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
	defaultMaxTProxyUDPFlows       = 256
	defaultTProxyUDPIdleTimeout    = 2 * time.Minute
	defaultTProxyUDPDNSIdleTimeout = 15 * time.Second
)

// parseOrigDstSockaddr decodes Linux sockaddr_in (16B) or sockaddr_in6 (28B)
// from IP_ORIGDSTADDR / IPV6_ORIGDSTADDR ancillary control messages.
func parseOrigDstSockaddr(isIPv6 bool, data []byte) (netip.AddrPort, bool) {
	if !isIPv6 {
		if len(data) < 8 {
			return netip.AddrPort{}, false
		}
		port := binary.BigEndian.Uint16(data[2:4])
		if port == 0 {
			return netip.AddrPort{}, false
		}
		ip, ok := netip.AddrFromSlice(data[4:8])
		if !ok {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip.Unmap(), port), true
	}

	if len(data) < 24 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(data[2:4])
	if port == 0 {
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(data[8:24])
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), port), true
}

type tproxyReplyWriter interface {
	SendReply(origDst, clientAddr netip.AddrPort, payload []byte) error
	Close()
}

type tproxyUDPFlowKey struct {
	client  netip.AddrPort
	origDst netip.AddrPort
}

type tproxyUDPFlow struct {
	mgr        *tproxyUDPManager
	key        tproxyUDPFlowKey
	clientAddr netip.AddrPort
	origDst    netip.AddrPort
	idleTO     time.Duration

	mu          sync.Mutex
	sniffedHost string

	directMu  sync.Mutex
	directUDP net.PacketConn

	upstreamMu         sync.Mutex
	upstreamAssoc      *socksUDPAssoc
	upstreamUDP        net.PacketConn
	upstreamBackoff    time.Duration
	upstreamRetryAfter time.Time
	namedUpstreams     map[string]*socksUDPUpstreamSlot
	attachedShared     map[*tproxySharedUpstream]struct{}

	loggedMu  sync.Mutex
	loggedDst map[string]bool

	deniedLogMu   sync.Mutex
	lastDeniedLog time.Time

	lastActivity atomic.Int64

	closeOnce sync.Once
	done      chan struct{}
	wg        sync.WaitGroup
}

type tproxyUDPManager struct {
	listenAddr  string
	replyWriter tproxyReplyWriter

	listenPacket         func(network, address string) (net.PacketConn, error)
	associateParent      func() (*socksUDPAssoc, error)
	associateNamedParent func(proxyName string) (*socksUDPAssoc, error)
	now                  func() time.Time

	maxFlows    int
	idleTimeout time.Duration
	dnsTimeout  time.Duration

	mu     sync.Mutex
	flows  map[tproxyUDPFlowKey]*tproxyUDPFlow
	closed bool

	sharedMu        sync.Mutex
	sharedUpstreams map[string]*tproxySharedUpstream

	closeOnce sync.Once
	done      chan struct{}
	reaperWG  sync.WaitGroup
}

func newTProxyUDPManager(listenAddr string, rw tproxyReplyWriter) *tproxyUDPManager {
	m := &tproxyUDPManager{
		listenAddr:           listenAddr,
		replyWriter:          rw,
		listenPacket:         listenOutboundPacket,
		associateParent:      parentProxy.associateUDP,
		associateNamedParent: associateRuleProxyUDP,
		now:                  time.Now,
		maxFlows:             defaultMaxTProxyUDPFlows,
		idleTimeout:          defaultTProxyUDPIdleTimeout,
		dnsTimeout:           defaultTProxyUDPDNSIdleTimeout,
		flows:                make(map[tproxyUDPFlowKey]*tproxyUDPFlow),
		sharedUpstreams:      make(map[string]*tproxySharedUpstream),
		done:                 make(chan struct{}),
	}
	m.startReaper()
	return m
}

func (m *tproxyUDPManager) startReaper() {
	interval := m.dnsTimeout / 2
	if interval <= 0 || interval > 10*time.Second {
		interval = 10 * time.Second
	}
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	m.reaperWG.Add(1)
	go func() {
		defer recoverGoroutine("tproxyUDPManager.reaper")
		defer m.reaperWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-m.done:
				return
			case <-ticker.C:
				m.reapExpired()
			}
		}
	}()
}

func (m *tproxyUDPManager) reapExpired() {
	nowFn := m.now
	if nowFn == nil {
		nowFn = time.Now
	}
	nowUnix := nowFn().UnixNano()

	var expired []*tproxyUDPFlow
	m.mu.Lock()
	for k, f := range m.flows {
		if nowUnix-f.lastActivity.Load() >= int64(f.idleTO) {
			delete(m.flows, k)
			expired = append(expired, f)
		}
	}
	m.mu.Unlock()

	for _, f := range expired {
		f.close()
	}

	idleTO := m.idleTimeout
	if idleTO <= 0 {
		idleTO = defaultTProxyUDPIdleTimeout
	}
	var expiredShared []*tproxySharedUpstream
	m.sharedMu.Lock()
	for k, su := range m.sharedUpstreams {
		if su.isIdleAndUnused(nowUnix, idleTO) {
			delete(m.sharedUpstreams, k)
			expiredShared = append(expiredShared, su)
		}
	}
	m.sharedMu.Unlock()

	for _, su := range expiredShared {
		su.close()
	}
}

func (m *tproxyUDPManager) Close() {
	m.closeOnce.Do(func() {
		close(m.done)
		m.reaperWG.Wait()

		m.mu.Lock()
		m.closed = true
		var all []*tproxyUDPFlow
		for k, f := range m.flows {
			delete(m.flows, k)
			all = append(all, f)
		}
		m.mu.Unlock()

		for _, f := range all {
			f.close()
		}

		m.sharedMu.Lock()
		var allShared []*tproxySharedUpstream
		for k, su := range m.sharedUpstreams {
			delete(m.sharedUpstreams, k)
			allShared = append(allShared, su)
		}
		m.sharedMu.Unlock()

		for _, su := range allShared {
			su.close()
		}

		if m.replyWriter != nil {
			m.replyWriter.Close()
		}
	})
}

func (m *tproxyUDPManager) sharedUpstreamCount() int {
	m.sharedMu.Lock()
	n := len(m.sharedUpstreams)
	m.sharedMu.Unlock()
	return n
}

func (m *tproxyUDPManager) getOrCreateSharedUpstream(proxyName string) *tproxySharedUpstream {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return nil
	}

	m.sharedMu.Lock()
	defer m.sharedMu.Unlock()
	if su := m.sharedUpstreams[proxyName]; su != nil && !su.isClosed() {
		su.touch()
		return su
	}
	su := newTProxySharedUpstream(m, proxyName)
	m.sharedUpstreams[proxyName] = su
	runtimeHealth.IncTProxyShared()
	return su
}

func (m *tproxyUDPManager) flowCount() int {
	m.mu.Lock()
	n := len(m.flows)
	m.mu.Unlock()
	return n
}

func (m *tproxyUDPManager) getOrCreateFlow(clientAddr, origDst netip.AddrPort) (*tproxyUDPFlow, bool) {
	key := tproxyUDPFlowKey{client: clientAddr, origDst: origDst}
	nowFn := m.now
	if nowFn == nil {
		nowFn = time.Now
	}

	var evicted *tproxyUDPFlow
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, false
	}
	if f, ok := m.flows[key]; ok {
		f.touch()
		m.mu.Unlock()
		return f, true
	}

	if m.maxFlows > 0 && len(m.flows) >= m.maxFlows {
		var oldestKey tproxyUDPFlowKey
		var oldestTS int64
		first := true
		for k, f := range m.flows {
			ts := f.lastActivity.Load()
			if first || ts < oldestTS {
				oldestKey = k
				oldestTS = ts
				first = false
			}
		}
		if !first {
			evicted = m.flows[oldestKey]
			delete(m.flows, oldestKey)
		}
	}

	idleTO := m.idleTimeout
	if origDst.Port() == 53 && m.dnsTimeout > 0 && (idleTO <= 0 || m.dnsTimeout < idleTO) {
		idleTO = m.dnsTimeout
	}
	if idleTO <= 0 {
		idleTO = defaultTProxyUDPIdleTimeout
	}
	f := &tproxyUDPFlow{
		mgr:            m,
		key:            key,
		clientAddr:     clientAddr,
		origDst:        origDst,
		idleTO:         idleTO,
		namedUpstreams: make(map[string]*socksUDPUpstreamSlot),
		loggedDst:      make(map[string]bool),
		done:           make(chan struct{}),
	}
	f.lastActivity.Store(nowFn().UnixNano())
	m.flows[key] = f
	runtimeHealth.IncTProxyFlow()
	m.mu.Unlock()

	if evicted != nil {
		go evicted.close()
	}
	return f, true
}

func (m *tproxyUDPManager) handlePacket(clientAddr, origDst netip.AddrPort, payload []byte) {
	if !clientAddr.IsValid() || !origDst.IsValid() || clientAddr.Port() == 0 || origDst.Port() == 0 {
		runtimeHealth.IncUDPDrop()
		return
	}
	clientAddr = netip.AddrPortFrom(clientAddr.Addr().Unmap(), clientAddr.Port())
	origDst = netip.AddrPortFrom(origDst.Addr().Unmap(), origDst.Port())

	if isTProxySelfTarget(origDst, m.listenAddr) {
		runtimeHealth.IncUDPDrop()
		return
	}
	if !isUDPPortAllowed(origDst.Port()) {
		runtimeHealth.IncUDPDrop()
		m.recordPortDenied(clientAddr, origDst)
		return
	}

	flow, ok := m.getOrCreateFlow(clientAddr, origDst)
	if !ok {
		runtimeHealth.IncUDPDrop()
		return
	}
	flow.handlePacket(payload)
}

func (m *tproxyUDPManager) recordPortDenied(clientAddr, origDst netip.AddrPort) {
	ipStr := origDst.Addr().String()
	routeEvents.Record(RouteEvent{
		Protocol: "TPROXY-UDP",
		Host:     ipStr,
		HostPort: origDst.String(),
		Client:   clientAddr.Addr().String(),
		Action:   "failed",
		Reason:   "udp-port-denied",
		Error:    "port not allowed by udpAllowedPort",
	})
}

func (f *tproxyUDPFlow) touch() {
	nowFn := f.mgr.now
	if nowFn == nil {
		nowFn = time.Now
	}
	f.lastActivity.Store(nowFn().UnixNano())
}

func (f *tproxyUDPFlow) now() time.Time {
	if f.mgr.now != nil {
		return f.mgr.now()
	}
	return time.Now()
}

func (f *tproxyUDPFlow) isClosed() bool {
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}

func (f *tproxyUDPFlow) close() {
	f.closeOnce.Do(func() {
		defer runtimeHealth.DecTProxyFlow()
		close(f.done)

		f.directMu.Lock()
		directPC := f.directUDP
		f.directUDP = nil
		f.directMu.Unlock()
		if directPC != nil {
			_ = directPC.Close()
		}

		f.upstreamMu.Lock()
		upUDP := f.upstreamUDP
		upAssoc := f.upstreamAssoc
		f.upstreamUDP = nil
		f.upstreamAssoc = nil
		var namedClose []*socksUDPUpstreamSlot
		for _, slot := range f.namedUpstreams {
			if slot != nil && (slot.udp != nil || slot.assoc != nil) {
				namedClose = append(namedClose, &socksUDPUpstreamSlot{
					udp:   slot.udp,
					assoc: slot.assoc,
				})
				slot.udp = nil
				slot.assoc = nil
			}
		}
		f.namedUpstreams = nil
		var sharedList []*tproxySharedUpstream
		for su := range f.attachedShared {
			sharedList = append(sharedList, su)
		}
		f.attachedShared = nil
		f.upstreamMu.Unlock()

		for _, su := range sharedList {
			su.detachFlow(f)
		}

		if upUDP != nil {
			_ = upUDP.Close()
		}
		if upAssoc != nil {
			_ = upAssoc.Close()
		}
		for _, slot := range namedClose {
			if slot.udp != nil {
				_ = slot.udp.Close()
			}
			if slot.assoc != nil {
				_ = slot.assoc.Close()
			}
		}
		f.wg.Wait()
	})
}

func (f *tproxyUDPFlow) resolveTargetHost(payload []byte) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sniffedHost == "" && config.TProxySniff && f.origDst.Port() != 53 {
		if sni, ok := extractQUICInitialSNI(payload); ok {
			f.sniffedHost = sni
		}
	}
	if f.sniffedHost != "" {
		return f.sniffedHost
	}
	return f.origDst.Addr().String()
}

func (f *tproxyUDPFlow) handlePacket(payload []byte) {
	if f.isClosed() {
		return
	}
	f.touch()

	dstHost := f.resolveTargetHost(payload)
	dstPort := f.origDst.Port()
	var url URL
	url.ParseHostPort(net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort))))
	siteInfo := siteStat.GetVisitCnt(&url)

	hasParent := !parentProxy.empty()
	decision := decideInitialRouteForURL(&url, siteInfo, hasParent, "udp")
	if decision.mode == routeBlock {
		runtimeHealth.IncUDPDrop()
		trafficStats.IncBlocked()
		f.recordRateLimitedEvent(dstHost, "blocked", decision.reason, "")
		return
	}

	fallbackFromProxy := false
	if decision.mode == routeProxyOnly && decision.proxyName != "" {
		pkt, err := encodeSocksUDPPacket(dstHost, dstPort, payload)
		if err != nil {
			runtimeHealth.IncUDPDrop()
			f.recordRateLimitedEvent(dstHost, "failed", decision.reason, err.Error())
			return
		}
		if srvLabel, uerr := f.sendViaProxyPool(decision.proxyName, dstHost, pkt, len(payload)); uerr == nil {
			f.recordEventOnce(&url, "proxy", decision.reason, srvLabel)
		} else {
			runtimeHealth.IncUDPDrop()
			faultStore.Record("tproxy-udp", url.HostPort, decision.proxyName, uerr.Error())
			f.recordRateLimitedEvent(dstHost, "failed", decision.reason, uerr.Error())
		}
		return
	}

	if decision.mode == routeProxyOnly || decision.mode == routeProxyWithDirectFallback {
		if hasParent {
			pkt, err := encodeSocksUDPPacket(dstHost, dstPort, payload)
			if err != nil {
				runtimeHealth.IncUDPDrop()
				f.recordRateLimitedEvent(dstHost, "failed", decision.reason, err.Error())
				return
			}
			if srvLabel, uerr := f.sendViaProxyPool("", dstHost, pkt, len(payload)); uerr == nil {
				f.recordEventOnce(&url, "proxy", decision.reason, srvLabel)
				return
			} else if decision.mode == routeProxyOnly {
				runtimeHealth.IncUDPDrop()
				faultStore.Record("tproxy-udp", url.HostPort, "proxy", uerr.Error())
				f.recordRateLimitedEvent(dstHost, "failed", decision.reason, uerr.Error())
				return
			}
			fallbackFromProxy = true
		} else if decision.mode == routeProxyOnly {
			runtimeHealth.IncUDPDrop()
			f.recordRateLimitedEvent(dstHost, "failed", decision.reason, "no parent proxy")
			return
		}
	}

	dstAddr := net.UDPAddrFromAddrPort(f.origDst)
	if err := f.sendViaDirect(payload, dstAddr); err != nil {
		runtimeHealth.IncUDPDrop()
		faultStore.Record("tproxy-udp", url.HostPort, "direct", err.Error())
		f.recordRateLimitedEvent(dstHost, "failed", "direct-write-failed", err.Error())
		return
	}
	trafficStats.Add("direct", true, int64(len(payload)), 0)
	reason := decision.reason
	if reason == "" {
		reason = "direct"
	}
	if fallbackFromProxy {
		reason = "blocked-fallback-direct"
	}
	f.recordEventOnce(&url, "direct", reason, "direct")
}

func (f *tproxyUDPFlow) recordEventOnce(url *URL, action, reason, upstream string) {
	key := url.HostPort + "|" + action
	f.loggedMu.Lock()
	if f.loggedDst[key] {
		f.loggedMu.Unlock()
		return
	}
	if len(f.loggedDst) >= maxSocksUDPLoggedDst {
		f.loggedMu.Unlock()
		return
	}
	f.loggedDst[key] = true
	f.loggedMu.Unlock()

	routeEvents.Record(RouteEvent{
		Protocol: "TPROXY-UDP",
		Host:     url.Host,
		HostPort: url.HostPort,
		Domain:   url.Domain,
		Client:   f.clientAddr.Addr().String(),
		Action:   action,
		Reason:   reason,
		Upstream: upstream,
	})
}

func (f *tproxyUDPFlow) recordRateLimitedEvent(dstHost, action, reason, errMsg string) {
	now := f.now()
	f.deniedLogMu.Lock()
	if !f.lastDeniedLog.IsZero() && now.Sub(f.lastDeniedLog) < deniedUDPLogInterval {
		f.deniedLogMu.Unlock()
		return
	}
	f.lastDeniedLog = now
	f.deniedLogMu.Unlock()

	hostPort := net.JoinHostPort(dstHost, strconv.Itoa(int(f.origDst.Port())))
	routeEvents.Record(RouteEvent{
		Protocol: "TPROXY-UDP",
		Host:     dstHost,
		HostPort: hostPort,
		Domain:   host2Domain(dstHost),
		Client:   f.clientAddr.Addr().String(),
		Action:   action,
		Reason:   reason,
		Error:    errMsg,
	})
}

func (f *tproxyUDPFlow) resetDirect(target net.PacketConn) {
	f.directMu.Lock()
	if f.directUDP == nil || (target != nil && f.directUDP != target) {
		f.directMu.Unlock()
		return
	}
	pc := f.directUDP
	f.directUDP = nil
	f.directMu.Unlock()
	_ = pc.Close()
}

func (f *tproxyUDPFlow) getOrInitDirect() (net.PacketConn, error) {
	f.directMu.Lock()
	defer f.directMu.Unlock()
	if f.isClosed() {
		return nil, errors.New("tproxy udp flow closed")
	}
	if f.directUDP != nil {
		return f.directUDP, nil
	}
	network := "udp4"
	if f.origDst.Addr().Is6() {
		network = "udp6"
	}
	listenFn := f.mgr.listenPacket
	if listenFn == nil {
		listenFn = listenOutboundPacket
	}
	pc, err := listenFn(network, ":0")
	if err != nil {
		return nil, err
	}
	f.directUDP = pc
	f.wg.Add(1)
	go f.pumpDirectReplies(pc)
	return pc, nil
}

func (f *tproxyUDPFlow) sendViaDirect(payload []byte, dstAddr net.Addr) error {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		directPC, err := f.getOrInitDirect()
		if err != nil {
			return err
		}
		if _, err = directPC.WriteTo(payload, dstAddr); err == nil {
			return nil
		}
		lastErr = err
		f.resetDirect(directPC)
		if f.isClosed() {
			return err
		}
	}
	return lastErr
}

func (f *tproxyUDPFlow) pumpDirectReplies(pc net.PacketConn) {
	defer f.wg.Done()
	defer f.resetDirect(pc)
	buf := udpBufPool.Get().([]byte)
	defer udpBufPool.Put(buf)

	for {
		n, remoteAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		ap, ok := addrToAddrPort(remoteAddr)
		if !ok || ap != f.origDst {
			continue
		}
		trafficStats.Add("direct", true, 0, int64(n))
		f.touch()
		if f.mgr.replyWriter != nil {
			if werr := f.mgr.replyWriter.SendReply(f.origDst, f.clientAddr, buf[:n]); werr != nil {
				runtimeHealth.IncUDPReplyFail()
				faultStore.Record("tproxy-udp", f.origDst.String(), "direct", werr.Error())
			}
		}
	}
}

func (f *tproxyUDPFlow) nextUpstreamBackoff(cur time.Duration) time.Duration {
	if cur <= 0 {
		return defaultSocksUDPUpstreamRetryBase
	}
	next := cur * 2
	if next > defaultSocksUDPUpstreamRetryMax {
		next = defaultSocksUDPUpstreamRetryMax
	}
	return next
}

func (f *tproxyUDPFlow) noteUpstreamFailure() {
	now := f.now()
	f.upstreamMu.Lock()
	f.upstreamBackoff = f.nextUpstreamBackoff(f.upstreamBackoff)
	f.upstreamRetryAfter = now.Add(f.upstreamBackoff)
	f.upstreamMu.Unlock()
}

func (f *tproxyUDPFlow) resetUpstreamBackoff() {
	f.upstreamMu.Lock()
	f.upstreamBackoff = 0
	f.upstreamRetryAfter = time.Time{}
	f.upstreamMu.Unlock()
}

func (f *tproxyUDPFlow) resetUpstream(target *socksUDPAssoc) {
	f.upstreamMu.Lock()
	if f.upstreamAssoc == nil || (target != nil && f.upstreamAssoc != target) {
		f.upstreamMu.Unlock()
		return
	}
	assoc := f.upstreamAssoc
	pc := f.upstreamUDP
	f.upstreamAssoc = nil
	f.upstreamUDP = nil
	f.upstreamMu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
	if assoc != nil {
		_ = assoc.Close()
	}
}

func (f *tproxyUDPFlow) getOrCreateNamedSlotLocked(proxyName string) *socksUDPUpstreamSlot {
	if f.namedUpstreams == nil {
		f.namedUpstreams = make(map[string]*socksUDPUpstreamSlot)
	}
	slot := f.namedUpstreams[proxyName]
	if slot == nil {
		slot = &socksUDPUpstreamSlot{}
		f.namedUpstreams[proxyName] = slot
	}
	return slot
}

func (f *tproxyUDPFlow) noteNamedUpstreamFailure(proxyName string) {
	now := f.now()
	f.upstreamMu.Lock()
	slot := f.getOrCreateNamedSlotLocked(proxyName)
	slot.backoff = f.nextUpstreamBackoff(slot.backoff)
	slot.retryAfter = now.Add(slot.backoff)
	f.upstreamMu.Unlock()
}

func (f *tproxyUDPFlow) resetNamedUpstreamBackoff(proxyName string) {
	f.upstreamMu.Lock()
	if slot := f.namedUpstreams[proxyName]; slot != nil {
		slot.backoff = 0
		slot.retryAfter = time.Time{}
	}
	f.upstreamMu.Unlock()
}

func (f *tproxyUDPFlow) resetNamedUpstream(proxyName string, target *socksUDPAssoc) {
	f.upstreamMu.Lock()
	slot := f.namedUpstreams[proxyName]
	if slot == nil || slot.assoc == nil || (target != nil && slot.assoc != target) {
		f.upstreamMu.Unlock()
		return
	}
	assoc := slot.assoc
	pc := slot.udp
	slot.assoc = nil
	slot.udp = nil
	f.upstreamMu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
	if assoc != nil {
		_ = assoc.Close()
	}
}

func (f *tproxyUDPFlow) getOrInitUpstream() (net.PacketConn, net.Addr, string, *socksUDPAssoc, error) {
	f.upstreamMu.Lock()
	if f.isClosed() {
		f.upstreamMu.Unlock()
		return nil, nil, "", nil, errors.New("tproxy udp flow closed")
	}
	if f.upstreamUDP != nil && f.upstreamAssoc != nil {
		pc := f.upstreamUDP
		assoc := f.upstreamAssoc
		f.upstreamMu.Unlock()
		return pc, assoc.relayAddr, socksParentLabel(assoc.parent), assoc, nil
	}
	now := f.now()
	if !f.upstreamRetryAfter.IsZero() && now.Before(f.upstreamRetryAfter) {
		wait := f.upstreamRetryAfter.Sub(now)
		f.upstreamMu.Unlock()
		return nil, nil, "", nil, fmt.Errorf("tproxy udp upstream in cooldown (%v remaining)", wait.Round(time.Millisecond))
	}
	f.upstreamMu.Unlock()

	assocFn := f.mgr.associateParent
	if assocFn == nil {
		assocFn = parentProxy.associateUDP
	}
	assoc, err := assocFn()
	if err != nil {
		f.noteUpstreamFailure()
		return nil, nil, "", nil, err
	}
	listenFn := f.mgr.listenPacket
	if listenFn == nil {
		listenFn = listenOutboundPacket
	}
	pc, err := listenFn("udp", ":0")
	if err != nil {
		assoc.Close()
		f.noteUpstreamFailure()
		return nil, nil, "", nil, err
	}

	f.upstreamMu.Lock()
	if f.isClosed() {
		f.upstreamMu.Unlock()
		_ = pc.Close()
		_ = assoc.Close()
		return nil, nil, "", nil, errors.New("tproxy udp flow closed")
	}
	if f.upstreamUDP != nil && f.upstreamAssoc != nil {
		existingPC := f.upstreamUDP
		existingAssoc := f.upstreamAssoc
		f.upstreamMu.Unlock()
		_ = pc.Close()
		_ = assoc.Close()
		return existingPC, existingAssoc.relayAddr, socksParentLabel(existingAssoc.parent), existingAssoc, nil
	}
	f.upstreamAssoc = assoc
	f.upstreamUDP = pc
	f.wg.Add(1)
	if assoc.ctrlConn != nil {
		f.wg.Add(1)
	}
	f.upstreamMu.Unlock()

	go f.pumpUpstreamReplies(pc, assoc.relayAddr, assoc, "")
	if assoc.ctrlConn != nil {
		go func(a *socksUDPAssoc) {
			defer f.wg.Done()
			_, _ = io.Copy(io.Discard, a.ctrlConn)
			f.resetUpstream(a)
		}(assoc)
	}
	return pc, assoc.relayAddr, socksParentLabel(assoc.parent), assoc, nil
}

func (f *tproxyUDPFlow) getOrInitNamedUpstream(proxyName string) (net.PacketConn, net.Addr, string, *socksUDPAssoc, error) {
	f.upstreamMu.Lock()
	if f.isClosed() {
		f.upstreamMu.Unlock()
		return nil, nil, "", nil, errors.New("tproxy udp flow closed")
	}
	slot := f.getOrCreateNamedSlotLocked(proxyName)
	if slot.udp != nil && slot.assoc != nil {
		pc := slot.udp
		assoc := slot.assoc
		f.upstreamMu.Unlock()
		return pc, assoc.relayAddr, socksParentLabel(assoc.parent), assoc, nil
	}
	now := f.now()
	if !slot.retryAfter.IsZero() && now.Before(slot.retryAfter) {
		wait := slot.retryAfter.Sub(now)
		f.upstreamMu.Unlock()
		return nil, nil, "", nil, fmt.Errorf("tproxy udp upstream (%s) in cooldown (%v remaining)", proxyName, wait.Round(time.Millisecond))
	}
	f.upstreamMu.Unlock()

	assocFn := f.mgr.associateNamedParent
	if assocFn == nil {
		assocFn = associateRuleProxyUDP
	}
	assoc, err := assocFn(proxyName)
	if err != nil {
		f.noteNamedUpstreamFailure(proxyName)
		return nil, nil, "", nil, err
	}
	listenFn := f.mgr.listenPacket
	if listenFn == nil {
		listenFn = listenOutboundPacket
	}
	pc, err := listenFn("udp", ":0")
	if err != nil {
		assoc.Close()
		f.noteNamedUpstreamFailure(proxyName)
		return nil, nil, "", nil, err
	}

	f.upstreamMu.Lock()
	if f.isClosed() {
		f.upstreamMu.Unlock()
		_ = pc.Close()
		_ = assoc.Close()
		return nil, nil, "", nil, errors.New("tproxy udp flow closed")
	}
	slot = f.getOrCreateNamedSlotLocked(proxyName)
	if slot.udp != nil && slot.assoc != nil {
		existingPC := slot.udp
		existingAssoc := slot.assoc
		f.upstreamMu.Unlock()
		_ = pc.Close()
		_ = assoc.Close()
		return existingPC, existingAssoc.relayAddr, socksParentLabel(existingAssoc.parent), existingAssoc, nil
	}
	slot.assoc = assoc
	slot.udp = pc
	f.wg.Add(1)
	if assoc.ctrlConn != nil {
		f.wg.Add(1)
	}
	f.upstreamMu.Unlock()

	go f.pumpUpstreamReplies(pc, assoc.relayAddr, assoc, proxyName)
	if assoc.ctrlConn != nil {
		go func(name string, a *socksUDPAssoc) {
			defer f.wg.Done()
			_, _ = io.Copy(io.Discard, a.ctrlConn)
			f.resetNamedUpstream(name, a)
		}(proxyName, assoc)
	}
	return pc, assoc.relayAddr, socksParentLabel(assoc.parent), assoc, nil
}

func (f *tproxyUDPFlow) sendViaUpstream(pkt []byte) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		upPC, relayAddr, srvLabel, assoc, err := f.getOrInitUpstream()
		if err != nil {
			return "", err
		}
		if _, err = upPC.WriteTo(pkt, relayAddr); err == nil {
			f.resetUpstreamBackoff()
			return srvLabel, nil
		}
		lastErr = err
		f.resetUpstream(assoc)
		if f.isClosed() {
			return "", err
		}
	}
	f.noteUpstreamFailure()
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("tproxy udp upstream write failed")
}

func (f *tproxyUDPFlow) sendViaNamedUpstream(proxyName string, pkt []byte) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		upPC, relayAddr, srvLabel, assoc, err := f.getOrInitNamedUpstream(proxyName)
		if err != nil {
			return "", err
		}
		if _, err = upPC.WriteTo(pkt, relayAddr); err == nil {
			f.resetNamedUpstreamBackoff(proxyName)
			return srvLabel, nil
		}
		lastErr = err
		f.resetNamedUpstream(proxyName, assoc)
		if f.isClosed() {
			return "", err
		}
	}
	f.noteNamedUpstreamFailure(proxyName)
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("tproxy udp named upstream write failed")
}

func (f *tproxyUDPFlow) pumpUpstreamReplies(pc net.PacketConn, expectedRelay net.Addr, assoc *socksUDPAssoc, proxyName string) {
	defer f.wg.Done()
	defer func() {
		if proxyName != "" {
			f.resetNamedUpstream(proxyName, assoc)
		} else {
			f.resetUpstream(assoc)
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
		_, _, replyPayload, err := parseSocksUDPPacket(buf[:n])
		if err != nil {
			continue
		}
		upstream := ""
		if assoc != nil && assoc.parent != nil {
			upstream = socksParentLabel(assoc.parent)
		}
		trafficStats.Add(upstream, false, 0, int64(len(replyPayload)))
		f.touch()
		if f.mgr.replyWriter != nil {
			// Preserve the exact original destination IP:port so the transparent client accepts the reply.
			if werr := f.mgr.replyWriter.SendReply(f.origDst, f.clientAddr, replyPayload); werr != nil {
				runtimeHealth.IncUDPReplyFail()
				faultStore.Record("tproxy-udp", f.origDst.String(), upstream, werr.Error())
			}
		}
	}
}

func (f *tproxyUDPFlow) sendViaProxyPool(proxyName, dstHost string, pkt []byte, payloadLen int) (string, error) {
	if su := f.mgr.getOrCreateSharedUpstream(proxyName); su != nil && su.tryAttachFlow(f, dstHost) {
		f.upstreamMu.Lock()
		if !f.isClosed() {
			if f.attachedShared == nil {
				f.attachedShared = make(map[*tproxySharedUpstream]struct{})
			}
			f.attachedShared[su] = struct{}{}
		}
		f.upstreamMu.Unlock()

		if srvLabel, err := su.send(pkt); err == nil {
			trafficStats.Add(srvLabel, false, int64(payloadLen), 0)
			return srvLabel, nil
		} else {
			return "", err
		}
	}

	var srvLabel string
	var err error
	if proxyName != "" {
		srvLabel, err = f.sendViaNamedUpstream(proxyName, pkt)
	} else {
		srvLabel, err = f.sendViaUpstream(pkt)
	}
	if err == nil {
		trafficStats.Add(srvLabel, false, int64(payloadLen), 0)
	}
	return srvLabel, err
}

// tproxySharedUpstream multiplexes non-colliding TPROXY UDP flows onto one shared
// SOCKS5 UDP ASSOCIATE control/relay session per upstream proxy pool.
type tproxySharedUpstream struct {
	mgr       *tproxyUDPManager
	proxyName string

	mu         sync.Mutex
	assoc      *socksUDPAssoc
	udpPC      net.PacketConn
	backoff    time.Duration
	retryAfter time.Time
	closed     bool

	routeMu        sync.RWMutex
	byOrigDst      map[netip.AddrPort]*tproxyUDPFlow
	byDomainPort   map[string]*tproxyUDPFlow
	sniFlowsByPort map[uint16]map[*tproxyUDPFlow]struct{}

	lastUsed  atomic.Int64
	closeOnce sync.Once
	done      chan struct{}
	wg        sync.WaitGroup
}

func newTProxySharedUpstream(mgr *tproxyUDPManager, proxyName string) *tproxySharedUpstream {
	su := &tproxySharedUpstream{
		mgr:            mgr,
		proxyName:      proxyName,
		byOrigDst:      make(map[netip.AddrPort]*tproxyUDPFlow),
		byDomainPort:   make(map[string]*tproxyUDPFlow),
		sniFlowsByPort: make(map[uint16]map[*tproxyUDPFlow]struct{}),
		done:           make(chan struct{}),
	}
	su.touch()
	return su
}

func (su *tproxySharedUpstream) now() time.Time {
	if su.mgr != nil && su.mgr.now != nil {
		return su.mgr.now()
	}
	return time.Now()
}

func (su *tproxySharedUpstream) touch() {
	su.lastUsed.Store(su.now().UnixNano())
}

func (su *tproxySharedUpstream) isClosed() bool {
	select {
	case <-su.done:
		return true
	default:
		return false
	}
}

func (su *tproxySharedUpstream) isIdleAndUnused(nowUnix int64, idleTO time.Duration) bool {
	su.routeMu.RLock()
	activeFlows := len(su.byOrigDst)
	su.routeMu.RUnlock()
	if activeFlows > 0 {
		return false
	}
	return nowUnix-su.lastUsed.Load() >= int64(idleTO)
}

func (su *tproxySharedUpstream) tryAttachFlow(f *tproxyUDPFlow, dstHost string) bool {
	if su.isClosed() {
		return false
	}
	su.routeMu.Lock()
	defer su.routeMu.Unlock()
	if su.isClosed() {
		return false
	}
	if existing, ok := su.byOrigDst[f.origDst]; ok && existing != f {
		return false
	}
	origIPStr := f.origDst.Addr().String()
	isSNI := dstHost != "" && dstHost != origIPStr
	port := f.origDst.Port()
	if isSNI {
		if peers := su.sniFlowsByPort[port]; len(peers) > 0 {
			for peer := range peers {
				if peer != f {
					return false
				}
			}
		}
	}
	su.byOrigDst[f.origDst] = f
	if isSNI {
		domKey := strings.ToLower(strings.TrimSuffix(dstHost, ".")) + ":" + strconv.Itoa(int(port))
		su.byDomainPort[domKey] = f
		if su.sniFlowsByPort[port] == nil {
			su.sniFlowsByPort[port] = make(map[*tproxyUDPFlow]struct{})
		}
		su.sniFlowsByPort[port][f] = struct{}{}
	}
	su.touch()
	return true
}

func (su *tproxySharedUpstream) detachFlow(f *tproxyUDPFlow) {
	su.routeMu.Lock()
	if cur := su.byOrigDst[f.origDst]; cur == f {
		delete(su.byOrigDst, f.origDst)
	}
	for k, cur := range su.byDomainPort {
		if cur == f {
			delete(su.byDomainPort, k)
		}
	}
	port := f.origDst.Port()
	if peers := su.sniFlowsByPort[port]; peers != nil {
		delete(peers, f)
		if len(peers) == 0 {
			delete(su.sniFlowsByPort, port)
		}
	}
	su.routeMu.Unlock()
}

func (su *tproxySharedUpstream) lookupFlow(replyHost string, replyPort uint16) *tproxyUDPFlow {
	su.routeMu.RLock()
	defer su.routeMu.RUnlock()

	cleanHost := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(replyHost, "["), "]"), "."))
	if f := su.byDomainPort[cleanHost+":"+strconv.Itoa(int(replyPort))]; f != nil {
		return f
	}
	if ip, err := netip.ParseAddr(cleanHost); err == nil {
		if f := su.byOrigDst[netip.AddrPortFrom(ip.Unmap(), replyPort)]; f != nil {
			return f
		}
	}
	if peers := su.sniFlowsByPort[replyPort]; len(peers) == 1 {
		for f := range peers {
			return f
		}
	}
	return nil
}

func (su *tproxySharedUpstream) resetConn(target *socksUDPAssoc) {
	su.mu.Lock()
	if su.assoc == nil || (target != nil && su.assoc != target) {
		su.mu.Unlock()
		return
	}
	assoc := su.assoc
	pc := su.udpPC
	su.assoc = nil
	su.udpPC = nil
	su.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
	if assoc != nil {
		_ = assoc.Close()
	}
}

func (su *tproxySharedUpstream) noteFailure() {
	now := su.now()
	su.mu.Lock()
	if su.backoff <= 0 {
		su.backoff = defaultSocksUDPUpstreamRetryBase
	} else {
		su.backoff *= 2
		if su.backoff > defaultSocksUDPUpstreamRetryMax {
			su.backoff = defaultSocksUDPUpstreamRetryMax
		}
	}
	su.retryAfter = now.Add(su.backoff)
	su.mu.Unlock()
}

func (su *tproxySharedUpstream) resetBackoff() {
	su.mu.Lock()
	su.backoff = 0
	su.retryAfter = time.Time{}
	su.mu.Unlock()
}

func (su *tproxySharedUpstream) getOrInit() (net.PacketConn, net.Addr, string, *socksUDPAssoc, error) {
	su.mu.Lock()
	if su.closed || su.isClosed() {
		su.mu.Unlock()
		return nil, nil, "", nil, errors.New("tproxy shared upstream closed")
	}
	if su.udpPC != nil && su.assoc != nil {
		pc := su.udpPC
		assoc := su.assoc
		su.mu.Unlock()
		return pc, assoc.relayAddr, socksParentLabel(assoc.parent), assoc, nil
	}
	now := su.now()
	if !su.retryAfter.IsZero() && now.Before(su.retryAfter) {
		wait := su.retryAfter.Sub(now)
		su.mu.Unlock()
		return nil, nil, "", nil, fmt.Errorf("tproxy shared udp upstream in cooldown (%v remaining)", wait.Round(time.Millisecond))
	}
	su.mu.Unlock()

	var assoc *socksUDPAssoc
	var err error
	if su.proxyName != "" {
		assocFn := su.mgr.associateNamedParent
		if assocFn == nil {
			assocFn = associateRuleProxyUDP
		}
		assoc, err = assocFn(su.proxyName)
	} else {
		assocFn := su.mgr.associateParent
		if assocFn == nil {
			assocFn = parentProxy.associateUDP
		}
		assoc, err = assocFn()
	}
	if err != nil {
		su.noteFailure()
		return nil, nil, "", nil, err
	}

	listenFn := su.mgr.listenPacket
	if listenFn == nil {
		listenFn = listenOutboundPacket
	}
	pc, err := listenFn("udp", ":0")
	if err != nil {
		assoc.Close()
		su.noteFailure()
		return nil, nil, "", nil, err
	}

	su.mu.Lock()
	if su.closed || su.isClosed() {
		su.mu.Unlock()
		_ = pc.Close()
		_ = assoc.Close()
		return nil, nil, "", nil, errors.New("tproxy shared upstream closed")
	}
	if su.udpPC != nil && su.assoc != nil {
		existingPC := su.udpPC
		existingAssoc := su.assoc
		su.mu.Unlock()
		_ = pc.Close()
		_ = assoc.Close()
		return existingPC, existingAssoc.relayAddr, socksParentLabel(existingAssoc.parent), existingAssoc, nil
	}
	su.assoc = assoc
	su.udpPC = pc
	su.wg.Add(1)
	if assoc.ctrlConn != nil {
		su.wg.Add(1)
	}
	su.mu.Unlock()

	go su.pumpReplies(pc, assoc.relayAddr, assoc)
	if assoc.ctrlConn != nil {
		go func(a *socksUDPAssoc) {
			defer su.wg.Done()
			_, _ = io.Copy(io.Discard, a.ctrlConn)
			su.resetConn(a)
		}(assoc)
	}
	return pc, assoc.relayAddr, socksParentLabel(assoc.parent), assoc, nil
}

func (su *tproxySharedUpstream) send(pkt []byte) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		upPC, relayAddr, srvLabel, assoc, err := su.getOrInit()
		if err != nil {
			return "", err
		}
		if _, err = upPC.WriteTo(pkt, relayAddr); err == nil {
			su.resetBackoff()
			su.touch()
			return srvLabel, nil
		}
		lastErr = err
		su.resetConn(assoc)
		if su.isClosed() {
			return "", err
		}
	}
	su.noteFailure()
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("tproxy shared udp upstream write failed")
}

func (su *tproxySharedUpstream) pumpReplies(pc net.PacketConn, expectedRelay net.Addr, assoc *socksUDPAssoc) {
	defer su.wg.Done()
	defer su.resetConn(assoc)

	buf := udpBufPool.Get().([]byte)
	defer udpBufPool.Put(buf)

	expIP, expPort := extractAddrIPPort(expectedRelay)
	upstream := ""
	if assoc != nil && assoc.parent != nil {
		upstream = socksParentLabel(assoc.parent)
	}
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
		replyHost, replyPort, replyPayload, err := parseSocksUDPPacket(buf[:n])
		if err != nil {
			continue
		}
		f := su.lookupFlow(replyHost, replyPort)
		if f == nil || f.isClosed() {
			continue
		}
		trafficStats.Add(upstream, false, 0, int64(len(replyPayload)))
		su.touch()
		f.touch()
		if su.mgr.replyWriter != nil {
			if werr := su.mgr.replyWriter.SendReply(f.origDst, f.clientAddr, replyPayload); werr != nil {
				runtimeHealth.IncUDPReplyFail()
				faultStore.Record("tproxy-udp", f.origDst.String(), upstream, werr.Error())
			}
		}
	}
}

func (su *tproxySharedUpstream) close() {
	su.closeOnce.Do(func() {
		defer runtimeHealth.DecTProxyShared()
		close(su.done)

		su.mu.Lock()
		su.closed = true
		pc := su.udpPC
		assoc := su.assoc
		su.udpPC = nil
		su.assoc = nil
		su.mu.Unlock()

		if pc != nil {
			_ = pc.Close()
		}
		if assoc != nil {
			_ = assoc.Close()
		}
		su.wg.Wait()
	})
}
