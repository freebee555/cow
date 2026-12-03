package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Interface that all types of parent proxies should support.
type ParentProxy interface {
	connect(*URL) (net.Conn, error)
	getServer() string // for use in updating server latency
	genConfig() string // for upgrading config
}

// Interface for different proxy selection strategy.
type ParentPool interface {
	add(ParentProxy)
	empty() bool
	// Select a proxy from the pool and connect. May try several proxies until
	// one that succeeds, return nil and error if all parent proxies fail.
	connect(*URL) (net.Conn, error)
	associateUDP() (*socksUDPAssoc, error)
	resetFailures()
}

// Init parentProxy to be backup pool. So config parsing have a pool to add
// parent proxies.
var parentProxy ParentPool = &backupParentPool{}

func initParentPool() {
	backPool, ok := parentProxy.(*backupParentPool)
	if !ok {
		panic("initial parent pool should be backup pool")
	}
	if debug {
		printParentProxy(backPool.parent)
	}
	if len(backPool.parent) == 0 && namedParentProxies.empty() {
		info.Println("no parent proxy server")
		return
	}
}

func printParentProxy(parent []ParentWithFail) {
	debug.Println("available parent proxies:")
	for i := range parent {
		switch pc := parent[i].ParentProxy.(type) {
		case *socksParent:
			debug.Println("\tsocks parent: ", pc.server)
		case *httpParent:
			debug.Println("\thttp parent: ", pc.server)
		}
	}
	for _, st := range namedParentProxies.statuses() {
		debug.Printf("\tnamed socks parent %s: %s\n", st.Name, st.Server)
	}
}

type ParentWithFail struct {
	ParentProxy
	fail atomic.Int32
}

func (parent *ParentWithFail) recordFailure() {
	const maxFailCnt = 30
	if networkBad() {
		return
	}
	for {
		cur := parent.fail.Load()
		if cur >= maxFailCnt || parent.fail.CompareAndSwap(cur, cur+1) {
			break
		}
	}
}

// Backup load balance strategy:
// Select proxy in the order they appear in config, starting at preferred index.
type backupParentPool struct {
	parent    []ParentWithFail
	preferred atomic.Int32
}

type ParentStatus struct {
	Index     int    `json:"index"`
	Name      string `json:"name,omitempty"`
	Type      string `json:"type,omitempty"`
	Server    string `json:"server"`
	FailCount int32  `json:"failCount"`
	Preferred bool   `json:"preferred"`
	Named     bool   `json:"named,omitempty"`
}

func parentProxyType(p ParentProxy) string {
	switch p.(type) {
	case *socksParent:
		return "socks5"
	case *httpParent:
		return "http"
	default:
		return ""
	}
}

func (pp *backupParentPool) empty() bool {
	return len(pp.parent) == 0
}

func (pp *backupParentPool) add(parent ParentProxy) {
	pp.parent = append(pp.parent, ParentWithFail{ParentProxy: parent})
}

func (pp *backupParentPool) connect(url *URL) (srvconn net.Conn, err error) {
	start := int(pp.preferred.Load())
	if start < 0 || start >= len(pp.parent) {
		start = 0
	}
	return connectInOrder(url, pp.parent, start)
}

func (pp *backupParentPool) statuses() []ParentStatus {
	pref := int(pp.preferred.Load())
	res := make([]ParentStatus, len(pp.parent))
	for i := range pp.parent {
		name := "proxy"
		if i > 0 {
			name = fmt.Sprintf("proxy%d", i)
		}
		res[i] = ParentStatus{
			Index:     i,
			Name:      name,
			Type:      parentProxyType(pp.parent[i].ParentProxy),
			Server:    pp.parent[i].getServer(),
			FailCount: pp.parent[i].fail.Load(),
			Preferred: i == pref,
		}
	}
	return res
}

type namedParentEntry struct {
	name   string
	order  int
	parent *ParentWithFail
}

type namedParentStore struct {
	mu      sync.RWMutex
	byName  map[string]*namedParentEntry
	ordered []*namedParentEntry
}

func newNamedParentStore() *namedParentStore {
	return &namedParentStore{
		byName: make(map[string]*namedParentEntry),
	}
}

var namedParentProxies = newNamedParentStore()

func (s *namedParentStore) reset() {
	s.mu.Lock()
	s.byName = make(map[string]*namedParentEntry)
	s.ordered = nil
	s.mu.Unlock()
}

func (s *namedParentStore) empty() bool {
	s.mu.RLock()
	empty := len(s.ordered) == 0
	s.mu.RUnlock()
	return empty
}

func (s *namedParentStore) add(name string, order int, p ParentProxy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byName == nil {
		s.byName = make(map[string]*namedParentEntry)
	}
	if _, exists := s.byName[name]; exists {
		return fmt.Errorf("duplicate parent proxy %q", name)
	}
	entry := &namedParentEntry{
		name:   name,
		order:  order,
		parent: &ParentWithFail{ParentProxy: p},
	}
	s.byName[name] = entry
	s.ordered = append(s.ordered, entry)
	sort.Slice(s.ordered, func(i, j int) bool {
		if s.ordered[i].order != s.ordered[j].order {
			return s.ordered[i].order < s.ordered[j].order
		}
		return s.ordered[i].name < s.ordered[j].name
	})
	return nil
}

func (s *namedParentStore) get(name string) *ParentWithFail {
	s.mu.RLock()
	entry := s.byName[name]
	s.mu.RUnlock()
	if entry == nil {
		return nil
	}
	return entry.parent
}

func (s *namedParentStore) resetFailures() {
	s.mu.RLock()
	for _, entry := range s.ordered {
		entry.parent.fail.Store(0)
	}
	s.mu.RUnlock()
}

func (s *namedParentStore) statuses() []ParentStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.ordered) == 0 {
		return nil
	}
	res := make([]ParentStatus, len(s.ordered))
	for i, entry := range s.ordered {
		res[i] = ParentStatus{
			Index:     -1,
			Name:      entry.name,
			Type:      parentProxyType(entry.parent.ParentProxy),
			Server:    entry.parent.getServer(),
			FailCount: entry.parent.fail.Load(),
			Named:     true,
		}
	}
	return res
}

func resolveRuleProxy(proxyName string) (*ParentWithFail, error) {
	if proxyName == "" {
		proxyName = string(RuleActionProxy)
	}
	normName, idx, ok := parseProxyName(proxyName)
	if !ok {
		return nil, fmt.Errorf("invalid proxy name %q", proxyName)
	}
	if idx == 0 {
		bp, ok := parentProxy.(*backupParentPool)
		if !ok || len(bp.parent) == 0 {
			return nil, errors.New("no parent proxy")
		}
		return &bp.parent[0], nil
	}
	if pwf := namedParentProxies.get(normName); pwf != nil {
		return pwf, nil
	}
	if bp, ok := parentProxy.(*backupParentPool); ok && idx < len(bp.parent) {
		return &bp.parent[idx], nil
	}
	return nil, fmt.Errorf("parent proxy %s not configured", normName)
}

func hasRuleProxy(proxyName string) bool {
	if proxyName == "" || proxyName == string(RuleActionProxy) {
		return parentProxy != nil && !parentProxy.empty()
	}
	_, err := resolveRuleProxy(proxyName)
	return err == nil
}

// connectRuleProxy dials strictly through the target ruleSet proxy without
// falling back to direct or to any other parent proxy on failure.
func connectRuleProxy(proxyName string, url *URL) (net.Conn, error) {
	if proxyName == "" || proxyName == string(RuleActionProxy) {
		if _, ok := parentProxy.(*backupParentPool); !ok {
			if parentProxy == nil || parentProxy.empty() {
				return nil, errors.New("no parent proxy")
			}
			return parentProxy.connect(url)
		}
	}
	pwf, err := resolveRuleProxy(proxyName)
	if err != nil {
		return nil, err
	}
	return pwf.connect(url)
}

// associateRuleProxyUDP initiates a SOCKS5 UDP association strictly through
// the target ruleSet proxy without fallback.
func associateRuleProxyUDP(proxyName string) (*socksUDPAssoc, error) {
	if proxyName == "" || proxyName == string(RuleActionProxy) {
		if _, ok := parentProxy.(*backupParentPool); !ok {
			if parentProxy == nil || parentProxy.empty() {
				return nil, errors.New("no parent proxy")
			}
			return parentProxy.associateUDP()
		}
	}
	pwf, err := resolveRuleProxy(proxyName)
	if err != nil {
		return nil, err
	}
	sp, ok := pwf.ParentProxy.(*socksParent)
	if !ok {
		return nil, fmt.Errorf("parent proxy %s does not support UDP associate", proxyName)
	}
	assoc, err := sp.associateUDP()
	if err != nil {
		pwf.recordFailure()
		return nil, err
	}
	pwf.fail.Store(0)
	return assoc, nil
}

func (pp *backupParentPool) setPreferred(idx int) error {
	if idx < 0 || idx >= len(pp.parent) {
		return fmt.Errorf("parent proxy index %d out of range [0, %d)", idx, len(pp.parent))
	}
	pp.parent[idx].fail.Store(0)
	pp.preferred.Store(int32(idx))
	return nil
}

func (pp *backupParentPool) resetFailures() {
	for i := range pp.parent {
		pp.parent[i].fail.Store(0)
	}
}

func (parent *ParentWithFail) connect(url *URL) (srvconn net.Conn, err error) {
	srvconn, err = parent.ParentProxy.connect(url)
	if err != nil {
		parent.recordFailure()
		return
	}
	parent.fail.Store(0)
	return
}

func connectInOrder(url *URL, pp []ParentWithFail, start int) (srvconn net.Conn, err error) {
	const baseFailCnt = 9
	var skipped []int
	nproxy := len(pp)

	if nproxy == 0 {
		return nil, errors.New("no parent proxy")
	}

	for i := 0; i < nproxy; i++ {
		proxyId := (start + i) % nproxy
		parent := &pp[proxyId]
		// skip failed server, but try it with some probability
		failCnt := int(parent.fail.Load())
		if failCnt > 0 && rand.Intn(failCnt+baseFailCnt) != 0 {
			skipped = append(skipped, proxyId)
			continue
		}
		if srvconn, err = parent.connect(url); err == nil {
			return
		}
	}
	// last resort, try skipped one, not likely to succeed
	for _, skippedId := range skipped {
		if srvconn, err = pp[skippedId].connect(url); err == nil {
			return
		}
	}
	return nil, err
}

func (pp *backupParentPool) associateUDP() (*socksUDPAssoc, error) {
	const baseFailCnt = 9
	nproxy := len(pp.parent)
	if nproxy == 0 {
		return nil, errors.New("no parent proxy")
	}
	start := int(pp.preferred.Load())
	if start < 0 || start >= nproxy {
		start = 0
	}

	var skipped []int
	var lastErr error
	for i := 0; i < nproxy; i++ {
		proxyId := (start + i) % nproxy
		parent := &pp.parent[proxyId]
		failCnt := int(parent.fail.Load())
		if failCnt > 0 && rand.Intn(failCnt+baseFailCnt) != 0 {
			skipped = append(skipped, proxyId)
			continue
		}
		sp, ok := parent.ParentProxy.(*socksParent)
		if !ok {
			continue
		}
		assoc, err := sp.associateUDP()
		if err == nil {
			parent.fail.Store(0)
			return assoc, nil
		}
		lastErr = err
		parent.recordFailure()
	}
	for _, skippedId := range skipped {
		parent := &pp.parent[skippedId]
		sp, ok := parent.ParentProxy.(*socksParent)
		if !ok {
			continue
		}
		assoc, err := sp.associateUDP()
		if err == nil {
			parent.fail.Store(0)
			return assoc, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		return nil, errors.New("no socks5 parent proxy available for UDP associate")
	}
	return nil, lastErr
}

// For socks documentation, refer to rfc 1928 http://www.ietf.org/rfc/rfc1928.txt

var socksError = [...]string{
	1: "General SOCKS server failure",
	2: "Connection not allowed by ruleset",
	3: "Network unreachable",
	4: "Host unreachable",
	5: "Connection refused",
	6: "TTL expired",
	7: "Command not supported",
	8: "Address type not supported",
	9: "to X'FF' unassigned",
}

var socksProtocolErr = errors.New("socks protocol error")

var (
	socksMsgVerMethodNoAuth   = []byte{0x05, 0x01, 0x00}
	socksMsgVerMethodUserPass = []byte{0x05, 0x02, 0x00, 0x02}
)

// socks5 parent proxy
type socksParent struct {
	name   string
	server string
	user   string
	passwd string
}

func socksParentLabel(sp *socksParent) string {
	if sp == nil {
		return ""
	}
	if sp.name != "" {
		return sp.name + " (" + sp.server + ")"
	}
	return sp.server
}

type socksConn struct {
	net.Conn
	parent *socksParent
}

func (s socksConn) String() string {
	return "socks proxy " + s.parent.server
}

func (s socksConn) CloseWrite() error {
	if cw, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("CloseWrite not supported")
}

func newSocksParent(server string) *socksParent {
	return &socksParent{server: server}
}

func newSocksParentWithAuth(server, user, passwd string) *socksParent {
	return &socksParent{server: server, user: user, passwd: passwd}
}

func (sp *socksParent) getServer() string {
	return sp.server
}

func (sp *socksParent) genConfig() string {
	if sp.user != "" {
		return fmt.Sprintf("proxy = socks5://%s:%s@%s", sp.user, sp.passwd, sp.server)
	}
	return fmt.Sprintf("proxy = socks5://%s", sp.server)
}

var (
	socksParentDialer        func(network, address string, timeout time.Duration) (net.Conn, error)
	socksParentEOFRetryDelay = 50 * time.Millisecond
)

func isTransientHandshakeEOF(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func (sp *socksParent) dialAndHandshakeContext(ctx context.Context, targetLabel string, fn func(c net.Conn, logErr bool) error) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	dialTO := getDialTimeout()
	if dialTO < defaultDialTimeout {
		dialTO = defaultDialTimeout
	}
	readTO := getReadTimeout()
	if readTO < defaultReadTimeout {
		readTO = defaultReadTimeout
	}

	const maxHandshakeAttempts = 2
	var lastErr error
	for attempt := 0; attempt < maxHandshakeAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var c net.Conn
		var err error
		if socksParentDialer != nil {
			c, err = socksParentDialer("tcp", sp.server, dialTO)
		} else {
			c, err = newOutboundDialer(dialTO).DialContext(ctx, "tcp", sp.server)
		}
		if err != nil {
			if ctx.Err() == nil {
				faultStore.Record("upstream-socks", targetLabel, socksParentLabel(sp), err.Error())
				errl.Printf("can't connect to socks parent %s for %s: %v\n",
					socksParentLabel(sp), targetLabel, err)
			}
			return nil, err
		}

		if err := c.SetDeadline(time.Now().Add(readTO)); err != nil {
			c.Close()
			return nil, err
		}

		stopCancel := context.AfterFunc(ctx, func() {
			_ = c.Close()
		})
		logErr := attempt == maxHandshakeAttempts-1
		err = fn(c, logErr)
		stopCancel()
		if err == nil {
			if ctx.Err() != nil {
				c.Close()
				return nil, ctx.Err()
			}
			if err := c.SetDeadline(zeroTime); err != nil {
				c.Close()
				return nil, err
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(30 * time.Second)
			}
			return c, nil
		}
		c.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = err

		if attempt+1 < maxHandshakeAttempts && isTransientHandshakeEOF(err) {
			if socksParentEOFRetryDelay > 0 {
				timer := time.NewTimer(socksParentEOFRetryDelay)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				}
			}
			continue
		}
		return nil, err
	}
	return nil, lastErr
}

func (sp *socksParent) connectContext(ctx context.Context, url *URL) (net.Conn, error) {
	c, err := sp.dialAndHandshakeContext(ctx, url.HostPort, func(conn net.Conn, logErr bool) error {
		return socksParentHandshakeWithLog(conn, sp, url, logErr)
	})
	if err != nil {
		return nil, err
	}
	debug.Println("connected to:", url.HostPort, "via socks server:", socksParentLabel(sp))
	return socksConn{c, sp}, nil
}

func (sp *socksParent) connect(url *URL) (net.Conn, error) {
	return sp.connectContext(context.Background(), url)
}

func connectParentWithContext(ctx context.Context, url *URL) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bp, ok := parentProxy.(*backupParentPool)
	if !ok {
		return parentProxy.connect(url)
	}
	nproxy := len(bp.parent)
	if nproxy == 0 {
		return nil, errors.New("no parent proxy")
	}
	start := int(bp.preferred.Load())
	if start < 0 || start >= nproxy {
		start = 0
	}

	const baseFailCnt = 9
	var skipped []int
	var lastErr error
	dialOne := func(p *ParentWithFail) (net.Conn, error) {
		var conn net.Conn
		var err error
		if sp, ok := p.ParentProxy.(*socksParent); ok {
			conn, err = sp.connectContext(ctx, url)
		} else if hp, ok := p.ParentProxy.(*httpParent); ok {
			conn, err = hp.connectContext(ctx, url)
		} else {
			conn, err = p.ParentProxy.connect(url)
		}
		if err != nil {
			if ctx.Err() == nil {
				p.recordFailure()
			}
			return nil, err
		}
		p.fail.Store(0)
		return conn, nil
	}

	for i := 0; i < nproxy; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		proxyId := (start + i) % nproxy
		parent := &bp.parent[proxyId]
		failCnt := int(parent.fail.Load())
		if failCnt > 0 && rand.Intn(failCnt+baseFailCnt) != 0 {
			skipped = append(skipped, proxyId)
			continue
		}
		conn, err := dialOne(parent)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	for _, skippedId := range skipped {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := dialOne(&bp.parent[skippedId])
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func socksParentNegotiate(c net.Conn, sp *socksParent, targetLabel string, logErr bool) error {
	label := socksParentLabel(sp)
	methodMsg := socksMsgVerMethodNoAuth
	if sp.user != "" {
		methodMsg = socksMsgVerMethodUserPass
	}
	if _, err := c.Write(methodMsg); err != nil {
		faultStore.Record("upstream-socks", targetLabel, label, err.Error())
		errl.Printf("socks parent %s (%s) sending ver/method selection msg %v\n", label, targetLabel, err)
		return fmt.Errorf("socks parent %s (%s) send ver/method selection: %w", label, targetLabel, err)
	}

	var repBuf [2]byte
	if _, err := io.ReadFull(c, repBuf[:]); err != nil {
		if logErr || !isTransientHandshakeEOF(err) {
			faultStore.Record("upstream-socks", targetLabel, label, "read ver/method selection: "+err.Error())
			errl.Printf("socks parent %s (%s) read ver/method selection error %v\n", label, targetLabel, err)
		} else {
			debug.Printf("socks parent %s (%s) transient read ver/method selection error %v (retrying)\n", label, targetLabel, err)
		}
		return fmt.Errorf("socks parent %s (%s) read ver/method selection: %w", label, targetLabel, err)
	}
	if repBuf[0] != 5 {
		faultStore.Record("upstream-socks", targetLabel, label, fmt.Sprintf("ver/method selection reply error ver %d method %d", repBuf[0], repBuf[1]))
		errl.Printf("socks parent %s (%s) ver/method selection reply error ver %d method %d\n",
			label, targetLabel, repBuf[0], repBuf[1])
		return socksProtocolErr
	}
	switch repBuf[1] {
	case 0x00:
		// No authentication required
		return nil
	case 0x02:
		if sp.user == "" {
			return socksProtocolErr
		}
		return socksParentAuth(c, sp.user, sp.passwd)
	default:
		faultStore.Record("upstream-socks", targetLabel, label, fmt.Sprintf("ver/method selection reply error ver %d method %d", repBuf[0], repBuf[1]))
		errl.Printf("socks parent %s (%s) ver/method selection reply error ver %d method %d\n",
			label, targetLabel, repBuf[0], repBuf[1])
		return socksProtocolErr
	}
}

func readSocksReplyAddr(c net.Conn, parentLabel, targetLabel string) (string, uint16, error) {
	label := targetLabel
	if parentLabel != "" {
		label = parentLabel + " -> " + targetLabel
	}
	// Read RFC 1928 variable-length reply: VER(1) + REP(1) + RSV(1) + ATYP(1) + BND.ADDR + BND.PORT(2)
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		if err != io.EOF {
			errl.Printf("read socks reply err (%s): %v\n", label, err)
		}
		faultStore.Record("upstream-socks", targetLabel, parentLabel, "read socks reply failed: "+err.Error())
		return "", 0, fmt.Errorf("read socks reply failed: %w", err)
	}
	if hdr[0] != 5 {
		errl.Printf("socks reply %s VER %d not supported\n", label, hdr[0])
		faultStore.Record("upstream-socks", targetLabel, parentLabel, fmt.Sprintf("VER %d not supported", hdr[0]))
		return "", 0, socksProtocolErr
	}
	if hdr[1] != 0 {
		msg := "unknown error"
		if int(hdr[1]) < len(socksError) && socksError[hdr[1]] != "" {
			msg = socksError[hdr[1]]
		}
		errl.Printf("socks reply %s error %d (%s)\n", label, hdr[1], msg)
		faultStore.Record("upstream-socks", targetLabel, parentLabel, fmt.Sprintf("error %d (%s)", hdr[1], msg))
		return "", 0, fmt.Errorf("socks command failed: %s (code %d)", msg, hdr[1])
	}

	switch hdr[3] {
	case 0x01:
		var rest [4 + 2]byte
		if _, err := io.ReadFull(c, rest[:]); err != nil {
			return "", 0, err
		}
		ip := net.IP(rest[0:4])
		port := binary.BigEndian.Uint16(rest[4:6])
		return ip.String(), port, nil
	case 0x03:
		var lenBuf [1]byte
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return "", 0, err
		}
		dlen := int(lenBuf[0])
		rest := make([]byte, dlen+2)
		if _, err := io.ReadFull(c, rest); err != nil {
			return "", 0, err
		}
		host := string(rest[:dlen])
		port := binary.BigEndian.Uint16(rest[dlen:])
		return host, port, nil
	case 0x04:
		var rest [16 + 2]byte
		if _, err := io.ReadFull(c, rest[:]); err != nil {
			return "", 0, err
		}
		ip := net.IP(rest[0:16])
		port := binary.BigEndian.Uint16(rest[16:18])
		return ip.String(), port, nil
	default:
		errl.Printf("socks reply %s unsupported ATYP %d\n", targetLabel, hdr[3])
		return "", 0, socksProtocolErr
	}
}

func socksParentHandshake(c net.Conn, sp *socksParent, url *URL) error {
	return socksParentHandshakeWithLog(c, sp, url, true)
}

func socksParentHandshakeWithLog(c net.Conn, sp *socksParent, url *URL, logErr bool) error {
	if err := socksParentNegotiate(c, sp, url.HostPort, logErr); err != nil {
		return err
	}

	// Build and send CONNECT request
	port, err := strconv.Atoi(url.Port)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("invalid target port %q", url.Port)
	}

	reqBuf, err := buildSocksConnectReq(url.Host, uint16(port))
	if err != nil {
		return err
	}
	if _, err := c.Write(reqBuf); err != nil {
		errl.Printf("send socks request err %v\n", err)
		return err
	}

	_, _, err = readSocksReplyAddr(c, socksParentLabel(sp), url.HostPort)
	return err
}

type socksUDPAssoc struct {
	ctrlConn  net.Conn
	relayAddr *net.UDPAddr
	parent    *socksParent
}

func (a *socksUDPAssoc) Close() error {
	if a != nil && a.ctrlConn != nil {
		return a.ctrlConn.Close()
	}
	return nil
}

func socksParentUDPAssociateHandshake(c net.Conn, sp *socksParent) (string, uint16, error) {
	return socksParentUDPAssociateHandshakeWithLog(c, sp, true)
}

func socksParentUDPAssociateHandshakeWithLog(c net.Conn, sp *socksParent, logErr bool) (string, uint16, error) {
	if err := socksParentNegotiate(c, sp, "udp-associate", logErr); err != nil {
		return "", 0, err
	}
	// CMD=0x03 (UDP ASSOCIATE) with 0.0.0.0:0
	if _, err := c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return "", 0, err
	}
	host, port, err := readSocksReplyAddr(c, socksParentLabel(sp), "udp-associate")
	if err != nil {
		return "", 0, err
	}
	if port == 0 {
		return "", 0, errors.New("socks5 udp associate returned port 0")
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		if ph, _, splitErr := net.SplitHostPort(sp.server); splitErr == nil && ph != "" {
			host = ph
		}
	}
	return host, port, nil
}

func (sp *socksParent) associateUDP() (*socksUDPAssoc, error) {
	var relayHost string
	var relayPort uint16
	c, err := sp.dialAndHandshakeContext(context.Background(), "udp-associate", func(conn net.Conn, logErr bool) error {
		var herr error
		relayHost, relayPort, herr = socksParentUDPAssociateHandshakeWithLog(conn, sp, logErr)
		return herr
	})
	if err != nil {
		return nil, err
	}

	relayAddr, err := resolveOutboundUDPAddr(relayHost, relayPort)
	if err != nil {
		c.Close()
		return nil, err
	}
	debug.Printf("socks5 udp associate via %s -> relay %s\n", socksParentLabel(sp), relayAddr)
	return &socksUDPAssoc{
		ctrlConn:  c,
		relayAddr: relayAddr,
		parent:    sp,
	}, nil
}

func socksParentAuth(c net.Conn, user, passwd string) error {
	if len(user) == 0 || len(user) > 255 || len(passwd) > 255 {
		return errors.New("socks5 auth: invalid credential length")
	}
	buf := make([]byte, 3+len(user)+len(passwd))
	buf[0] = 0x01
	buf[1] = byte(len(user))
	copy(buf[2:], user)
	buf[2+len(user)] = byte(len(passwd))
	copy(buf[3+len(user):], passwd)

	if _, err := c.Write(buf); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x01 || resp[1] != 0x00 {
		return errors.New("socks5 parent authentication failed")
	}
	return nil
}

func buildSocksConnectReq(host string, port uint16) ([]byte, error) {
	trimmed := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip := net.ParseIP(trimmed); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req := make([]byte, 4+4+2)
			req[0] = 0x05
			req[1] = 0x01
			req[3] = 0x01
			copy(req[4:8], ip4)
			binary.BigEndian.PutUint16(req[8:10], port)
			return req, nil
		}
		ip16 := ip.To16()
		req := make([]byte, 4+16+2)
		req[0] = 0x05
		req[1] = 0x01
		req[3] = 0x04
		copy(req[4:20], ip16)
		binary.BigEndian.PutUint16(req[20:22], port)
		return req, nil
	}

	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("socks5 target host length %d out of range", len(host))
	}
	req := make([]byte, 5+len(host)+2)
	req[0] = 0x05
	req[1] = 0x01
	req[3] = 0x03
	req[4] = byte(len(host))
	copy(req[5:], host)
	binary.BigEndian.PutUint16(req[5+len(host):], port)
	return req, nil
}
