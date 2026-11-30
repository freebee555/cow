package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strconv"
	"strings"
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
	if len(backPool.parent) == 0 {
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
		}
	}
}

type ParentWithFail struct {
	ParentProxy
	fail atomic.Int32
}

// Backup load balance strategy:
// Select proxy in the order they appear in config, starting at preferred index.
type backupParentPool struct {
	parent    []ParentWithFail
	preferred atomic.Int32
}

type ParentStatus struct {
	Index     int    `json:"index"`
	Server    string `json:"server"`
	FailCount int32  `json:"failCount"`
	Preferred bool   `json:"preferred"`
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
		res[i] = ParentStatus{
			Index:     i,
			Server:    pp.parent[i].getServer(),
			FailCount: pp.parent[i].fail.Load(),
			Preferred: i == pref,
		}
	}
	return res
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
	const maxFailCnt = 30
	srvconn, err = parent.ParentProxy.connect(url)
	if err != nil {
		if !networkBad() {
			for {
				cur := parent.fail.Load()
				if cur >= maxFailCnt || parent.fail.CompareAndSwap(cur, cur+1) {
					break
				}
			}
		}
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
	server string
	user   string
	passwd string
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

func (sp *socksParent) connect(url *URL) (net.Conn, error) {
	dialTO := getDialTimeout()
	if dialTO < defaultDialTimeout {
		dialTO = defaultDialTimeout
	}
	c, err := net.DialTimeout("tcp", sp.server, dialTO)
	if err != nil {
		errl.Printf("can't connect to socks parent %s for %s: %v\n",
			sp.server, url.HostPort, err)
		return nil, err
	}

	readTO := getReadTimeout()
	if readTO < defaultReadTimeout {
		readTO = defaultReadTimeout
	}
	if err := c.SetDeadline(time.Now().Add(readTO)); err != nil {
		c.Close()
		return nil, err
	}

	if err := socksParentHandshake(c, sp, url); err != nil {
		c.Close()
		return nil, err
	}

	if err := c.SetDeadline(zeroTime); err != nil {
		c.Close()
		return nil, err
	}
	debug.Println("connected to:", url.HostPort, "via socks server:", sp.server)
	return socksConn{c, sp}, nil
}

func socksParentHandshake(c net.Conn, sp *socksParent, url *URL) error {
	methodMsg := socksMsgVerMethodNoAuth
	if sp.user != "" {
		methodMsg = socksMsgVerMethodUserPass
	}
	if _, err := c.Write(methodMsg); err != nil {
		errl.Printf("sending ver/method selection msg %v\n", err)
		return err
	}

	var repBuf [2]byte
	if _, err := io.ReadFull(c, repBuf[:]); err != nil {
		errl.Printf("read ver/method selection error %v\n", err)
		return err
	}
	if repBuf[0] != 5 {
		errl.Printf("socks ver/method selection reply error ver %d method %d\n",
			repBuf[0], repBuf[1])
		return socksProtocolErr
	}
	switch repBuf[1] {
	case 0x00:
		// No authentication required
	case 0x02:
		if sp.user == "" {
			return socksProtocolErr
		}
		if err := socksParentAuth(c, sp.user, sp.passwd); err != nil {
			return err
		}
	default:
		errl.Printf("socks ver/method selection reply error ver %d method %d\n",
			repBuf[0], repBuf[1])
		return socksProtocolErr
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

	// Read RFC 1928 variable-length reply: VER(1) + REP(1) + RSV(1) + ATYP(1) + BND.ADDR + BND.PORT(2)
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		if err != io.EOF {
			errl.Printf("read socks reply err %v\n", err)
		}
		return fmt.Errorf("connection failed (by socks server %s): %w", sp.server, err)
	}
	if hdr[0] != 5 {
		errl.Printf("socks reply connect %s VER %d not supported\n", url.HostPort, hdr[0])
		return socksProtocolErr
	}
	if hdr[1] != 0 {
		msg := "unknown error"
		if int(hdr[1]) < len(socksError) && socksError[hdr[1]] != "" {
			msg = socksError[hdr[1]]
		}
		errl.Printf("socks reply connect %s error %d (%s)\n", url.HostPort, hdr[1], msg)
		return fmt.Errorf("socks connect failed: %s (code %d)", msg, hdr[1])
	}

	switch hdr[3] {
	case 0x01:
		var rest [4 + 2]byte
		if _, err := io.ReadFull(c, rest[:]); err != nil {
			return err
		}
	case 0x03:
		var lenBuf [1]byte
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return err
		}
		rest := make([]byte, int(lenBuf[0])+2)
		if _, err := io.ReadFull(c, rest); err != nil {
			return err
		}
	case 0x04:
		var rest [16 + 2]byte
		if _, err := io.ReadFull(c, rest[:]); err != nil {
			return err
		}
	default:
		errl.Printf("socks reply connect %s unsupported ATYP %d\n", url.HostPort, hdr[3])
		return socksProtocolErr
	}
	return nil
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
