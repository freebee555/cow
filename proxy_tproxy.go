package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxTProxySniffBytes = 4096

type tproxyProxy struct {
	addr string
}

func newTProxy(addr string) *tproxyProxy {
	return &tproxyProxy{addr: addr}
}

func (tp *tproxyProxy) Addr() string {
	return tp.addr
}

func (tp *tproxyProxy) genConfig() string {
	return fmt.Sprintf("listen = tproxy://%s", tp.addr)
}

func (tp *tproxyProxy) Serve(wg *sync.WaitGroup, quit <-chan struct{}) {
	tp.servePlatform(wg, quit)
}

func isTProxySelfTarget(dst netip.AddrPort, listenAddr string) bool {
	if !dst.IsValid() || dst.Port() == 0 {
		return true
	}
	listenHost, listenPortStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return false
	}
	listenPort, err := strconv.Atoi(listenPortStr)
	if err != nil || listenPort <= 0 || listenPort > 65535 || uint16(listenPort) != dst.Port() {
		return false
	}

	dstIP := dst.Addr().Unmap()
	if dstIP.IsLoopback() || dstIP.IsUnspecified() {
		return true
	}
	cleanListen := strings.TrimSuffix(strings.TrimPrefix(listenHost, "["), "]")
	if cleanListen != "" {
		if lip, perr := netip.ParseAddr(cleanListen); perr == nil && !lip.IsUnspecified() {
			return lip.Unmap() == dstIP
		}
	}
	dstStr := dstIP.String()
	for _, ad := range hostAddr() {
		if ad == dstStr {
			return true
		}
	}
	return false
}

func shouldSkipTCPSniffPort(port uint16) bool {
	switch port {
	case 21, 22, 25, 110, 143, 587, 3306:
		return true
	default:
		return false
	}
}

func sniffTProxyTCPPrefix(conn net.Conn, dstPort uint16) (host string, peeked []byte, closedEarly bool) {
	if !config.TProxySniff || shouldSkipTCPSniffPort(dstPort) {
		return "", nil, false
	}

	timeout := config.TProxySniffTimeout
	if timeout <= 0 {
		timeout = defaultTProxySniffTimeout
	}

	buf := make([]byte, 0, maxTProxySniffBytes)
	tmp := make([]byte, maxTProxySniffBytes)
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer conn.SetReadDeadline(zeroTime)

	for len(buf) < maxTProxySniffBytes {
		rem := maxTProxySniffBytes - len(buf)
		n, err := conn.Read(tmp[:rem])
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if h, ok := extractTLSClientHelloSNI(buf); ok {
				return h, buf, false
			}
			if h, ok := extractHTTPHost(buf); ok {
				return h, buf, false
			}
			if !tlsClientHelloNeedMore(buf) {
				// HTTP header might span another segment up to first blank line if incomplete,
				// but don't stall non-TLS/non-HTTP traffic beyond first read.
				if bytesMaybeIncompleteHTTP(buf) && err == nil {
					continue
				}
				break
			}
		}
		if err != nil {
			if len(buf) == 0 && errors.Is(err, io.EOF) {
				return "", nil, true
			}
			break
		}
	}
	return "", buf, false
}

func bytesMaybeIncompleteHTTP(b []byte) bool {
	for _, prefix := range httpSniffMethodPrefixes {
		if len(b) >= len(prefix) && string(b[:len(prefix)]) == string(prefix) {
			return !strings.Contains(string(b), "\r\n\r\n") && !strings.Contains(string(b), "\n\n")
		}
	}
	return false
}

func handleTProxyTCPConn(conn net.Conn, origDst netip.AddrPort) {
	defer recoverGoroutine("tproxy handleTProxyTCPConn")
	total := incCliCnt()
	if debug {
		debug.Printf("tproxy(%s -> %s) client connected, total %d clients\n",
			conn.RemoteAddr(), origDst, total)
	}
	defer func() {
		rem := decCliCnt()
		if debug {
			debug.Printf("tproxy(%s -> %s) closed, total %d clients\n",
				conn.RemoteAddr(), origDst, rem)
		}
		conn.Close()
	}()

	host, peeked, closedEarly := sniffTProxyTCPPrefix(conn, origDst.Port())
	if closedEarly {
		return
	}
	cliConn := conn
	if len(peeked) > 0 {
		cliConn = &prefixConn{Conn: conn, prefix: peeked}
	}

	targetHost := origDst.Addr().Unmap().String()
	if host != "" {
		targetHost = host
	}
	var url URL
	url.ParseHostPort(net.JoinHostPort(targetHost, strconv.Itoa(int(origDst.Port()))))

	siteInfo := siteStat.GetVisitCnt(&url)
	srvconn, err := routeConnectWithMeta(&url, siteInfo, "TPROXY", remoteHost(conn.RemoteAddr()))
	if err != nil {
		return
	}

	sv := newServerConn(srvconn, url.HostPort, siteInfo)
	if debug {
		debug.Printf("tproxy connected to %s %d concurrent connections\n",
			sv.hostPort, incSrvConnCnt(sv.hostPort))
	}

	relayTunnelWithRetry(cliConn, &url, siteInfo, sv, "TPROXY-RETRY")
}
