package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// SOCKS5 listen mode
type socksProxy struct {
	addr string
}

func newSocksProxy(addr string) *socksProxy {
	return &socksProxy{addr}
}

func (sp *socksProxy) Addr() string {
	return sp.addr
}

func (sp *socksProxy) genConfig() string {
	return fmt.Sprintf("listen = socks5://%s", sp.addr)
}

func (sp *socksProxy) Serve(wg *sync.WaitGroup, quit <-chan struct{}) {
	defer wg.Done()
	ln, err := net.Listen("tcp", sp.addr)
	if err != nil {
		fmt.Println("listen socks5 failed:", err)
		return
	}
	var exit atomic.Bool
	go func() {
		<-quit
		exit.Store(true)
		ln.Close()
	}()
	info.Printf("COW %s listen socks5 %s\n", version, sp.addr)

	var acceptBackoff acceptErrorBackoff
	for {
		conn, err := ln.Accept()
		if err != nil && !exit.Load() {
			acceptBackoff.onError("socks5", ln.Addr().String(), err)
			continue
		}
		acceptBackoff.reset()
		if exit.Load() {
			debug.Println("exiting the socks5 listener")
			break
		}
		if !prepareAcceptedClientConn(conn, "socks5") {
			continue
		}
		go handleSocksConnection(conn)
	}
}

// handleSocksConnection performs SOCKS5 server-side handshake (RFC 1928),
// enforces auth & allowed ports, routes the target through COW's decision engine,
// and relays data bidirectionally with post-connect GFW detection and retry.
func handleSocksConnection(clientConn net.Conn) {
	defer recoverGoroutine("socks5 handleSocksConnection")
	total := incCliCnt()
	if debug {
		debug.Printf("socks5(%s) client connected, total %d clients\n",
			clientConn.RemoteAddr(), total)
	}
	defer func() {
		rem := decCliCnt()
		if debug {
			debug.Printf("socks5(%s) closed, total %d clients\n",
				clientConn.RemoteAddr(), rem)
		}
		clientConn.Close()
	}()

	// Bound the handshake phase to prevent slow-client goroutine/fd exhaustion.
	clientConn.SetDeadline(time.Now().Add(clientConnTimeout))

	if !negotiateSocksMethod(clientConn) {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(clientConn, req); err != nil {
		return
	}
	if req[0] != 0x05 || req[2] != 0x00 {
		sendSocksReply(clientConn, 0x01)
		return
	}
	switch req[1] {
	case 0x01:
		// TCP CONNECT handled below
	case 0x03:
		handleSocksUDPAssociate(clientConn, req[3])
		return
	default:
		sendSocksReply(clientConn, 0x07)
		return
	}

	hostPort, ok := readSocksHostPort(clientConn, req[3])
	if !ok {
		sendSocksReply(clientConn, 0x08)
		return
	}

	if debug {
		debug.Printf("socks5 connect request to %s\n", hostPort)
	}

	var url URL
	url.ParseHostPort(hostPort)

	if !isTunnelPortAllowed(url.Port) {
		sendSocksReply(clientConn, 0x02)
		return
	}

	siteInfo := siteStat.GetVisitCnt(&url)

	srvconn, err := routeConnectWithMeta(&url, siteInfo, "SOCKS5", remoteHost(clientConn.RemoteAddr()))
	if err != nil {
		sendSocksReply(clientConn, socksErrToReply(err))
		return
	}

	sv := newServerConn(srvconn, url.HostPort, siteInfo)
	if debug {
		debug.Printf("socks5 connected to %s %d concurrent connections\n",
			sv.hostPort, incSrvConnCnt(sv.hostPort))
	}

	clientConn.SetDeadline(zeroTime)
	if _, err := clientConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		sv.Close()
		return
	}
	relaySocksWithRetry(clientConn, &url, siteInfo, sv)
}

func negotiateSocksMethod(clientConn net.Conn) bool {
	header := make([]byte, 2)
	if _, err := io.ReadFull(clientConn, header); err != nil {
		return false
	}
	if header[0] != 0x05 || header[1] == 0 {
		return false
	}
	nMethods := int(header[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(clientConn, methods); err != nil {
		return false
	}

	needAuth := false
	if auth.required {
		var clientIP string
		if ra := clientConn.RemoteAddr(); ra != nil {
			host, _, err := net.SplitHostPort(ra.String())
			if err == nil {
				clientIP = host
			} else {
				clientIP = ra.String()
			}
		}
		if !authIP(clientIP) {
			needAuth = true
		}
	}

	if needAuth {
		if len(auth.user) == 0 || !bytes.Contains(methods, []byte{0x02}) {
			clientConn.Write([]byte{0x05, 0xFF})
			return false
		}
		if _, err := clientConn.Write([]byte{0x05, 0x02}); err != nil {
			return false
		}
		return authenticateSocksUserPass(clientConn)
	}

	if !bytes.Contains(methods, []byte{0x00}) {
		clientConn.Write([]byte{0x05, 0xFF})
		return false
	}
	if _, err := clientConn.Write([]byte{0x05, 0x00}); err != nil {
		return false
	}
	return true
}

func authenticateSocksUserPass(clientConn net.Conn) bool {
	var hdr [2]byte
	if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
		return false
	}
	if hdr[0] != 0x01 || hdr[1] == 0 {
		clientConn.Write([]byte{0x01, 0x01})
		return false
	}
	userBuf := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(clientConn, userBuf); err != nil {
		return false
	}
	var plen [1]byte
	if _, err := io.ReadFull(clientConn, plen[:]); err != nil {
		return false
	}
	passBuf := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(clientConn, passBuf); err != nil {
		return false
	}

	if !authUserPasswdRaw(string(userBuf), string(passBuf), clientConn.LocalAddr(), clientConn.RemoteAddr()) {
		clientConn.Write([]byte{0x01, 0x01})
		return false
	}
	if _, err := clientConn.Write([]byte{0x01, 0x00}); err != nil {
		return false
	}
	return true
}

func readSocksHostPort(conn net.Conn, atyp byte) (string, bool) {
	hostPort, _, ok := readSocksAddr(conn, atyp, false)
	return hostPort, ok
}

func readSocksAddr(conn net.Conn, atyp byte, allowZeroPort bool) (string, uint16, bool) {
	switch atyp {
	case 0x01:
		addr := make([]byte, 4+2)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", 0, false
		}
		ip := net.IP(addr[0:4])
		port := binary.BigEndian.Uint16(addr[4:6])
		if !allowZeroPort && port == 0 {
			return "", 0, false
		}
		return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)), port, true
	case 0x03:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return "", 0, false
		}
		domainLen := int(lenBuf[0])
		domainAndPort := make([]byte, domainLen+2)
		if _, err := io.ReadFull(conn, domainAndPort); err != nil {
			return "", 0, false
		}
		host := string(domainAndPort[0:domainLen])
		port := binary.BigEndian.Uint16(domainAndPort[domainLen:])
		if domainLen == 0 || (!allowZeroPort && port == 0) {
			return "", 0, false
		}
		return net.JoinHostPort(host, fmt.Sprintf("%d", port)), port, true
	case 0x04:
		addr := make([]byte, 16+2)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", 0, false
		}
		ip := net.IP(addr[0:16])
		port := binary.BigEndian.Uint16(addr[16:18])
		if !allowZeroPort && port == 0 {
			return "", 0, false
		}
		return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)), port, true
	default:
		return "", 0, false
	}
}

func closeWrite(c net.Conn) bool {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := c.(closeWriter); ok {
		return cw.CloseWrite() == nil
	}
	return false
}

var socksHalfCloseDrainTimeout = 5 * time.Second

func halfCloseOrClose(conn net.Conn, copyErr error) {
	if copyErr == nil && closeWrite(conn) {
		if socksHalfCloseDrainTimeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(socksHalfCloseDrainTimeout))
		}
		return
	}
	conn.Close()
}

// relaySocksWithRetry mirrors HTTP CONNECT's post-dial GFW detection and
// buffered ClientHello replay for direct connections when parent proxies exist.
func relaySocksWithRetry(clientConn net.Conn, url *URL, siteInfo *VisitCnt, sv *serverConn) {
	relayTunnelWithRetry(clientConn, url, siteInfo, sv, "SOCKS5-RETRY")
}

func relayTunnelWithRetry(clientConn net.Conn, url *URL, siteInfo *VisitCnt, sv *serverConn, retryProto string) {
	if !sv.maybeFake() {
		defer sv.Close()
		relayBidirectional(clientConn, sv)
		return
	}

	var retryBuf bytes.Buffer
	var partial bool
	done := make(chan struct{})
	var srvStopped atomic.Bool

	go func() {
		defer close(done)
		copySocksClient2Server(clientConn, sv, url, &srvStopped, &retryBuf, &partial)
	}()

	srvErr := copySocksServer2Client(sv, clientConn, url)
	if isErrRetry(srvErr) {
		srvStopped.Store(true)
		// Close sv first so any blocked sv.Write() unblocks, and wake up clientConn.Read.
		sv.Close()
		_ = clientConn.SetReadDeadline(time.Unix(1, 0))
		<-done
		_ = clientConn.SetReadDeadline(zeroTime)

		if !partial && !parentProxy.empty() && canReplayTunnelBytes(retryBuf.Bytes()) {
			if newSrvConn, err := routeConnectWithMeta(url, siteInfo, retryProto, remoteHost(clientConn.RemoteAddr())); err == nil {
				newSV := newServerConn(newSrvConn, url.HostPort, siteInfo)
				if debug {
					debug.Printf("socks5 retry %s via %s %d concurrent connections\n",
						url.HostPort, newSrvConn, incSrvConnCnt(newSV.hostPort))
				}
				defer newSV.Close()
				if retryBuf.Len() > 0 {
					if _, err := newSV.Write(retryBuf.Bytes()); err != nil {
						return
					}
				}
				relayBidirectional(clientConn, newSV)
				return
			}
		}
		return
	}

	// Normal end or non-retryable error: half-close client write side (bounded by
	// socksHalfCloseDrainTimeout on both clientConn read and sv write so a stalled peer
	// cannot leak sv forever), or close both sides immediately.
	if srvErr == io.EOF {
		halfCloseOrClose(clientConn, nil)
		if socksHalfCloseDrainTimeout > 0 {
			_ = sv.Conn.SetWriteDeadline(time.Now().Add(socksHalfCloseDrainTimeout))
		}
	} else {
		clientConn.Close()
		sv.Close()
	}
	<-done
	sv.Close()
}

func copySocksClient2Server(clientConn net.Conn, sv *serverConn, url *URL, srvStopped *atomic.Bool, retryBuf *bytes.Buffer, partial *bool) {
	buf := connectBufPool.Get().([]byte)
	defer connectBufPool.Put(buf)

	const maxSocksRetryBuf = 2 * httpBufSize
	var sniffer tlsPrefixSniffer
	cliSentAny := false

	for {
		n, err := clientConn.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if sv.maybeFake() {
				if confirmedTLS, decidedNonTLS := sniffer.Feed(chunk); confirmedTLS {
					sv.clientSentTLS.Store(true)
				} else if decidedNonTLS {
					// Never buffer or replay arbitrary non-TLS application bytes.
					*partial = true
					retryBuf.Reset()
				}
			}

			if !cliSentAny {
				cliSentAny = true
			} else if config.DetectSSLErr && sv.getState() == svSendRecvResponse &&
				sv.isDirect() && !sv.siteInfo.AlwaysDirect() && !parentProxy.empty() &&
				sv.clientSentTLS.Load() && !sv.tlsCertChecked.Load() {
				if chunk[0] == 0x17 {
					sv.tlsCertChecked.Store(true)
				} else if detected, desc := detectTLSClientCertAlert(chunk); detected {
					sv.tlsCertChecked.Store(true)
					siteStat.TempBlocked(url)
					reason := fmt.Sprintf("tls-client-cert-alert-%d", desc)
					routeEvents.Record(RouteEvent{
						Protocol: "SOCKS5",
						Host:     url.Host,
						HostPort: url.HostPort,
						Domain:   url.Domain,
						Client:   remoteHost(clientConn.RemoteAddr()),
						Action:   "temp-blocked",
						Reason:   reason,
						Upstream: "direct",
					})
					debug.Printf("socks cli->srv client TLS cert alert (%d) on %s, marked TempBlocked\n", desc, url.HostPort)
				}
			}

			if sv.maybeFake() && !*partial {
				if retryBuf.Len()+n <= maxSocksRetryBuf {
					retryBuf.Write(chunk)
				} else {
					*partial = true
					retryBuf.Reset()
				}
			}

			if _, werr := sv.Write(chunk); werr != nil {
				return
			}
		}

		if err != nil {
			if isErrTimeout(err) && srvStopped.Load() {
				return
			}
			if err == io.EOF {
				closeWrite(sv.Conn)
			}
			return
		}
	}
}

func copySocksServer2Client(sv *serverConn, clientConn net.Conn, url *URL) error {
	buf := connectBufPool.Get().([]byte)
	defer connectBufPool.Put(buf)

	total := 0
	readTimeoutSet := false
	for {
		if sv.maybeFake() {
			sv.setReadTimeout("socks srv->cli")
			readTimeoutSet = true
		} else if readTimeoutSet {
			sv.unsetReadTimeout("socks srv->cli")
			readTimeoutSet = false
		}

		n, err := sv.Read(buf)
		if n > 0 {
			if total == 0 && sv.maybeFake() && config.DetectSSLErr && sv.clientSentTLS.Load() && !parentProxy.empty() {
				if hijacked, reason := detectTLSHijackServerReply(buf[:n]); hijacked {
					siteStat.TempBlocked(url)
					routeEvents.Record(RouteEvent{
						Protocol: "SOCKS5",
						Host:     url.Host,
						HostPort: url.HostPort,
						Domain:   url.Domain,
						Client:   remoteHost(clientConn.RemoteAddr()),
						Action:   "retry-proxy",
						Reason:   reason,
						Upstream: "direct",
					})
					debug.Printf("socks srv->cli TLS hijack %s on %s, retrying via parent\n", reason, url.HostPort)
					return RetryError{errors.New(reason)}
				}
			}
			total += n
			sv.setState(svSendRecvResponse)
			if _, werr := clientConn.Write(buf[:n]); werr != nil {
				return werr
			}
			if total > relayVisitThreshold {
				sv.updateVisit()
			}
		}
		if err != nil {
			if sv.maybeFake() && (maybeBlocked(err) || (config.DetectSSLErr && sv.clientSentTLS.Load() && err == io.EOF && !parentProxy.empty())) {
				siteStat.TempBlocked(url)
				if err == io.EOF {
					routeEvents.Record(RouteEvent{
						Protocol: "SOCKS5",
						Host:     url.Host,
						HostPort: url.HostPort,
						Domain:   url.Domain,
						Client:   remoteHost(clientConn.RemoteAddr()),
						Action:   "retry-proxy",
						Reason:   "tls-direct-eof",
						Upstream: "direct",
					})
				}
				debug.Printf("socks srv->cli blocked site %s detected, err: %v retry\n", url.HostPort, err)
				return RetryError{err}
			}
			return err
		}
	}
}

func relayBidirectional(clientConn net.Conn, sv *serverConn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(sv, clientConn)
		halfCloseOrClose(sv.Conn, err)
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(&visitWriter{Writer: clientConn, sv: sv}, sv)
		halfCloseOrClose(clientConn, err)
	}()
	wg.Wait()
}

type visitWriter struct {
	io.Writer
	sv    *serverConn
	total int
}

func (w *visitWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.total += n
	if w.total > relayVisitThreshold {
		w.sv.updateVisit()
	}
	return n, err
}

func socksErrToReply(err error) byte {
	if err == nil {
		return 0x00
	}
	if errors.Is(err, errBlockedByRule) {
		return 0x02
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return 0x03
	}
	return 0x01
}

func sendSocksReply(conn net.Conn, rep byte) {
	conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}
