package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// As I'm using ReadSlice to read line, it's possible to get
// bufio.ErrBufferFull while reading line, so set it to a large value to
// prevent such problems.
//
// For limits about URL and HTTP header size, refer to:
// http://stackoverflow.com/questions/417142/what-is-the-maximum-length-of-a-url
// "de facto limit of 2000 characters"
// http://www.mnot.net/blog/2011/07/11/what_proxies_must_do
// "URIs should be allowed at least 8000 octets, and HTTP headers should have
// 4000 as an absolute minimum".
// In practice, there are sites using cookies larger than 4096 bytes,
// e.g. www.fitbit.com. So set http buffer size to 8192 to be safe.
const httpBufSize = 8192

// Hold at most 4MB memory as buffer for parsing http request/response and
// holding post data.
var httpBufPool = sync.Pool{
	New: func() any { return make([]byte, httpBufSize) },
}

// If no keep-alive header in response, use this as the keep-alive value.
const defaultServerConnTimeout = 15 * time.Second

// Close client connection if no new requests received in some time.
// (On OS X, the default soft limit of open file descriptor is 256, which is
// very conservative and easy to cause problem if we are not careful to limit
// open fds.)
const clientConnTimeout = 15 * time.Second
const fullKeepAliveHeader = "Keep-Alive: timeout=15\r\n"

// Some code are learnt from the http package

// encapulate actual error for an retry error
type RetryError struct {
	error
}

func isErrRetry(err error) bool {
	if err == nil {
		return false
	}
	_, ok := err.(RetryError)
	return ok
}

var zeroTime time.Time

type directConn struct {
	net.Conn
}

func (dc directConn) String() string {
	return "direct connection"
}

func (dc directConn) CloseWrite() error {
	if cw, ok := dc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("CloseWrite not supported")
}

type serverConnState byte

const (
	svConnected serverConnState = iota
	svSendRecvResponse
	svStopped
)

type serverConn struct {
	net.Conn
	bufRd          *bufio.Reader
	hostPort       string
	poolKey        string
	upstreamKey    string
	state          atomic.Int32
	willCloseOn    time.Time
	siteInfo       *VisitCnt
	visited        atomic.Bool
	clientSentTLS  atomic.Bool
	tlsCertChecked atomic.Bool
}

func (sv *serverConn) Read(p []byte) (int, error) {
	if sv.Conn == nil {
		return 0, errors.New("serverConn closed or nil")
	}
	n, err := sv.Conn.Read(p)
	if n > 0 {
		trafficStats.Add(sv.upstreamKey, sv.isDirect(), 0, int64(n))
	}
	return n, err
}

func (sv *serverConn) Write(p []byte) (int, error) {
	if sv.Conn == nil {
		return 0, errors.New("serverConn closed or nil")
	}
	n, err := sv.Conn.Write(p)
	if n > 0 {
		trafficStats.Add(sv.upstreamKey, sv.isDirect(), int64(n), 0)
	}
	return n, err
}

func (sv *serverConn) getState() serverConnState {
	return serverConnState(sv.state.Load())
}

func (sv *serverConn) setState(s serverConnState) {
	sv.state.Store(int32(s))
}

type clientConn struct {
	net.Conn // connection to the proxy client
	bufRd    *bufio.Reader
	proxy    Proxy
}

var (
	errPageSent      = errors.New("error page has sent")
	errClientTimeout = errors.New("read client request timeout")
	errAuthRequired  = errors.New("authentication requried")
)

type Proxy interface {
	Serve(*sync.WaitGroup, <-chan struct{})
	Addr() string
	genConfig() string // for upgrading config
}

var listenProxy []Proxy

func addListenProxy(p Proxy) {
	listenProxy = append(listenProxy, p)
}

func newClientConn(cli net.Conn, proxy Proxy) *clientConn {
	c := &clientConn{
		Conn:  cli,
		bufRd: getBufioReader(cli),
		proxy: proxy,
	}
	cnt := incCliCnt()
	if debug {
		debug.Printf("cli(%s) connected, total %d clients\n",
			cli.RemoteAddr(), cnt)
	}
	return c
}

func (c *clientConn) releaseBuf() {
	if c.bufRd != nil {
		// debug.Println("release client buffer")
		putBufioReader(c.bufRd)
		c.bufRd = nil
	}
}

func (c *clientConn) Close() {
	c.releaseBuf()
	cnt := decCliCnt()
	if debug {
		debug.Printf("cli(%s) closed, total %d clients\n",
			c.RemoteAddr(), cnt)
	}
	c.Conn.Close()
}

func (c *clientConn) setReadTimeout(msg string) {
	setConnReadTimeout(c.Conn, clientConnTimeout+2*time.Second, msg)
}

func (c *clientConn) unsetReadTimeout(msg string) {
	unsetConnReadTimeout(c.Conn, msg)
}

// Listen address as key, not including port part.
var selfListenAddr map[string]bool

// Called in main, so no need to protect concurrent initialization.
func initSelfListenAddr() {
	selfListenAddr = make(map[string]bool)
	// Add empty host to self listen addr, in case there's no Host header.
	selfListenAddr[""] = true
	for _, proxy := range listenProxy {
		addr := proxy.Addr()
		// Handle wildcard address.
		if addr[0] == ':' || strings.HasPrefix(addr, "0.0.0.0") {
			for _, ad := range hostAddr() {
				selfListenAddr[ad] = true
			}
			selfListenAddr["localhost"] = true
			continue
		}

		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			panic("listen addr invalid: " + addr)
		}
		selfListenAddr[host] = true
		if host == "127.0.0.1" {
			selfListenAddr["localhost"] = true
		} else if host == "localhost" {
			selfListenAddr["127.0.0.1"] = true
		}
	}
}

func isSelfRequest(r *Request) bool {
	if r.URL.HostPort != "" {
		return false
	}
	// Maxthon sometimes sends requests without host in request line,
	// in that case, get host information from Host header.
	// But if client PAC setting is using cow server's DNS name, we can't
	// decide if the request is for cow itself (need reverse lookup).
	// So if request path seems like getting PAC, simply return true.
	if r.URL.Path == "/pac" || strings.HasPrefix(r.URL.Path, "/pac?") {
		return true
	}
	r.URL.ParseHostPort(r.Header.Host)
	if selfListenAddr[r.URL.Host] {
		return true
	}
	debug.Printf("fixed request with no host in request line %s\n", r)
	return false
}

func (c *clientConn) serveSelfURL(r *Request) (err error) {
	if _, ok := c.proxy.(*httpProxy); !ok {
		goto end
	}
	if r.Method != "GET" {
		goto end
	}
	if r.URL.Path == "/pac" || strings.HasPrefix(r.URL.Path, "/pac?") {
		sendPAC(c)
		// PAC header contains connection close, send non nil error to close
		// client connection.
		return errPageSent
	}
end:
	sendErrorPage(c, "404 not found", "Page not found",
		genErrMsg(r, nil, "Serving request to COW proxy."))
	errl.Printf("cli(%s) page not found, serving request to cow %s\n%s",
		c.RemoteAddr(), r, r.Verbose())
	return errPageSent
}

// isIdempotentHTTPMethod reports whether an HTTP request method is idempotent
// under RFC 9110 §9.2.2 and thus safe for automatic proxy retry after sending.
func isIdempotentHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE":
		return true
	default:
		return false
	}
}

// canReplayTunnelBytes reports whether buffered tunnel bytes are safe to replay
// onto a newly dialed connection (either zero business bytes sent or a pure ClientHello without 0-RTT AppData).
func canReplayTunnelBytes(buf []byte) bool {
	return len(buf) == 0 || isSafeReplayableTLSClientHello(buf)
}

func (c *clientConn) shouldRetry(r *Request, sv *serverConn, re error) bool {
	if !isErrRetry(re) {
		return false
	}
	err, _ := re.(RetryError)
	if !r.responseNotSent() {
		if debug {
			debug.Printf("cli(%s) has sent some response, can't retry %v\n", c.RemoteAddr(), r)
		}
		return false
	}
	if r.isConnect {
		if r.partial || r.raw == nil || !canReplayTunnelBytes(r.rawBody()) {
			if debug {
				debug.Printf("cli(%s) non-replayable CONNECT data, can't retry %v\n", c.RemoteAddr(), r)
			}
			return false
		}
		if r.tooManyRetry() {
			if sv.maybeFake() {
				siteStat.TempBlocked(r.URL)
				r.tryCnt = 0
				return true
			}
			debug.Printf("cli(%s) can't retry CONNECT %v tryCnt=%d\n", c.RemoteAddr(), r, r.tryCnt)
			return false
		}
		return true
	}
	if !isIdempotentHTTPMethod(r.Method) {
		if debug {
			debug.Printf("cli(%s) non-idempotent %s cannot be auto-retried %v\n",
				c.RemoteAddr(), r.Method, r)
		}
		sendErrorPage(c, "502 bad gateway", err.Error(),
			genErrMsg(r, sv, "Non-idempotent request cannot be safely retried automatically."))
		return false
	}
	if r.partial {
		if debug {
			debug.Printf("cli(%s) partial request, can't retry %v\n", c.RemoteAddr(), r)
		}
		sendErrorPage(c, "502 partial request", err.Error(),
			genErrMsg(r, sv, "Request is too large to hold in buffer, can't retry. "+
				"Refresh to retry may work."))
		return false
	} else if r.raw == nil {
		msg := "Please report issue to the developer: Non partial request with buffer released"
		errl.Println(msg, r)
		sendErrorPage(c, "502 internal error", "Can't retry HTTP request",
			genErrMsg(r, sv, "Request buffer unexpectedly released."))
		return false
	}
	if r.tooManyRetry() {
		if sv.maybeFake() {
			// Sometimes GFW reset will got EOF error leading to retry too many times.
			// In that case, consider the url as temp blocked and try parent proxy.
			siteStat.TempBlocked(r.URL)
			r.tryCnt = 0
			return true
		}
		debug.Printf("cli(%s) can't retry %v tryCnt=%d\n", c.RemoteAddr(), r, r.tryCnt)
		sendErrorPage(c, "502 retry failed", "Can't finish HTTP request",
			genErrMsg(r, sv, "Has tried several times."))
		return false
	}
	return true
}

func dbgPrintRq(c *clientConn, r *Request) {
	if r.Trailer {
		errl.Printf("cli(%s) request  %s has Trailer header\n%s",
			c.RemoteAddr(), r, r.Verbose())
	}
	if dbgRq {
		if verbose {
			dbgRq.Printf("cli(%s) request  %s\n%s", c.RemoteAddr(), r, r.Verbose())
		} else {
			dbgRq.Printf("cli(%s) request  %s\n", c.RemoteAddr(), r)
		}
	}
}

type SinkWriter struct{}

func (s SinkWriter) Write(p []byte) (int, error) {
	return len(p), nil
}

func (c *clientConn) serve() {
	defer recoverGoroutine("http clientConn.serve")
	var r Request
	var rp Response
	var sv *serverConn
	var err error

	var authed bool

	defer func() {
		r.releaseBuf()
		c.Close()
	}()

	// Refer to implementation.md for the design choices on parsing the request
	// and response.
	for {
		if c.bufRd == nil {
			errl.Printf("cli(%s) client read buffer nil, closing connection\n", c.RemoteAddr())
			return
		}

		if err = parseRequest(c, &r); err != nil {
			debug.Printf("cli(%s) parse request %v\n", c.RemoteAddr(), err)
			if err == io.EOF || isErrConnReset(err) {
				return
			}
			if err != errClientTimeout {
				sendErrorPage(c, statusBadReq, "Bad request", err.Error())
				return
			}
			sendErrorPage(c, statusRequestTimeout, statusRequestTimeout,
				"Your browser didn't send a complete request in time.")
			return
		}
		dbgPrintRq(c, &r)

		// PAC may leak frequently visited sites information. But if cow
		// requires authentication for PAC, some clients may not be able
		// handle it. (e.g. Proxy SwitchySharp extension on Chrome.)
		if isSelfRequest(&r) {
			if err = c.serveSelfURL(&r); err != nil {
				return
			}
			continue
		}

		if auth.required && !authed {
			if err = Authenticate(c, &r); err != nil {
				errl.Printf("cli(%s) %v\n", c.RemoteAddr(), err)
				// Request may have body. To make things simple, close
				// connection so we don't need to skip request body before
				// reading the next request.
				return
			}
			authed = true
		}

		if r.isConnect && !isTunnelPortAllowed(r.URL.Port) {
			sendErrorPage(c, statusForbidden, "Forbidden tunnel port",
				genErrMsg(&r, nil, "Please contact proxy admin."))
			return
		}

		if r.ExpectContinue {
			sendErrorPage(c, statusExpectFailed, "Expect header not supported",
				"Please contact COW's developer if you see this.")
			// Client may have sent request body at this point. Simply close
			// connection so we don't need to handle this case.
			// NOTE: sendErrorPage tells client the connection will keep alive, but
			// actually it will close here.
			return
		}

	retry:
		r.tryOnce()
		if bool(debug) && r.isRetry() {
			debug.Printf("cli(%s) retry request tryCnt=%d %v\n", c.RemoteAddr(), r.tryCnt, &r)
		}
		if sv, err = c.getServerConn(&r); err != nil {
			if debug {
				debug.Printf("cli(%s) failed to get server conn %v\n", c.RemoteAddr(), &r)
			}
			// Failed connection will send error page back to the client.
			// For CONNECT, the client read buffer is released in copyClient2Server,
			// so can't go back to getRequest.
			if err == errPageSent && !r.isConnect {
				if r.hasBody() {
					// skip request body
					debug.Printf("cli(%s) skip request body %v\n", c.RemoteAddr(), &r)
					sendBody(SinkWriter{}, c.bufRd, r.ContLen, r.Chunking)
				}
				continue
			}
			return
		}

		if r.isConnect {
			// server connection will be closed in doConnect
			err = sv.doConnect(&r, c)
			if c.shouldRetry(&r, sv, err) {
				goto retry
			}
			// debug.Printf("doConnect %s to %s done\n", c.RemoteAddr(), r.URL.HostPort)
			return
		}

		if err = sv.doRequest(c, &r, &rp); err != nil {
			// For client I/O error, we can actually put server connection to
			// pool. But let's make thing simple for now.
			sv.Close()
			if c.shouldRetry(&r, sv, err) {
				goto retry
			} else if err == errPageSent && (!r.hasBody() || r.hasSent()) {
				// Can only continue if request has no body, or request body
				// has been read.
				continue
			}
			return
		}
		// Put server connection to pool, so other clients can use it.
		if rp.ConnectionKeepAlive {
			if debug {
				debug.Printf("cli(%s) connPool put %s", c.RemoteAddr(), sv.hostPort)
			}
			// If the server connection is not going to be used soon,
			// release buffer before putting back to pool can save memory.
			sv.releaseBuf()
			connPool.Put(sv)
		} else {
			if debug {
				debug.Printf("cli(%s) server %s close conn\n", c.RemoteAddr(), sv.hostPort)
			}
			sv.Close()
		}

		if !r.ConnectionKeepAlive {
			if debug {
				debug.Printf("cli(%s) close connection\n", c.RemoteAddr())
			}
			return
		}
	}
}

func genErrMsg(r *Request, sv *serverConn, what string) template.HTML {
	reqEsc := html.EscapeString(r.String())
	whatEsc := html.EscapeString(what)
	if sv == nil {
		return template.HTML(fmt.Sprintf("<p>HTTP Request <strong>%s</strong></p> <p>%s</p>", reqEsc, whatEsc))
	}
	svEsc := html.EscapeString(fmt.Sprint(sv.Conn))
	return template.HTML(fmt.Sprintf("<p>HTTP Request <strong>%s</strong></p> <p>%s</p> <p>Using %s.</p>",
		reqEsc, whatEsc, svEsc))
}

func (c *clientConn) handleBlockedRequest(r *Request, err error) error {
	siteStat.TempBlocked(r.URL)
	return RetryError{err}
}

func (c *clientConn) handleServerReadError(r *Request, sv *serverConn, err error, msg string) error {
	if debug {
		debug.Printf("cli(%s) server read error %s %T %v %v\n",
			c.RemoteAddr(), msg, err, err, r)
	}
	if err == io.EOF {
		return RetryError{err}
	}
	if sv.maybeFake() && maybeBlocked(err) {
		return c.handleBlockedRequest(r, err)
	}
	if r.responseNotSent() {
		sendErrorPage(c, "502 read error", err.Error(), genErrMsg(r, sv, msg))
		return errPageSent
	}
	errl.Printf("cli(%s) unhandled server read error %s %v %s\n", c.RemoteAddr(), msg, err, r)
	return err
}

func (c *clientConn) handleServerWriteError(r *Request, sv *serverConn, err error, msg string) error {
	// This function is only called in doRequest, no response is sent to client.
	// So if visiting blocked site, can always retry request.
	if sv.maybeFake() && isErrConnReset(err) {
		siteStat.TempBlocked(r.URL)
	}
	return RetryError{err}
}

func dbgPrintRep(c *clientConn, r *Request, rp *Response) {
	if rp.Trailer {
		errl.Printf("cli(%s) response %s has Trailer header\n%s",
			c.RemoteAddr(), rp, rp.Verbose())
	}
	if dbgRep {
		if verbose {
			dbgRep.Printf("cli(%s) response %s %s\n%s",
				c.RemoteAddr(), r, rp, rp.Verbose())
		} else {
			dbgRep.Printf("cli(%s) response %s %s\n",
				c.RemoteAddr(), r, rp)
		}
	}
}

func (c *clientConn) readResponse(sv *serverConn, r *Request, rp *Response) (err error) {
	sv.initBuf()
	defer func() {
		rp.releaseBuf()
	}()

	/*
		if r.partial {
			return RetryError{errors.New("debug retry for partial request")}
		}
	*/

	/*
		// force retry for debugging
		if r.tryCnt == 1 {
			return RetryError{errors.New("debug retry in readResponse")}
		}
	*/

	if err = parseResponse(sv, r, rp); err != nil {
		return c.handleServerReadError(r, sv, err, "parse response")
	}
	dbgPrintRep(c, r, rp)
	// After have received the first reponses from the server, we consider
	// ther server as real instead of fake one caused by wrong DNS reply. So
	// don't time out later.
	sv.setState(svSendRecvResponse)
	r.setState(rsRecvBody)
	r.releaseBuf()

	if _, err = c.Write(rp.rawResponse()); err != nil {
		return err
	}

	rp.releaseBuf()

	if rp.hasBody(r.Method) {
		if err = sendBody(c, sv.bufRd, rp.ContLen, rp.Chunking); err != nil {
			if debug {
				debug.Printf("cli(%s) send body %v\n", c.RemoteAddr(), err)
			}
			// Non persistent connection will return nil upon successful response reading
			if err == io.EOF {
				// For persistent connection, EOF from server is error.
				// Response header has been read, server using persistent
				// connection indicates the end of response and proxy should
				// not got EOF while reading response.
				// The client connection will be closed to indicate this error.
				// Proxy can't send error page here because response header has
				// been sent.
				return fmt.Errorf("read response body unexpected EOF %v", rp)
			} else if isErrOpRead(err) {
				return c.handleServerReadError(r, sv, err, "read response body")
			}
			// errl.Printf("cli(%s) sendBody error %T %v %v", err, err, r)
			return err
		}
	}
	r.setState(rsDone)
	/*
		if debug {
			debug.Printf("[Finished] %v request %s %s\n", c.RemoteAddr(), r.Method, r.URL)
		}
	*/
	if rp.ConnectionKeepAlive {
		if rp.KeepAlive == time.Duration(0) {
			sv.willCloseOn = time.Now().Add(defaultServerConnTimeout)
		} else {
			// debug.Printf("cli(%s) server %s keep-alive %v\n", c.RemoteAddr(), sv.hostPort, rp.KeepAlive)
			sv.willCloseOn = time.Now().Add(rp.KeepAlive)
		}
	}
	return
}

func (c *clientConn) getServerConn(r *Request) (*serverConn, error) {
	siteInfo := siteStat.GetVisitCnt(r.URL)
	decision := decideInitialRouteForURL(r.URL, siteInfo, !parentProxy.empty(), "tcp")
	if decision.mode == routeBlock {
		trafficStats.IncBlocked()
		proto := "HTTP"
		if r.isConnect {
			proto = "CONNECT"
		}
		routeEvents.Record(RouteEvent{
			Protocol: proto,
			Host:     r.URL.Host,
			HostPort: r.URL.HostPort,
			Domain:   r.URL.Domain,
			Client:   remoteHost(c.RemoteAddr()),
			Action:   "blocked",
			Reason:   decision.reason,
		})
		sendErrorPage(c, statusForbidden, "Blocked by rule", genErrMsg(r, nil, "Request blocked by custom ruleset."))
		return nil, errPageSent
	}
	// For CONNECT or non-idempotent requests, always dial a fresh connection so
	// stale keep-alive sockets cannot break requests that must not be replayed.
	if !r.isConnect && isIdempotentHTTPMethod(r.Method) {
		poolKey := routePoolKey(r.URL.HostPort, decision)
		sv := connPool.Get(poolKey, siteInfo.AsDirect())
		if sv != nil {
			sv.setState(svConnected)
			if debug {
				debug.Printf("cli(%s) connPool get %s\n", c.RemoteAddr(), poolKey)
			}
			return sv, nil
		}
		if debug {
			debug.Printf("cli(%s) connPool no conn %s", c.RemoteAddr(), poolKey)
		}
	}
	return c.createServerConn(r, siteInfo, decision)
}

// Connect to requested server according to whether it's visit count.
// If direct connection fails, try parent proxies.
func (c *clientConn) connect(r *Request, siteInfo *VisitCnt) (srvconn net.Conn, err error) {
	proto := "HTTP"
	if r.isConnect {
		proto = "CONNECT"
	}
	if srvconn, err = routeConnectWithMeta(r.URL, siteInfo, proto, remoteHost(c.RemoteAddr())); err == nil {
		return
	}
	if errors.Is(err, errBlockedByRule) {
		sendErrorPage(c, statusForbidden, "Blocked by rule", genErrMsg(r, nil, "Request blocked by custom ruleset."))
		return nil, errPageSent
	}
	sendErrorPage(c, "504 Connection failed", err.Error(), genRouteErrMsg(r, siteInfo))
	return nil, errPageSent
}

func (c *clientConn) createServerConn(r *Request, siteInfo *VisitCnt, decision routeDecision) (*serverConn, error) {
	srvconn, err := c.connect(r, siteInfo)
	if err != nil {
		return nil, err
	}
	sv := newServerConn(srvconn, r.URL.HostPort, siteInfo)
	if !sv.isDirect() {
		if decision.mode == routeProxyOnly {
			sv.poolKey = routePoolKey(r.URL.HostPort, decision)
		} else {
			sv.poolKey = r.URL.HostPort + "|proxy-fb"
		}
	}
	if debug {
		debug.Printf("cli(%s) connected to %s %d concurrent connections\n",
			c.RemoteAddr(), sv.hostPort, incSrvConnCnt(sv.hostPort))
	}
	return sv, nil
}

// Should call initBuf before reading http response from server. This allows
// us not init buf for connect method which does not need to parse http
// respnose.
func newServerConn(c net.Conn, hostPort string, siteInfo *VisitCnt) *serverConn {
	poolKey := hostPort
	if _, ok := c.(directConn); ok {
		poolKey = hostPort + "|direct"
	}
	upstreamKey := connUpstreamLabel(c)
	sv := &serverConn{
		Conn:        c,
		hostPort:    hostPort,
		poolKey:     poolKey,
		upstreamKey: upstreamKey,
		siteInfo:    siteInfo,
	}
	trafficStats.IncConn(upstreamKey, sv.isDirect())
	return sv
}

func (sv *serverConn) isDirect() bool {
	_, ok := sv.Conn.(directConn)
	return ok
}

func (sv *serverConn) updateVisit() {
	if !sv.visited.CompareAndSwap(false, true) {
		return
	}
	if sv.isDirect() {
		sv.siteInfo.DirectVisit()
	} else {
		sv.siteInfo.BlockedVisit()
	}
}

func (sv *serverConn) initBuf() {
	if sv.bufRd == nil {
		sv.bufRd = getBufioReader(sv)
	}
}

func (sv *serverConn) releaseBuf() {
	if sv.bufRd != nil {
		// debug.Println("release server buffer")
		putBufioReader(sv.bufRd)
		sv.bufRd = nil
	}
}

func (sv *serverConn) Close() error {
	sv.releaseBuf()
	if debug {
		debug.Printf("close connection to %s remains %d concurrent connections\n",
			sv.hostPort, decSrvConnCnt(sv.hostPort))
	}
	if sv.Conn != nil {
		return sv.Conn.Close()
	}
	return nil
}

func (sv *serverConn) maybeFake() bool {
	return sv.getState() == svConnected && sv.isDirect() && !sv.siteInfo.AlwaysDirect()
}

func setConnReadTimeout(cn net.Conn, d time.Duration, msg string) {
	if err := cn.SetReadDeadline(time.Now().Add(d)); err != nil {
		errl.Println("set readtimeout:", msg, err)
	}
}

func unsetConnReadTimeout(cn net.Conn, msg string) {
	if err := cn.SetReadDeadline(zeroTime); err != nil {
		// It's possible that conn has been closed, so use debug log.
		debug.Println("unset readtimeout:", msg, err)
	}
}

func (sv *serverConn) setReadTimeout(msg string) {
	to := getReadTimeout()
	if sv.siteInfo.OnceBlocked() && to > defaultReadTimeout {
		to = minReadTimeout
	} else if sv.siteInfo.AsDirect() {
		to = maxTimeout
	}
	setConnReadTimeout(sv.Conn, to, msg)
}

func (sv *serverConn) unsetReadTimeout(msg string) {
	unsetConnReadTimeout(sv.Conn, msg)
}

func (sv *serverConn) mayBeClosed() bool {
	return time.Now().After(sv.willCloseOn)
}

// Use smaller buffer for connection method as the buffer will be hold for a
// very long time.
const connectBufSize = 4096
const relayVisitThreshold = 8192

// Hold at most 2M memory for connection buffer. This can support 256
// concurrent connect method.
var connectBufPool = sync.Pool{
	New: func() any { return make([]byte, connectBufSize) },
}

func copyServer2Client(sv *serverConn, c *clientConn, r *Request) (err error) {
	buf := connectBufPool.Get().([]byte)
	defer func() {
		connectBufPool.Put(buf)
	}()

	/*
		// force retry for debugging
		if r.tryCnt == 1 && sv.maybeFake() {
			time.Sleep(1)
			return RetryError{errors.New("debug retry in copyServer2Client")}
		}
	*/

	total := 0
	readTimeoutSet := false
	for {
		// debug.Println("srv->cli")
		if sv.maybeFake() {
			sv.setReadTimeout("srv->cli")
			readTimeoutSet = true
		} else if readTimeoutSet {
			sv.unsetReadTimeout("srv->cli")
			readTimeoutSet = false
		}
		var n int
		n, err = sv.Read(buf)
		if n > 0 {
			if total == 0 && sv.maybeFake() && config.DetectSSLErr && sv.clientSentTLS.Load() && !parentProxy.empty() {
				if hijacked, reason := detectTLSHijackServerReply(buf[:n]); hijacked {
					siteStat.TempBlocked(r.URL)
					routeEvents.Record(RouteEvent{
						Protocol: "CONNECT",
						Host:     r.URL.Host,
						HostPort: r.URL.HostPort,
						Domain:   r.URL.Domain,
						Client:   remoteHost(c.RemoteAddr()),
						Action:   "retry-proxy",
						Reason:   reason,
						Upstream: "direct",
					})
					debug.Printf("srv->cli TLS hijack %s on %s, retrying via parent\n", reason, r.URL.HostPort)
					return RetryError{errors.New(reason)}
				}
			}
			total += n
			sv.setState(svSendRecvResponse)
			if _, werr := c.Write(buf[0:n]); werr != nil {
				return werr
			}
			// set state to rsRecvBody to indicate the request has partial response sent to client
			r.setState(rsRecvBody)
			if total > relayVisitThreshold {
				sv.updateVisit()
			}
		}
		if err != nil {
			if sv.maybeFake() && (maybeBlocked(err) || (config.DetectSSLErr && sv.clientSentTLS.Load() && err == io.EOF && !parentProxy.empty())) {
				siteStat.TempBlocked(r.URL)
				if err == io.EOF {
					routeEvents.Record(RouteEvent{
						Protocol: "CONNECT",
						Host:     r.URL.Host,
						HostPort: r.URL.HostPort,
						Domain:   r.URL.Domain,
						Client:   remoteHost(c.RemoteAddr()),
						Action:   "retry-proxy",
						Reason:   "tls-direct-eof",
						Upstream: "direct",
					})
				}
				debug.Printf("srv->cli blocked site %s detected, err: %v retry\n", r.URL.HostPort, err)
				return RetryError{err}
			}
			return
		}
	}
}

type serverWriter struct {
	rq *Request
	sv *serverConn
}

func newServerWriter(r *Request, sv *serverConn) *serverWriter {
	return &serverWriter{r, sv}
}

// Write to server, store written data in request buffer if necessary.
// We have to save request body in order to retry request.
// FIXME: too tighly coupled with Request.
func (sw *serverWriter) Write(p []byte) (int, error) {
	if sw.rq.raw == nil {
		// buffer released
	} else if sw.rq.raw.Len() >= 2*httpBufSize {
		// Avoid using too much memory to hold request body. If a request is
		// not buffered completely, COW can't retry and can release memory
		// immediately.
		debug.Println(sw.rq, "request body too large, not buffering any more")
		sw.rq.releaseBuf()
		sw.rq.partial = true
	} else if sw.rq.responseNotSent() {
		sw.rq.raw.Write(p)
	} else { // has sent response, happens when saving data for CONNECT method
		sw.rq.releaseBuf()
	}
	return sw.sv.Write(p)
}

func copyClient2Server(c *clientConn, sv *serverConn, r *Request, srvStopped *atomic.Bool) (err error) {

	var n int
	var sniffer tlsPrefixSniffer
	cliSentAny := false

	inspectChunk := func(chunk []byte) {
		if sv.maybeFake() {
			if confirmedTLS, _ := sniffer.Feed(chunk); confirmedTLS {
				sv.clientSentTLS.Store(true)
			}
		}
		if !cliSentAny {
			cliSentAny = true
			return
		}
		if config.DetectSSLErr && sv.getState() == svSendRecvResponse &&
			sv.isDirect() && !sv.siteInfo.AlwaysDirect() && !parentProxy.empty() &&
			sv.clientSentTLS.Load() && !sv.tlsCertChecked.Load() {
			if chunk[0] == 0x17 {
				sv.tlsCertChecked.Store(true)
			} else if detected, desc := detectTLSClientCertAlert(chunk); detected {
				sv.tlsCertChecked.Store(true)
				siteStat.TempBlocked(r.URL)
				reason := fmt.Sprintf("tls-client-cert-alert-%d", desc)
				routeEvents.Record(RouteEvent{
					Protocol: "CONNECT",
					Host:     r.URL.Host,
					HostPort: r.URL.HostPort,
					Domain:   r.URL.Domain,
					Client:   remoteHost(c.RemoteAddr()),
					Action:   "temp-blocked",
					Reason:   reason,
					Upstream: "direct",
				})
				debug.Printf("cli->srv client TLS cert alert (%d) on %s, marked TempBlocked\n", desc, r.URL.HostPort)
			}
		}
	}

	if r.isRetry() {
		rawBody := r.rawBody()
		if debug {
			debug.Printf("cli(%s)->srv(%s) retry request %d bytes of buffered body\n",
				c.RemoteAddr(), r.URL.HostPort, len(rawBody))
		}
		if _, err = sv.Write(rawBody); err != nil {
			debug.Println("cli->srv send to server error")
			return
		}
		if len(rawBody) > 0 {
			inspectChunk(rawBody)
		}
	}

	w := newServerWriter(r, sv)
	if c.bufRd != nil {
		n = c.bufRd.Buffered()
		if n > 0 {
			buffered, _ := c.bufRd.Peek(n) // should not return error
			inspectChunk(buffered)
			if _, err = w.Write(buffered); err != nil {
				return
			}
		}
		if debug {
			debug.Printf("cli(%s)->srv(%s) released read buffer\n",
				c.RemoteAddr(), r.URL.HostPort)
		}
		c.releaseBuf()
	}

	buf := connectBufPool.Get().([]byte)
	defer func() {
		connectBufPool.Put(buf)
	}()
	for {
		n, err = c.Read(buf)
		if n > 0 {
			inspectChunk(buf[:n])
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			if isErrTimeout(err) && srvStopped.Load() {
				return nil
			}
			return
		}
	}
}

var connEstablished = []byte("HTTP/1.1 200 Tunnel established\r\n\r\n")

// Do HTTP CONNECT
func (sv *serverConn) doConnect(r *Request, c *clientConn) (err error) {
	r.setState(rsCreated)

	if !r.isRetry() {
		if _, err = c.Write(connEstablished); err != nil {
			debug.Printf("cli(%s) error send 200 Connecion established: %v\n",
				c.RemoteAddr(), err)
			return err
		}
	}

	var cli2srvErr error
	done := make(chan struct{})
	var srvStopped atomic.Bool
	go func() {
		defer close(done)
		cli2srvErr = copyClient2Server(c, sv, r, &srvStopped)
		// Close sv to force read from server in copyServer2Client return.
		sv.Close()
	}()

	err = copyServer2Client(sv, c, r)
	if isErrRetry(err) {
		srvStopped.Store(true)
		// Interrupt any blocked sv.Write() AND wake up blocked c.Read() before waiting for done.
		sv.Close()
		_ = c.Conn.SetReadDeadline(time.Unix(1, 0))
		<-done
		_ = c.Conn.SetReadDeadline(zeroTime)
	} else {
		// Interrupt both sides before waiting for copyClient2Server to exit.
		c.Conn.Close()
		sv.Close()
		<-done
	}
	if isErrRetry(cli2srvErr) {
		return cli2srvErr
	}
	return
}

func (sv *serverConn) sendRequestHeader(r *Request, c *clientConn) (err error) {
	// Send request to the server
	/*
		if bool(debug) && verbose {
			debug.Printf("request to server\n%s", r.rawRequest())
		}
	*/
	if _, err = sv.Write(r.rawRequest()); err != nil {
		err = c.handleServerWriteError(r, sv, err, "send request to server")
	}
	return
}

func (sv *serverConn) sendRequestBody(r *Request, c *clientConn) (err error) {
	// Send request body. If this is retry, r.raw contains request body and is
	// sent while sending raw request.
	if !r.hasBody() || r.isRetry() {
		return
	}

	err = sendBody(newServerWriter(r, sv), c.bufRd, r.ContLen, r.Chunking)
	if err != nil {
		errl.Printf("cli(%s) send request body error %v %s\n", c.RemoteAddr(), err, r)
		if isErrOpWrite(err) {
			err = c.handleServerWriteError(r, sv, err, "send request body")
		}
		return
	}
	if debug {
		debug.Printf("cli(%s) request body sent %s\n", c.RemoteAddr(), r)
	}
	return
}

// Do HTTP request other that CONNECT
func (sv *serverConn) doRequest(c *clientConn, r *Request, rp *Response) (err error) {
	r.setState(rsCreated)
	if err = sv.sendRequestHeader(r, c); err != nil {
		return
	}
	if err = sv.sendRequestBody(r, c); err != nil {
		return
	}
	r.setState(rsSent)
	if err = c.readResponse(sv, r, rp); err == nil {
		sv.updateVisit()
	}
	return err
}

// Send response body if header specifies content length
func sendBodyWithContLen(w io.Writer, r *bufio.Reader, contLen int64) (err error) {
	// debug.Println("Sending body with content length", contLen)
	if contLen == 0 {
		return
	}
	if err = copyN(w, r, contLen, httpBufSize); err != nil {
		debug.Println("sendBodyWithContLen error:", err)
	}
	return
}

// Use this function until we find Trailer headers actually in use.
func skipTrailer(r *bufio.Reader) error {
	// It's possible to get trailer headers, but the body will always end with
	// a line with just CRLF.
	for {
		s, err := r.ReadSlice('\n')
		if err != nil {
			errl.Println("skip trailer:", err)
			return err
		}
		if len(s) == 2 && s[0] == '\r' && s[1] == '\n' {
			return nil
		}
		errl.Printf("skip trailer: %#v", string(s))
		if len(s) == 1 || len(s) == 2 {
			return fmt.Errorf("malformed chunk body end: %#v", string(s))
		}
	}
}

// Send response body if header specifies chunked encoding. rdSize specifies
// the size of each read on Reader, it should be set to be the buffer size of
// the Reader, this parameter is added for testing.
func sendBodyChunked(w io.Writer, r *bufio.Reader, rdSize int) (err error) {
	// debug.Println("Sending chunked body")
	for {
		var line []byte
		if line, err = r.ReadSlice('\n'); err != nil {
			errl.Println("read chunk size:", err)
			return
		}
		smid := bytes.IndexByte(line, ';')
		if smid == -1 {
			smid = len(line)
		} else {
			// use error log to find usage of chunk extension
			errl.Printf("got chunk extension: %s\n", line)
		}
		var size int64
		if size, err = ParseIntFromBytes(TrimSpace(line[:smid]), 16); err != nil {
			errl.Println("chunk size invalid:", err)
			return
		}
		if size < 0 {
			return fmt.Errorf("negative chunk size: %d", size)
		}
		if size == 0 {
			if err = skipTrailer(r); err != nil {
				return
			}
			if _, err = w.Write([]byte(chunkEnd)); err != nil {
				debug.Println("send chunk ending:", err)
			}
			return
		}
		if _, err = w.Write(line); err != nil {
			debug.Println("send chunk size line:", err)
			return
		}
		if err = copyN(w, r, size+2, rdSize); err != nil {
			debug.Println("copy chunked data:", err)
			return
		}
	}
}

const chunkEnd = "0\r\n\r\n"

func sendBodySplitIntoChunk(w io.Writer, r *bufio.Reader) error {
	buf := connectBufPool.Get().([]byte)
	defer connectBufPool.Put(buf)

	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunkSize := []byte(fmt.Sprintf("%x\r\n", n))
			if _, werr := w.Write(chunkSize); werr != nil {
				debug.Printf("write chunk size %v\n", werr)
				return werr
			}
			if _, werr := w.Write(buf[:n]); werr != nil {
				debug.Println("write chunk data:", werr)
				return werr
			}
			if _, werr := w.Write([]byte(CRLF)); werr != nil {
				debug.Println("write chunk ending CRLF:", werr)
				return werr
			}
		}
		if err != nil {
			if err == io.EOF {
				if _, werr := w.Write([]byte(chunkEnd)); werr != nil {
					debug.Println("write chunk end 0", werr)
					return werr
				}
				return nil
			}
			debug.Println("read error in sendBodySplitIntoChunk", err)
			return err
		}
	}
}

// Send message body.
func sendBody(w io.Writer, bufRd *bufio.Reader, contLen int64, chunk bool) (err error) {
	// chunked encoding has precedence over content length
	// COW does not sanitize response header, but can correctly handle it
	if chunk {
		err = sendBodyChunked(w, bufRd, httpBufSize)
	} else if contLen >= 0 {
		// It's possible to have content length 0 if server response has no
		// body.
		err = sendBodyWithContLen(w, bufRd, contLen)
	} else {
		// Must be reading server response here, because sendBody is called in
		// reading response iff chunked or content length > 0.
		err = sendBodySplitIntoChunk(w, bufRd)
	}
	return
}
