package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// ============================================================================
// Helper: minimalist SOCKS5 client handshake (RFC 1928 CONNECT)
// ============================================================================

// socks5Connect performs a full SOCKS5 CONNECT handshake through proxyAddr to
// target, returning the raw net.Conn for data relay on success.
func socks5Connect(proxyAddr, targetHost string, targetPort int) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}

	// Stage 1: Method negotiation — only no-auth (0x00)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		conn.Close()
		return nil, err
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		conn.Close()
		return nil, errors.New("socks5: method negotiation failed")
	}

	// Stage 2: CONNECT request with domain name (ATYP=0x03)
	hostBytes := []byte(targetHost)
	req := make([]byte, 5+len(hostBytes)+2)
	req[0] = 0x05 // VER
	req[1] = 0x01 // CMD = CONNECT
	req[2] = 0x00 // RSV
	req[3] = 0x03 // ATYP = domain name
	req[4] = byte(len(hostBytes))
	copy(req[5:], hostBytes)
	binaryWriteUint16(req[5+len(hostBytes):], uint16(targetPort))

	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	// Read reply: 10 bytes for VER, REP, RSV, ATYP, BND.ADDR, BND.PORT
	socksReply := make([]byte, 10)
	if _, err := io.ReadFull(conn, socksReply); err != nil {
		conn.Close()
		return nil, err
	}
	if socksReply[0] != 0x05 {
		conn.Close()
		return nil, errors.New("socks5: wrong server version in reply")
	}
	if socksReply[1] != 0x00 {
		conn.Close()
		return nil, errors.New("socks5: connection refused by proxy")
	}

	// If ATYP is IPv6, read the remaining 12 bytes
	if socksReply[3] == 0x04 {
		extra := make([]byte, 12)
		if _, err := io.ReadFull(conn, extra); err != nil {
			conn.Close()
			return nil, err
		}
	}

	return conn, nil
}

// binaryWriteUint16 writes v in big-endian to b[0:2].
func binaryWriteUint16(b []byte, v uint16) {
	b[0] = byte(v >> 8)
	b[1] = byte(v)
}

// timeoutError satisfies net.Error with Timeout() == true.
type timeoutError struct{}

func (timeoutError) Error() string   { return "timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// ============================================================================
// Pure unit tests (no network, no globals)
// ============================================================================

func TestSocksErrToReply(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want byte
	}{
		{"nil", nil, 0x00},
		{"generic string error", errors.New("something broke"), 0x01},
		{"timeout wrapped in net.Error", &net.OpError{Op: "dial", Err: timeoutError{}}, 0x03},
		{"non-timeout net.Error",
			&net.OpError{Op: "dial", Err: errors.New("connection refused")}, 0x01},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := socksErrToReply(tt.err); got != tt.want {
				t.Errorf("socksErrToReply(%v) = 0x%02x, want 0x%02x", tt.err, got, tt.want)
			}
		})
	}
}

func TestSendSocksReply(t *testing.T) {
	tests := []byte{0x00, 0x01, 0x03, 0x07, 0x08}

	for _, rep := range tests {
		t.Run(strconv.Itoa(int(rep)), func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()

			go func() {
				sendSocksReply(server, rep)
				server.Close()
			}()

			buf := make([]byte, 10)
			n, err := io.ReadFull(client, buf)
			if err != nil {
				t.Errorf("read error: %v", err)
				return
			}
			if n != 10 {
				t.Errorf("got %d bytes, want 10", n)
				return
			}
			want := []byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
			for i := 0; i < 10; i++ {
				if buf[i] != want[i] {
					t.Errorf("byte[%d] = 0x%02x, want 0x%02x", i, buf[i], want[i])
				}
			}
		})
	}
}

// ============================================================================
// Protocol correctness tests (via real TCP)
// Using real TCP instead of net.Pipe avoids deadlocks when the server
// consumes a partial write (e.g., reading 4 header bytes from a 10-byte
// CONNECT request) before sending an error reply.
// ============================================================================

// startSocksHandler starts a TCP listener that calls handleSocksConnection
// on each accepted connection. Returns address and cleanup.
func startSocksHandler(t *testing.T) (addr string, cleanup func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks handler listen: %v", err)
	}
	addr = ln.Addr().String()
	done := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					continue
				}
			}
			go handleSocksConnection(conn)
		}
	}()
	return addr, func() {
		close(done)
		ln.Close()
	}
}

// TestSocksHandshakeMethodNegotiation verifies the no-auth (0x00) negotiation
// returns VER=5, METHOD=0.
func TestSocksHandshakeMethodNegotiation(t *testing.T) {
	addr, cleanup := startSocksHandler(t)
	defer cleanup()

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(3 * time.Second))
	conn.Write([]byte{0x05, 0x01, 0x00})

	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("method negotiation reply: %v", err)
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		t.Fatalf("got {0x%02x, 0x%02x}, want {0x05, 0x00}", buf[0], buf[1])
	}
}

// TestSocksHandshakeUnsupportedCommand verifies reply 0x07 for BIND command.
func TestSocksHandshakeUnsupportedCommand(t *testing.T) {
	addr, cleanup := startSocksHandler(t)
	defer cleanup()

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Method negotiation
	conn.Write([]byte{0x05, 0x01, 0x00})
	methodReply := make([]byte, 2)
	io.ReadFull(conn, methodReply)
	if methodReply[1] != 0x00 {
		t.Fatal("method negotiation failed")
	}

	// Send BIND (0x02) command — only 4 bytes for the header since
	// the server checks CMD before reading the address.
	conn.Write([]byte{0x05, 0x02, 0x00, 0x01})

	buf := make([]byte, 10)
	n, err := io.ReadFull(conn, buf)
	if err != nil {
		t.Fatalf("read command reply: %v", err)
	}
	if n < 2 {
		t.Fatalf("reply too short: %d bytes", n)
	}
	if buf[1] != 0x07 {
		t.Errorf("got reply 0x%02x, want 0x07 (Command not supported)", buf[1])
	}
}

// TestSocksHandshakeUnsupportedAddrType verifies reply 0x08 for ATYP=0xFF.
func TestSocksHandshakeUnsupportedAddrType(t *testing.T) {
	addr, cleanup := startSocksHandler(t)
	defer cleanup()

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Method negotiation
	conn.Write([]byte{0x05, 0x01, 0x00})
	methodReply := make([]byte, 2)
	io.ReadFull(conn, methodReply)
	if methodReply[1] != 0x00 {
		t.Fatal("method negotiation failed")
	}

	// Send CONNECT with ATYP=0xFF (unsupported)
	conn.Write([]byte{0x05, 0x01, 0x00, 0xFF})

	buf := make([]byte, 10)
	n, err := io.ReadFull(conn, buf)
	if err != nil {
		t.Fatalf("read addr type reply: %v", err)
	}
	if n < 2 {
		t.Fatalf("reply too short: %d bytes", n)
	}
	if buf[1] != 0x08 {
		t.Errorf("got reply 0x%02x, want 0x08 (Address type not supported)", buf[1])
	}
}

// ============================================================================
// Integration tests: real TCP, full relay via socksProxy accept loop
// ============================================================================

// startEchoServer starts a TCP server that echoes back received data.
func startEchoServer(t *testing.T) (addr string, cleanup func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo server listen: %v", err)
	}
	addr = ln.Addr().String()
	done := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					continue
				}
			}
			go func(c net.Conn) {
				io.Copy(c, c)
				c.Close()
			}(conn)
		}
	}()
	return addr, func() {
		close(done)
		ln.Close()
	}
}

// TestSocksProxyIPv4Relay performs end-to-end SOCKS5 CONNECT through the
// proxy to a local echo server and verifies bidirectional data relay.
func TestSocksProxyIPv4Relay(t *testing.T) {
	echoAddr, echoCleanup := startEchoServer(t)
	defer echoCleanup()

	socksAddr, socksCleanup := startSocksHandler(t)
	defer socksCleanup()

	echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
	echoPort, err := strconv.Atoi(echoPortStr)
	if err != nil {
		t.Fatalf("parse echo port %q: %v", echoPortStr, err)
	}

	conn, err := socks5Connect(socksAddr, echoHost, echoPort)
	if err != nil {
		t.Fatalf("SOCKS5 connect to %s: %v", echoAddr, err)
	}
	defer conn.Close()

	// Send data through relay, read echo
	msg := "hello from SOCKS5 test"
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write through SOCKS5: %v", err)
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read echo through SOCKS5: %v", err)
	}
	if string(buf[:n]) != msg {
		t.Errorf("got %q, want %q", string(buf[:n]), msg)
	}
}

// TestSocksProxyConcurrentClients verifies the proxy handles multiple
// parallel SOCKS5 connections correctly.
func TestSocksProxyConcurrentClients(t *testing.T) {
	echoAddr, echoCleanup := startEchoServer(t)
	defer echoCleanup()

	socksAddr, socksCleanup := startSocksHandler(t)
	defer socksCleanup()

	echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
	echoPort, err := strconv.Atoi(echoPortStr)
	if err != nil {
		t.Fatalf("parse echo port %q: %v", echoPortStr, err)
	}

	const numClients = 5
	errCh := make(chan error, numClients)

	for i := 0; i < numClients; i++ {
		go func(id int) {
			conn, err := socks5Connect(socksAddr, echoHost, echoPort)
			if err != nil {
				errCh <- err
				return
			}
			defer conn.Close()

			conn.SetDeadline(time.Now().Add(3 * time.Second))
			msg := "hello from client " + string(rune('0'+id))
			if _, err := conn.Write([]byte(msg)); err != nil {
				errCh <- err
				return
			}
			buf := make([]byte, 1024)
			n, err := conn.Read(buf)
			if err != nil {
				errCh <- err
				return
			}
			if string(buf[:n]) != msg {
				errCh <- errors.New("echo mismatch")
				return
			}
			errCh <- nil
		}(i)
	}

	for i := 0; i < numClients; i++ {
		if err := <-errCh; err != nil {
			t.Errorf("client %d: %v", i, err)
		}
	}
}

// TestSocksProxyRoutingFailure verifies the proxy returns an error reply
// when connecting to an unreachable address (no listener on that port).
func TestSocksProxyRoutingFailure(t *testing.T) {
	socksAddr, socksCleanup := startSocksHandler(t)
	defer socksCleanup()

	conn, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial socks proxy: %v", err)
	}
	defer conn.Close()

	// extrapolate the addr to get a valid IP
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Method negotiation
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write method: %v", err)
	}
	methodReply := make([]byte, 2)
	if _, err := io.ReadFull(conn, methodReply); err != nil {
		t.Fatalf("read method reply: %v", err)
	}
	if methodReply[1] != 0x00 {
		t.Fatal("method negotiation failed")
	}

	// CONNECT to 127.0.0.1:19999 (no listener) via domain name ATYP.
	hostBytes := []byte("127.0.0.1")
	req := make([]byte, 5+len(hostBytes)+2)
	req[0] = 0x05
	req[1] = 0x01 // CONNECT
	req[2] = 0x00
	req[3] = 0x03 // domain name
	req[4] = byte(len(hostBytes))
	copy(req[5:], hostBytes)
	binaryWriteUint16(req[5+len(hostBytes):], 19999)

	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write CONNECT request: %v", err)
	}

	// Read reply — should be an error (0x01 or 0x03)
	reply := make([]byte, 10)
	_, err = io.ReadFull(conn, reply)
	if err != nil {
		// Connection may drop before full reply — acceptable
		return
	}
	if reply[1] == 0x00 {
		t.Error("unexpected success reply for unreachable address")
	}
}

// ============================================================================
// Pipe-based unit/integration tests (work without loopback TCP socket perms)
// ============================================================================

type pipeAddrConn struct {
	net.Conn
	local  net.Addr
	remote net.Addr
}

func (c *pipeAddrConn) LocalAddr() net.Addr  { return c.local }
func (c *pipeAddrConn) RemoteAddr() net.Addr { return c.remote }

func TestSocksPipeHandshakeAndPortValidation(t *testing.T) {
	origAuth := auth
	origConfig := config
	defer func() {
		auth = origAuth
		config = origConfig
	}()

	t.Run("rejects wrong SOCKS version", func(t *testing.T) {
		srv, cli := net.Pipe()
		defer cli.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleSocksConnection(srv)
		}()
		cli.SetDeadline(time.Now().Add(2 * time.Second))
		cli.Write([]byte{0x04, 0x01, 0x00})
		buf := make([]byte, 2)
		if _, err := io.ReadFull(cli, buf); err == nil {
			t.Errorf("expected connection close for SOCKS4, got %v", buf)
		}
		<-done
	})

	t.Run("rejects client missing no-auth method with 0xFF", func(t *testing.T) {
		auth.required = false
		srv, cli := net.Pipe()
		defer cli.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleSocksConnection(srv)
		}()
		cli.SetDeadline(time.Now().Add(2 * time.Second))
		cli.Write([]byte{0x05, 0x01, 0x02}) // only user/pass offered when no auth required
		buf := make([]byte, 2)
		if _, err := io.ReadFull(cli, buf); err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if buf[0] != 0x05 || buf[1] != 0xFF {
			t.Fatalf("got {0x%02x, 0x%02x}, want {0x05, 0xFF}", buf[0], buf[1])
		}
		<-done
	})

	t.Run("rejects zero port and empty domain with 0x08", func(t *testing.T) {
		auth.required = false
		for _, req := range [][]byte{
			{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0},
			{0x05, 0x01, 0x00, 0x03, 0, 0, 80},
		} {
			srv, cli := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				handleSocksConnection(srv)
			}()
			cli.SetDeadline(time.Now().Add(2 * time.Second))
			cli.Write([]byte{0x05, 0x01, 0x00})
			m := make([]byte, 2)
			io.ReadFull(cli, m)
			cli.Write(req)
			rep := make([]byte, 10)
			if _, err := io.ReadFull(cli, rep); err != nil {
				t.Fatalf("read reply: %v", err)
			}
			if rep[1] != 0x08 {
				t.Errorf("got reply 0x%02x, want 0x08", rep[1])
			}
			cli.Close()
			<-done
		}
	})

	t.Run("rejects disallowed port with 0x02", func(t *testing.T) {
		auth.required = false
		initConfig("") // populates defaultTunnelAllowedPort (80, 443, ...)
		srv, cli := net.Pipe()
		defer cli.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleSocksConnection(srv)
		}()
		cli.SetDeadline(time.Now().Add(2 * time.Second))
		cli.Write([]byte{0x05, 0x01, 0x00})
		m := make([]byte, 2)
		io.ReadFull(cli, m)
		// CONNECT 127.0.0.1:9999 (not in defaultTunnelAllowedPort)
		cli.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x27, 0x0F})
		rep := make([]byte, 10)
		if _, err := io.ReadFull(cli, rep); err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if rep[1] != 0x02 {
			t.Fatalf("got reply 0x%02x, want 0x02 (not allowed by ruleset)", rep[1])
		}
		<-done
	})
}

func TestSocksPipeAuthentication(t *testing.T) {
	origConfig := config
	origAuth := auth
	defer func() {
		config = origConfig
		auth = origAuth
	}()

	initConfig("")
	config.UserPasswd = "alice:s3cret:1080"
	config.AllowedClient = "10.0.0.0/8, 2001:db8::/32"
	initAuth()

	t.Run("RFC 1929 auth succeeds on matching port", func(t *testing.T) {
		srv, cli := net.Pipe()
		defer cli.Close()
		wrapped := &pipeAddrConn{
			Conn:   srv,
			local:  &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1080},
			remote: &net.TCPAddr{IP: net.ParseIP("192.168.1.5"), Port: 50000},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleSocksConnection(wrapped)
		}()

		cli.SetDeadline(time.Now().Add(2 * time.Second))
		cli.Write([]byte{0x05, 0x02, 0x00, 0x02})
		m := make([]byte, 2)
		if _, err := io.ReadFull(cli, m); err != nil || m[0] != 0x05 || m[1] != 0x02 {
			t.Fatalf("method reply = %v, err = %v", m, err)
		}
		// RFC 1929: ver=1, ulen=5, alice, plen=6, s3cret
		authPkt := append([]byte{0x01, 5}, []byte("alice")...)
		authPkt = append(authPkt, 6)
		authPkt = append(authPkt, []byte("s3cret")...)
		cli.Write(authPkt)
		ap := make([]byte, 2)
		if _, err := io.ReadFull(cli, ap); err != nil || ap[0] != 0x01 || ap[1] != 0x00 {
			t.Fatalf("auth reply = %v, err = %v", ap, err)
		}
		// Send disallowed port 9999 so handler returns cleanly without dialing
		cli.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x27, 0x0F})
		rep := make([]byte, 10)
		io.ReadFull(cli, rep)
		if rep[1] != 0x02 {
			t.Fatalf("got reply 0x%02x, want 0x02", rep[1])
		}
		<-done
	})

	t.Run("RFC 1929 rejects wrong password", func(t *testing.T) {
		srv, cli := net.Pipe()
		defer cli.Close()
		wrapped := &pipeAddrConn{
			Conn:   srv,
			local:  &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1080},
			remote: &net.TCPAddr{IP: net.ParseIP("192.168.1.5"), Port: 50001},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleSocksConnection(wrapped)
		}()

		cli.SetDeadline(time.Now().Add(2 * time.Second))
		cli.Write([]byte{0x05, 0x01, 0x02})
		m := make([]byte, 2)
		io.ReadFull(cli, m)
		authPkt := append([]byte{0x01, 5}, []byte("alice")...)
		authPkt = append(authPkt, 5)
		authPkt = append(authPkt, []byte("wrong")...)
		cli.Write(authPkt)
		ap := make([]byte, 2)
		if _, err := io.ReadFull(cli, ap); err != nil || ap[0] != 0x01 || ap[1] != 0x01 {
			t.Fatalf("auth reply = %v, err = %v, want {1, 1}", ap, err)
		}
		<-done
	})

	t.Run("IPv6 allowedClient skips user/pass", func(t *testing.T) {
		srv, cli := net.Pipe()
		defer cli.Close()
		wrapped := &pipeAddrConn{
			Conn:   srv,
			local:  &net.TCPAddr{IP: net.ParseIP("::1"), Port: 1080},
			remote: &net.TCPAddr{IP: net.ParseIP("2001:db8::42"), Port: 50002},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleSocksConnection(wrapped)
		}()

		cli.SetDeadline(time.Now().Add(2 * time.Second))
		cli.Write([]byte{0x05, 0x01, 0x00})
		m := make([]byte, 2)
		if _, err := io.ReadFull(cli, m); err != nil || m[0] != 0x05 || m[1] != 0x00 {
			t.Fatalf("expected no-auth 0x00 for allowed IPv6 client, got %v err=%v", m, err)
		}
		cli.Close()
		<-done
	})

	t.Run("non-allowed IPv6 cannot bypass auth", func(t *testing.T) {
		srv, cli := net.Pipe()
		defer cli.Close()
		wrapped := &pipeAddrConn{
			Conn:   srv,
			local:  &net.TCPAddr{IP: net.ParseIP("::1"), Port: 1080},
			remote: &net.TCPAddr{IP: net.ParseIP("2001:db9::42"), Port: 50003},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleSocksConnection(wrapped)
		}()

		cli.SetDeadline(time.Now().Add(2 * time.Second))
		cli.Write([]byte{0x05, 0x01, 0x00}) // only offers no-auth
		m := make([]byte, 2)
		if _, err := io.ReadFull(cli, m); err != nil || m[0] != 0x05 || m[1] != 0xFF {
			t.Fatalf("expected 0xFF rejection for non-allowed IPv6 client, got %v err=%v", m, err)
		}
		<-done
	})
}

type mockParentPoolForRetry struct {
	dial func(*URL) (net.Conn, error)
}

func (m *mockParentPoolForRetry) add(ParentProxy) {}
func (m *mockParentPoolForRetry) empty() bool     { return false }
func (m *mockParentPoolForRetry) connect(u *URL) (net.Conn, error) {
	return m.dial(u)
}
func (m *mockParentPoolForRetry) associateUDP() (*socksUDPAssoc, error) {
	return nil, errors.New("udp associate not mocked")
}
func (m *mockParentPoolForRetry) resetFailures() {}

type resetDirectConn struct {
	net.Conn
}

func (r *resetDirectConn) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	if err != nil {
		return n, &net.OpError{Op: "read", Err: syscall.ECONNRESET}
	}
	return n, nil
}

func TestSocksPipePostConnectGFWRetry(t *testing.T) {
	origParent := parentProxy
	origSS := siteStat
	defer func() {
		parentProxy = origParent
		siteStat = origSS
	}()

	siteStat = newSiteStat()
	parentSrv, parentCli := net.Pipe()
	defer parentCli.Close()

	parentProxy = &mockParentPoolForRetry{
		dial: func(u *URL) (net.Conn, error) {
			return socksConn{Conn: parentSrv, parent: newSocksParent("mock:1080")}, nil
		},
	}

	// Client <-> SOCKS5 server pipe
	cliApp, cliProxySide := net.Pipe()
	defer cliApp.Close()

	// Simulated blocked direct server pipe (reads ClientHello, then resets)
	directProxySide, directRemoteSide := net.Pipe()

	url, _ := ParseRequestURI("https://blocked-sni.example.com:443")
	siteInfo := siteStat.GetVisitCnt(url)
	sv := newServerConn(directConn{&resetDirectConn{directProxySide}}, url.HostPort, siteInfo)

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		relaySocksWithRetry(cliProxySide, url, siteInfo, sv)
	}()

	// Handle direct side: read ClientHello then close (triggers ECONNRESET)
	go func() {
		buf := make([]byte, 64)
		directRemoteSide.Read(buf)
		directRemoteSide.Close()
	}()

	// Handle parent proxy side: receive replayed ClientHello and send response
	parentGot := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		n, _ := parentCli.Read(buf)
		parentGot <- string(buf[:n])
		parentCli.Write([]byte("SERVER-TLS-OK"))
		parentCli.Close()
	}()

	cliApp.SetDeadline(time.Now().Add(5 * time.Second))
	clientHello := sampleTLSClientHello()
	if _, err := cliApp.Write(clientHello); err != nil {
		t.Fatalf("client write failed: %v", err)
	}

	resp := make([]byte, 64)
	n, err := cliApp.Read(resp)
	if err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	if string(resp[:n]) != "SERVER-TLS-OK" {
		t.Fatalf("got %q, want SERVER-TLS-OK", string(resp[:n]))
	}
	if got := <-parentGot; !bytes.Equal([]byte(got), clientHello) {
		t.Fatalf("parent proxy got %q, want %q", got, string(clientHello))
	}
	if !siteInfo.AsTempBlocked() {
		t.Error("expected siteInfo to be marked TempBlocked after post-connect RST")
	}

	cliApp.Close()
	<-relayDone
}

type halfClosePipeConn struct {
	net.Conn
}

func (c halfClosePipeConn) CloseWrite() error {
	// Return nil without closing peer to mimic TCP FIN (half-open): read side stays open.
	return nil
}

func TestRelayBidirectionalHalfCloseDrainTimeout(t *testing.T) {
	origDrain := socksHalfCloseDrainTimeout
	defer func() { socksHalfCloseDrainTimeout = origDrain }()
	socksHalfCloseDrainTimeout = 50 * time.Millisecond

	cliApp, cliProxy := net.Pipe()
	srvProxy, srvRemote := net.Pipe()
	defer cliApp.Close()
	defer srvRemote.Close()

	sv := newServerConn(halfClosePipeConn{Conn: srvProxy}, "halfclose.test:443", &VisitCnt{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayBidirectional(halfClosePipeConn{Conn: cliProxy}, sv)
	}()

	// Client initiates close without remote ever closing its write half.
	cliApp.Close()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("relayBidirectional leaked goroutine/socket when peer stayed half-open")
	}
}
