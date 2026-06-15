package main

import (
	"errors"
	"io"
	"net"
	"strconv"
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
