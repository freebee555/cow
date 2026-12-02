package main

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func sampleTLSClientHello() []byte {
	return []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}
}

func sampleTLSServerHello() []byte {
	return []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00}
}

func sampleTLSFatalAlert(desc byte) []byte {
	return []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, desc}
}

func TestTLSDetectHelpers(t *testing.T) {
	if !isTLSClientHello(sampleTLSClientHello()) {
		t.Fatal("expected sampleTLSClientHello to be detected")
	}
	if isTLSClientHello([]byte("SSH-2.0-OpenSSH_9.0\r\n")) {
		t.Fatal("SSH banner should not match TLS ClientHello")
	}
	if isTLSClientHello([]byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02}) {
		t.Fatal("ServerHello should not match ClientHello")
	}

	if hijacked, _ := detectTLSHijackServerReply(sampleTLSServerHello()); hijacked {
		t.Fatal("valid TLS ServerHello should not be flagged as hijack")
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"HTTP 302 hijack", []byte("HTTP/1.1 302 Found\r\nLocation: http://block\r\n\r\n")},
		{"HTML block page", []byte("<html><body>Blocked</body></html>")},
		{"TLS fatal alert", sampleTLSFatalAlert(112)},
		{"Non-TLS record", []byte{0x17, 0x03, 0x03, 0x00, 0x01}},
	} {
		if hijacked, reason := detectTLSHijackServerReply(tc.data); !hijacked || reason == "" {
			t.Errorf("%s: expected hijacked=true with reason, got (%v, %q)", tc.name, hijacked, reason)
		}
	}

	if ok, desc := detectTLSClientCertAlert(sampleTLSFatalAlert(48)); !ok || desc != 48 {
		t.Fatalf("expected unknown_ca alert 48 detected, got (%v, %d)", ok, desc)
	}
	// close_notify (0) is normal shutdown, must NOT be treated as cert hijack
	if ok, _ := detectTLSClientCertAlert(sampleTLSFatalAlert(0)); ok {
		t.Fatal("close_notify alert should not trigger cert alert detection")
	}
}

func TestSocksTLSHijackAutoRetry(t *testing.T) {
	cases := []struct {
		name        string
		directReply []byte // nil means immediate EOF
	}{
		{"plaintext HTTP hijack", []byte("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\n\r\n")},
		{"TLS server fatal alert", sampleTLSFatalAlert(112)},
		{"immediate direct EOF", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origParent := parentProxy
			origSS := siteStat
			origConfig := config
			defer func() {
				parentProxy = origParent
				siteStat = origSS
				config = origConfig
			}()

			initConfig("")
			siteStat = newSiteStat()

			parentSrv, parentCli := net.Pipe()
			defer parentCli.Close()
			parentProxy = &mockParentPoolForRetry{
				dial: func(u *URL) (net.Conn, error) {
					return socksConn{Conn: parentSrv, parent: newSocksParent("mock:1080")}, nil
				},
			}

			cliApp, cliProxySide := net.Pipe()
			defer cliApp.Close()
			directProxySide, directRemote := net.Pipe()

			u, _ := ParseRequestURI("https://hijacked.example.com:443")
			si := siteStat.GetVisitCnt(u)
			sv := newServerConn(directConn{directProxySide}, u.HostPort, si)

			relayDone := make(chan struct{})
			go func() {
				defer close(relayDone)
				relaySocksWithRetry(cliProxySide, u, si, sv)
			}()

			// Direct side reads ClientHello, then injects hijack payload (or closes on nil).
			go func() {
				buf := make([]byte, 64)
				directRemote.Read(buf)
				if tc.directReply != nil {
					directRemote.Write(tc.directReply)
				}
				directRemote.Close()
			}()

			// Parent receives replayed ClientHello and returns valid ServerHello.
			parentGot := make(chan []byte, 1)
			go func() {
				buf := make([]byte, 64)
				n, _ := parentCli.Read(buf)
				cp := append([]byte(nil), buf[:n]...)
				parentGot <- cp
				parentCli.Write(sampleTLSServerHello())
				parentCli.Close()
			}()

			cliApp.SetDeadline(time.Now().Add(3 * time.Second))
			hello := sampleTLSClientHello()
			if _, err := cliApp.Write(hello); err != nil {
				t.Fatalf("client write: %v", err)
			}

			resp := make([]byte, 64)
			n, err := cliApp.Read(resp)
			if err != nil {
				t.Fatalf("client read: %v", err)
			}
			// Crucial: client must NEVER receive the hijacked HTTP/Alert bytes, only the parent's ServerHello.
			if !bytes.Equal(resp[:n], sampleTLSServerHello()) {
				t.Fatalf("client got %x, want ServerHello %x", resp[:n], sampleTLSServerHello())
			}
			if got := <-parentGot; !bytes.Equal(got, hello) {
				t.Fatalf("parent got %x, want ClientHello %x", got, hello)
			}
			if !si.AsTempBlocked() {
				t.Error("expected site marked TempBlocked")
			}

			cliApp.Close()
			<-relayDone
		})
	}
}

func TestHTTPConnectTLSHijackAndClientCertAlert(t *testing.T) {
	t.Run("HTTP CONNECT intercepts plaintext hijack and retries via parent", func(t *testing.T) {
		origParent := parentProxy
		origSS := siteStat
		origConfig := config
		defer func() {
			parentProxy = origParent
			siteStat = origSS
			config = origConfig
		}()

		initConfig("")
		siteStat = newSiteStat()
		parentProxy = &backupParentPool{
			parent: []ParentWithFail{{ParentProxy: newSocksParent("mock:1080")}},
		}

		cliApp, cliProxySide := net.Pipe()
		defer cliApp.Close()
		directProxySide, directRemote := net.Pipe()
		parentSrv, parentCli := net.Pipe()
		defer parentCli.Close()

		u, _ := ParseRequestURI("https://mitm.example.com:443")
		si := siteStat.GetVisitCnt(u)
		var r Request
		r.reset()
		r.Method = "CONNECT"
		r.URL = u
		r.isConnect = true
		defer r.releaseBuf()
		r.tryOnce() // tryCnt == 1

		cc := newClientConn(cliProxySide, newHttpProxy("127.0.0.1:7777", ""))
		sv := newServerConn(directConn{directProxySide}, u.HostPort, si)

		go func() {
			buf := make([]byte, 64)
			directRemote.Read(buf)
			directRemote.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
			directRemote.Close()
		}()

		cliApp.SetDeadline(time.Now().Add(3 * time.Second))
		errCh := make(chan error, 1)
		go func() {
			errCh <- sv.doConnect(&r, cc)
		}()

		// Read 200 Tunnel established
		est := make([]byte, len(connEstablished))
		if _, err := io.ReadFull(cliApp, est); err != nil {
			t.Fatalf("read 200 established: %v", err)
		}

		// Send TLS ClientHello
		hello := sampleTLSClientHello()
		if _, err := cliApp.Write(hello); err != nil {
			t.Fatalf("write ClientHello: %v", err)
		}

		// doConnect must return RetryError without leaking 403 to client!
		err := <-errCh
		if !isErrRetry(err) {
			t.Fatalf("expected RetryError, got %v", err)
		}
		if !si.AsTempBlocked() {
			t.Fatal("expected site marked TempBlocked")
		}

		// Now simulate retry over parent proxy
		r.tryOnce()
		sv2 := newServerConn(socksConn{Conn: parentSrv, parent: newSocksParent("mock:1080")}, u.HostPort, si)

		parentGot := make(chan []byte, 1)
		go func() {
			buf := make([]byte, 64)
			n, _ := parentCli.Read(buf)
			parentGot <- append([]byte(nil), buf[:n]...)
			parentCli.Write(sampleTLSServerHello())
			parentCli.Close()
		}()

		errCh2 := make(chan error, 1)
		go func() {
			errCh2 <- sv2.doConnect(&r, cc)
		}()

		resp := make([]byte, 64)
		n, err := cliApp.Read(resp)
		if err != nil {
			t.Fatalf("read ServerHello on retry: %v", err)
		}
		if !bytes.Equal(resp[:n], sampleTLSServerHello()) {
			t.Fatalf("got %x, want ServerHello", resp[:n])
		}
		if got := <-parentGot; !bytes.Equal(got, hello) {
			t.Fatalf("parent got %x, want ClientHello", got)
		}
		cliApp.Close()
		<-errCh2
	})

	t.Run("Client TLS fatal cert alert marks TempBlocked", func(t *testing.T) {
		origParent := parentProxy
		origSS := siteStat
		origConfig := config
		defer func() {
			parentProxy = origParent
			siteStat = origSS
			config = origConfig
		}()

		initConfig("")
		siteStat = newSiteStat()
		parentProxy = &backupParentPool{
			parent: []ParentWithFail{{ParentProxy: newSocksParent("127.0.0.1:1080")}},
		}

		cliApp, cliProxySide := net.Pipe()
		defer cliApp.Close()
		directProxySide, directRemote := net.Pipe()

		u, _ := ParseRequestURI("https://fake-ca.example.com:443")
		si := siteStat.GetVisitCnt(u)
		sv := newServerConn(directConn{directProxySide}, u.HostPort, si)

		done := make(chan struct{})
		go func() {
			defer close(done)
			relaySocksWithRetry(cliProxySide, u, si, sv)
		}()

		go func() {
			buf := make([]byte, 64)
			directRemote.Read(buf)                     // ClientHello
			directRemote.Write(sampleTLSServerHello()) // Forged ServerHello+cert
			directRemote.Read(buf)                     // Client fatal cert alert
			directRemote.Close()
		}()

		cliApp.SetDeadline(time.Now().Add(3 * time.Second))
		cliApp.Write(sampleTLSClientHello())
		buf := make([]byte, 64)
		if _, err := cliApp.Read(buf); err != nil {
			t.Fatalf("read ServerHello: %v", err)
		}
		// Client rejects forged cert with unknown_ca (48)
		cliApp.Write(sampleTLSFatalAlert(48))
		cliApp.Close()
		<-done

		if !si.AsTempBlocked() {
			t.Fatal("expected client fatal cert alert to mark site TempBlocked")
		}
	})

	t.Run("Non-TLS SSH traffic does not trigger TLS hijack retry", func(t *testing.T) {
		origParent := parentProxy
		origSS := siteStat
		origConfig := config
		defer func() {
			parentProxy = origParent
			siteStat = origSS
			config = origConfig
		}()

		initConfig("")
		siteStat = newSiteStat()
		parentProxy = &backupParentPool{
			parent: []ParentWithFail{{ParentProxy: newSocksParent("127.0.0.1:1080")}},
		}

		cliApp, cliProxySide := net.Pipe()
		defer cliApp.Close()
		directProxySide, directRemote := net.Pipe()

		u, _ := ParseRequestURI("ssh.example.com:22")
		si := siteStat.GetVisitCnt(u)
		sv := newServerConn(directConn{directProxySide}, u.HostPort, si)

		done := make(chan struct{})
		go func() {
			defer close(done)
			relaySocksWithRetry(cliProxySide, u, si, sv)
		}()

		go func() {
			buf := make([]byte, 64)
			directRemote.Read(buf)
			directRemote.Write([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
			directRemote.Close()
		}()

		cliApp.SetDeadline(time.Now().Add(3 * time.Second))
		cliApp.Write([]byte("SSH-2.0-Client\r\n"))
		buf := make([]byte, 64)
		n, err := cliApp.Read(buf)
		if err != nil || string(buf[:n]) != "SSH-2.0-OpenSSH_9.0\r\n" {
			t.Fatalf("expected normal SSH banner passthrough, got %q err=%v", string(buf[:n]), err)
		}
		cliApp.Close()
		<-done

		if si.AsTempBlocked() {
			t.Fatal("SSH traffic must not be marked TempBlocked")
		}
	})
}

func TestTLSReplay0RTTAndSegmentedSniffing(t *testing.T) {
	hello := sampleTLSClientHello()
	if !isSafeReplayableTLSClientHello(hello) {
		t.Fatal("expected pure ClientHello to be replay-safe")
	}

	// TLS 1.3 middlebox compatibility ChangeCipherSpec record after ClientHello is safe
	helloPlusCCS := append(append([]byte(nil), hello...), 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	if !isSafeReplayableTLSClientHello(helloPlusCCS) {
		t.Fatal("expected ClientHello + ChangeCipherSpec to be replay-safe")
	}

	// ClientHello + TLS 0-RTT Application Data (0x17) must NEVER be replayed
	helloPlus0RTT := append(append([]byte(nil), hello...), 0x17, 0x03, 0x03, 0x00, 0x05, 'a', 'b', 'c', 'd', 'e')
	if isSafeReplayableTLSClientHello(helloPlus0RTT) {
		t.Fatal("expected ClientHello followed by 0-RTT AppData (0x17) to be rejected")
	}

	// ClientHello + incomplete trailing record header must be rejected
	helloPlusPartial := append(append([]byte(nil), hello...), 0x17, 0x03)
	if isSafeReplayableTLSClientHello(helloPlusPartial) {
		t.Fatal("expected ClientHello followed by trailing partial record header to be rejected")
	}

	// Segmented prefix sniffing (2 bytes + 4 bytes) confirms TLS ClientHello
	var sniffer tlsPrefixSniffer
	confirmed, nonTLS := sniffer.Feed(hello[:2])
	if confirmed || nonTLS || sniffer.decided {
		t.Fatalf("expected needMore after 2 bytes, got confirmed=%v nonTLS=%v decided=%v", confirmed, nonTLS, sniffer.decided)
	}
	confirmed, nonTLS = sniffer.Feed(hello[2:6])
	if !confirmed || nonTLS || !sniffer.decided || !sniffer.isTLS {
		t.Fatalf("expected TLS ClientHello confirmed after 6 bytes, got confirmed=%v nonTLS=%v", confirmed, nonTLS)
	}

	var nonTLSSniffer tlsPrefixSniffer
	confirmed, nonTLS = nonTLSSniffer.Feed([]byte("GET / HTTP/1.1\r\n"))
	if confirmed || !nonTLS || !nonTLSSniffer.decided || nonTLSSniffer.isTLS {
		t.Fatal("expected immediate non-TLS classification for HTTP payload")
	}
}
