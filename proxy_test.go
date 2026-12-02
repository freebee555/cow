package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func makeDummyPipeConn() (net.Conn, net.Conn) {
	return net.Pipe()
}

func TestSendBodyChunked(t *testing.T) {
	testData := []struct {
		raw  string
		want string // empty means same as raw
	}{
		{"1a; ignore-stuff-here\r\nabcdefghijklmnopqrstuvwxyz\r\n10\r\n1234567890abcdef\r\n0\r\n\r\n", ""},
		{"0\r\n\r\n", ""},
		/*
			{"0\n\r\n", "0\r\n\r\n"}, // test for buggy web servers
			{"1a; ignore-stuff-here\nabcdefghijklmnopqrstuvwxyz\r\n10\n1234567890abcdef\n0\n\n",
				// COW will only sanitize CRLF at chunk ending
				"1a; ignore-stuff-here\nabcdefghijklmnopqrstuvwxyz\r\n10\n1234567890abcdef\r\n0\r\n\r\n"},
		*/
	}

	// supress error log when finding chunk extension
	errl = false
	defer func() {
		errl = true
	}()
	// use different reader buffer size to test for both all buffered and partially buffered chunk
	sizeArr := []int{32, 64, 128}
	for _, size := range sizeArr {
		for _, td := range testData {
			r := bufio.NewReaderSize(strings.NewReader(td.raw), size)
			w := new(bytes.Buffer)

			if err := sendBodyChunked(w, r, size); err != nil {
				t.Fatalf("sent data %q err: %v\n", w.Bytes(), err)
			}
			if td.want == "" {
				if w.String() != td.raw {
					t.Errorf("sendBodyChunked wrong with buf size %d, raw data is:\n%q\ngot:\n%q\n",
						size, td.raw, w.String())
				}
			} else {
				if w.String() != td.want {
					t.Errorf("sendBodyChunked wrong with buf sizwe %d, raw data is:\n%q\nwant:\n%q\ngot :\n%q\n",
						size, td.raw, td.want, w.String())
				}
			}
		}
	}
}

func TestInitSelfListenAddr(t *testing.T) {
	listenProxy = []Proxy{newHttpProxy("0.0.0.0:7777", "")}
	initSelfListenAddr()

	testData := []struct {
		r    Request
		self bool
	}{
		{Request{Header: Header{Host: "google.com:443"}, URL: &URL{}}, false},
		{Request{Header: Header{Host: "localhost"}, URL: &URL{}}, true},
		{Request{Header: Header{Host: "127.0.0.1:7777"}, URL: &URL{}}, true},
		{Request{Header: Header{Host: ""}, URL: &URL{HostPort: "google.com"}}, false},
		{Request{Header: Header{Host: "localhost"}, URL: &URL{HostPort: "google.com"}}, false},
	}

	for _, td := range testData {
		if isSelfRequest(&td.r) != td.self {
			t.Error(td.r.Host, "isSelfRequest should be", td.self)
		}
		if td.self && td.r.URL.Host == "" {
			t.Error("isSelfRequest should set url host", td.r.Header.Host)
		}
	}

	// Another set of listen addr.
	listenProxy = []Proxy{
		newHttpProxy("192.168.1.1:7777", ""),
		newHttpProxy("127.0.0.1:8888", ""),
	}
	initSelfListenAddr()

	testData2 := []struct {
		r    Request
		self bool
	}{
		{Request{Header: Header{Host: "google.com:443"}, URL: &URL{}}, false},
		{Request{Header: Header{Host: "localhost"}, URL: &URL{}}, true},
		{Request{Header: Header{Host: "127.0.0.1:8888"}, URL: &URL{}}, true},
		{Request{Header: Header{Host: "192.168.1.1"}, URL: &URL{}}, true},
		{Request{Header: Header{Host: "192.168.1.2"}, URL: &URL{}}, false},
		{Request{Header: Header{Host: ""}, URL: &URL{HostPort: "google.com"}}, false},
		{Request{Header: Header{Host: "localhost"}, URL: &URL{HostPort: "google.com"}}, false},
	}

	for _, td := range testData2 {
		if isSelfRequest(&td.r) != td.self {
			t.Error(td.r.Host, "isSelfRequest should be", td.self)
		}
		if td.self && td.r.URL.Host == "" {
			t.Error("isSelfRequest should set url host", td.r.Header.Host)
		}
	}
}

func TestSendBodyChunkedStreaming(t *testing.T) {
	pr, pw := io.Pipe()
	outR, outW := io.Pipe()

	errCh := make(chan error, 1)
	go func() {
		br := getBufioReader(pr)
		defer putBufioReader(br)
		err := sendBodyChunked(outW, br, httpBufSize)
		outW.CloseWithError(err)
		errCh <- err
	}()

	// Write a tiny 5-byte chunk WITHOUT closing pw — must stream immediately.
	if _, err := pw.Write([]byte("5\r\nhello\r\n")); err != nil {
		t.Fatal(err)
	}

	gotCh := make(chan string, 1)
	go func() {
		buf := make([]byte, len("5\r\nhello\r\n"))
		io.ReadFull(outR, buf)
		gotCh <- string(buf)
	}()

	select {
	case got := <-gotCh:
		if got != "5\r\nhello\r\n" {
			t.Fatalf("got %q, want %q", got, "5\\r\\nhello\\r\\n")
		}
	case <-time.After(2 * time.Second):
		pw.Close()
		outR.Close()
		t.Fatal("sendBodyChunked blocked waiting for 4096 bytes")
	}

	pw.Write([]byte("0\r\n\r\n"))
	pw.Close()

	rest, _ := io.ReadAll(outR)
	if string(rest) != "0\r\n\r\n" {
		t.Fatalf("got trailing %q, want 0\\r\\n\\r\\n", string(rest))
	}
	if err := <-errCh; err != nil {
		t.Fatalf("sendBodyChunked error: %v", err)
	}
}

func TestSendBodySplitIntoChunk(t *testing.T) {
	br := getBufioReader(strings.NewReader("hello world"))
	defer putBufioReader(br)
	var out bytes.Buffer
	if err := sendBodySplitIntoChunk(&out, br); err != nil {
		t.Fatalf("sendBodySplitIntoChunk error: %v", err)
	}
	want := "b\r\nhello world\r\n0\r\n\r\n"
	if out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
}

func TestPACXSSQuoting(t *testing.T) {
	origSS := siteStat
	defer func() {
		siteStat = origSS
		updateDirectList()
	}()

	ss := newSiteStat()
	ss.vcLock.Lock()
	ss.Vcnt[`evil.com";alert(1);//`] = newVisitCnt(userCnt, 0)
	ss.vcLock.Unlock()
	siteStat = ss
	updateDirectList()

	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()
	cc := &clientConn{
		Conn:  srv,
		proxy: newHttpProxy("127.0.0.1:7777", "127.0.0.1:7777"),
	}
	pacRaw, err := genPAC(cc)
	if err != nil {
		t.Fatalf("genPAC failed: %v", err)
	}
	pacBytes := string(pacRaw)
	if strings.Contains(pacBytes, `"evil.com";alert(1);//"`) {
		t.Fatalf("PAC output did not escape domain string: %s", pacBytes)
	}
	if !strings.Contains(pacBytes, `"evil.com\";alert(1);//"`) {
		t.Fatalf("PAC output missing properly escaped domain: %s", pacBytes)
	}
}
