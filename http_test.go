package main

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestParseRequestURI(t *testing.T) {
	var testData = []struct {
		rawurl string
		url    *URL
	}{
		// I'm really tired of typing google.com ...
		{"http://www.g.com", &URL{"www.g.com:80", "www.g.com", "80", "g.com", ""}},
		{"http://plus.g.com/", &URL{"plus.g.com:80", "plus.g.com", "80", "g.com", "/"}},
		{"https://g.com:80", &URL{"g.com:80", "g.com", "80", "g.com", ""}},
		{"http://mail.g.com:80/", &URL{"mail.g.com:80", "mail.g.com", "80", "g.com", "/"}},
		{"http://g.com:80/ncr", &URL{"g.com:80", "g.com", "80", "g.com", "/ncr"}},
		{"https://g.com/ncr/tree", &URL{"g.com:443", "g.com", "443", "g.com", "/ncr/tree"}},
		{"www.g.com.hk:80/", &URL{"www.g.com.hk:80", "www.g.com.hk", "80", "g.com.hk", "/"}},
		{"g.com.jp:80", &URL{"g.com.jp:80", "g.com.jp", "80", "g.com.jp", ""}},
		{"g.com", &URL{"g.com:80", "g.com", "80", "g.com", ""}},
		{"g.com:8000/ncr", &URL{"g.com:8000", "g.com", "8000", "g.com", "/ncr"}},
		{"g.com/ncr/tree", &URL{"g.com:80", "g.com", "80", "g.com", "/ncr/tree"}},
		{"simplehost", &URL{"simplehost:80", "simplehost", "80", "", ""}},
		{"simplehost:8080", &URL{"simplehost:8080", "simplehost", "8080", "", ""}},
		{"192.168.1.1:8080/", &URL{"192.168.1.1:8080", "192.168.1.1", "8080", "", "/"}},
		{"/helloworld", &URL{"", "", "", "", "/helloworld"}},
	}
	for _, td := range testData {
		url, err := ParseRequestURI(td.rawurl)
		if url == nil {
			if err == nil {
				t.Error("nil URL must report error")
			}
			if td.url != nil {
				t.Error(td.rawurl, "should not report error")
			}
			continue
		}
		if err != nil {
			t.Error(td.rawurl, "non nil URL should not report error")
		}
		if url.HostPort != td.url.HostPort {
			t.Error(td.rawurl, "parsed hostPort wrong:", td.url.HostPort, "got", url.HostPort)
		}
		if url.Host != td.url.Host {
			t.Error(td.rawurl, "parsed host wrong:", td.url.Host, "got", url.Host)
		}
		if url.Port != td.url.Port {
			t.Error(td.rawurl, "parsed port wrong:", td.url.Port, "got", url.Port)
		}
		if url.Domain != td.url.Domain {
			t.Error(td.rawurl, "parsed domain wrong:", td.url.Domain, "got", url.Domain)
		}
		if url.Path != td.url.Path {
			t.Error(td.rawurl, "parsed path wrong:", td.url.Path, "got", url.Path)
		}
	}
}

func TestParseHeader(t *testing.T) {
	var testData = []struct {
		raw    string
		newraw string
		header *Header
	}{
		{"content-length: 64\r\nConnection: keep-alive\r\n\r\n",
			"content-length: 64\r\n",
			&Header{ContLen: 64, Chunking: false, ConnectionKeepAlive: true}},
		{"Connection: keep-alive\r\nKeep-Alive: timeout=10\r\nTransfer-Encoding: chunked\r\nTE: trailers\r\n\r\n",
			"",
			&Header{ContLen: -1, Chunking: true, ConnectionKeepAlive: true,
				KeepAlive: 10 * time.Second}},
		{"Connection:\r\n keep-alive\r\nKeep-Alive: max=5,\r\n timeout=10\r\n\r\n",
			"",
			&Header{ContLen: -1, Chunking: false, ConnectionKeepAlive: true,
				KeepAlive: 10 * time.Second}},
		{"Connection: \r\n close\r\nLong: line\r\n continued\r\n\tagain\r\n\r\n",
			"Long: line continued again\r\n",
			&Header{ContLen: -1, Chunking: false, ConnectionKeepAlive: false}},
	}
	for _, td := range testData {
		var h Header
		var newraw bytes.Buffer
		h.parseHeader(bufio.NewReader(strings.NewReader(td.raw)), &newraw, nil)
		if h.ContLen != td.header.ContLen {
			t.Errorf("%q parsed content length wrong, should be %d, get %d\n",
				td.raw, td.header.ContLen, h.ContLen)
		}
		if h.Chunking != td.header.Chunking {
			t.Errorf("%q parsed chunking wrong, should be %t, get %t\n",
				td.raw, td.header.Chunking, h.Chunking)
		}
		if h.ConnectionKeepAlive != td.header.ConnectionKeepAlive {
			t.Errorf("%q parsed connection wrong, should be %v, get %v\n",
				td.raw, td.header.ConnectionKeepAlive, h.ConnectionKeepAlive)
		}
		if h.KeepAlive != td.header.KeepAlive {
			t.Errorf("%q parsed keep alive wrong, should be %v, get %v\n",
				td.raw, td.header.KeepAlive, h.KeepAlive)
		}
		if newraw.String() != td.newraw {
			t.Errorf("%q parsed raw wrong\nshould be: %q\ngot: %q\n",
				td.raw, td.newraw, newraw.Bytes())
		}
	}
}

func TestParseRequestURIEdgeCases(t *testing.T) {
	if _, err := ParseRequestURI(""); err == nil {
		t.Error("expected error for empty URI")
	}
	u, err := ParseRequestURI("http://[2001:4860:4860::8888]/test")
	if err != nil {
		t.Fatalf("unexpected error parsing IPv6 URI: %v", err)
	}
	if u.Host != "2001:4860:4860::8888" || u.Port != "80" || u.Domain != "2001:4860:4860::8888" {
		t.Errorf("unexpected IPv6 URL parse result: %+v", u)
	}
}

func TestParseRequestSmugglingAndInvalidHeaders(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"CL+TE", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"},
		{"conflicting CL", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n"},
		{"negative CL", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: -1\r\n\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cc := &clientConn{
				bufRd: getBufioReader(strings.NewReader(tc.raw)),
			}
			// use dummy conn for deadline calls via net.Pipe
			srv, cli := makeDummyPipeConn()
			defer srv.Close()
			defer cli.Close()
			cc.Conn = srv
			cc.bufRd = getBufioReader(strings.NewReader(tc.raw))
			defer putBufioReader(cc.bufRd)

			var r Request
			defer r.releaseBuf()
			if err := parseRequest(cc, &r); err == nil {
				t.Errorf("%s: expected error, got nil", tc.name)
			}
		})
	}
}

func TestParseResponseMalformedStatus(t *testing.T) {
	cases := []string{
		"HTTP/2 200 OK\r\n\r\n",
		"BAD 200\r\n\r\n",
		"HTTP/1.9 200 OK\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
	}
	u, _ := ParseRequestURI("http://example.com/")
	r := &Request{Method: "GET", URL: u}
	for _, raw := range cases {
		srv, cli := makeDummyPipeConn()
		sv := &serverConn{
			Conn:     srv,
			bufRd:    getBufioReader(strings.NewReader(raw)),
			siteInfo: alwaysDirectVisitCnt,
		}
		var rp Response
		err := parseResponse(sv, r, &rp)
		rp.releaseBuf()
		putBufioReader(sv.bufRd)
		srv.Close()
		cli.Close()
		if err == nil {
			t.Errorf("expected error for %q", raw)
		}
	}
}

func TestSendErrorPageXSS(t *testing.T) {
	var buf bytes.Buffer
	u, _ := ParseRequestURI("http://example.com/<script>alert(1)</script>")
	r := &Request{Method: "GET", URL: u}
	msg := genErrMsg(r, nil, "<b>bad</b>")
	sendErrorPage(&buf, statusBadReq, "Bad <script>", msg)
	out := buf.String()
	if strings.Contains(out, "<script>alert(1)</script>") || strings.Contains(out, "<script>") {
		t.Fatalf("XSS payload was not escaped in error page: %s", out)
	}
}

func TestEstimateReqFormat(t *testing.T) {
	req := string(buildEstimateReq("example.com"))
	if !strings.Contains(req, "\r\nUser-Agent: Mozilla/5.0") {
		t.Errorf("estimate request missing valid User-Agent header: %q", req)
	}
}

func TestParseHeaderLimits(t *testing.T) {
	t.Run("rejects excessive header lines", func(t *testing.T) {
		var sb strings.Builder
		for i := 0; i < maxHTTPHeaderLines+1; i++ {
			sb.WriteString("X-Hdr: v\r\n")
		}
		sb.WriteString("\r\n")

		var h Header
		var raw bytes.Buffer
		err := h.parseHeader(bufio.NewReader(strings.NewReader(sb.String())), &raw, nil)
		if err == nil || !strings.Contains(err.Error(), "too large") {
			t.Fatalf("expected header too large error for %d lines, got %v", maxHTTPHeaderLines+1, err)
		}
	})

	t.Run("rejects excessive header bytes", func(t *testing.T) {
		longVal := strings.Repeat("a", 2048)
		var sb strings.Builder
		for i := 0; i < 36; i++ {
			sb.WriteString("X-Big: ")
			sb.WriteString(longVal)
			sb.WriteString("\r\n")
		}
		sb.WriteString("\r\n")

		var h Header
		var raw bytes.Buffer
		err := h.parseHeader(bufio.NewReader(strings.NewReader(sb.String())), &raw, nil)
		if err == nil || !strings.Contains(err.Error(), "too large") {
			t.Fatalf("expected header too large error for > %d bytes, got %v", maxHTTPHeaderBytes, err)
		}
	})

	t.Run("rejects excessive folded continuation header", func(t *testing.T) {
		chunk := strings.Repeat("b", 2048)
		var sb strings.Builder
		sb.WriteString("X-Fold: start\r\n")
		for i := 0; i < 36; i++ {
			sb.WriteString(" ")
			sb.WriteString(chunk)
			sb.WriteString("\r\n")
		}
		sb.WriteString("\r\n")

		var h Header
		var raw bytes.Buffer
		err := h.parseHeader(bufio.NewReader(strings.NewReader(sb.String())), &raw, nil)
		if err == nil || !strings.Contains(err.Error(), "too large") {
			t.Fatalf("expected folded header too large error, got %v", err)
		}
	})
}
