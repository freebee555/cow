package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type httpParent struct {
	name   string
	server string
	user   string
	passwd string
}

type httpConn struct {
	net.Conn
	parent *httpParent
}

func (hc httpConn) String() string {
	if hc.parent == nil {
		return "http proxy"
	}
	return "http proxy " + hc.parent.server
}

func (hc httpConn) CloseWrite() error {
	if cw, ok := hc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("CloseWrite not supported")
}

func newHttpParent(server string) *httpParent {
	return &httpParent{server: server}
}

func newHttpParentWithAuth(server, user, passwd string) *httpParent {
	return &httpParent{server: server, user: user, passwd: passwd}
}

func httpParentLabel(hp *httpParent) string {
	if hp == nil {
		return ""
	}
	if hp.name != "" {
		return hp.name + " (" + hp.server + ")"
	}
	return hp.server
}

func (hp *httpParent) getServer() string {
	return hp.server
}

func (hp *httpParent) genConfig() string {
	if hp.user != "" {
		return fmt.Sprintf("proxy = http://%s:%s@%s", hp.user, hp.passwd, hp.server)
	}
	return fmt.Sprintf("proxy = http://%s", hp.server)
}

var httpParentDialer func(network, address string, timeout time.Duration) (net.Conn, error)

func formatHTTPConnectTarget(u *URL) (string, error) {
	if u == nil || u.Host == "" || u.Port == "" {
		return "", errors.New("http parent: missing target host or port")
	}
	if strings.ContainsAny(u.Host, "\r\n\x00") || strings.ContainsAny(u.Port, "\r\n\x00") {
		return "", errors.New("http parent: invalid control characters in target")
	}
	portNum, err := strconv.Atoi(u.Port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", fmt.Errorf("http parent: invalid target port %q", u.Port)
	}
	host := strings.TrimSuffix(strings.TrimPrefix(u.Host, "["), "]")
	if host == "" {
		return "", errors.New("http parent: empty target host")
	}
	return net.JoinHostPort(host, u.Port), nil
}

func httpParentHandshake(c net.Conn, hp *httpParent, target string) (net.Conn, error) {
	var b strings.Builder
	b.Grow(128 + len(target)*2)
	b.WriteString("CONNECT ")
	b.WriteString(target)
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(target)
	b.WriteString("\r\nProxy-Connection: keep-alive\r\n")
	if hp.user != "" || hp.passwd != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(hp.user + ":" + hp.passwd))
		b.WriteString("Proxy-Authorization: Basic ")
		b.WriteString(cred)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")

	if _, err := io.WriteString(c, b.String()); err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(c, httpBufSize)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("http parent %s (%s) read CONNECT status: %w",
			httpParentLabel(hp), target, err)
	}
	totalBytes := len(statusLine)
	if totalBytes > maxHTTPHeaderBytes {
		return nil, fmt.Errorf("http parent %s (%s) status line too large",
			httpParentLabel(hp), target)
	}

	trimmedStatus := strings.TrimRight(statusLine, "\r\n")
	parts := strings.SplitN(trimmedStatus, " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") {
		return nil, fmt.Errorf("http parent %s (%s) malformed response %q",
			httpParentLabel(hp), target, trimmedStatus)
	}
	code, cerr := strconv.Atoi(parts[1])
	if cerr != nil || code < 200 || code >= 300 {
		return nil, fmt.Errorf("http parent %s (%s) CONNECT rejected: %s",
			httpParentLabel(hp), target, trimmedStatus)
	}

	for {
		line, herr := br.ReadString('\n')
		if herr != nil {
			return nil, fmt.Errorf("http parent %s (%s) read CONNECT headers: %w",
				httpParentLabel(hp), target, herr)
		}
		totalBytes += len(line)
		if totalBytes > maxHTTPHeaderBytes {
			return nil, fmt.Errorf("http parent %s (%s) CONNECT response headers exceed limit",
				httpParentLabel(hp), target)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	if buffered := br.Buffered(); buffered > 0 {
		extra := make([]byte, buffered)
		if _, err := io.ReadFull(br, extra); err != nil {
			return nil, err
		}
		return &prefixConn{Conn: c, prefix: extra}, nil
	}
	return c, nil
}

func (hp *httpParent) connectContext(ctx context.Context, url *URL) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	target, err := formatHTTPConnectTarget(url)
	if err != nil {
		return nil, err
	}

	dialTO := getDialTimeout()
	if dialTO < defaultDialTimeout {
		dialTO = defaultDialTimeout
	}
	readTO := getReadTimeout()
	if readTO < defaultReadTimeout {
		readTO = defaultReadTimeout
	}

	var c net.Conn
	if httpParentDialer != nil {
		c, err = httpParentDialer("tcp", hp.server, dialTO)
	} else {
		c, err = newOutboundDialer(dialTO).DialContext(ctx, "tcp", hp.server)
	}
	if err != nil {
		if ctx.Err() == nil {
			faultStore.Record("upstream-http", target, httpParentLabel(hp), err.Error())
			errl.Printf("can't connect to http parent %s for %s: %v\n",
				httpParentLabel(hp), target, err)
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
	wrappedConn, err := httpParentHandshake(c, hp, target)
	stopCancel()
	if err != nil {
		c.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		faultStore.Record("upstream-http", target, httpParentLabel(hp), err.Error())
		errl.Println(err)
		return nil, err
	}
	if ctx.Err() != nil {
		c.Close()
		return nil, ctx.Err()
	}
	if err := c.SetDeadline(zeroTime); err != nil {
		c.Close()
		return nil, err
	}
	enableTCPKeepAlive(c)
	debug.Println("connected to:", target, "via http proxy:", httpParentLabel(hp))
	return httpConn{Conn: wrappedConn, parent: hp}, nil
}

func (hp *httpParent) connect(url *URL) (net.Conn, error) {
	return hp.connectContext(context.Background(), url)
}
