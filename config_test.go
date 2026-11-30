package main

import (
	"testing"
)

func TestParseListen(t *testing.T) {
	origListen := listenProxy
	defer func() { listenProxy = origListen }()
	listenProxy = nil

	parser := configParser{}
	parser.ParseListen("http://127.0.0.1:8888")

	hp, ok := listenProxy[0].(*httpProxy)
	if !ok {
		t.Fatal("listen http proxy type wrong")
	}
	if hp.addr != "127.0.0.1:8888" {
		t.Error("listen http server address parse error")
	}

	parser.ParseListen("http://127.0.0.1:8888 1.2.3.4:5678")
	hp, ok = listenProxy[1].(*httpProxy)
	if !ok || hp.addrInPAC != "1.2.3.4:5678" {
		t.Error("listen http addrInPAC parse error")
	}

	parser.ParseListen("socks5://127.0.0.1:1080")
	sp, ok := listenProxy[2].(*socksProxy)
	if !ok {
		t.Fatal("listen socks5 proxy type wrong")
	}
	if sp.addr != "127.0.0.1:1080" {
		t.Errorf("listen socks5 addr = %q, want 127.0.0.1:1080", sp.addr)
	}

	parser.ParseListen("mixed://127.0.0.1:7777 1.2.3.4:5678")
	mp, ok := listenProxy[3].(*mixedProxy)
	if !ok {
		t.Fatal("listen mixed proxy type wrong")
	}
	if mp.Addr() != "127.0.0.1:7777" || mp.hp.addrInPAC != "1.2.3.4:5678" {
		t.Errorf("listen mixed parsed = (%q, %q)", mp.Addr(), mp.hp.addrInPAC)
	}
}

func TestTunnelAllowedPort(t *testing.T) {
	origConfig := config
	defer func() { config = origConfig }()

	initConfig("")
	parser := configParser{}
	parser.ParseTunnelAllowedPort("1, 2, 3, 4, 5")
	parser.ParseTunnelAllowedPort("6")
	parser.ParseTunnelAllowedPort("7")
	parser.ParseTunnelAllowedPort("8")

	testData := []struct {
		port    string
		allowed bool
	}{
		{"80", true}, // default allowd ports
		{"443", true},
		{"1", true},
		{"3", true},
		{"5", true},
		{"7", true},
		{"8080", false},
		{"8388", false},
	}

	for _, td := range testData {
		allowed := config.TunnelAllowedPort[td.port]
		if allowed != td.allowed {
			t.Errorf("port %s allowed %v, got %v\n", td.port, td.allowed, allowed)
		}
	}
}

func TestParseProxy(t *testing.T) {
	origParent := parentProxy
	defer func() { parentProxy = origParent }()
	parentProxy = &backupParentPool{}

	pool, ok := parentProxy.(*backupParentPool)
	if !ok {
		t.Fatal("parentPool by default should be backup pool")
	}
	cnt := -1

	var parser configParser

	parser.ParseProxy("socks5://127.0.0.1:1080")
	cnt++
	sp, ok := pool.parent[cnt].ParentProxy.(*socksParent)
	if !ok {
		t.Fatal("socks proxy parsed not as socksParent")
	}
	if sp.server != "127.0.0.1:1080" || sp.user != "" || sp.passwd != "" {
		t.Error("socks server address wrong, got:", sp.server)
	}

	parser.ParseProxy("socks5://alice:p@ss:word@127.0.0.1:1081")
	cnt++
	sp, ok = pool.parent[cnt].ParentProxy.(*socksParent)
	if !ok {
		t.Fatal("socks auth proxy parsed not as socksParent")
	}
	if sp.server != "127.0.0.1:1081" || sp.user != "alice" || sp.passwd != "p@ss:word" {
		t.Errorf("socks auth parse got (%q, %q, %q)", sp.server, sp.user, sp.passwd)
	}
}

func TestParseWebConfig(t *testing.T) {
	origConfig := config
	defer func() { config = origConfig }()

	var parser configParser
	parser.ParseWebAddr("0.0.0.0:7778")
	parser.ParseWebAuth("admin:s3cret:extra")

	if config.WebAddr != "0.0.0.0:7778" {
		t.Errorf("WebAddr = %q, want 0.0.0.0:7778", config.WebAddr)
	}
	if config.WebAuth != "admin:s3cret:extra" {
		t.Errorf("WebAuth = %q, want admin:s3cret:extra", config.WebAuth)
	}
}
