package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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

func TestUDPAllowedPort(t *testing.T) {
	origConfig := config
	defer func() { config = origConfig }()

	// Unrestricted by default
	initConfig("")
	for _, p := range []uint16{53, 443, 1900, 3478, 55555} {
		if !isUDPPortAllowed(p) {
			t.Fatalf("expected UDP port %d allowed by default", p)
		}
	}
	if isUDPPortAllowed(0) {
		t.Fatal("expected UDP port 0 rejected")
	}

	// Explicit restriction with single ports and ranges (union across lines)
	parser := configParser{}
	parser.ParseUDPAllowedPort("53, 443")
	parser.ParseUDPAllowedPort("10000-10005, 3478")

	cases := []struct {
		port    uint16
		allowed bool
	}{
		{0, false},
		{22, false},
		{53, true},
		{80, false},
		{443, true},
		{3478, true},
		{9999, false},
		{10000, true},
		{10003, true},
		{10005, true},
		{10006, false},
	}
	for _, tc := range cases {
		if got := isUDPPortAllowed(tc.port); got != tc.allowed {
			t.Errorf("isUDPPortAllowed(%d) = %v, want %v", tc.port, got, tc.allowed)
		}
	}

	// Wildcard / all overrides restriction
	parser.ParseUDPAllowedPort("all")
	if !isUDPPortAllowed(12345) {
		t.Fatal("expected UDP port allowed after udpAllowedPort = all")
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

func TestParseRuleSetConfig(t *testing.T) {
	origConfig := config
	defer func() { config = origConfig }()

	initConfig("/tmp/cow/rc")
	var p configParser
	p.ParseRuleSet("block https://raw.githubusercontent.com/example/ads.srs?v=1")
	p.ParseRuleSet("direct cn.json")
	p.ParseRuleSet("proxy https://mirror.example.com/rules/ads.json srs")
	p.ParseRuleUpdateInterval("12h")
	p.ParseRuleCacheDir("/tmp/cow/custom-rules")

	if len(config.RuleSets) != 3 {
		t.Fatalf("expected 3 ruleSets, got %d", len(config.RuleSets))
	}
	if config.RuleSets[0].Name != "ads" || config.RuleSets[0].Action != RuleActionBlock || !config.RuleSets[0].Remote || config.RuleSets[0].Format != "srs" {
		t.Fatalf("ruleSet[0] unexpected: %+v", config.RuleSets[0])
	}
	if config.RuleSets[1].Name != "cn" || config.RuleSets[1].Action != RuleActionDirect || config.RuleSets[1].Remote || config.RuleSets[1].Format != "json" || config.RuleSets[1].Source != "/tmp/cow/cn.json" {
		t.Fatalf("ruleSet[1] unexpected: %+v", config.RuleSets[1])
	}
	if config.RuleSets[2].Name != "ads-2" || config.RuleSets[2].Action != RuleActionProxy || config.RuleSets[2].Format != "srs" {
		t.Fatalf("ruleSet[2] unexpected: %+v", config.RuleSets[2])
	}
	if config.RuleUpdateInterval != 12*time.Hour {
		t.Fatalf("RuleUpdateInterval = %v, want 12h", config.RuleUpdateInterval)
	}
	if config.RuleCacheDir != "/tmp/cow/custom-rules" {
		t.Fatalf("RuleCacheDir = %q", config.RuleCacheDir)
	}
}

func TestParseNamedProxyAndRuleSetConfig(t *testing.T) {
	origConfig := config
	origListen := listenProxy
	origParent := parentProxy
	defer func() {
		config = origConfig
		listenProxy = origListen
		parentProxy = origParent
		namedParentProxies.reset()
	}()

	for _, tc := range []struct {
		in       string
		wantName string
		wantIdx  int
		wantOK   bool
	}{
		{"proxy", "proxy", 0, true},
		{"PROXY", "proxy", 0, true},
		{"proxy1", "proxy1", 1, true},
		{"Proxy2", "proxy2", 2, true},
		{"proxy10", "proxy10", 10, true},
		{"proxy0", "", 0, false},
		{"proxy01", "", 0, false},
		{"proxy-1", "", 0, false},
		{"proxyx", "", 0, false},
	} {
		name, idx, ok := parseProxyName(tc.in)
		if name != tc.wantName || idx != tc.wantIdx || ok != tc.wantOK {
			t.Fatalf("parseProxyName(%q) = (%q, %d, %v), want (%q, %d, %v)", tc.in, name, idx, ok, tc.wantName, tc.wantIdx, tc.wantOK)
		}
	}

	dir := t.TempDir()
	rcPath := filepath.Join(dir, "rc")
	rcContent := `
listen = http://127.0.0.1:7777
proxy = socks5://127.0.0.1:1080
proxy1 = socks5://127.0.0.1:1081
proxy2 = socks5://user:p@ss@127.0.0.1:1082
ruleSet = proxy https://example.com/a.srs
ruleSet = proxy1 https://example.com/b.srs
ruleSet = proxy2 https://example.com/c.json
`
	if err := os.WriteFile(rcPath, []byte(rcContent), 0644); err != nil {
		t.Fatalf("write rc: %v", err)
	}

	initConfig(rcPath)
	listenProxy = nil
	parentProxy = &backupParentPool{}
	namedParentProxies.reset()

	parseConfig(rcPath, &Config{})

	bp, ok := parentProxy.(*backupParentPool)
	if !ok || len(bp.parent) != 1 || bp.parent[0].getServer() != "127.0.0.1:1080" {
		t.Fatalf("unexpected default parent pool: %+v", bp)
	}
	if p1 := namedParentProxies.get("proxy1"); p1 == nil || p1.getServer() != "127.0.0.1:1081" {
		t.Fatalf("unexpected proxy1: %+v", p1)
	}
	if p2 := namedParentProxies.get("proxy2"); p2 == nil || p2.getServer() != "127.0.0.1:1082" {
		t.Fatalf("unexpected proxy2: %+v", p2)
	} else if sp, ok := p2.ParentProxy.(*socksParent); !ok || sp.name != "proxy2" || sp.user != "user" || sp.passwd != "p@ss" {
		t.Fatalf("unexpected proxy2 socks details: %+v", sp)
	}
	if len(config.RuleSets) != 3 ||
		config.RuleSets[0].Action != "proxy" ||
		config.RuleSets[1].Action != "proxy1" ||
		config.RuleSets[2].Action != "proxy2" {
		t.Fatalf("unexpected parsed ruleSets: %+v", config.RuleSets)
	}
}

func TestRedactProxyURL(t *testing.T) {
	if got := redactProxyURL("socks5://alice:secret@1.2.3.4:1080"); got != "socks5://***@1.2.3.4:1080" {
		t.Fatalf("got %q", got)
	}
	if got := redactProxyURL("socks5://1.2.3.4:1080"); got != "socks5://1.2.3.4:1080" {
		t.Fatalf("got %q", got)
	}
	if got := redactProxyURL("user:p@ss@host:1080"); got != "***@host:1080" {
		t.Fatalf("got %q", got)
	}
}
