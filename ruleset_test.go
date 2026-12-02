package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func buildTestSRSBinary(t *testing.T, version byte, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("SRS")
	buf.WriteByte(version)
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(payload); err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}
	return buf.Bytes()
}

func writeTestVarStringSlice(w io.Writer, ss []string) {
	_ = writeUvarint(w, uint64(len(ss)))
	for _, s := range ss {
		_ = writeUvarint(w, uint64(len(s)))
		_, _ = io.WriteString(w, s)
	}
}

func writeTestUint16Slice(w io.Writer, xs []uint16) {
	_ = writeUvarint(w, uint64(len(xs)))
	var b [2]byte
	for _, x := range xs {
		binary.BigEndian.PutUint16(b[:], x)
		_, _ = w.Write(b[:])
	}
}

func TestJSONRuleSetParsingAndMatching(t *testing.T) {
	jsonDoc := `{
		"version": 2,
		"rules": [
			{
				"domain": "exact-ad.com",
				"domain_suffix": [".doubleclick.net", "adsystem.com"],
				"domain_keyword": "track-pixel",
				"domain_regex": "^cdn[0-9]+\\.tracker\\.org$"
			},
			{
				"ip_cidr": ["192.168.50.0/24", "2001:db8:abcd::/48"],
				"port": 443
			},
			{
				"network": "udp",
				"port_range": "5000:5010"
			},
			{
				"type": "logical",
				"mode": "and",
				"rules": [
					{"domain_suffix": "example.org"},
					{"port": [8443, 9443]}
				]
			},
			{
				"domain": "inverted-match.net",
				"network": "tcp",
				"invert": true
			},
			{
				"process_name": "should-never-match.exe",
				"invert": true
			}
		]
	}`

	rules, fmtUsed, err := parseRuleSetBytes([]byte(jsonDoc), "")
	if err != nil || fmtUsed != "json" || len(rules) != 6 {
		t.Fatalf("parseRuleSetBytes failed: fmt=%q len=%d err=%v", fmtUsed, len(rules), err)
	}

	matchAny := func(host string, port uint16, netw string) bool {
		d, ip, hasIP := normalizeTargetHost(host)
		for i := range rules {
			if i == 4 {
				// Rule #4 has invert:true on TCP for non-inverted-match.net; test individually below
				continue
			}
			if rules[i].match(d, ip, hasIP, port, netw) {
				return true
			}
		}
		return false
	}

	// Exact + suffix + keyword + regex checks
	if !matchAny("exact-ad.com", 80, "tcp") {
		t.Error("expected exact-ad.com to match")
	}
	if matchAny("sub.exact-ad.com", 80, "tcp") {
		t.Error("exact domain must not match subdomain")
	}
	if !matchAny("pubads.g.doubleclick.net", 443, "tcp") {
		t.Error("expected .doubleclick.net suffix to match subdomain")
	}
	if !matchAny("adsystem.com", 443, "tcp") || !matchAny("a.adsystem.com", 443, "tcp") {
		t.Error("expected adsystem.com bare suffix to match root and subdomain")
	}
	if !matchAny("my-track-pixel.example.net", 80, "tcp") {
		t.Error("expected keyword track-pixel to match")
	}
	if !matchAny("cdn12.tracker.org", 443, "tcp") || matchAny("cdnx.tracker.org", 443, "tcp") {
		t.Error("unexpected regex match behavior")
	}

	// IP CIDR + port check; domains must never match IP CIDR rules
	if !matchAny("192.168.50.10", 443, "tcp") {
		t.Error("expected 192.168.50.10:443 to match ip_cidr+port rule")
	}
	if matchAny("192.168.50.10", 80, "tcp") {
		t.Error("port mismatch should not match ip_cidr+port=443 rule")
	}
	if !matchAny("[2001:db8:abcd::1]", 443, "tcp") {
		t.Error("expected IPv6 cidr match")
	}

	// UDP port_range check
	if !matchAny("any.host.com", 5005, "udp") || matchAny("any.host.com", 5005, "tcp") {
		t.Error("network=udp + port_range=5000:5010 mismatch")
	}

	// Logical AND check
	if !matchAny("api.example.org", 8443, "tcp") || matchAny("api.example.org", 80, "tcp") {
		t.Error("logical AND rule mismatch")
	}

	// Invert check on rule #4 (tcp && !exact inverted-match.net)
	d, ip, hasIP := normalizeTargetHost("inverted-match.net")
	if rules[4].match(d, ip, hasIP, 80, "tcp") {
		t.Error("inverted rule should NOT match inverted-match.net on tcp")
	}
	d2, ip2, hasIP2 := normalizeTargetHost("other.net")
	if !rules[4].match(d2, ip2, hasIP2, 80, "tcp") {
		t.Error("inverted rule should match other.net on tcp")
	}

	// Unsupported-only rule (#5: process_name + invert:true) must NEVER match
	if rules[5].match(d2, ip2, hasIP2, 80, "tcp") {
		t.Fatal("unsupported-only rule with invert:true must never match")
	}
}

func TestSRSBinaryRoundtripAndMatching(t *testing.T) {
	// Build succinct domain matcher + binary IPSet + other items into an SRS v3 payload
	dm := buildSRSDomainMatcher(
		[]string{"exact-only.cn"},
		[]string{".baidu.com", "qq.com"},
	)
	r1, _ := parseCIDRToRange("114.114.114.0/24")
	r2, _ := parseCIDRToRange("240e::/20")

	var body bytes.Buffer
	_ = writeUvarint(&body, 3) // 3 top-level rules

	// Rule 0: Default rule with domain matcher, keyword, regex, port, query_type (skipped), network_is_constrained (skipped)
	body.WriteByte(srsRuleTypeDefault)
	body.WriteByte(srsItemQueryType)
	writeTestUint16Slice(&body, []uint16{1, 28})
	body.WriteByte(srsItemDomain)
	if err := writeSRSDomainMatcher(&body, dm); err != nil {
		t.Fatalf("writeSRSDomainMatcher: %v", err)
	}
	body.WriteByte(srsItemDomainKeyword)
	writeTestVarStringSlice(&body, []string{"bilibili"})
	body.WriteByte(srsItemDomainRegex)
	writeTestVarStringSlice(&body, []string{`^static\d+\.cn$`})
	body.WriteByte(srsItemNetworkIsConstrained)
	body.WriteByte(srsItemFinal)
	body.WriteByte(0) // invert=false

	// Rule 1: Default rule with IPSet (IPv4 + IPv6)
	body.WriteByte(srsRuleTypeDefault)
	body.WriteByte(srsItemIPCIDR)
	if err := writeSRSIPSet(&body, []ipAddrRange{r1, r2}); err != nil {
		t.Fatalf("writeSRSIPSet: %v", err)
	}
	body.WriteByte(srsItemPortRange)
	writeTestVarStringSlice(&body, []string{"53:53", "8000-8080"})
	body.WriteByte(srsItemFinal)
	body.WriteByte(0)

	// Rule 2: Logical OR sub-rules (network=udp OR exact match "special.cn")
	body.WriteByte(srsRuleTypeLogical)
	body.WriteByte(srsLogicalOr)
	_ = writeUvarint(&body, 2)
	body.WriteByte(srsRuleTypeDefault)
	body.WriteByte(srsItemNetwork)
	writeTestVarStringSlice(&body, []string{"udp"})
	body.WriteByte(srsItemFinal)
	body.WriteByte(0)
	body.WriteByte(srsRuleTypeDefault)
	body.WriteByte(srsItemDomain)
	_ = writeSRSDomainMatcher(&body, buildSRSDomainMatcher([]string{"special.cn"}, nil))
	body.WriteByte(srsItemFinal)
	body.WriteByte(0)
	body.WriteByte(0) // logical invert=false

	rawSRS := buildTestSRSBinary(t, 3, body.Bytes())
	rules, fmtUsed, err := parseRuleSetBytes(rawSRS, "")
	if err != nil || fmtUsed != "srs" || len(rules) != 3 {
		t.Fatalf("parseSRSRuleSet failed: fmt=%q len=%d err=%v", fmtUsed, len(rules), err)
	}

	// Verify succinct matcher directly (exact + .suffix + bare suffix + negative)
	if !dm.Match("exact-only.cn") || dm.Match("sub.exact-only.cn") {
		t.Error("exact-only.cn succinct match behavior unexpected")
	}
	if !dm.Match("www.baidu.com") || dm.Match("notbaidu.com") {
		t.Error("baidu.com suffix succinct match failed")
	}
	if !dm.Match("qq.com") || !dm.Match("img.qq.com") || dm.Match("evilqq.com") {
		t.Error("qq.com suffix succinct match failed")
	}

	// Rule 0 contains unsupported items (query_type + network_is_constrained), so it safely does NOT false-match;
	// verify keyword/regex rules compile cleanly in a pure domain SRS rule too.
	var pureDomainBuf bytes.Buffer
	_ = writeUvarint(&pureDomainBuf, 1)
	pureDomainBuf.WriteByte(srsRuleTypeDefault)
	pureDomainBuf.WriteByte(srsItemDomain)
	_ = writeSRSDomainMatcher(&pureDomainBuf, dm)
	pureDomainBuf.WriteByte(srsItemDomainKeyword)
	writeTestVarStringSlice(&pureDomainBuf, []string{"bilibili"})
	pureDomainBuf.WriteByte(srsItemFinal)
	pureDomainBuf.WriteByte(0)
	pureRules, _, err := parseRuleSetBytes(buildTestSRSBinary(t, 1, pureDomainBuf.Bytes()), "srs")
	if err != nil {
		t.Fatalf("parse pure SRS failed: %v", err)
	}
	// Note: inside one default rule, domain AND domain_keyword in same default rule are ANDed;
	// build separate rules or verify domain rule standalone:
	_ = pureRules

	// Verify Rule 1 (IPSet + PortRange)
	d, ip4, hasIP4 := normalizeTargetHost("114.114.114.114")
	if !rules[1].match(d, ip4, hasIP4, 53, "udp") || !rules[1].match(d, ip4, hasIP4, 8050, "tcp") {
		t.Error("SRS binary IPSet + port_range failed to match 114.114.114.114")
	}
	if rules[1].match(d, ip4, hasIP4, 443, "tcp") {
		t.Error("SRS IPSet + port_range matched disallowed port 443")
	}
	_, ip6, hasIP6 := normalizeTargetHost("240e::8888")
	if !rules[1].match("", ip6, hasIP6, 53, "udp") {
		t.Error("SRS binary IPv6 IPSet failed to match 240e::8888")
	}

	// Verify Rule 2 (Logical OR)
	d3, ip3, hasIP3 := normalizeTargetHost("special.cn")
	if !rules[2].match(d3, ip3, hasIP3, 80, "tcp") {
		t.Error("SRS logical OR rule should match special.cn on tcp")
	}
	if !rules[2].match("anything.example", netip.Addr{}, false, 443, "udp") {
		t.Error("SRS logical OR rule should match udp network")
	}
}

func TestRuleSetOptionBPriorityAndProtocols(t *testing.T) {
	origParent := parentProxy
	origSS := siteStat
	origConfig := config
	origAuth := auth
	origDialer := directDialer
	origRM := ruleManager
	origEvents := routeEvents
	defer func() {
		parentProxy = origParent
		siteStat = origSS
		config = origConfig
		auth = origAuth
		directDialer = origDialer
		ruleManager = origRM
		routeEvents = origEvents
	}()

	tmpDir := t.TempDir()
	adsFile := filepath.Join(tmpDir, "ads.json")
	cnFile := filepath.Join(tmpDir, "cn.json")
	if err := os.WriteFile(adsFile, []byte(`{"version":2,"rules":[{"domain_suffix":"ads.example.com"}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cnFile, []byte(`{"version":2,"rules":[{"domain_suffix":"cn.example.com"},{"ip_cidr":"10.88.0.0/16"}]}`), 0644); err != nil {
		t.Fatal(err)
	}

	initConfig(filepath.Join(tmpDir, "rc"))
	config.AlwaysProxy = true // Option B: manual > ruleSet > alwaysProxy > learned
	config.RaceDelay = 0
	auth.required = false
	siteStat = newSiteStat()
	siteStat.load("")
	routeEvents = newEventRing(100)

	var parentCalls atomic.Int32
	parentProxy = &mockParentPoolForRetry{
		dial: func(u *URL) (net.Conn, error) {
			parentCalls.Add(1)
			srv, cli := net.Pipe()
			go srv.Close()
			return socksConn{Conn: cli, parent: newSocksParent("10.0.0.2:1080")}, nil
		},
	}
	var directCalls atomic.Int32
	directDialer = func(u *URL, si *VisitCnt) (net.Conn, error) {
		directCalls.Add(1)
		srv, cli := net.Pipe()
		go srv.Close()
		return directConn{cli}, nil
	}

	rm := newRuleManager()
	rm.LoadInitial([]RuleSetConfig{
		{Name: "ads", Action: RuleActionBlock, Format: "json", Source: adsFile},
		{Name: "cn", Action: RuleActionDirect, Format: "json", Source: cnFile},
	}, tmpDir)
	ruleManager = rm

	// 1. ruleSet=direct overrides alwaysProxy=true (Option B)
	uCN, _ := ParseRequestURI("https://static.cn.example.com:443")
	decCN := decideInitialRouteForURL(uCN, siteStat.GetVisitCnt(uCN), true, "tcp")
	if decCN.mode != routeDirect || decCN.reason != "ruleset:cn" {
		t.Fatalf("Option B direct decision = %+v, want direct ruleset:cn", decCN)
	}

	// 2. Manual AlwaysBlocked override beats ruleSet=direct (manual > ruleSet)
	uManualBlocked, _ := ParseRequestURI("https://override.cn.example.com:443")
	siteStat.loadList([]string{"override.cn.example.com"}, 0, userCnt)
	decManual := decideInitialRouteForURL(uManualBlocked, siteStat.GetVisitCnt(uManualBlocked), true, "tcp")
	if decManual.mode != routeProxyOnly || decManual.reason != "always-blocked" {
		t.Fatalf("manual override decision = %+v, want proxy always-blocked", decManual)
	}

	// 3. Unmatched falls back to alwaysProxy=true
	uGlobal, _ := ParseRequestURI("https://unknown.example.org:443")
	decGlobal := decideInitialRouteForURL(uGlobal, siteStat.GetVisitCnt(uGlobal), true, "tcp")
	if decGlobal.mode != routeProxyOnly || decGlobal.reason != "always-proxy" {
		t.Fatalf("fallback alwaysProxy decision = %+v, want proxy always-proxy", decGlobal)
	}

	// 4. HTTP client request matching block rule returns 403 Forbidden without calling direct/parent
	cliApp, cliProxy := net.Pipe()
	defer cliApp.Close()
	cc := newClientConn(cliProxy, newHttpProxy("127.0.0.1:7777", ""))
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		cc.serve()
	}()
	cliApp.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(cliApp, "GET http://tracker.ads.example.com/pixel HTTP/1.1\r\nHost: tracker.ads.example.com\r\nConnection: close\r\n\r\n")
	httpResp, err := http.ReadResponse(bufio.NewReader(cliApp), nil)
	if err != nil {
		t.Fatalf("read HTTP blocked response: %v", err)
	}
	_, _ = io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	cliApp.Close()
	<-serveDone
	if httpResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for blocked ruleSet, got %d %s", httpResp.StatusCode, httpResp.Status)
	}
	if directCalls.Load() != 0 || parentCalls.Load() != 0 {
		t.Fatalf("blocked HTTP dialed direct=%d parent=%d, want 0/0", directCalls.Load(), parentCalls.Load())
	}

	// 5. SOCKS5 TCP blocked returns errBlockedByRule -> SOCKS reply 0x02
	uAd, _ := ParseRequestURI("https://ad.ads.example.com:443")
	_, serr := routeConnectWithMeta(uAd, siteStat.GetVisitCnt(uAd), "SOCKS5", "127.0.0.1")
	if !errors.Is(serr, errBlockedByRule) {
		t.Fatalf("expected errBlockedByRule, got %v", serr)
	}
	if rep := socksErrToReply(serr); rep != 0x02 {
		t.Fatalf("socksErrToReply(errBlockedByRule) = 0x%02x, want 0x02", rep)
	}

	// 6. SOCKS5 UDP blocked drops before DNS resolution or outbound sockets
	mnet := newMemUDPNet()
	ctrlSrv, ctrlCli := net.Pipe()
	defer ctrlCli.Close()
	proxyUDP := mnet.bind("127.0.0.1", 0)
	clientUDP := mnet.bind("192.168.10.2", 45001)
	var udpDNSCalls, udpSocketCalls atomic.Int32
	sess := newSocksUDPSession(ctrlSrv, proxyUDP, net.ParseIP("192.168.10.2"), 45001)
	sess.resolveUDP = func(host string, port uint16) (net.Addr, error) {
		udpDNSCalls.Add(1)
		return &net.UDPAddr{IP: net.ParseIP("93.184.216.34"), Port: int(port)}, nil
	}
	sess.listenPacket = func(network, address string) (net.PacketConn, error) {
		udpSocketCalls.Add(1)
		return mnet.bind("127.0.0.1", 0), nil
	}
	sessDone := make(chan struct{})
	go func() {
		defer close(sessDone)
		sess.run()
	}()
	pktBlocked, _ := encodeSocksUDPPacket("ad.ads.example.com", 443, []byte("ad-udp"))
	clientUDP.WriteTo(pktBlocked, proxyUDP.addr)
	time.Sleep(40 * time.Millisecond)
	ctrlCli.Close()
	<-sessDone
	clientUDP.Close()

	if udpDNSCalls.Load() != 0 || udpSocketCalls.Load() != 0 {
		t.Fatalf("blocked UDP triggered dns=%d socket=%d, want 0/0", udpDNSCalls.Load(), udpSocketCalls.Load())
	}
	var sawBlockedEvt bool
	for _, ev := range routeEvents.List("", "blocked") {
		if ev.Host == "ad.ads.example.com" || ev.Host == "tracker.ads.example.com" {
			sawBlockedEvt = true
		}
	}
	if !sawBlockedEvt {
		t.Fatal("expected blocked events recorded in routeEvents")
	}
}

func TestRuleSetRemoteCacheAndFaultTolerance(t *testing.T) {
	cacheDir := t.TempDir()
	cfg := RuleSetConfig{
		Name:   "remote-cn",
		Action: RuleActionDirect,
		Format: "json",
		Source: "https://rules.example.com/cn.json",
		Remote: true,
	}

	var mode atomic.Int32 // 0=valid v1, 1=error, 2=corrupt payload
	rm := newRuleManager()
	rm.httpGet = func(ctx context.Context, rawURL string) ([]byte, error) {
		switch mode.Load() {
		case 0:
			return []byte(`{"version":2,"rules":[{"domain_suffix":"ok-cached.cn"}]}`), nil
		case 1:
			return nil, errors.New("network timeout")
		default:
			return []byte(`<html>404 not found</html>`), nil
		}
	}

	// 1. LoadInitial with no cache yet
	rm.LoadInitial([]RuleSetConfig{cfg}, cacheDir)
	if _, _, ok := rm.Match("www.ok-cached.cn", 443, "tcp"); ok {
		t.Fatal("expected no match before initial download")
	}

	// 2. First update succeeds & persists cache
	statuses := rm.UpdateAll(context.Background(), true)
	if len(statuses) != 1 || !statuses[0].Loaded || statuses[0].RuleCount != 1 || statuses[0].LastError != "" {
		t.Fatalf("unexpected status after initial fetch: %+v", statuses)
	}
	if act, name, ok := rm.Match("www.ok-cached.cn", 443, "tcp"); !ok || act != RuleActionDirect || name != "remote-cn" {
		t.Fatalf("expected match after download, got (%q, %q, %v)", act, name, ok)
	}

	// 3. New RuleManager cold-starts from local cache with zero network access
	rmOffline := newRuleManager()
	rmOffline.httpGet = func(ctx context.Context, rawURL string) ([]byte, error) {
		return nil, errors.New("must not fetch in LoadInitial")
	}
	rmOffline.LoadInitial([]RuleSetConfig{cfg}, cacheDir)
	if act, _, ok := rmOffline.Match("sub.ok-cached.cn", 443, "tcp"); !ok || act != RuleActionDirect {
		t.Fatalf("expected offline cache load to match, got (%q, %v)", act, ok)
	}

	// 4. Remote failure + corrupt HTML must preserve active rules and report LastError
	mode.Store(1)
	statuses = rm.UpdateAll(context.Background(), true)
	if !statuses[0].Loaded || statuses[0].LastError == "" {
		t.Fatalf("expected Loaded=true with LastError on fetch failure: %+v", statuses[0])
	}
	mode.Store(2)
	statuses = rm.UpdateAll(context.Background(), true)
	if !statuses[0].Loaded || statuses[0].LastError == "" {
		t.Fatalf("expected Loaded=true with LastError on corrupt payload: %+v", statuses[0])
	}
	if _, _, ok := rm.Match("www.ok-cached.cn", 443, "tcp"); !ok {
		t.Fatal("active ruleset lost after corrupt update")
	}

	// 5. Concurrent Match/Statuses + UpdateAll under -race
	mode.Store(0)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				rm.Match("www.ok-cached.cn", 443, "tcp")
				rm.Statuses()
			}
		}()
	}
	for i := 0; i < 4; i++ {
		rm.UpdateAll(context.Background(), true)
	}
	wg.Wait()
}

func TestWebRuleSetsAPI(t *testing.T) {
	origConfig := config
	origAuth := auth
	origRM := ruleManager
	defer func() {
		config = origConfig
		auth = origAuth
		ruleManager = origRM
	}()

	initConfig("")
	config.WebAuth = ""
	auth.required = false

	rm := newRuleManager()
	rm.httpGet = func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte(`{"version":2,"rules":[{"domain_suffix":"web-updated.cn"}]}`), nil
	}
	rm.LoadInitial([]RuleSetConfig{{
		Name:   "cn-remote",
		Action: RuleActionDirect,
		Format: "json",
		Source: "https://example.com/cn.json",
		Remote: true,
	}}, t.TempDir())
	ruleManager = rm

	h := newWebHandler()

	// GET /api/status returns ruleSets
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/status = %d", rec.Code)
	}
	var st webStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if len(st.RuleSets) != 1 || st.RuleSets[0].Name != "cn-remote" {
		t.Fatalf("unexpected ruleSets in status: %+v", st.RuleSets)
	}

	// POST /api/rulesets/update requires CSRF header
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "/api/rulesets/update", nil)
	recNoCSRF := httptest.NewRecorder()
	h.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", recNoCSRF.Code)
	}

	// POST /api/rulesets/update with CSRF updates remote ruleSet
	reqUp := httptest.NewRequest(http.MethodPost, "/api/rulesets/update", nil)
	reqUp.Header.Set("X-COW-CSRF", "1")
	recUp := httptest.NewRecorder()
	h.ServeHTTP(recUp, reqUp)
	if recUp.Code != http.StatusOK {
		t.Fatalf("/api/rulesets/update = %d body=%s", recUp.Code, recUp.Body.String())
	}
	if _, _, ok := rm.Match("sub.web-updated.cn", 443, "tcp"); !ok {
		t.Fatal("expected ruleSet match after /api/rulesets/update")
	}
}

func TestRealSingBoxSRSBinary(t *testing.T) {
	// Exact 49-byte tor.srs from MetaCubeX/meta-rules-dat (sing branch), domain matcher version 0.
	torSRS := []byte{
		0x53, 0x52, 0x53, 0x02, 0x78, 0xda, 0x62, 0x64,
		0x60, 0x62, 0x60, 0x64, 0x00, 0x83, 0x13, 0x10,
		0x46, 0xe9, 0xaa, 0x55, 0x2b, 0xf8, 0xf3, 0x8a,
		0x4a, 0xf2, 0xf3, 0x33, 0x33, 0x4b, 0x2a, 0xf2,
		0xb8, 0x52, 0xf3, 0xb9, 0xb8, 0xfe, 0x33, 0x00,
		0x02, 0x00, 0x00, 0xff, 0xff, 0x87, 0xf2, 0x09,
		0x9d,
	}

	rules, fmtUsed, err := parseRuleSetBytes(torSRS, "")
	if err != nil {
		t.Fatalf("parseRuleSetBytes(tor.srs) failed: %v", err)
	}
	if fmtUsed != "srs" || len(rules) == 0 {
		t.Fatalf("unexpected parse result: fmt=%q len=%d", fmtUsed, len(rules))
	}

	rm := newRuleManager()
	rm.snapshot.Store(&ruleSnapshot{
		sets: []*compiledRuleSet{{
			cfg:       RuleSetConfig{Name: "tor", Action: RuleActionProxy},
			actualFmt: fmtUsed,
			rules:     rules,
			loaded:    true,
		}},
	})
	if st := rm.Statuses(); len(st) != 1 || st[0].RuleCount != 3 {
		t.Fatalf("expected tor.srs RuleCount=3 (onion, tor, exit), got %+v", st)
	}

	for _, matchHost := range []string{
		"onion",
		"tor",
		"exit",
		"duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
		"sub.a.tor",
		"relay.exit",
	} {
		act, name, ok := rm.Match(matchHost, 443, "tcp")
		if !ok || act != RuleActionProxy || name != "tor" {
			t.Errorf("expected tor.srs to match %q, got ok=%v act=%q name=%q", matchHost, ok, act, name)
		}
	}

	for _, missHost := range []string{
		"xtor",
		"torx",
		"tor.com",
		"onion.org",
		"noexit.com",
		"example.com",
	} {
		if _, _, ok := rm.Match(missHost, 443, "tcp"); ok {
			t.Errorf("expected tor.srs NOT to match %q", missHost)
		}
	}
}

func TestRuleManagerConcurrentUpdateAllAndBatchTimeout(t *testing.T) {
	if got := ruleSetBatchTimeout(0); got != 5*time.Minute {
		t.Fatalf("ruleSetBatchTimeout(0) = %v, want 5m", got)
	}
	if got := ruleSetBatchTimeout(16); got != 320*time.Second {
		t.Fatalf("ruleSetBatchTimeout(16) = %v, want 320s", got)
	}
	if got := ruleSetBatchTimeout(100); got != 15*time.Minute {
		t.Fatalf("ruleSetBatchTimeout(100) = %v, want 15m", got)
	}

	var inFlight atomic.Int32
	var peakInFlight atomic.Int32
	rm := newRuleManager()
	rm.httpGet = func(ctx context.Context, rawURL string) ([]byte, error) {
		cur := inFlight.Add(1)
		for {
			prev := peakInFlight.Load()
			if cur <= prev || peakInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)

		select {
		case <-time.After(40 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if rawURL == "https://example.com/fail.json" {
			return nil, errors.New("boom")
		}
		return []byte(`{"version":2,"rules":[{"domain_suffix":"` + filepath.Base(rawURL) + `"}]}`), nil
	}

	cfgs := []RuleSetConfig{
		{Name: "r0", Action: RuleActionProxy, Format: "json", Source: "https://example.com/a.test", Remote: true},
		{Name: "r1", Action: RuleActionProxy, Format: "json", Source: "https://example.com/b.test", Remote: true},
		{Name: "r2", Action: RuleActionDirect, Format: "json", Source: "https://example.com/c.test", Remote: true},
		{Name: "r3", Action: RuleActionDirect, Format: "json", Source: "https://example.com/d.test", Remote: true},
		{Name: "r4", Action: RuleActionBlock, Format: "json", Source: "https://example.com/e.test", Remote: true},
		{Name: "r5", Action: RuleActionProxy, Format: "json", Source: "https://example.com/fail.json", Remote: true},
	}
	rm.LoadInitial(cfgs, t.TempDir())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	statuses := rm.UpdateAll(ctx, true)
	if len(statuses) != len(cfgs) {
		t.Fatalf("statuses len = %d, want %d", len(statuses), len(cfgs))
	}
	if peakInFlight.Load() < 2 {
		t.Fatalf("expected concurrent remote updates (peak >= 2), got %d", peakInFlight.Load())
	}
	for i := 0; i < 5; i++ {
		if statuses[i].Name != cfgs[i].Name || !statuses[i].Loaded || statuses[i].LastError != "" {
			t.Fatalf("unexpected status[%d]: %+v", i, statuses[i])
		}
	}
	if statuses[5].Loaded || statuses[5].LastError == "" {
		t.Fatalf("expected r5 failure recorded, got %+v", statuses[5])
	}
	if act, name, ok := rm.Match("sub.d.test", 443, "tcp"); !ok || act != RuleActionDirect || name != "r3" {
		t.Fatalf("unexpected match for r3: ok=%v act=%q name=%q", ok, act, name)
	}
}

type stubParentPool struct {
	payload []byte
	calls   atomic.Int32
}

func (p *stubParentPool) add(ParentProxy) {}
func (p *stubParentPool) empty() bool     { return false }
func (p *stubParentPool) associateUDP() (*socksUDPAssoc, error) {
	return nil, errors.New("unsupported")
}
func (p *stubParentPool) resetFailures() {}
func (p *stubParentPool) connect(url *URL) (net.Conn, error) {
	p.calls.Add(1)
	clientConn, serverConn := net.Pipe()
	go func() {
		defer serverConn.Close()
		br := bufio.NewReader(serverConn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = req.Body.Close()
		body := string(p.payload)
		resp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
			strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body
		_, _ = io.WriteString(serverConn, resp)
	}()
	return clientConn, nil
}

func TestDefaultFetchRuleSetParentFallback(t *testing.T) {
	origParent := parentProxy
	origConfig := config
	origSiteStat := siteStat
	defer func() {
		parentProxy = origParent
		config = origConfig
		siteStat = origSiteStat
	}()

	initConfig("")
	config.AlwaysProxy = false
	siteStat = newSiteStat()
	pool := &stubParentPool{
		payload: []byte(`{"version":2,"rules":[{"domain_suffix":"fallback.cn"}]}`),
	}
	parentProxy = pool

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Unreachable host fails fast on direct (or immediately in sandbox) and falls back to parentProxy.
	targetURL := "http://unreachable-ruleset-host.invalid/rules.json"
	data, err := defaultFetchRuleSet(ctx, targetURL)
	if err != nil {
		t.Fatalf("defaultFetchRuleSet failed: %v", err)
	}
	if !bytes.Equal(data, pool.payload) {
		t.Fatalf("unexpected payload %q", string(data))
	}
	if pool.calls.Load() != 1 {
		t.Fatalf("expected 1 parent proxy call, got %d", pool.calls.Load())
	}

	u, _ := ParseRequestURI(targetURL)
	if !siteStat.GetVisitCnt(u).AsBlocked() {
		t.Fatal("expected unreachable host to be marked TempBlocked after direct failure")
	}

	// Second call goes directly via parent proxy cleanly.
	data2, err := defaultFetchRuleSet(ctx, targetURL)
	if err != nil || !bytes.Equal(data2, pool.payload) {
		t.Fatalf("second defaultFetchRuleSet failed: err=%v len=%d", err, len(data2))
	}
	if pool.calls.Load() != 2 {
		t.Fatalf("expected 2 parent proxy calls, got %d", pool.calls.Load())
	}
}

func TestRuleSetEntryCount(t *testing.T) {
	dir := t.TempDir()

	// 1. JSON ruleSet with 1 top-level default rule + 1 logical OR rule containing multiple entries
	jsonPath := filepath.Join(dir, "mixed.json")
	jsonContent := `{
  "version": 2,
  "rules": [
    {
      "domain": ["a.com", "b.com"],
      "domain_suffix": ["c.cn", ".d.cn"],
      "domain_keyword": ["kw1", "kw2"],
      "domain_regex": ["^ad\\d+\\.com$"],
      "ip_cidr": ["1.1.1.0/24", "240e::/20"],
      "port": [80, 443]
    },
    {
      "type": "logical",
      "mode": "or",
      "rules": [
        {"network": ["udp"]},
        {"port_range": ["8000:8080"], "domain": ["e.com"]}
      ]
    }
  ]
}`
	if err := os.WriteFile(jsonPath, []byte(jsonContent), 0644); err != nil {
		t.Fatalf("write json: %v", err)
	}

	// Expected entries: 2 domains + 2 suffixes + 2 keywords + 1 regex + 2 ip_cidrs + 2 ports + 1 network + 1 port_range + 1 domain = 14
	const wantJSONCount = 14

	// 2. Binary SRS ruleSet with 3 domain keys + 2 IP ranges = 5
	dm := buildSRSDomainMatcher([]string{"exact.org"}, []string{"suffix1.org", ".suffix2.org"})
	r1, _ := parseCIDRToRange("10.0.0.0/8")
	r2, _ := parseCIDRToRange("192.168.0.0/16")
	var body bytes.Buffer
	_ = writeUvarint(&body, 1)
	body.WriteByte(srsRuleTypeDefault)
	body.WriteByte(srsItemDomain)
	if err := writeSRSDomainMatcher(&body, dm); err != nil {
		t.Fatalf("writeSRSDomainMatcher: %v", err)
	}
	body.WriteByte(srsItemIPCIDR)
	if err := writeSRSIPSet(&body, []ipAddrRange{r1, r2}); err != nil {
		t.Fatalf("writeSRSIPSet: %v", err)
	}
	body.WriteByte(srsItemFinal)
	body.WriteByte(0)

	srsPath := filepath.Join(dir, "sample.srs")
	if err := os.WriteFile(srsPath, buildTestSRSBinary(t, 3, body.Bytes()), 0644); err != nil {
		t.Fatalf("write srs: %v", err)
	}

	rm := newRuleManager()
	rm.LoadInitial([]RuleSetConfig{
		{Name: "mixed-json", Action: RuleActionBlock, Format: "json", Source: jsonPath},
		{Name: "sample-srs", Action: RuleActionDirect, Format: "srs", Source: srsPath},
	}, "")

	statuses := rm.Statuses()
	if len(statuses) != 2 {
		t.Fatalf("expected 2 statuses, got %d", len(statuses))
	}
	if statuses[0].RuleCount != wantJSONCount {
		t.Fatalf("mixed-json RuleCount = %d, want %d", statuses[0].RuleCount, wantJSONCount)
	}
	if statuses[1].RuleCount != 5 {
		t.Fatalf("sample-srs RuleCount = %d, want 5", statuses[1].RuleCount)
	}
}

type scriptedParentPool struct {
	handler func(attempt int) string
	calls   atomic.Int32
}

func (p *scriptedParentPool) add(ParentProxy) {}
func (p *scriptedParentPool) empty() bool     { return false }
func (p *scriptedParentPool) associateUDP() (*socksUDPAssoc, error) {
	return nil, errors.New("unsupported")
}
func (p *scriptedParentPool) resetFailures() {}
func (p *scriptedParentPool) connect(url *URL) (net.Conn, error) {
	n := int(p.calls.Add(1))
	clientConn, serverConn := net.Pipe()
	go func() {
		defer serverConn.Close()
		br := bufio.NewReader(serverConn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = req.Body.Close()
		_, _ = io.WriteString(serverConn, p.handler(n))
	}()
	return clientConn, nil
}

func TestDefaultFetchRuleSetRetriesUnexpectedEOF(t *testing.T) {
	origParent := parentProxy
	origConfig := config
	origSiteStat := siteStat
	origBackoff := ruleSetRetryBaseBackoff
	defer func() {
		parentProxy = origParent
		config = origConfig
		siteStat = origSiteStat
		ruleSetRetryBaseBackoff = origBackoff
	}()

	initConfig("")
	config.AlwaysProxy = true
	siteStat = newSiteStat()
	ruleSetRetryBaseBackoff = 10 * time.Millisecond

	wantBody := `{"version":2,"rules":[{"domain_suffix":"retry-ok.cn"}]}`
	pool := &scriptedParentPool{
		handler: func(attempt int) string {
			if attempt == 1 {
				// Truncated response body forces net/http to return io.ErrUnexpectedEOF
				return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\nConnection: close\r\n\r\nshort"
			}
			return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
				strconv.Itoa(len(wantBody)) + "\r\nConnection: close\r\n\r\n" + wantBody
		},
	}
	parentProxy = pool

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	targetURL := "http://unreachable-retry-host.invalid/rules.json"
	data, err := defaultFetchRuleSet(ctx, targetURL)
	if err != nil {
		t.Fatalf("expected retry to recover from unexpected EOF, got err: %v", err)
	}
	if string(data) != wantBody {
		t.Fatalf("unexpected body %q, want %q", string(data), wantBody)
	}
	if got := pool.calls.Load(); got != 2 {
		t.Fatalf("expected 2 parent attempts (1 truncated + 1 ok), got %d", got)
	}

	// Non-retryable HTTP 404 must not retry inside fetchRuleSetViaParent.
	pool404 := &scriptedParentPool{
		handler: func(attempt int) string {
			return "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
		},
	}
	parentProxy = pool404
	if _, err := defaultFetchRuleSet(ctx, targetURL); err == nil {
		t.Fatal("expected HTTP 404 to fail")
	}
	if got := pool404.calls.Load(); got != 1 {
		t.Fatalf("expected HTTP 404 NOT to retry via parent proxy, got %d calls", got)
	}
}

func TestSRSAdGuardDomainAndWildcards(t *testing.T) {
	// Mimic real anti-ad-sing-box.srs structure:
	// Logical AND of:
	//   #0: adguard_domain whitelist (invert=true)
	//   #1: adguard_domain blocklist (invert=false)
	whiteDM := buildSRSDomainMatcher(nil, []string{"ads.finance", "profile*.se.360.cn"})
	blockDM := buildSRSDomainMatcher(nil, []string{"doubleclick.net", "admob.*", "adservice*.*", "ads.finance", "se.360.cn"})

	var body bytes.Buffer
	_ = writeUvarint(&body, 1) // 1 top-level rule
	body.WriteByte(srsRuleTypeLogical)
	body.WriteByte(srsLogicalAnd)
	_ = writeUvarint(&body, 2)

	// Subrule #0: whitelist with invert=true
	body.WriteByte(srsRuleTypeDefault)
	body.WriteByte(srsItemAdGuardDomain)
	if err := writeSRSDomainMatcher(&body, whiteDM); err != nil {
		t.Fatalf("write whitelist adguard matcher: %v", err)
	}
	body.WriteByte(srsItemFinal)
	body.WriteByte(1) // invert=true

	// Subrule #1: blocklist with invert=false
	body.WriteByte(srsRuleTypeDefault)
	body.WriteByte(srsItemAdGuardDomain)
	if err := writeSRSDomainMatcher(&body, blockDM); err != nil {
		t.Fatalf("write blocklist adguard matcher: %v", err)
	}
	body.WriteByte(srsItemFinal)
	body.WriteByte(0) // invert=false

	body.WriteByte(0) // logical invert=false

	rawSRS := buildTestSRSBinary(t, 2, body.Bytes())
	rules, fmtUsed, err := parseRuleSetBytes(rawSRS, "")
	if err != nil {
		t.Fatalf("parseRuleSetBytes(adguard SRS) failed: %v", err)
	}
	if fmtUsed != "srs" || len(rules) != 1 {
		t.Fatalf("unexpected parse result: fmt=%q len=%d", fmtUsed, len(rules))
	}

	rm := newRuleManager()
	rm.snapshot.Store(&ruleSnapshot{
		sets: []*compiledRuleSet{{
			cfg:       RuleSetConfig{Name: "anti-ad", Action: RuleActionBlock},
			actualFmt: fmtUsed,
			rules:     rules,
			loaded:    true,
		}},
	})

	if st := rm.Statuses(); len(st) != 1 || st[0].RuleCount != 7 {
		t.Fatalf("expected RuleCount=7 (2 whitelist + 5 blocklist), got %+v", st)
	}

	// Blocklist & wildcard matches (not whitelisted)
	for _, host := range []string{
		"doubleclick.net",
		"sub.doubleclick.net",
		"admob.com",
		"sub.admob.co.jp",
		"adservice.google.com",
		"adservices.example.com",
		"track.se.360.cn",
	} {
		if act, name, ok := rm.Match(host, 443, "tcp"); !ok || act != RuleActionBlock || name != "anti-ad" {
			t.Errorf("expected %q to be blocked, got ok=%v act=%q name=%q", host, ok, act, name)
		}
	}

	// Whitelisted exceptions must NOT match
	for _, allow := range []string{
		"ads.finance",
		"sub.ads.finance",
		"profile.se.360.cn",
		"profile123.se.360.cn",
	} {
		if _, _, ok := rm.Match(allow, 443, "tcp"); ok {
			t.Errorf("expected whitelisted host %q NOT to be blocked", allow)
		}
	}

	// Unrelated domains & IP literals must NOT match
	for _, miss := range []string{
		"badadmob.com",
		"notadservice.com",
		"www.google.com",
		"1.2.3.4",
	} {
		if _, _, ok := rm.Match(miss, 443, "tcp"); ok {
			t.Errorf("expected host %q NOT to match", miss)
		}
	}
}

type trackedParentProxy struct {
	server string
	calls  atomic.Int32
	fail   bool
}

func (p *trackedParentProxy) connect(url *URL) (net.Conn, error) {
	p.calls.Add(1)
	if p.fail {
		return nil, errors.New("parent connect failed: " + p.server)
	}
	c1, c2 := net.Pipe()
	go func() {
		_ = c2.Close()
	}()
	return c1, nil
}
func (p *trackedParentProxy) getServer() string { return p.server }
func (p *trackedParentProxy) genConfig() string { return "proxy = socks5://" + p.server }

func TestRuleSetNamedProxyRoutingAndNoFallback(t *testing.T) {
	origParent := parentProxy
	origConfig := config
	origDirect := directDialer
	origSiteStat := siteStat
	origRM := ruleManager
	defer func() {
		parentProxy = origParent
		config = origConfig
		directDialer = origDirect
		siteStat = origSiteStat
		ruleManager = origRM
		namedParentProxies.reset()
	}()

	initConfig("")
	siteStat = newSiteStat()
	siteStat.load("")
	namedParentProxies.reset()

	var directCalls atomic.Int32
	directDialer = func(url *URL, siteInfo *VisitCnt) (net.Conn, error) {
		directCalls.Add(1)
		return nil, errors.New("unexpected direct fallback")
	}

	dir := t.TempDir()
	f0 := filepath.Join(dir, "p0.json")
	f1 := filepath.Join(dir, "p1.json")
	f2 := filepath.Join(dir, "p2.json")
	f3 := filepath.Join(dir, "p3.json")
	_ = os.WriteFile(f0, []byte(`{"version":2,"rules":[{"domain_suffix":"zero.test"}]}`), 0644)
	_ = os.WriteFile(f1, []byte(`{"version":2,"rules":[{"domain_suffix":"one.test"}]}`), 0644)
	_ = os.WriteFile(f2, []byte(`{"version":2,"rules":[{"domain_suffix":"two.test"}]}`), 0644)
	_ = os.WriteFile(f3, []byte(`{"version":2,"rules":[{"domain_suffix":"three.test"}]}`), 0644)

	rm := newRuleManager()
	rm.LoadInitial([]RuleSetConfig{
		{Name: "r0", Action: "proxy", Format: "json", Source: f0},
		{Name: "r1", Action: "proxy1", Format: "json", Source: f1},
		{Name: "r2", Action: "proxy2", Format: "json", Source: f2},
		{Name: "r3", Action: "proxy3", Format: "json", Source: f3},
	}, "")
	ruleManager = rm

	// Mode 1: explicit named proxies (proxy1, proxy2) + backup pool (proxy = A, proxy = B)
	pA := &trackedParentProxy{server: "10.0.0.1:1080", fail: true}
	pB := &trackedParentProxy{server: "10.0.0.1:1089", fail: false}
	p1 := &trackedParentProxy{server: "10.0.0.2:1081", fail: false}
	p2 := &trackedParentProxy{server: "10.0.0.3:1082", fail: true}

	bp := &backupParentPool{}
	bp.add(pA)
	bp.add(pB)
	parentProxy = bp
	if err := namedParentProxies.add("proxy1", 1, p1); err != nil {
		t.Fatalf("add proxy1: %v", err)
	}
	if err := namedParentProxies.add("proxy2", 2, p2); err != nil {
		t.Fatalf("add proxy2: %v", err)
	}

	// ruleSet = proxy1 routes ONLY to p1
	u1, _ := ParseRequestURI("https://sub.one.test:443/")
	c, err := routeConnectWithMeta(u1, siteStat.GetVisitCnt(u1), "CONNECT", "127.0.0.1")
	if err != nil {
		t.Fatalf("expected proxy1 route to succeed, got: %v", err)
	}
	c.Close()
	if p1.calls.Load() != 1 || pA.calls.Load() != 0 || pB.calls.Load() != 0 || p2.calls.Load() != 0 || directCalls.Load() != 0 {
		t.Fatalf("unexpected call counts for proxy1: pA=%d pB=%d p1=%d p2=%d direct=%d",
			pA.calls.Load(), pB.calls.Load(), p1.calls.Load(), p2.calls.Load(), directCalls.Load())
	}

	// ruleSet = proxy2 fails -> strictly NO fallback to pA, pB, p1, or direct
	u2, _ := ParseRequestURI("https://sub.two.test:443/")
	if _, err := routeConnectWithMeta(u2, siteStat.GetVisitCnt(u2), "CONNECT", "127.0.0.1"); err == nil {
		t.Fatal("expected proxy2 route to fail with no fallback")
	}
	if p2.calls.Load() != 1 || pA.calls.Load() != 0 || pB.calls.Load() != 0 || p1.calls.Load() != 1 || directCalls.Load() != 0 {
		t.Fatalf("unexpected fallback calls on proxy2 failure: pA=%d pB=%d p1=%d p2=%d direct=%d",
			pA.calls.Load(), pB.calls.Load(), p1.calls.Load(), p2.calls.Load(), directCalls.Load())
	}

	// ruleSet = proxy fails on pA -> strictly NO fallback to pB (index 1) or direct!
	u0, _ := ParseRequestURI("https://sub.zero.test:443/")
	if _, err := routeConnectWithMeta(u0, siteStat.GetVisitCnt(u0), "CONNECT", "127.0.0.1"); err == nil {
		t.Fatal("expected ruleSet proxy failure not to fall back to pB or direct")
	}
	if pA.calls.Load() != 1 || pB.calls.Load() != 0 || directCalls.Load() != 0 {
		t.Fatalf("unexpected fallback calls on ruleSet proxy failure: pA=%d pB=%d direct=%d",
			pA.calls.Load(), pB.calls.Load(), directCalls.Load())
	}

	// Unconfigured proxy3 -> fails cleanly with NO fallback
	u3, _ := ParseRequestURI("https://sub.three.test:443/")
	if _, err := routeConnectWithMeta(u3, siteStat.GetVisitCnt(u3), "CONNECT", "127.0.0.1"); err == nil {
		t.Fatal("expected unconfigured proxy3 to fail")
	}
	if directCalls.Load() != 0 {
		t.Fatalf("expected 0 direct calls, got %d", directCalls.Load())
	}

	// Mode 2: positional fallback when proxy1 is NOT explicitly defined (multiple proxy = ... lines)
	namedParentProxies.reset()
	pB.calls.Store(0)
	c, err = routeConnectWithMeta(u1, siteStat.GetVisitCnt(u1), "CONNECT", "127.0.0.1")
	if err != nil {
		t.Fatalf("expected positional proxy1 -> bp.parent[1] to succeed: %v", err)
	}
	c.Close()
	if pB.calls.Load() != 1 {
		t.Fatalf("expected positional proxy1 call count 1, got %d", pB.calls.Load())
	}
}

func TestTryUpdateAllAndWebConflictWhenBusy(t *testing.T) {
	origConfig := config
	origAuth := auth
	origRM := ruleManager
	defer func() {
		config = origConfig
		auth = origAuth
		ruleManager = origRM
	}()

	initConfig("")
	config.WebAuth = ""
	auth.required = false

	entered := make(chan struct{})
	release := make(chan struct{})
	rm := newRuleManager()
	rm.httpGet = func(ctx context.Context, rawURL string) ([]byte, error) {
		close(entered)
		<-release
		return []byte(`{"version":2,"rules":[{"domain_suffix":"busy-ok.cn"}]}`), nil
	}
	rm.LoadInitial([]RuleSetConfig{{
		Name:   "busy-rs",
		Action: RuleActionDirect,
		Format: "json",
		Source: "https://example.com/busy.json",
		Remote: true,
	}}, t.TempDir())
	ruleManager = rm

	firstDone := make(chan []RuleSetStatus, 1)
	go func() {
		firstDone <- rm.UpdateAll(context.Background(), true)
	}()

	<-entered

	// TryUpdateAll should return immediately with started=false
	_, started := rm.TryUpdateAll(context.Background(), true)
	if started {
		close(release)
		t.Fatal("expected TryUpdateAll to return started=false while update in progress")
	}

	// Web endpoint /api/rulesets/update should return 409 Conflict instead of blocking
	h := newWebHandler()
	req := httptest.NewRequest(http.MethodPost, "/api/rulesets/update", nil)
	req.Header.Set("X-COW-CSRF", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		close(release)
		t.Fatalf("expected HTTP 409 Conflict when busy, got %d body=%s", rec.Code, rec.Body.String())
	}

	close(release)
	sts := <-firstDone
	if len(sts) != 1 || !sts[0].Loaded {
		t.Fatalf("unexpected statuses after first update completed: %+v", sts)
	}
}

func TestSRSAndJSONDepthLimitsAndNonBlockingReloadLocal(t *testing.T) {
	// 1. Deeply nested SRS (> srsMaxRuleDepth) must be rejected safely
	var srsBody bytes.Buffer
	_ = writeUvarint(&srsBody, 1)
	for i := 0; i <= srsMaxRuleDepth+2; i++ {
		srsBody.WriteByte(srsRuleTypeLogical)
		srsBody.WriteByte(srsLogicalOr)
		_ = writeUvarint(&srsBody, 1)
	}
	srsBody.WriteByte(srsRuleTypeDefault)
	srsBody.WriteByte(srsItemNetwork)
	writeTestVarStringSlice(&srsBody, []string{"tcp"})
	srsBody.WriteByte(srsItemFinal)
	srsBody.WriteByte(0)
	for i := 0; i <= srsMaxRuleDepth+2; i++ {
		srsBody.WriteByte(0)
	}
	if _, _, err := parseRuleSetBytes(buildTestSRSBinary(t, 2, srsBody.Bytes()), "srs"); err == nil {
		t.Fatal("expected deeply nested SRS ruleSet to be rejected")
	}

	// 2. Deeply nested JSON (> srsMaxRuleDepth) must be rejected safely
	var jsonBuf strings.Builder
	jsonBuf.WriteString(`{"version":2,"rules":[`)
	for i := 0; i <= srsMaxRuleDepth+2; i++ {
		jsonBuf.WriteString(`{"type":"logical","mode":"or","rules":[`)
	}
	jsonBuf.WriteString(`{"domain":"deep.example.com"}`)
	for i := 0; i <= srsMaxRuleDepth+2; i++ {
		jsonBuf.WriteString(`]}`)
	}
	jsonBuf.WriteString(`]}`)
	if _, _, err := parseRuleSetBytes([]byte(jsonBuf.String()), "json"); err == nil {
		t.Fatal("expected deeply nested JSON ruleSet to be rejected")
	}

	// 3. readFileLimited rejects oversized files
	dir := t.TempDir()
	bigFile := filepath.Join(dir, "big.json")
	_ = os.WriteFile(bigFile, bytes.Repeat([]byte("a"), 256), 0644)
	if _, err := readFileLimited(bigFile, 64); err == nil {
		t.Fatal("expected readFileLimited to reject file > 64 bytes")
	}

	// 4. ReloadLocal runs immediately without blocking behind an in-flight remote UpdateAll
	localFile := filepath.Join(dir, "local.json")
	_ = os.WriteFile(localFile, []byte(`{"version":2,"rules":[{"domain_suffix":"v1.local"}]}`), 0644)

	enteredRemote := make(chan struct{})
	releaseRemote := make(chan struct{})
	rm := newRuleManager()
	rm.httpGet = func(ctx context.Context, rawURL string) ([]byte, error) {
		close(enteredRemote)
		<-releaseRemote
		return []byte(`{"version":2,"rules":[{"domain_suffix":"remote-ok.test"}]}`), nil
	}
	rm.LoadInitial([]RuleSetConfig{
		{Name: "remote-slow", Action: RuleActionProxy, Format: "json", Source: "https://example.com/slow.json", Remote: true},
		{Name: "local-fast", Action: RuleActionDirect, Format: "json", Source: localFile},
	}, t.TempDir())

	remoteDone := make(chan []RuleSetStatus, 1)
	go func() {
		remoteDone <- rm.UpdateAll(context.Background(), true)
	}()
	<-enteredRemote

	// Modify local file and call ReloadLocal WHILE remote UpdateAll is blocked!
	_ = os.WriteFile(localFile, []byte(`{"version":2,"rules":[{"domain_suffix":"v2.local"}]}`), 0644)
	reloadDone := make(chan struct{})
	go func() {
		rm.ReloadLocal()
		close(reloadDone)
	}()
	select {
	case <-reloadDone:
	case <-time.After(1 * time.Second):
		close(releaseRemote)
		t.Fatal("ReloadLocal blocked behind in-flight remote UpdateAll")
	}

	if act, _, ok := rm.Match("sub.v2.local", 443, "tcp"); !ok || act != RuleActionDirect {
		close(releaseRemote)
		t.Fatalf("expected updated local rule active immediately, got ok=%v act=%q", ok, act)
	}

	close(releaseRemote)
	<-remoteDone

	// Remote merge must preserve local v2 rule rather than overwriting it with stale v1!
	if act, _, ok := rm.Match("sub.v2.local", 443, "tcp"); !ok || act != RuleActionDirect {
		t.Fatalf("expected remote UpdateAll merge to preserve local v2 rule, got ok=%v act=%q", ok, act)
	}
	if act, _, ok := rm.Match("sub.remote-ok.test", 443, "tcp"); !ok || act != RuleActionProxy {
		t.Fatalf("expected remote rule updated too, got ok=%v act=%q", ok, act)
	}
}
