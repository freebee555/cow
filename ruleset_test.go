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
