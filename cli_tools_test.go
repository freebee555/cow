package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func saveCheckGlobals() func() {
	origConfig := config
	origListen := listenProxy
	origParent := parentProxy
	origNamed := namedParentProxies
	origAuth := auth
	origUpgrade := configNeedUpgrade
	origCmd := cmdHasListenAddr
	return func() {
		config = origConfig
		listenProxy = origListen
		parentProxy = origParent
		namedParentProxies = origNamed
		auth = origAuth
		configNeedUpgrade = origUpgrade
		cmdHasListenAddr = origCmd
	}
}

func TestRunConfigCheckValidAndErrors(t *testing.T) {
	defer saveCheckGlobals()()

	dir := t.TempDir()
	rulePath := filepath.Join(dir, "local.json")
	if err := os.WriteFile(rulePath, []byte(`{"version":2,"rules":[{"domain_suffix":"example.com"}]}`), 0644); err != nil {
		t.Fatalf("write rule file: %v", err)
	}

	rcPath := filepath.Join(dir, "rc")
	rcValid := `
listen = mixed://127.0.0.1:7777
listen = tproxy://0.0.0.0:7893
tproxyMark = 255
proxy = socks5://127.0.0.1:1080
proxy1 = http://user:pass@127.0.0.1:8080
webAddr = 127.0.0.1:7778
webAuth = admin:secret
ruleSet = proxy1 ` + rulePath + `
`
	if err := os.WriteFile(rcPath, []byte(rcValid), 0644); err != nil {
		t.Fatalf("write valid rc: %v", err)
	}

	rep := runConfigCheck(rcPath)
	if !rep.OK || len(rep.Errors) != 0 {
		t.Fatalf("expected valid check report, got errors=%v items=%+v", rep.Errors, rep.Items)
	}
	if len(rep.Listeners) != 2 || len(rep.Parents) != 2 || rep.RuleSets != 1 {
		t.Fatalf("unexpected summary counts: %+v", rep)
	}
	// Ensure no .upgrade file was written during read-only check
	if _, err := os.Stat(rcPath + ".upgrade"); !os.IsNotExist(err) {
		t.Fatal("cow check must not create rc.upgrade")
	}

	// Missing proxy1 + alwaysProxy without default proxy + bad syntax
	badRC := filepath.Join(dir, "bad_rc")
	if err := os.WriteFile(badRC, []byte("listen = mixed://127.0.0.1:7777\nalwaysProxy = true\nruleSet = proxy1 "+rulePath+"\n"), 0644); err != nil {
		t.Fatalf("write bad rc: %v", err)
	}
	badRep := runConfigCheck(badRC)
	if badRep.OK || len(badRep.Errors) < 2 {
		t.Fatalf("expected errors for alwaysProxy and missing proxy1, got %+v", badRep)
	}

	// WebAddr collision & malformed allowedClient caught cleanly without os.Exit
	collidingRC := filepath.Join(dir, "collide_rc")
	if err := os.WriteFile(collidingRC, []byte("listen = http://127.0.0.1:7777\nwebAddr = 127.0.0.1:7777\n"), 0644); err != nil {
		t.Fatalf("write colliding rc: %v", err)
	}
	colRep := runConfigCheck(collidingRC)
	if colRep.OK || !strings.Contains(strings.Join(colRep.Errors, ";"), "collides") {
		t.Fatalf("expected webAddr collision error, got %+v", colRep.Errors)
	}

	badAuthRC := filepath.Join(dir, "badauth_rc")
	if err := os.WriteFile(badAuthRC, []byte("listen = http://127.0.0.1:7777\nallowedClient = not-an-ip\n"), 0644); err != nil {
		t.Fatalf("write badauth rc: %v", err)
	}
	authRep := runConfigCheck(badAuthRC)
	if authRep.OK || !strings.Contains(strings.Join(authRep.Errors, ";"), "allowedClient") {
		t.Fatalf("expected allowedClient syntax error captured cleanly, got %+v", authRep.Errors)
	}
}

func TestDoctorHelpersAndUpstreamProbes(t *testing.T) {
	defer saveCheckGlobals()()

	// 1. /proc/self/status CapEff parsing
	procStatus := "Name:\tcow\nCapInh:\t0000000000000000\nCapPrm:\t0000000000001400\nCapEff:\t0000000000001400\n"
	mask, ok := parseProcStatusCapEff(procStatus)
	if !ok || mask != 0x1400 || (mask&(1<<12)) == 0 || (mask&(1<<10)) == 0 {
		t.Fatalf("unexpected CapEff parse: ok=%v mask=0x%x", ok, mask)
	}
	if _, ok := parseProcStatusCapEff("Name:\tcow\n"); ok {
		t.Fatal("expected missing CapEff to return false")
	}

	// 2. Policy routing & firewall rule parsing
	ipRuleOut := "0:\tfrom all lookup local\n32765:\tfrom all fwmark 0x1 lookup 100\n"
	ipRouteOut := "local default dev lo table 100 scope host\n"
	fwOut := "table inet cow_tproxy {\n\tchain prerouting {\n\t\tmeta l4proto tcp tproxy to :7893 accept\n\t}\n}\n"
	tbl, hasLo, hasFW := parsePolicyRoutingOutput(ipRuleOut, ipRouteOut, fwOut)
	if tbl != "100" || !hasLo || !hasFW {
		t.Fatalf("unexpected policy routing parse: tbl=%q hasLo=%v hasFW=%v", tbl, hasLo, hasFW)
	}

	// 3. probeUpstreamParent for SOCKS5 (success + error 1 failure) and HTTP CONNECT
	origSocksDialer := socksParentDialer
	origHTTPDialer := httpParentDialer
	defer func() {
		socksParentDialer = origSocksDialer
		httpParentDialer = origHTTPDialer
	}()

	target, _ := ParseRequestURI("https://example.com:443")

	socksParentDialer = func(network, address string, timeout time.Duration) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			var ver [3]byte
			_, _ = io.ReadFull(c2, ver[:])
			_, _ = c2.Write([]byte{0x05, 0x00})
			var hdr [4]byte
			_, _ = io.ReadFull(c2, hdr[:])
			var dlen [1]byte
			_, _ = io.ReadFull(c2, dlen[:])
			rest := make([]byte, int(dlen[0])+2)
			_, _ = io.ReadFull(c2, rest)
			_, _ = c2.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			_, _ = io.Copy(io.Discard, c2)
		}()
		return c1, nil
	}
	if _, err := probeUpstreamParent(context.Background(), newSocksParent("127.0.0.1:1080"), target); err != nil {
		t.Fatalf("expected SOCKS5 upstream probe to pass, got %v", err)
	}

	socksParentDialer = func(network, address string, timeout time.Duration) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			var ver [3]byte
			_, _ = io.ReadFull(c2, ver[:])
			_, _ = c2.Write([]byte{0x05, 0x00})
			var hdr [4]byte
			_, _ = io.ReadFull(c2, hdr[:])
			var dlen [1]byte
			_, _ = io.ReadFull(c2, dlen[:])
			rest := make([]byte, int(dlen[0])+2)
			_, _ = io.ReadFull(c2, rest)
			_, _ = c2.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			_, _ = io.Copy(io.Discard, c2)
		}()
		return c1, nil
	}
	if err := func() error {
		_, err := probeUpstreamParent(context.Background(), newSocksParent("127.0.0.1:1080"), target)
		return err
	}(); err == nil || !strings.Contains(err.Error(), "General SOCKS server failure") {
		t.Fatalf("expected General SOCKS server failure, got %v", err)
	}

	httpParentDialer = func(network, address string, timeout time.Duration) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			br := bufio.NewReader(c2)
			for {
				line, err := br.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
			}
			_, _ = io.WriteString(c2, "HTTP/1.1 200 Connection Established\r\n\r\n")
			_, _ = io.Copy(io.Discard, br)
		}()
		return c1, nil
	}
	if _, err := probeUpstreamParent(context.Background(), newHttpParent("127.0.0.1:8080"), target); err != nil {
		t.Fatalf("expected HTTP parent probe to pass, got %v", err)
	}

	// 4. runDoctor returns OK=false immediately on broken config without hitting network
	docRep := runDoctor(DoctorOptions{RcFile: filepath.Join(t.TempDir(), "missing-rc"), Timeout: time.Second})
	if docRep.OK || len(docRep.Checks) != 1 || docRep.Checks[0].Name != "config" || docRep.Checks[0].Status != "FAIL" {
		t.Fatalf("expected immediate config failure in runDoctor, got %+v", docRep)
	}
	_ = errors.New("unused")
}
