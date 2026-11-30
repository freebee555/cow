package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseUserPasswd(t *testing.T) {
	testData := []struct {
		val  string
		user string
		au   *authUser
	}{
		{"foo:bar", "foo", &authUser{"bar", "", 0}},
		{"foo:bar:-1", "", nil},
		{"hello:world:", "hello", &authUser{"world", "", 0}},
		{"hello:world:0", "", nil},
		{"hello:world:1024", "hello", &authUser{"world", "", 1024}},
		{"hello:world:65535", "hello", &authUser{"world", "", 65535}},
	}

	for _, td := range testData {
		user, au, err := parseUserPasswd(td.val)
		if td.au == nil {
			if err == nil {
				t.Error(td.val, "should return error")
			}
			continue
		}
		if td.user != user {
			t.Error(td.val, "user should be:", td.user, "got:", user)
		}
		if td.au.passwd != au.passwd {
			t.Error(td.val, "passwd should be:", td.au.passwd, "got:", au.passwd)
		}
		if td.au.port != au.port {
			t.Error(td.val, "port should be:", td.au.port, "got:", au.port)
		}
	}
}

func TestCalcDigest(t *testing.T) {
	a1 := md5sum("cyf" + ":" + authRealm + ":" + "wlx")
	auth := map[string]string{
		"nonce":  "50ed159c3b707061418bbb14",
		"nc":     "00000001",
		"cnonce": "6c46874228c087eb",
		"uri":    "/",
	}
	const targetDigest = "bad1cb3526e4b257a62cda10f7c25aad"

	digest := calcRequestDigest(auth, a1, "GET")
	if digest != targetDigest {
		t.Errorf("authentication digest calculation wrong, got: %x, should be: %s\n", digest, targetDigest)
	}
}

func TestParseAllowedClient(t *testing.T) {
	parseAllowedClient("") // this should not cause error

	parseAllowedClient("192.168.1.1/16, 192.169.1.2")

	na := &auth.allowedClient[0]
	if !na.ip.Equal(net.ParseIP("192.168.0.0")) {
		t.Error("ParseAllowedClient 192.168.1.1/16 ip error, got ip:", na.ip)
	}
	mask := []byte(na.mask)
	if mask[0] != 0xff || mask[1] != 0xff || mask[2] != 0 || mask[3] != 0 {
		t.Error("ParseAllowedClient 192.168.1.1/16 mask error")
	}

	na = &auth.allowedClient[1]
	if !na.ip.Equal(net.ParseIP("192.169.1.2")) {
		t.Error("ParseAllowedClient 192.169.1.2 ip error")
	}
	mask = []byte(na.mask)
	if mask[0] != 0xff || mask[1] != 0xff || mask[2] != 0xff || mask[3] != 0xff {
		t.Error("ParseAllowedClient 192.169.1.2 mask error")
	}
}

func TestAuthIP(t *testing.T) {
	parseAllowedClient("192.168.0.0/16, 192.169.2.1, 10.0.0.0/8, 8.8.8.8")

	var testData = []struct {
		ip      string
		allowed bool
	}{
		{"10.1.2.3", true},
		{"192.168.1.2", true},
		{"192.169.2.1", true},
		{"192.169.2.2", false},
		{"8.8.8.8", true},
		{"1.2.3.4", false},
	}

	for _, td := range testData {
		if authIP(td.ip) != td.allowed {
			if td.allowed {
				t.Errorf("%s should be allowed\n", td.ip)
			} else {
				t.Errorf("%s should NOT be allowed\n", td.ip)
			}
		}
	}
}

func TestAuthIPv6Isolation(t *testing.T) {
	origAllowed := auth.allowedClient
	defer func() { auth.allowedClient = origAllowed }()

	parseAllowedClient("192.168.1.0/24, 2001:db8::/32, ::1")

	tests := []struct {
		ip      string
		allowed bool
	}{
		{"192.168.1.50", true},
		{"192.168.2.50", false},
		{"2001:db8::1", true},
		{"2001:db9::1", false},
		{"fe80::1", false},
		{"::1", true},
		{"not-an-ip", false},
	}
	for _, tt := range tests {
		if got := authIP(tt.ip); got != tt.allowed {
			t.Errorf("authIP(%q) = %v, want %v", tt.ip, got, tt.allowed)
		}
	}
}

func TestAuthTimeoutNoOverflow(t *testing.T) {
	origConfig := config
	origAuth := auth
	defer func() {
		config = origConfig
		auth = origAuth
	}()

	initConfig("")
	config.UserPasswd = "alice:secret"
	initAuth()

	if auth.authed == nil {
		t.Fatal("auth.authed should be initialized")
	}
	if auth.authed.timeout != 2*time.Hour {
		t.Fatalf("auth.authed.timeout = %v, want 2h", auth.authed.timeout)
	}
}

func TestAuthBasicWithColonInPassword(t *testing.T) {
	origAuth := auth
	defer func() { auth = origAuth }()

	auth.user = map[string]*authUser{
		"alice": {passwd: "pass:with:colons"},
	}

	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	cc := &clientConn{Conn: server}
	creds := base64.StdEncoding.EncodeToString([]byte("alice:pass:with:colons"))
	if err := authBasic(cc, creds); err != nil {
		t.Fatalf("authBasic failed with colon password: %v", err)
	}

	wrongCreds := base64.StdEncoding.EncodeToString([]byte("alice:wrong"))
	if err := authBasic(cc, wrongCreds); err != errAuthRequired {
		t.Fatalf("authBasic wrong password = %v, want errAuthRequired", err)
	}
}

func TestDigestNonceSecurity(t *testing.T) {
	nonce := genNonce()
	if err := verifyNonce(nonce); err != nil {
		t.Fatalf("verifyNonce(%q) unexpected error: %v", nonce, err)
	}

	// Tampered signature
	parts := strings.Split(nonce, "-")
	if len(parts) != 3 {
		t.Fatalf("unexpected nonce format: %q", nonce)
	}
	tampered := parts[0] + "-" + parts[1] + "-" + strings.Repeat("0", 32)
	if err := verifyNonce(tampered); err != errAuthRequired {
		t.Errorf("verifyNonce tampered = %v, want errAuthRequired", err)
	}

	// Malformed
	if err := verifyNonce("50ed159c"); err == nil {
		t.Error("expected error for malformed nonce")
	}

	// Future timestamp beyond skew tolerance (would still fail signature if unsigned)
	future := fmt.Sprintf("%x-0102030405060708-%s", time.Now().Add(time.Hour).Unix(), parts[2])
	if err := verifyNonce(future); err == nil {
		t.Error("expected error for future forged nonce")
	}
}
