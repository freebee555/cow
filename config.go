package main

import (
	"bufio"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const (
	version                   = "1.1.5"
	defaultListenAddr         = "127.0.0.1:7777"
	defaultEstimateTarget     = "connect.rom.miui.com/generate_204"
	defaultRaceDelay          = 500 * time.Millisecond
	defaultTProxySniffTimeout = 150 * time.Millisecond
)

// allow the same tunnel ports as polipo
var defaultTunnelAllowedPort = []string{
	"22", "80", "443", // http, https
	"873",                      // rsync
	"143", "220", "585", "993", // imap, imap3, imap4-ssl, imaps
	"109", "110", "473", "995", // pop2, pop3, hybrid-pop, pop3s
	"5222", "5269", // jabber-client, jabber-server
	"2401", "3690", "9418", // cvspserver, svn, git
}

type portRange struct {
	min uint16
	max uint16
}

type portAllowPolicy struct {
	restrict bool
	allowAll bool
	ports    map[uint16]bool
	ranges   []portRange
}

func (p *portAllowPolicy) Allows(port uint16) bool {
	if port == 0 {
		return false
	}
	if !p.restrict || p.allowAll {
		return true
	}
	if p.ports[port] {
		return true
	}
	for _, r := range p.ranges {
		if port >= r.min && port <= r.max {
			return true
		}
	}
	return false
}

func parsePortNumber(s string) (uint16, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(n), nil
}

func parsePortAllowEntry(s string) (minPort, maxPort uint16, isAll bool, err error) {
	token := strings.TrimSpace(s)
	if token == "" {
		return 0, 0, false, fmt.Errorf("empty port entry")
	}
	if strings.EqualFold(token, "all") || token == "*" {
		return 0, 0, true, nil
	}
	if idx := strings.IndexByte(token, '-'); idx >= 0 {
		startPort, err1 := parsePortNumber(token[:idx])
		if err1 != nil {
			return 0, 0, false, err1
		}
		endPort, err2 := parsePortNumber(token[idx+1:])
		if err2 != nil {
			return 0, 0, false, err2
		}
		if startPort > endPort {
			return 0, 0, false, fmt.Errorf("invalid port range %q", token)
		}
		return startPort, endPort, false, nil
	}
	p, err := parsePortNumber(token)
	if err != nil {
		return 0, 0, false, err
	}
	return p, p, false, nil
}

func isTunnelPortAllowed(portStr string) bool {
	return len(config.TunnelAllowedPort) == 0 || config.TunnelAllowedPort[portStr]
}

func isUDPPortAllowed(port uint16) bool {
	return config.UDPAllowedPort.Allows(port)
}

type RuleAction string

const (
	RuleActionDirect RuleAction = "direct"
	RuleActionProxy  RuleAction = "proxy"
	RuleActionBlock  RuleAction = "block"
)

type RuleSetConfig struct {
	Name   string
	Action RuleAction
	Format string // "json", "srs", or "" (auto-detect)
	Source string
	Remote bool
}

type Config struct {
	RcFile      string // config file
	LogFile     string // path for log file
	AlwaysProxy bool   // whether we should alwyas use parent proxy

	TunnelAllowedPort map[string]bool // allowed ports to create TCP tunnel
	UDPAllowedPort    portAllowPolicy // allowed ports for SOCKS5 UDP relay (unrestricted unless configured)

	RuleSets           []RuleSetConfig
	RuleUpdateInterval time.Duration
	RuleCacheDir       string

	// authenticate client
	UserPasswd     string
	UserPasswdFile string // file that contains user:passwd:[port] pairs
	AllowedClient  string
	AuthTimeout    time.Duration

	// advanced options
	DialTimeout time.Duration
	ReadTimeout time.Duration
	RaceDelay   time.Duration

	Core         int
	DetectSSLErr bool

	HttpErrorCode int

	dir         string // directory containing config file
	StatFile    string // Path for stat file
	BlockedFile string // blocked sites specified by user
	DirectFile  string // direct sites specified by user
	FaultFile   string // recent fault summary JSON file

	// not configurable in config file
	PrintVer        bool
	EstimateTimeout bool   // Whether to run estimateTimeout().
	EstimateTarget  string // Timeout estimate target site.

	// remote-friendly embedded web status & override dashboard
	WebAddr string
	WebAuth string

	// transparent proxy (Linux TPROXY) options
	TProxyMark         int
	TProxySniff        bool
	TProxySniffTimeout time.Duration
}

var config Config
var configNeedUpgrade bool // whether should upgrade config file

func printVersion() {
	fmt.Println("cow version", version)
}

func initConfig(rcFile string) {
	config.dir = filepath.Dir(rcFile)
	config.BlockedFile = filepath.Join(config.dir, blockedFname)
	config.DirectFile = filepath.Join(config.dir, directFname)
	config.StatFile = filepath.Join(config.dir, statFname)
	config.FaultFile = filepath.Join(config.dir, "faults.json")

	config.DetectSSLErr = true
	config.AlwaysProxy = false

	config.AuthTimeout = 2 * time.Hour
	config.DialTimeout = defaultDialTimeout
	config.ReadTimeout = defaultReadTimeout
	config.RaceDelay = defaultRaceDelay

	config.TunnelAllowedPort = make(map[string]bool)
	for _, port := range defaultTunnelAllowedPort {
		config.TunnelAllowedPort[port] = true
	}
	config.UDPAllowedPort = portAllowPolicy{}

	config.RuleSets = nil
	config.RuleUpdateInterval = 24 * time.Hour
	config.RuleCacheDir = filepath.Join(config.dir, "rules")

	config.EstimateTarget = defaultEstimateTarget

	config.TProxyMark = 0
	config.TProxySniff = true
	config.TProxySniffTimeout = defaultTProxySniffTimeout
}

// Whether command line options specifies listen addr
var cmdHasListenAddr bool

func parseCmdLineConfig() *Config {
	var c Config
	var listenAddr string

	flag.StringVar(&c.RcFile, "rc", "", "config file, defaults to $HOME/.cow/rc on Unix, ./rc.txt on Windows")
	// Specifying listen default value to StringVar would override config file options
	flag.StringVar(&listenAddr, "listen", "", "listen address, disables listen in config")
	flag.IntVar(&c.Core, "core", 2, "number of cores to use")
	flag.StringVar(&c.LogFile, "logFile", "", "write output to file")
	flag.BoolVar(&c.PrintVer, "version", false, "print version")
	flag.BoolVar(&c.EstimateTimeout, "estimate", true, "enable/disable estimate timeout")
	flag.StringVar(&c.WebAddr, "web", "", "web dashboard listen address (e.g. 0.0.0.0:7778)")
	flag.StringVar(&c.WebAuth, "webAuth", "", "web dashboard HTTP Basic auth (user:password)")

	flag.Parse()

	if c.PrintVer {
		return &c
	}

	if c.RcFile == "" {
		c.RcFile = getDefaultRcFile()
	} else {
		c.RcFile = expandTilde(c.RcFile)
	}
	if err := isFileExists(c.RcFile); err != nil {
		Fatal("fail to get config file:", err)
	}
	initConfig(c.RcFile)

	if listenAddr != "" {
		configParser{}.ParseListen(listenAddr)
		cmdHasListenAddr = true // must come after parse
	}
	return &c
}

func parseBool(v, msg string) bool {
	switch v {
	case "true":
		return true
	case "false":
		return false
	default:
		Fatalf("%s should be true or false\n", msg)
	}
	return false
}

func parseInt(val, msg string) (i int) {
	var err error
	if i, err = strconv.Atoi(val); err != nil {
		Fatalf("%s should be an integer\n", msg)
	}
	return
}

func parseDuration(val, msg string) (d time.Duration) {
	var err error
	if d, err = time.ParseDuration(val); err != nil {
		Fatalf("%s %v\n", msg, err)
	}
	return
}

func checkServerAddr(addr string) error {
	_, _, err := net.SplitHostPort(addr)
	return err
}

func isUserPasswdValid(val string) bool {
	arr := strings.SplitN(val, ":", 2)
	if len(arr) != 2 || arr[0] == "" || arr[1] == "" {
		return false
	}
	return true
}

func parseSocks5Parent(val string) *socksParent {
	var user, passwd, addr string
	if idx := strings.LastIndex(val, "@"); idx != -1 {
		creds := val[:idx]
		addr = val[idx+1:]
		parts := strings.SplitN(creds, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			Fatal("parent socks5 credentials must be user:password")
		}
		if len(parts[0]) > 255 || len(parts[1]) > 255 {
			Fatal("parent socks5 username/password too long (max 255 bytes)")
		}
		user, passwd = parts[0], parts[1]
	} else {
		addr = val
	}
	if err := checkServerAddr(addr); err != nil {
		Fatal("parent socks server", err)
	}
	if user != "" {
		return newSocksParentWithAuth(addr, user, passwd)
	}
	return newSocksParent(addr)
}

func redactProxyURL(raw string) string {
	at := strings.LastIndex(raw, "@")
	if at == -1 {
		return raw
	}
	if scheme := strings.Index(raw, "://"); scheme != -1 && scheme+3 <= at {
		return raw[:scheme+3] + "***@" + raw[at+1:]
	}
	return "***@" + raw[at+1:]
}

func parseHttpParent(val string) *httpParent {
	var user, passwd, addr string
	if idx := strings.LastIndex(val, "@"); idx != -1 {
		creds := val[:idx]
		addr = val[idx+1:]
		parts := strings.SplitN(creds, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			Fatal("parent http credentials must be user:password")
		}
		user, passwd = parts[0], parts[1]
	} else {
		addr = val
	}
	if err := checkServerAddr(addr); err != nil {
		Fatal("parent http server", err)
	}
	if user != "" {
		return newHttpParentWithAuth(addr, user, passwd)
	}
	return newHttpParent(addr)
}

func parseParentProxyURL(val string) ParentProxy {
	arr := strings.SplitN(val, "://", 2)
	if len(arr) != 2 || arr[0] == "" {
		Fatal("proxy has no protocol specified:", redactProxyURL(val))
	}
	switch strings.ToLower(arr[0]) {
	case "socks5":
		return parseSocks5Parent(arr[1])
	case "http":
		return parseHttpParent(arr[1])
	default:
		Fatalf("no such protocol %q\n", arr[0])
		return nil
	}
}

// proxyParser provides functions to parse different types of parent proxy
type proxyParser struct{}

func (p proxyParser) ProxySocks5(val string) {
	parentProxy.add(parseSocks5Parent(val))
}

func (p proxyParser) ProxyHttp(val string) {
	parentProxy.add(parseHttpParent(val))
}

func (p configParser) ParseNamedProxy(name, val string) {
	normName, idx, ok := parseProxyName(name)
	if !ok || idx < 1 {
		Fatalf("invalid named proxy option %q\n", name)
	}
	pp := parseParentProxyURL(val)
	switch p := pp.(type) {
	case *socksParent:
		p.name = normName
	case *httpParent:
		p.name = normName
	}
	if err := namedParentProxies.add(normName, idx, pp); err != nil {
		Fatal(err)
	}
}

// listenParser provides functions to parse different types of listen addresses
type listenParser struct{}

func (lp listenParser) ListenHttp(val string) {
	if cmdHasListenAddr {
		return
	}
	arr := strings.Fields(val)
	if len(arr) == 0 {
		Fatal("empty listen = http:// address")
	}
	if len(arr) > 2 {
		Fatal("too many fields in listen = http://", val)
	}

	var addr, addrInPAC string
	addr = arr[0]
	if len(arr) == 2 {
		addrInPAC = arr[1]
	}

	if err := checkServerAddr(addr); err != nil {
		Fatal("listen http server", err)
	}
	addListenProxy(newHttpProxy(addr, addrInPAC))
}

func (lp listenParser) ListenSocks5(val string) {
	if cmdHasListenAddr {
		return
	}
	arr := strings.Fields(val)
	if len(arr) == 0 {
		Fatal("empty listen = socks5:// address")
	}
	if len(arr) > 1 {
		Fatal("too many fields in listen = socks5://", val)
	}

	addr := arr[0]
	if err := checkServerAddr(addr); err != nil {
		Fatal("listen socks5 server", err)
	}
	addListenProxy(newSocksProxy(addr))
}

func (lp listenParser) ListenMixed(val string) {
	if cmdHasListenAddr {
		return
	}
	arr := strings.Fields(val)
	if len(arr) == 0 {
		Fatal("empty listen = mixed:// address")
	}
	if len(arr) > 2 {
		Fatal("too many fields in listen = mixed://", val)
	}

	var addr, addrInPAC string
	addr = arr[0]
	if len(arr) == 2 {
		addrInPAC = arr[1]
	}

	if err := checkServerAddr(addr); err != nil {
		Fatal("listen mixed server", err)
	}
	addListenProxy(newMixedProxy(addr, addrInPAC))
}

func (lp listenParser) ListenTproxy(val string) {
	if cmdHasListenAddr {
		return
	}
	arr := strings.Fields(val)
	if len(arr) == 0 {
		Fatal("empty listen = tproxy:// address")
	}
	if len(arr) > 1 {
		Fatal("too many fields in listen = tproxy://", val)
	}

	addr := arr[0]
	if err := checkServerAddr(addr); err != nil {
		Fatal("listen tproxy server", err)
	}
	addListenProxy(newTProxy(addr))
}

// configParser provides functions to parse options in config file.
type configParser struct{}

func (p configParser) ParseProxy(val string) {
	parser := reflect.ValueOf(proxyParser{})
	zeroMethod := reflect.Value{}

	arr := strings.Split(val, "://")
	if len(arr) != 2 || arr[0] == "" {
		Fatal("proxy has no protocol specified:", redactProxyURL(val))
	}
	protocol := strings.ToLower(arr[0])

	methodName := "Proxy" + strings.ToUpper(protocol[0:1]) + protocol[1:]
	method := parser.MethodByName(methodName)
	if method == zeroMethod {
		Fatalf("no such protocol \"%s\"\n", arr[0])
	}
	args := []reflect.Value{reflect.ValueOf(arr[1])}
	method.Call(args)
}

func (p configParser) ParseListen(val string) {
	if cmdHasListenAddr {
		return
	}

	parser := reflect.ValueOf(listenParser{})
	zeroMethod := reflect.Value{}

	var protocol, server string
	arr := strings.Split(val, "://")
	if len(arr) == 1 {
		protocol = "http"
		server = val
		configNeedUpgrade = true
	} else {
		protocol = arr[0]
		server = arr[1]
	}
	if protocol == "" {
		Fatal("listen has no protocol specified:", val)
	}
	protocol = strings.ToLower(protocol)

	methodName := "Listen" + strings.ToUpper(protocol[0:1]) + protocol[1:]
	method := parser.MethodByName(methodName)
	if method == zeroMethod {
		Fatalf("no such listen protocol \"%s\"\n", arr[0])
	}
	args := []reflect.Value{reflect.ValueOf(server)}
	method.Call(args)
}

func (p configParser) ParseLogFile(val string) {
	config.LogFile = expandTilde(val)
}

func (p configParser) ParseAddrInPAC(val string) {
	configNeedUpgrade = true
	arr := strings.Split(val, ",")
	for i, s := range arr {
		if s == "" {
			continue
		}
		if i >= len(listenProxy) {
			Fatal("addrInPAC specified before or with more entries than listen")
		}
		s = strings.TrimSpace(s)
		host, _, err := net.SplitHostPort(s)
		if err != nil {
			Fatal("proxy address in PAC", err)
		}
		if host == "0.0.0.0" {
			Fatal("can't use 0.0.0.0 as proxy address in PAC")
		}
		switch lp := listenProxy[i].(type) {
		case *httpProxy:
			lp.addrInPAC = s
		case *mixedProxy:
			lp.hp.addrInPAC = s
		default:
			Fatal("can't specify address in PAC for non http/mixed proxy")
		}
	}
}

func (p configParser) ParseTunnelAllowedPort(val string) {
	arr := strings.Split(val, ",")
	for _, s := range arr {
		s = strings.TrimSpace(s)
		if _, err := strconv.Atoi(s); err != nil {
			Fatal("tunnel allowed ports", err)
		}
		config.TunnelAllowedPort[s] = true
	}
}

func (p configParser) ParseUDPAllowedPort(val string) {
	arr := strings.Split(val, ",")
	for _, s := range arr {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		minPort, maxPort, isAll, err := parsePortAllowEntry(s)
		if err != nil {
			Fatal("udp allowed ports:", err)
		}
		if isAll {
			config.UDPAllowedPort.allowAll = true
			config.UDPAllowedPort.restrict = false
			continue
		}
		config.UDPAllowedPort.restrict = true
		if minPort == maxPort {
			if config.UDPAllowedPort.ports == nil {
				config.UDPAllowedPort.ports = make(map[uint16]bool)
			}
			config.UDPAllowedPort.ports[minPort] = true
		} else {
			config.UDPAllowedPort.ranges = append(config.UDPAllowedPort.ranges, portRange{min: minPort, max: maxPort})
		}
	}
}

func (p configParser) ParseSocksParent(val string) {
	var pp proxyParser
	pp.ProxySocks5(val)
	configNeedUpgrade = true
}

func (p configParser) ParseAlwaysProxy(val string) {
	config.AlwaysProxy = parseBool(val, "alwaysProxy")
}

func (p configParser) ParseStatFile(val string) {
	config.StatFile = expandTilde(val)
}

func (p configParser) ParseBlockedFile(val string) {
	config.BlockedFile = expandTilde(val)
	if err := isFileExists(config.BlockedFile); err != nil {
		Fatal("blocked file:", err)
	}
}

func (p configParser) ParseDirectFile(val string) {
	config.DirectFile = expandTilde(val)
	if err := isFileExists(config.DirectFile); err != nil {
		Fatal("direct file:", err)
	}
}

// Put actual authentication related config parsing in auth.go, so config.go
// doesn't need to know the details of authentication implementation.

func (p configParser) ParseUserPasswd(val string) {
	config.UserPasswd = val
	if !isUserPasswdValid(config.UserPasswd) {
		Fatal("userPassword syntax wrong, should be in the form of user:passwd")
	}
}

func (p configParser) ParseUserPasswdFile(val string) {
	val = expandTilde(val)
	err := isFileExists(val)
	if err != nil {
		Fatal("userPasswdFile:", err)
	}
	config.UserPasswdFile = val
}

func (p configParser) ParseAllowedClient(val string) {
	config.AllowedClient = val
}

func (p configParser) ParseAuthTimeout(val string) {
	config.AuthTimeout = parseDuration(val, "authTimeout")
}

func (p configParser) ParseCore(val string) {
	config.Core = parseInt(val, "core")
}

func (p configParser) ParseHttpErrorCode(val string) {
	config.HttpErrorCode = parseInt(val, "httpErrorCode")
}

func (p configParser) ParseReadTimeout(val string) {
	config.ReadTimeout = parseDuration(val, "readTimeout")
}

func (p configParser) ParseDialTimeout(val string) {
	config.DialTimeout = parseDuration(val, "dialTimeout")
}

func (p configParser) ParseRaceDelay(val string) {
	config.RaceDelay = parseDuration(val, "raceDelay")
}

func (p configParser) ParseDetectSSLErr(val string) {
	config.DetectSSLErr = parseBool(val, "detectSSLErr")
}

func (p configParser) ParseEstimateTarget(val string) {
	config.EstimateTarget = val
}

// parseProxyName parses "proxy" (index 0) and "proxy1", "proxy2", ... (index >= 1).
// Returns canonical lowercase name, index, and whether it is a valid proxy identifier.
func parseProxyName(s string) (string, int, bool) {
	lower := strings.ToLower(strings.TrimSpace(s))
	if lower == string(RuleActionProxy) {
		return lower, 0, true
	}
	if !strings.HasPrefix(lower, "proxy") {
		return "", 0, false
	}
	suffix := lower[len("proxy"):]
	if suffix == "" || suffix[0] < '1' || suffix[0] > '9' {
		return "", 0, false
	}
	for i := 1; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return "", 0, false
		}
	}
	idx, err := strconv.Atoi(suffix)
	if err != nil || idx < 1 {
		return "", 0, false
	}
	return fmt.Sprintf("proxy%d", idx), idx, true
}

func isProxyRuleAction(act RuleAction) bool {
	_, _, ok := parseProxyName(string(act))
	return ok
}

func parseRuleAction(s string) (RuleAction, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(s))
	switch trimmed {
	case string(RuleActionDirect):
		return RuleActionDirect, true
	case string(RuleActionBlock):
		return RuleActionBlock, true
	default:
		if normName, _, ok := parseProxyName(trimmed); ok {
			return RuleAction(normName), true
		}
		return "", false
	}
}

func inferRuleSetFormat(src, explicit string) (string, error) {
	if explicit != "" {
		f := strings.ToLower(strings.TrimSpace(explicit))
		if f != "json" && f != "srs" {
			return "", fmt.Errorf("unsupported ruleSet format %q (expected json or srs)", explicit)
		}
		return f, nil
	}
	clean := src
	if u, err := url.Parse(src); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		clean = u.Path
	}
	lower := strings.ToLower(clean)
	switch {
	case strings.HasSuffix(lower, ".srs"):
		return "srs", nil
	case strings.HasSuffix(lower, ".json"):
		return "json", nil
	default:
		return "", nil
	}
}

func deriveRuleSetName(src string, existing []RuleSetConfig) string {
	base := ""
	if u, err := url.Parse(src); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		base = path.Base(u.Path)
		if base == "" || base == "." || base == "/" {
			base = u.Host
		}
	} else {
		base = filepath.Base(src)
	}
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".srs") {
		base = base[:len(base)-4]
	} else if strings.HasSuffix(lower, ".json") {
		base = base[:len(base)-5]
	}
	if base == "" || base == "." || base == "/" {
		base = fmt.Sprintf("rule-%d", len(existing)+1)
	}

	name := base
	for suffix := 2; ; suffix++ {
		conflict := false
		for _, rs := range existing {
			if rs.Name == name {
				conflict = true
				break
			}
		}
		if !conflict {
			return name
		}
		name = fmt.Sprintf("%s-%d", base, suffix)
	}
}

func (p configParser) ParseRuleSet(val string) {
	fields := strings.Fields(val)
	if len(fields) < 2 || len(fields) > 3 {
		Fatalf("ruleSet syntax wrong %q, expected: <direct|proxy|proxy1|...|block> <url-or-path> [json|srs]\n", val)
	}
	action, ok := parseRuleAction(fields[0])
	if !ok {
		Fatalf("ruleSet action %q invalid, expected direct, block, or proxy/proxyN\n", fields[0])
	}
	src := fields[1]
	lowerSrc := strings.ToLower(src)
	remote := strings.HasPrefix(lowerSrc, "http://") || strings.HasPrefix(lowerSrc, "https://")
	if remote {
		u, err := url.Parse(src)
		if err != nil || u.Host == "" {
			Fatalf("ruleSet URL invalid %q\n", src)
		}
	} else {
		src = expandTilde(src)
		if !filepath.IsAbs(src) && config.dir != "" {
			src = filepath.Join(config.dir, src)
		}
	}
	explicitFmt := ""
	if len(fields) == 3 {
		explicitFmt = fields[2]
	}
	format, err := inferRuleSetFormat(src, explicitFmt)
	if err != nil {
		Fatalf("ruleSet %s\n", err)
	}
	name := deriveRuleSetName(src, config.RuleSets)
	config.RuleSets = append(config.RuleSets, RuleSetConfig{
		Name:   name,
		Action: action,
		Format: format,
		Source: src,
		Remote: remote,
	})
}

func (p configParser) ParseRuleUpdateInterval(val string) {
	config.RuleUpdateInterval = parseDuration(val, "ruleUpdateInterval")
}

func (p configParser) ParseRuleCacheDir(val string) {
	config.RuleCacheDir = expandTilde(val)
}

func (p configParser) ParseWebAddr(val string) {
	if err := checkServerAddr(val); err != nil {
		Fatal("webAddr invalid:", err)
	}
	config.WebAddr = val
}

func (p configParser) ParseWebAuth(val string) {
	if !isUserPasswdValid(val) {
		Fatal("webAuth syntax wrong, should be user:password")
	}
	config.WebAuth = val
}

func (p configParser) ParseTproxyMark(val string) {
	n, err := strconv.ParseInt(strings.TrimSpace(val), 0, 32)
	if err != nil || n < 0 {
		Fatalf("tproxyMark invalid %q: must be non-negative integer\n", val)
	}
	config.TProxyMark = int(n)
}

func (p configParser) ParseTproxySniff(val string) {
	config.TProxySniff = parseBool(val, "tproxySniff")
}

func (p configParser) ParseTproxySniffTimeout(val string) {
	d := parseDuration(val, "tproxySniffTimeout")
	if d <= 0 {
		Fatalf("tproxySniffTimeout must be > 0, got %v\n", d)
	}
	config.TProxySniffTimeout = d
}

// overrideConfig should contain options from command line to override options
// in config file.
func parseConfig(rc string, override *Config) {
	parseConfigWithOptions(rc, override, true)
}

func parseConfigWithOptions(rc string, override *Config, allowUpgrade bool) {
	// fmt.Println("rcFile:", path)
	f, err := os.Open(expandTilde(rc))
	if err != nil {
		Fatal("Error opening config file:", err)
	}

	IgnoreUTF8BOM(f)

	scanner := bufio.NewScanner(f)

	parser := reflect.ValueOf(configParser{})
	zeroMethod := reflect.Value{}
	var lines []string // store lines for upgrade

	var n int
	for scanner.Scan() {
		lines = append(lines, scanner.Text())

		n++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' {
			continue
		}

		v := strings.SplitN(line, "=", 2)
		if len(v) != 2 {
			Fatal("config syntax error on line", n)
		}
		key, val := strings.TrimSpace(v[0]), strings.TrimSpace(v[1])
		if key == "" {
			Fatal("empty option key on line", n)
		}

		if normKey, idx, ok := parseProxyName(key); ok && idx >= 1 {
			if val == "" {
				Fatalf("empty %s, please comment or remove unused option\n", key)
			}
			(configParser{}).ParseNamedProxy(normKey, val)
			continue
		}

		methodName := "Parse" + strings.ToUpper(key[0:1]) + key[1:]
		method := parser.MethodByName(methodName)
		if method == zeroMethod {
			Fatalf("no such option \"%s\"\n", key)
		}
		if val == "" && key != "logFile" {
			Fatalf("empty %s, please comment or remove unused option\n", key)
		}
		args := []reflect.Value{reflect.ValueOf(val)}
		method.Call(args)
	}
	if scanner.Err() != nil {
		Fatalf("Error reading rc file: %v\n", scanner.Err())
	}
	f.Close()

	overrideConfig(&config, override)
	checkConfig()

	if allowUpgrade && configNeedUpgrade {
		upgradeConfig(rc, lines)
	}
}

func upgradeConfig(rc string, lines []string) {
	newrc := rc + ".upgrade"
	f, err := os.Create(newrc)
	if err != nil {
		fmt.Println("can't create upgraded config file")
		return
	}

	// Upgrade config.
	proxyId := 0
	listenId := 0
	w := bufio.NewWriter(f)
	for _, line := range lines {
		line := strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			w.WriteString(line + newLine)
			continue
		}

		v := strings.Split(line, "=")
		key := strings.TrimSpace(v[0])

		switch key {
		case "listen":
			listen := listenProxy[listenId]
			listenId++
			w.WriteString(listen.genConfig() + newLine)
			// comment out original
			w.WriteString("#" + line + newLine)
		case "socksParent":
			backPool, ok := parentProxy.(*backupParentPool)
			if !ok {
				panic("initial parent pool should be backup pool")
			}
			parent := &backPool.parent[proxyId]
			proxyId++
			w.WriteString(parent.genConfig() + newLine)
			// comment out original
			w.WriteString("#" + line + newLine)
		case "addrInPAC":
			// just comment out
			w.WriteString("#" + line + newLine)
		case "proxy":
			proxyId++
			w.WriteString(line + newLine)
		default:
			w.WriteString(line + newLine)
		}
	}
	w.Flush()
	f.Close() // Must close file before renaming, otherwise will fail on windows.

	// Rename new and old config file.
	if err := os.Rename(rc, rc+"0.8"); err != nil {
		fmt.Println("can't backup config file for upgrade:", err)
		return
	}
	if err := os.Rename(newrc, rc); err != nil {
		fmt.Println("can't rename upgraded rc to original name:", err)
		return
	}
}

func overrideConfig(oldconfig, override *Config) {
	newVal := reflect.ValueOf(override).Elem()
	oldVal := reflect.ValueOf(oldconfig).Elem()

	// typeOfT := newVal.Type()
	for i := 0; i < newVal.NumField(); i++ {
		newField := newVal.Field(i)
		oldField := oldVal.Field(i)
		// log.Printf("%d: %s %s = %v\n", i,
		// typeOfT.Field(i).Name, newField.Type(), newField.Interface())
		switch newField.Kind() {
		case reflect.String:
			s := newField.String()
			if s != "" {
				oldField.SetString(s)
			}
		case reflect.Int:
			i := newField.Int()
			if i != 0 {
				oldField.SetInt(i)
			}
		}
	}

	oldconfig.EstimateTimeout = override.EstimateTimeout
}

// Must call checkConfig before using config.
func checkConfig() {
	// listenAddr must be handled first, as addrInPAC dependends on this.
	if listenProxy == nil {
		listenProxy = []Proxy{newHttpProxy(defaultListenAddr, "")}
	}
	if config.WebAddr != "" {
		if err := checkServerAddr(config.WebAddr); err != nil {
			Fatal("webAddr invalid:", err)
		}
	}
	if config.WebAuth != "" && !isUserPasswdValid(config.WebAuth) {
		Fatal("webAuth syntax wrong, should be user:password")
	}
	for _, rs := range config.RuleSets {
		if isProxyRuleAction(rs.Action) && !hasRuleProxy(string(rs.Action)) {
			errl.Printf("warning: ruleSet %q references unconfigured proxy %q\n", rs.Name, rs.Action)
		}
	}
}
