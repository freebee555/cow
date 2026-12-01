package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxRuleSetDownloadBytes = 32 << 20
	ruleSetDownloadTimeout  = 30 * time.Second
)

// RuleSetStatus summarizes the runtime state of one configured ruleSet for UI/API inspection.
type RuleSetStatus struct {
	Name        string     `json:"name"`
	Action      RuleAction `json:"action"`
	Format      string     `json:"format"`
	Source      string     `json:"source"`
	Remote      bool       `json:"remote"`
	RuleCount   int        `json:"ruleCount"`
	Loaded      bool       `json:"loaded"`
	LastUpdated string     `json:"lastUpdated,omitempty"`
	LastError   string     `json:"lastError,omitempty"`
}

type compiledRule struct {
	isLogical bool
	logicalOr bool
	subRules  []compiledRule
	invert    bool

	hasSupported   bool
	hasUnsupported bool

	networks       map[string]bool
	ports          map[uint16]bool
	portRanges     []portRange
	ipRanges       []ipAddrRange
	domainMatcher  *srsDomainMatcher
	domainKeywords []string
	domainRegexes  []*regexp.Regexp
}

func (r *compiledRule) addNetworks(nets []string) {
	if len(nets) == 0 {
		return
	}
	if r.networks == nil {
		r.networks = make(map[string]bool, len(nets))
	}
	added := false
	for _, n := range nets {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" {
			r.networks[n] = true
			added = true
		}
	}
	if added {
		r.hasSupported = true
	}
}

func (r *compiledRule) addPorts(ports []uint16) {
	if len(ports) == 0 {
		return
	}
	if r.ports == nil {
		r.ports = make(map[uint16]bool, len(ports))
	}
	for _, p := range ports {
		r.ports[p] = true
	}
	r.hasSupported = true
}

func (r *compiledRule) addPortRanges(ranges []string) error {
	for _, s := range ranges {
		pr, err := parsePortRangeString(s)
		if err != nil {
			return err
		}
		r.portRanges = append(r.portRanges, pr)
		r.hasSupported = true
	}
	return nil
}

func (r *compiledRule) addDomainKeywords(kws []string) {
	for _, kw := range kws {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if kw != "" {
			r.domainKeywords = append(r.domainKeywords, kw)
			r.hasSupported = true
		}
	}
}

func (r *compiledRule) addDomainRegexes(patterns []string) error {
	for _, p := range patterns {
		if p == "" {
			continue
		}
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("invalid domain_regex %q: %w", p, err)
		}
		r.domainRegexes = append(r.domainRegexes, re)
		r.hasSupported = true
	}
	return nil
}

func (r *compiledRule) hasDomainConditions() bool {
	return (r.domainMatcher != nil && (len(r.domainMatcher.labels) > 0 || r.domainMatcher.isLeaf(0))) ||
		len(r.domainKeywords) > 0 ||
		len(r.domainRegexes) > 0
}

func (r *compiledRule) matchDomain(domain string) bool {
	if domain == "" {
		return false
	}
	if r.domainMatcher != nil && r.domainMatcher.Match(domain) {
		return true
	}
	for _, kw := range r.domainKeywords {
		if strings.Contains(domain, kw) {
			return true
		}
	}
	for _, re := range r.domainRegexes {
		if re.MatchString(domain) {
			return true
		}
	}
	return false
}

func (r *compiledRule) matchPort(port uint16) bool {
	if port == 0 {
		return false
	}
	if r.ports[port] {
		return true
	}
	for _, pr := range r.portRanges {
		if port >= pr.min && port <= pr.max {
			return true
		}
	}
	return false
}

func (r *compiledRule) match(domain string, ip netip.Addr, hasIP bool, port uint16, network string) bool {
	if r.isLogical {
		if len(r.subRules) == 0 {
			return false
		}
		matched := !r.logicalOr
		for i := range r.subRules {
			subMatch := r.subRules[i].match(domain, ip, hasIP, port, network)
			if r.logicalOr {
				if subMatch {
					matched = true
					break
				}
			} else if !subMatch {
				matched = false
				break
			}
		}
		if r.invert {
			return !matched
		}
		return matched
	}

	if !r.hasSupported || r.hasUnsupported {
		return false
	}

	matched := true
	if len(r.networks) > 0 {
		if network == "" || !r.networks[network] {
			matched = false
		}
	}
	if matched && (len(r.ports) > 0 || len(r.portRanges) > 0) {
		if !r.matchPort(port) {
			matched = false
		}
	}
	if matched && len(r.ipRanges) > 0 {
		// Never perform local DNS resolution for ip_cidr rules when target is a domain.
		if !hasIP || !ipRangesContain(r.ipRanges, ip) {
			matched = false
		}
	}
	if matched && r.hasDomainConditions() {
		if hasIP || !r.matchDomain(domain) {
			matched = false
		}
	}

	if r.invert {
		return !matched
	}
	return matched
}

// stringList accepts either a single JSON string or an array of strings, matching sing-box JSON schemas.
type stringList []string

func (l *stringList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*l = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []string
		if err := json.Unmarshal(data, &arr); err != nil {
			return err
		}
		*l = arr
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	*l = []string{single}
	return nil
}

// uint16List accepts either a single JSON uint16 or an array of uint16s.
type uint16List []uint16

func (l *uint16List) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*l = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []uint16
		if err := json.Unmarshal(data, &arr); err != nil {
			return err
		}
		*l = arr
		return nil
	}
	var single uint16
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	*l = []uint16{single}
	return nil
}

type jsonRuleSetFile struct {
	Version int            `json:"version"`
	Rules   []jsonRuleNode `json:"rules"`
}

type jsonRuleNode struct {
	Type   string         `json:"type"`
	Mode   string         `json:"mode"`
	Rules  []jsonRuleNode `json:"rules"`
	Invert bool           `json:"invert"`

	Network       stringList `json:"network"`
	Domain        stringList `json:"domain"`
	DomainSuffix  stringList `json:"domain_suffix"`
	DomainKeyword stringList `json:"domain_keyword"`
	DomainRegex   stringList `json:"domain_regex"`
	IPCIDR        stringList `json:"ip_cidr"`
	Port          uint16List `json:"port"`
	PortRange     stringList `json:"port_range"`

	// Recognized but unsupported at proxy layer; prevents false matches when present.
	QueryType            json.RawMessage `json:"query_type"`
	SourceIPCIDR         stringList      `json:"source_ip_cidr"`
	SourcePort           uint16List      `json:"source_port"`
	SourcePortRange      stringList      `json:"source_port_range"`
	ProcessName          stringList      `json:"process_name"`
	ProcessPath          stringList      `json:"process_path"`
	ProcessPathRegex     stringList      `json:"process_path_regex"`
	PackageName          stringList      `json:"package_name"`
	WifiSSID             stringList      `json:"wifi_ssid"`
	WifiBSSID            stringList      `json:"wifi_bssid"`
	NetworkType          json.RawMessage `json:"network_type"`
	NetworkIsExpensive   *bool           `json:"network_is_expensive"`
	NetworkIsConstrained *bool           `json:"network_is_constrained"`
}

func compileJSONRuleNode(node jsonRuleNode) (compiledRule, error) {
	if strings.EqualFold(node.Type, "logical") {
		mode := strings.ToLower(strings.TrimSpace(node.Mode))
		if mode != "and" && mode != "or" {
			return compiledRule{}, fmt.Errorf("invalid logical rule mode %q", node.Mode)
		}
		subs := make([]compiledRule, 0, len(node.Rules))
		for _, sub := range node.Rules {
			cs, err := compileJSONRuleNode(sub)
			if err != nil {
				return compiledRule{}, err
			}
			subs = append(subs, cs)
		}
		return compiledRule{
			isLogical: true,
			logicalOr: mode == "or",
			subRules:  subs,
			invert:    node.Invert,
		}, nil
	}
	if node.Type != "" && !strings.EqualFold(node.Type, "default") {
		return compiledRule{}, fmt.Errorf("unknown JSON rule type %q", node.Type)
	}

	var r compiledRule
	r.invert = node.Invert
	r.addNetworks(node.Network)
	if len(node.Domain) > 0 || len(node.DomainSuffix) > 0 {
		dm := buildSRSDomainMatcher(node.Domain, node.DomainSuffix)
		r.domainMatcher = dm
		if len(dm.labels) > 0 || dm.isLeaf(0) {
			r.hasSupported = true
		}
	}
	r.addDomainKeywords(node.DomainKeyword)
	if err := r.addDomainRegexes(node.DomainRegex); err != nil {
		return compiledRule{}, err
	}
	if len(node.IPCIDR) > 0 {
		ranges := make([]ipAddrRange, 0, len(node.IPCIDR))
		for _, cidr := range node.IPCIDR {
			rng, err := parseCIDRToRange(cidr)
			if err != nil {
				return compiledRule{}, fmt.Errorf("invalid ip_cidr %q: %w", cidr, err)
			}
			ranges = append(ranges, rng)
		}
		r.ipRanges = normalizeIPRanges(ranges)
		r.hasSupported = true
	}
	r.addPorts(node.Port)
	if err := r.addPortRanges(node.PortRange); err != nil {
		return compiledRule{}, err
	}

	if hasNonEmptyJSON(node.QueryType) || len(node.SourceIPCIDR) > 0 ||
		len(node.SourcePort) > 0 || len(node.SourcePortRange) > 0 ||
		len(node.ProcessName) > 0 || len(node.ProcessPath) > 0 ||
		len(node.ProcessPathRegex) > 0 || len(node.PackageName) > 0 ||
		len(node.WifiSSID) > 0 || len(node.WifiBSSID) > 0 ||
		hasNonEmptyJSON(node.NetworkType) ||
		node.NetworkIsExpensive != nil || node.NetworkIsConstrained != nil {
		r.hasUnsupported = true
	}

	return r, nil
}

func hasNonEmptyJSON(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "[]" && s != "{}"
}

func parseJSONRuleSet(data []byte) ([]compiledRule, error) {
	var f jsonRuleSetFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("decode JSON ruleset: %w", err)
	}
	if f.Version < 1 || f.Version > 4 {
		return nil, fmt.Errorf("unsupported JSON ruleset version %d", f.Version)
	}
	rules := make([]compiledRule, 0, len(f.Rules))
	for i, node := range f.Rules {
		cr, err := compileJSONRuleNode(node)
		if err != nil {
			return nil, fmt.Errorf("compile JSON rule #%d: %w", i, err)
		}
		rules = append(rules, cr)
	}
	return rules, nil
}

func parseRuleSetBytes(data []byte, formatHint string) ([]compiledRule, string, error) {
	if len(data) == 0 {
		return nil, "", errors.New("empty ruleSet payload")
	}
	fmtUsed := strings.ToLower(strings.TrimSpace(formatHint))
	if fmtUsed == "" {
		if len(data) >= 4 && data[0] == 'S' && data[1] == 'R' && data[2] == 'S' {
			fmtUsed = "srs"
		} else {
			fmtUsed = "json"
		}
	}
	switch fmtUsed {
	case "srs":
		rules, err := parseSRSRuleSet(data)
		return rules, "srs", err
	case "json":
		rules, err := parseJSONRuleSet(data)
		return rules, "json", err
	default:
		return nil, "", fmt.Errorf("unsupported ruleSet format %q", fmtUsed)
	}
}

type compiledRuleSet struct {
	cfg         RuleSetConfig
	actualFmt   string
	rules       []compiledRule
	loaded      bool
	lastUpdated time.Time
	lastError   string
}

func (cs *compiledRuleSet) match(domain string, ip netip.Addr, hasIP bool, port uint16, network string) bool {
	if !cs.loaded {
		return false
	}
	for i := range cs.rules {
		if cs.rules[i].match(domain, ip, hasIP, port, network) {
			return true
		}
	}
	return false
}

func (cs *compiledRuleSet) status() RuleSetStatus {
	fmtName := cs.actualFmt
	if fmtName == "" {
		fmtName = cs.cfg.Format
	}
	if fmtName == "" {
		fmtName = "auto"
	}
	st := RuleSetStatus{
		Name:      cs.cfg.Name,
		Action:    cs.cfg.Action,
		Format:    fmtName,
		Source:    cs.cfg.Source,
		Remote:    cs.cfg.Remote,
		RuleCount: len(cs.rules),
		Loaded:    cs.loaded,
		LastError: cs.lastError,
	}
	if !cs.lastUpdated.IsZero() {
		st.LastUpdated = cs.lastUpdated.Format(time.RFC3339)
	}
	return st
}

type ruleSnapshot struct {
	sets []*compiledRuleSet
}

type RuleManager struct {
	snapshot atomic.Pointer[ruleSnapshot]

	updateMu sync.Mutex
	cacheDir string
	httpGet  func(ctx context.Context, rawURL string) ([]byte, error)
}

var ruleManager = newRuleManager()

func newRuleManager() *RuleManager {
	rm := &RuleManager{
		httpGet: defaultFetchRuleSet,
	}
	rm.snapshot.Store(&ruleSnapshot{})
	return rm
}

func normalizeTargetHost(host string) (domain string, ip netip.Addr, hasIP bool) {
	h := strings.TrimSpace(host)
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if h == "" {
		return "", netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return "", addr.Unmap(), true
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return h, netip.Addr{}, false
}

func (rm *RuleManager) Match(host string, port uint16, network string) (RuleAction, string, bool) {
	snap := rm.snapshot.Load()
	if snap == nil || len(snap.sets) == 0 {
		return "", "", false
	}
	domain, ip, hasIP := normalizeTargetHost(host)
	netLower := strings.ToLower(network)
	for _, set := range snap.sets {
		if set.match(domain, ip, hasIP, port, netLower) {
			return set.cfg.Action, set.cfg.Name, true
		}
	}
	return "", "", false
}

func (rm *RuleManager) Statuses() []RuleSetStatus {
	snap := rm.snapshot.Load()
	if snap == nil || len(snap.sets) == 0 {
		return []RuleSetStatus{}
	}
	out := make([]RuleSetStatus, len(snap.sets))
	for i, s := range snap.sets {
		out[i] = s.status()
	}
	return out
}

func (rm *RuleManager) HasRemote() bool {
	snap := rm.snapshot.Load()
	if snap == nil {
		return false
	}
	for _, s := range snap.sets {
		if s.cfg.Remote {
			return true
		}
	}
	return false
}

func ruleCacheFilePath(cacheDir string, cfg RuleSetConfig) string {
	if cacheDir == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(cfg.Source))
	shortHash := hex.EncodeToString(sum[:4])
	safeName := strings.Map(func(r rune) rune {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			return r
		default:
			return '_'
		}
	}, cfg.Name)
	if safeName == "" {
		safeName = "ruleset"
	}
	return filepath.Join(cacheDir, fmt.Sprintf("%s-%s.cache", safeName, shortHash))
}

func writeRuleCacheAtomic(path string, data []byte) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadInitial populates compiled rule sets from local files and remote cache files
// immediately on startup without blocking on network access.
func (rm *RuleManager) LoadInitial(cfgs []RuleSetConfig, cacheDir string) {
	rm.updateMu.Lock()
	defer rm.updateMu.Unlock()

	rm.cacheDir = cacheDir
	sets := make([]*compiledRuleSet, len(cfgs))
	for i, cfg := range cfgs {
		cs := &compiledRuleSet{cfg: cfg}
		var path string
		if cfg.Remote {
			path = ruleCacheFilePath(cacheDir, cfg)
		} else {
			path = cfg.Source
		}
		if path != "" {
			if data, err := os.ReadFile(path); err == nil {
				if rules, actualFmt, perr := parseRuleSetBytes(data, cfg.Format); perr == nil {
					cs.rules = rules
					cs.actualFmt = actualFmt
					cs.loaded = true
					if st, serr := os.Stat(path); serr == nil {
						cs.lastUpdated = st.ModTime()
					}
					info.Printf("loaded ruleSet %q (%s, %s, %d rules)\n", cfg.Name, cfg.Action, actualFmt, len(rules))
				} else {
					cs.lastError = perr.Error()
					errl.Printf("failed to parse ruleSet %q from %s: %v\n", cfg.Name, path, perr)
				}
			} else if !cfg.Remote {
				cs.lastError = err.Error()
				errl.Printf("failed to read local ruleSet %q (%s): %v\n", cfg.Name, path, err)
			}
		}
		sets[i] = cs
	}
	rm.snapshot.Store(&ruleSnapshot{sets: sets})
}

func (rm *RuleManager) ReloadLocal() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rm.UpdateAll(ctx, false)
}

func cloneRuleSetEntry(cs *compiledRuleSet) *compiledRuleSet {
	return &compiledRuleSet{
		cfg:         cs.cfg,
		actualFmt:   cs.actualFmt,
		rules:       cs.rules,
		loaded:      cs.loaded,
		lastUpdated: cs.lastUpdated,
		lastError:   cs.lastError,
	}
}

func (rm *RuleManager) UpdateAll(ctx context.Context, includeRemote bool) []RuleSetStatus {
	rm.updateMu.Lock()
	defer rm.updateMu.Unlock()

	cur := rm.snapshot.Load()
	if cur == nil || len(cur.sets) == 0 {
		return []RuleSetStatus{}
	}

	nextSets := make([]*compiledRuleSet, len(cur.sets))
	for i, existing := range cur.sets {
		cs := cloneRuleSetEntry(existing)
		nextSets[i] = cs

		if cs.cfg.Remote && !includeRemote {
			continue
		}

		var data []byte
		var fetchErr error
		if cs.cfg.Remote {
			fetchFn := rm.httpGet
			if fetchFn == nil {
				fetchFn = defaultFetchRuleSet
			}
			data, fetchErr = fetchFn(ctx, cs.cfg.Source)
		} else {
			data, fetchErr = os.ReadFile(cs.cfg.Source)
		}
		if fetchErr != nil {
			cs.lastError = fetchErr.Error()
			errl.Printf("failed to update ruleSet %q: %v\n", cs.cfg.Name, fetchErr)
			continue
		}

		rules, actualFmt, parseErr := parseRuleSetBytes(data, cs.cfg.Format)
		if parseErr != nil {
			cs.lastError = parseErr.Error()
			errl.Printf("failed to parse updated ruleSet %q: %v\n", cs.cfg.Name, parseErr)
			continue
		}

		if cs.cfg.Remote && rm.cacheDir != "" {
			if cerr := writeRuleCacheAtomic(ruleCacheFilePath(rm.cacheDir, cs.cfg), data); cerr != nil {
				errl.Printf("warning: failed to cache ruleSet %q: %v\n", cs.cfg.Name, cerr)
			}
		}

		cs.rules = rules
		cs.actualFmt = actualFmt
		cs.loaded = true
		cs.lastUpdated = time.Now()
		cs.lastError = ""
		info.Printf("updated ruleSet %q (%s, %s, %d rules)\n", cs.cfg.Name, cs.cfg.Action, actualFmt, len(rules))
	}

	rm.snapshot.Store(&ruleSnapshot{sets: nextSets})
	out := make([]RuleSetStatus, len(nextSets))
	for i, cs := range nextSets {
		out[i] = cs.status()
	}
	return out
}

func (rm *RuleManager) StartBackground(stop <-chan struct{}, interval time.Duration) {
	if !rm.HasRemote() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		rm.UpdateAll(ctx, true)
		cancel()

		if interval <= 0 {
			return
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				rm.UpdateAll(ctx, true)
				cancel()
			case <-stop:
				return
			}
		}
	}()
}

func initRuleSets(stop <-chan struct{}) {
	ruleManager.LoadInitial(config.RuleSets, config.RuleCacheDir)
	ruleManager.StartBackground(stop, config.RuleUpdateInterval)
}

func defaultFetchRuleSet(ctx context.Context, rawURL string) ([]byte, error) {
	data, directErr := fetchURLWithClient(ctx, &http.Client{Timeout: ruleSetDownloadTimeout}, rawURL)
	if directErr == nil {
		return data, nil
	}
	if parentProxy.empty() {
		return nil, directErr
	}

	// If direct fetch fails (e.g. GitHub raw URL blocked), fall back to configured SOCKS5 parent proxy.
	proxyClient := &http.Client{
		Timeout: ruleSetDownloadTimeout,
		Transport: &http.Transport{
			DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
				u, err := ParseRequestURI(addr)
				if err != nil {
					return nil, err
				}
				return parentProxy.connect(u)
			},
			DisableKeepAlives: true,
		},
	}
	data, proxyErr := fetchURLWithClient(ctx, proxyClient, rawURL)
	if proxyErr != nil {
		return nil, fmt.Errorf("direct: %v; parent proxy: %v", directErr, proxyErr)
	}
	return data, nil
}

func fetchURLWithClient(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "cow/"+version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d %s", resp.StatusCode, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRuleSetDownloadBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRuleSetDownloadBytes {
		return nil, fmt.Errorf("ruleSet exceeds max allowed size (%d bytes)", maxRuleSetDownloadBytes)
	}
	return data, nil
}

func parsePortOrZero(portStr string) uint16 {
	if portStr == "" {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return 0
	}
	return uint16(p)
}
