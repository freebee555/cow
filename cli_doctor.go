package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type DoctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // PASS, WARN, FAIL, SKIP
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

type DoctorReport struct {
	OK      bool          `json:"ok"`
	Version string        `json:"version"`
	OS      string        `json:"os"`
	Arch    string        `json:"arch"`
	RcFile  string        `json:"rcFile"`
	Target  string        `json:"target"`
	Checks  []DoctorCheck `json:"checks"`
}

type DoctorOptions struct {
	RcFile  string
	Timeout time.Duration
	Target  string
}

func (r *DoctorReport) add(c DoctorCheck) {
	if c.Status == "FAIL" {
		r.OK = false
	}
	r.Checks = append(r.Checks, c)
}

// parseProcStatusCapEff parses the CapEff hex mask from /proc/self/status.
func parseProcStatusCapEff(content string) (uint64, bool) {
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			mask, err := strconv.ParseUint(val, 16, 64)
			if err == nil {
				return mask, true
			}
			return 0, false
		}
	}
	return 0, false
}

// parsePolicyRoutingOutput inspects `ip rule show`, `ip route show table <table>`,
// and best-effort nftables/iptables output to verify TPROXY policy routing readiness.
func parsePolicyRoutingOutput(ipRuleOut, ipRouteOut, fwOut string) (tableName string, hasLocalRoute bool, hasFWRule bool) {
	for _, line := range strings.Split(ipRuleOut, "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		if lower == "" || !strings.Contains(lower, "fwmark") {
			continue
		}
		fields := strings.Fields(lower)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "lookup" || fields[i] == "table" {
				tableName = fields[i+1]
				break
			}
		}
		if tableName != "" {
			break
		}
	}
	for _, line := range strings.Split(ipRouteOut, "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lower, "local ") && strings.Contains(lower, "dev lo") {
			hasLocalRoute = true
			break
		}
	}
	lowerFW := strings.ToLower(fwOut)
	if strings.Contains(lowerFW, "tproxy") {
		hasFWRule = true
	}
	return tableName, hasLocalRoute, hasFWRule
}

func hasTProxyListenerConfigured() bool {
	for _, lp := range listenProxy {
		if _, ok := lp.(*tproxyProxy); ok {
			return true
		}
	}
	return false
}

func resolveDoctorTarget(explicitTarget string) (*URL, string) {
	raw := strings.TrimSpace(explicitTarget)
	if raw == "" {
		raw = strings.TrimSpace(config.EstimateTarget)
	}
	if raw == "" {
		raw = "example.com:443"
	}
	u, err := ParseRequestURI(raw)
	if err != nil || u.Host == "" {
		u = &URL{Host: "example.com", Domain: "example.com", Port: "443", HostPort: "example.com:443"}
	}
	if u.Port == "" {
		u.Port = "80"
		u.HostPort = net.JoinHostPort(u.Host, u.Port)
	}
	return u, u.HostPort
}

func probeUpstreamParent(ctx context.Context, pp ParentProxy, target *URL) (time.Duration, error) {
	start := time.Now()
	var c net.Conn
	var err error
	switch p := pp.(type) {
	case *socksParent:
		c, err = p.connectContext(ctx, target)
	case *httpParent:
		c, err = p.connectContext(ctx, target)
	default:
		if pp == nil {
			return 0, errors.New("nil parent proxy")
		}
		c, err = pp.connect(target)
	}
	rtt := time.Since(start)
	if c != nil {
		_ = c.Close()
	}
	return rtt, err
}

func doctorCheckListeners(report *DoctorReport) {
	for _, lp := range listenProxy {
		lbl := formatListenLabel(lp)
		switch tp := lp.(type) {
		case *tproxyProxy:
			report.add(doctorProbeTProxyListener(tp.Addr()))
		default:
			ln, err := net.Listen("tcp", lp.Addr())
			if err == nil {
				_ = ln.Close()
				report.add(DoctorCheck{
					Name:   "listen:" + lbl,
					Status: "PASS",
					Detail: fmt.Sprintf("TCP listener %s bindable", lbl),
				})
			} else if isAddrInUseErr(err) {
				report.add(DoctorCheck{
					Name:   "listen:" + lbl,
					Status: "WARN",
					Detail: fmt.Sprintf("port already in use on %s (active cow or another service running?)", lbl),
				})
			} else {
				report.add(DoctorCheck{
					Name:   "listen:" + lbl,
					Status: "FAIL",
					Detail: fmt.Sprintf("cannot bind %s: %v", lbl, err),
				})
			}
		}
	}

	if config.WebAddr != "" {
		ln, err := net.Listen("tcp", config.WebAddr)
		if err == nil {
			_ = ln.Close()
			report.add(DoctorCheck{
				Name:   "listen:web",
				Status: "PASS",
				Detail: fmt.Sprintf("web dashboard %s bindable", config.WebAddr),
			})
		} else if isAddrInUseErr(err) {
			report.add(DoctorCheck{
				Name:   "listen:web",
				Status: "WARN",
				Detail: fmt.Sprintf("webAddr %s already in use", config.WebAddr),
			})
		} else {
			report.add(DoctorCheck{
				Name:   "listen:web",
				Status: "FAIL",
				Detail: fmt.Sprintf("cannot bind webAddr %s: %v", config.WebAddr, err),
			})
		}
	}
}

func doctorCheckDNS(ctx context.Context, timeout time.Duration, host string) DoctorCheck {
	d := newOutboundDialer(timeout)
	r := d.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	start := time.Now()
	ips, err := r.LookupIPAddr(ctx, host)
	rtt := time.Since(start)
	if err != nil {
		return DoctorCheck{
			Name:   "dns",
			Status: "FAIL",
			Detail: fmt.Sprintf("failed to resolve %s (mark=%d): %v", host, config.TProxyMark, err),
			Hint:   "check system DNS resolvers or TPROXY OUTPUT firewall mark bypass",
		}
	}
	if len(ips) == 0 {
		return DoctorCheck{
			Name:   "dns",
			Status: "FAIL",
			Detail: fmt.Sprintf("DNS lookup for %s returned no addresses", host),
		}
	}

	var list []string
	allSuspicious := true
	for _, ip := range ips {
		if na, ok := netip.AddrFromSlice(ip.IP); ok {
			unmapped := na.Unmap()
			if !unmapped.IsLoopback() && !unmapped.IsUnspecified() {
				allSuspicious = false
			}
			list = append(list, unmapped.String())
		}
	}
	if allSuspicious {
		return DoctorCheck{
			Name:   "dns",
			Status: "WARN",
			Detail: fmt.Sprintf("%s resolved only to local/unspecified IP(s): %s (%v)", host, strings.Join(list, ", "), rtt.Round(time.Millisecond)),
			Hint:   "verify upstream DNS is not poisoned or hijacked to 0.0.0.0 / 127.0.0.1",
		}
	}
	return DoctorCheck{
		Name:   "dns",
		Status: "PASS",
		Detail: fmt.Sprintf("%s -> %s (%v, mark=%d)", host, strings.Join(list, ", "), rtt.Round(time.Millisecond), config.TProxyMark),
	}
}

func doctorCheckUpstreams(ctx context.Context, target *URL) []DoctorCheck {
	var checks []DoctorCheck
	probeOne := func(name string, pp ParentProxy) {
		lbl := formatParentCheckLabel(name, pp)
		rtt, err := probeUpstreamParent(ctx, pp, target)
		if err != nil {
			checks = append(checks, DoctorCheck{
				Name:   "upstream:" + name,
				Status: "FAIL",
				Detail: fmt.Sprintf("%s -> %s failed: %v", lbl, target.HostPort, err),
				Hint:   "verify upstream proxy process is running, credentials match, and target is reachable via upstream",
			})
			return
		}
		checks = append(checks, DoctorCheck{
			Name:   "upstream:" + name,
			Status: "PASS",
			Detail: fmt.Sprintf("%s -> %s OK (%v)", lbl, target.HostPort, rtt.Round(time.Millisecond)),
		})
	}

	if bp, ok := parentProxy.(*backupParentPool); ok {
		for i := range bp.parent {
			probeOne(fmt.Sprintf("default#%d", i+1), bp.parent[i].ParentProxy)
		}
	}
	for _, st := range namedParentProxies.statuses() {
		if pwf := namedParentProxies.get(st.Name); pwf != nil {
			probeOne(st.Name, pwf.ParentProxy)
		}
	}
	if len(checks) == 0 {
		checks = append(checks, DoctorCheck{
			Name:   "upstream",
			Status: "SKIP",
			Detail: "no upstream proxy configured (direct-only mode)",
		})
	}
	return checks
}

func runDoctor(opts DoctorOptions) DoctorReport {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	report := DoctorReport{
		OK:      true,
		Version: version,
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
		RcFile:  opts.RcFile,
	}

	cfgReport := runConfigCheck(opts.RcFile)
	if !cfgReport.OK {
		report.Target = opts.Target
		report.add(DoctorCheck{
			Name:   "config",
			Status: "FAIL",
			Detail: strings.Join(cfgReport.Errors, "; "),
			Hint:   "run `cow check` for complete configuration details",
		})
		return report
	}
	cfgStatus := "PASS"
	cfgDetail := fmt.Sprintf("loaded cleanly (%d listen, %d upstream, %d ruleSets)",
		len(cfgReport.Listeners), len(cfgReport.Parents), cfgReport.RuleSets)
	if len(cfgReport.Warnings) > 0 {
		cfgStatus = "WARN"
		cfgDetail += fmt.Sprintf("; %d warning(s): %s", len(cfgReport.Warnings), strings.Join(cfgReport.Warnings, "; "))
	}
	report.add(DoctorCheck{
		Name:   "config",
		Status: cfgStatus,
		Detail: cfgDetail,
	})

	probeURL, targetStr := resolveDoctorTarget(opts.Target)
	report.Target = targetStr

	for _, c := range doctorCheckPermissions() {
		report.add(c)
	}
	doctorCheckListeners(&report)
	report.add(doctorCheckSOMark())
	report.add(doctorCheckPolicyRouting())

	ctx, cancel := context.WithTimeout(context.Background(), opts.Timeout)
	defer cancel()

	report.add(doctorCheckDNS(ctx, opts.Timeout, probeURL.Host))
	for _, c := range doctorCheckUpstreams(ctx, probeURL) {
		report.add(c)
	}
	return report
}

func runDoctorCLI(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	var rcFile, target string
	var timeout time.Duration
	var asJSON bool
	fs.StringVar(&rcFile, "rc", "", "config file, defaults to $HOME/.cow/rc on Unix, ./rc.txt on Windows")
	fs.DurationVar(&timeout, "timeout", 5*time.Second, "per-probe timeout")
	fs.StringVar(&target, "target", "", "probe target host:port for DNS and upstream CONNECT check")
	fs.BoolVar(&asJSON, "json", false, "output doctor report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if rcFile == "" {
		rcFile = getDefaultRcFile()
	} else {
		rcFile = expandTilde(rcFile)
	}

	report := runDoctor(DoctorOptions{
		RcFile:  rcFile,
		Timeout: timeout,
		Target:  target,
	})
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		printDoctorReport(report)
	}
	if !report.OK {
		return 1
	}
	return 0
}

func printDoctorReport(r DoctorReport) {
	status := "HEALTHY"
	if !r.OK {
		status = "ISSUES FOUND"
	}
	fmt.Printf("cow doctor (v%s, %s/%s) - %s\n", r.Version, r.OS, r.Arch, status)
	fmt.Printf("  rc:     %s\n", r.RcFile)
	if r.Target != "" {
		fmt.Printf("  target: %s\n", r.Target)
	}
	fmt.Println()
	for _, c := range r.Checks {
		fmt.Printf("[%-4s] %-22s %s\n", c.Status, c.Name, c.Detail)
		if c.Hint != "" {
			fmt.Printf("       hint: %s\n", c.Hint)
		}
	}
}
