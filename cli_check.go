package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
)

type CheckItem struct {
	Level   string `json:"level"` // "ok", "warn", "error"
	Area    string `json:"area"`
	Message string `json:"message"`
}

type CheckReport struct {
	OK        bool        `json:"ok"`
	Version   string      `json:"version"`
	RcFile    string      `json:"rcFile"`
	Listeners []string    `json:"listeners"`
	Parents   []string    `json:"parents"`
	RuleSets  int         `json:"ruleSets"`
	Errors    []string    `json:"errors,omitempty"`
	Warnings  []string    `json:"warnings,omitempty"`
	Items     []CheckItem `json:"items"`
}

func (r *CheckReport) addOK(area, msg string) {
	r.Items = append(r.Items, CheckItem{Level: "ok", Area: area, Message: msg})
}

func (r *CheckReport) addWarn(area, msg string) {
	r.Warnings = append(r.Warnings, msg)
	r.Items = append(r.Items, CheckItem{Level: "warn", Area: area, Message: msg})
}

func (r *CheckReport) addError(area, msg string) {
	r.OK = false
	r.Errors = append(r.Errors, msg)
	r.Items = append(r.Items, CheckItem{Level: "error", Area: area, Message: msg})
}

func resetConfigGlobalsForLoad() {
	config = Config{}
	listenProxy = nil
	parentProxy = &backupParentPool{}
	namedParentProxies = newNamedParentStore()
	configNeedUpgrade = false
	cmdHasListenAddr = false
	auth.required = false
	auth.user = nil
	auth.allowedClient = nil
	auth.authed = nil
	auth.template = nil
}

func loadConfigReadOnly(rcPath string) (hadUpgradeHint bool, err error) {
	prevFatal := fatalAsPanic
	fatalAsPanic = true
	defer func() {
		fatalAsPanic = prevFatal
		configNeedUpgrade = false
	}()

	defer func() {
		if rec := recover(); rec != nil {
			if fp, ok := rec.(fatalPanicError); ok {
				err = fmt.Errorf("%s", fp.msg)
				return
			}
			panic(rec)
		}
	}()

	resetConfigGlobalsForLoad()
	if err = isFileExists(rcPath); err != nil {
		return false, fmt.Errorf("config file not accessible (%s): %w", rcPath, err)
	}
	initConfig(rcPath)
	parseConfigWithOptions(rcPath, &Config{}, false)
	hadUpgradeHint = configNeedUpgrade
	initAuth()
	return hadUpgradeHint, nil
}

func formatListenLabel(lp Proxy) string {
	switch p := lp.(type) {
	case *httpProxy:
		return "http://" + p.Addr()
	case *socksProxy:
		return "socks5://" + p.Addr()
	case *mixedProxy:
		return "mixed://" + p.Addr()
	case *tproxyProxy:
		return "tproxy://" + p.Addr()
	default:
		return lp.Addr()
	}
}

func formatParentCheckLabel(name string, pp ParentProxy) string {
	proto := parentProxyType(pp)
	if proto == "" {
		proto = "unknown"
	}
	return fmt.Sprintf("%s (%s://%s)", name, proto, pp.getServer())
}

func runConfigCheck(rcPath string) CheckReport {
	report := CheckReport{
		OK:      true,
		Version: version,
		RcFile:  rcPath,
	}

	hadUpgradeHint, loadErr := loadConfigReadOnly(rcPath)
	if loadErr != nil {
		report.addError("config", loadErr.Error())
		return report
	}
	report.addOK("config", fmt.Sprintf("parsed %s cleanly", rcPath))
	if hadUpgradeHint {
		report.addWarn("config", "legacy option syntax detected (cow would create .upgrade file on normal start)")
	}

	seenListens := make(map[string]bool)
	hasTProxy := false
	for _, lp := range listenProxy {
		lbl := formatListenLabel(lp)
		report.Listeners = append(report.Listeners, lbl)
		if seenListens[lbl] {
			report.addError("listen", fmt.Sprintf("duplicate listen address %s", lbl))
		}
		seenListens[lbl] = true
		if _, isTP := lp.(*tproxyProxy); isTP {
			hasTProxy = true
			if runtime.GOOS != "linux" {
				report.addWarn("tproxy", fmt.Sprintf("%s configured on %s (tproxy only runs on Linux)", lbl, runtime.GOOS))
			}
		}
	}
	if hasTProxy && config.TProxyMark == 0 {
		report.addWarn("tproxy", "tproxyMark is 0; if intercepting host OUTPUT traffic, set tproxyMark (e.g. 255) to prevent routing loops")
	}

	if config.WebAddr != "" {
		for _, lp := range listenProxy {
			if lp.Addr() == config.WebAddr {
				report.addError("web", fmt.Sprintf("webAddr %s collides with proxy listen address", config.WebAddr))
			}
		}
		if !isLoopbackListen(config.WebAddr) && config.WebAuth == "" && !auth.required {
			report.addWarn("web", fmt.Sprintf("webAddr %s is non-loopback without webAuth or allowedClient protection", config.WebAddr))
		}
		report.addOK("web", fmt.Sprintf("web dashboard configured on %s", config.WebAddr))
	}

	hasDefaultParent := parentProxy != nil && !parentProxy.empty()
	if bp, ok := parentProxy.(*backupParentPool); ok {
		for i := range bp.parent {
			report.Parents = append(report.Parents, formatParentCheckLabel(fmt.Sprintf("default#%d", i+1), bp.parent[i].ParentProxy))
		}
	}
	for _, st := range namedParentProxies.statuses() {
		if pwf := namedParentProxies.get(st.Name); pwf != nil {
			report.Parents = append(report.Parents, formatParentCheckLabel(st.Name, pwf.ParentProxy))
			if _, isHTTP := pwf.ParentProxy.(*httpParent); isHTTP {
				report.addOK("parent", fmt.Sprintf("%s uses HTTP CONNECT upstream (TCP supported; UDP associate unsupported)", st.Name))
			}
		}
	}
	if config.AlwaysProxy && !hasDefaultParent {
		report.addError("proxy", "alwaysProxy = true requires at least one default proxy = ... upstream")
	}
	if len(report.Parents) == 0 {
		report.addWarn("proxy", "no upstream proxy configured; running in direct-only mode")
	} else {
		report.addOK("proxy", fmt.Sprintf("%d upstream proxy node(s) configured", len(report.Parents)))
	}

	if _, _, err := readUserSiteLists(); err != nil {
		report.addError("lists", fmt.Sprintf("failed reading direct/blocked list files: %v", err))
	} else {
		report.addOK("lists", "user direct/blocked list files readable")
	}

	report.RuleSets = len(config.RuleSets)
	for _, rs := range config.RuleSets {
		if isProxyRuleAction(rs.Action) && !hasRuleProxy(string(rs.Action)) {
			report.addError("ruleset", fmt.Sprintf("ruleSet %q references unconfigured proxy %q", rs.Name, rs.Action))
		}
		var path string
		if rs.Remote {
			path = ruleCacheFilePath(config.RuleCacheDir, rs)
		} else {
			path = rs.Source
		}
		if path == "" {
			continue
		}
		data, err := readFileLimited(path, maxRuleSetDownloadBytes)
		if err != nil {
			if rs.Remote && os.IsNotExist(err) {
				report.addWarn("ruleset", fmt.Sprintf("remote ruleSet %q cache not present yet (%s)", rs.Name, path))
			} else {
				report.addError("ruleset", fmt.Sprintf("ruleSet %q read failed (%s): %v", rs.Name, path, err))
			}
			continue
		}
		rules, actualFmt, perr := parseRuleSetBytes(data, rs.Format)
		if perr != nil {
			report.addError("ruleset", fmt.Sprintf("ruleSet %q parse failed (%s): %v", rs.Name, path, perr))
			continue
		}
		cs := &compiledRuleSet{cfg: rs, rules: rules, actualFmt: actualFmt, loaded: true}
		report.addOK("ruleset", fmt.Sprintf("ruleSet %q valid (%s, %s, %d entries)", rs.Name, rs.Action, actualFmt, cs.entryCount()))
	}

	return report
}

func runCheckCLI(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	var rcFile string
	var asJSON bool
	fs.StringVar(&rcFile, "rc", "", "config file, defaults to $HOME/.cow/rc on Unix, ./rc.txt on Windows")
	fs.BoolVar(&asJSON, "json", false, "output check report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if rcFile == "" {
		rcFile = getDefaultRcFile()
	} else {
		rcFile = expandTilde(rcFile)
	}

	report := runConfigCheck(rcFile)
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		printCheckReport(report)
	}
	if !report.OK {
		return 1
	}
	return 0
}

func printCheckReport(r CheckReport) {
	status := "OK"
	if !r.OK {
		status = "FAILED"
	}
	fmt.Printf("cow check (v%s) - %s\n", r.Version, status)
	fmt.Printf("  rc:        %s\n", r.RcFile)
	if len(r.Listeners) > 0 {
		fmt.Printf("  listen:    %s\n", strings.Join(r.Listeners, ", "))
	}
	if len(r.Parents) > 0 {
		fmt.Printf("  upstreams: %s\n", strings.Join(r.Parents, ", "))
	}
	fmt.Printf("  ruleSets:  %d\n\n", r.RuleSets)

	for _, it := range r.Items {
		tag := "[OK]   "
		switch it.Level {
		case "warn":
			tag = "[WARN] "
		case "error":
			tag = "[ERROR]"
		}
		fmt.Printf("%s %-8s %s\n", tag, it.Area, it.Message)
	}
	fmt.Printf("\nSummary: %d error(s), %d warning(s)\n", len(r.Errors), len(r.Warnings))
}

func isAddrInUseErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") || strings.Contains(msg, "only one usage of each socket address")
}

func hasPortBelow1024() bool {
	for _, lp := range listenProxy {
		_, portStr, err := net.SplitHostPort(lp.Addr())
		if err != nil {
			continue
		}
		if p, err := parsePortNumber(portStr); err == nil && p < 1024 {
			return true
		}
	}
	return false
}
