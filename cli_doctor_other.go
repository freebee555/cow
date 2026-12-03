//go:build !linux

package main

import (
	"fmt"
	"runtime"
)

func doctorCheckPermissions() []DoctorCheck {
	var checks []DoctorCheck
	if hasTProxyListenerConfigured() || config.TProxyMark > 0 {
		checks = append(checks, DoctorCheck{
			Name:   "permissions",
			Status: "WARN",
			Detail: fmt.Sprintf("TPROXY/SO_MARK features are Linux-only (current OS: %s)", runtime.GOOS),
		})
	} else {
		checks = append(checks, DoctorCheck{
			Name:   "permissions",
			Status: "PASS",
			Detail: fmt.Sprintf("non-Linux host (%s/%s)", runtime.GOOS, runtime.GOARCH),
		})
	}
	if cur, max, ok := getNofileLimit(); ok {
		st := "PASS"
		hint := ""
		if cur < 4096 {
			st = "WARN"
			hint = "consider raising ulimit -n (>= 4096) for high concurrency"
		}
		checks = append(checks, DoctorCheck{
			Name:   "fd-limit",
			Status: st,
			Detail: fmt.Sprintf("RLIMIT_NOFILE soft=%d hard=%d", cur, max),
			Hint:   hint,
		})
	}
	return checks
}

func doctorProbeTProxyListener(addr string) DoctorCheck {
	return DoctorCheck{
		Name:   "listen:tproxy://" + addr,
		Status: "WARN",
		Detail: fmt.Sprintf("tproxy://%s is skipped/unsupported on %s (Linux only)", addr, runtime.GOOS),
	}
}

func doctorCheckSOMark() DoctorCheck {
	if config.TProxyMark <= 0 {
		return DoctorCheck{
			Name:   "so-mark",
			Status: "SKIP",
			Detail: "tproxyMark disabled (0)",
		}
	}
	return DoctorCheck{
		Name:   "so-mark",
		Status: "WARN",
		Detail: fmt.Sprintf("tproxyMark=%d configured, but SO_MARK only applies on Linux", config.TProxyMark),
	}
}

func doctorCheckPolicyRouting() DoctorCheck {
	return DoctorCheck{
		Name:   "policy-routing",
		Status: "SKIP",
		Detail: fmt.Sprintf("policy routing check only applies on Linux (current OS: %s)", runtime.GOOS),
	}
}
