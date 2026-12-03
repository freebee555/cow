//go:build linux

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
)

const (
	linuxCapNetBindServiceBit = 10
	linuxCapNetAdminBit       = 12
)

func doctorCheckPermissions() []DoctorCheck {
	var checks []DoctorCheck
	needNetAdmin := hasTProxyListenerConfigured() || config.TProxyMark > 0
	needLowPort := hasPortBelow1024()

	rawStatus, err := os.ReadFile("/proc/self/status")
	if err != nil {
		checks = append(checks, DoctorCheck{
			Name:   "permissions",
			Status: "WARN",
			Detail: fmt.Sprintf("unable to read /proc/self/status: %v", err),
		})
	} else if capEff, ok := parseProcStatusCapEff(string(rawStatus)); !ok {
		checks = append(checks, DoctorCheck{
			Name:   "permissions",
			Status: "WARN",
			Detail: "CapEff not found in /proc/self/status",
		})
	} else {
		hasNetAdmin := (capEff & (1 << linuxCapNetAdminBit)) != 0
		hasNetBind := (capEff & (1 << linuxCapNetBindServiceBit)) != 0

		if needNetAdmin {
			if hasNetAdmin {
				checks = append(checks, DoctorCheck{
					Name:   "permissions",
					Status: "PASS",
					Detail: fmt.Sprintf("CAP_NET_ADMIN present (CapEff=0x%x)", capEff),
				})
			} else {
				checks = append(checks, DoctorCheck{
					Name:   "permissions",
					Status: "FAIL",
					Detail: fmt.Sprintf("CAP_NET_ADMIN missing (CapEff=0x%x), required for TPROXY/SO_MARK", capEff),
					Hint:   "run as root or grant `sudo setcap cap_net_admin,cap_net_bind_service+eip /usr/local/bin/cow` (or systemd AmbientCapabilities=CAP_NET_ADMIN)",
				})
			}
		} else {
			checks = append(checks, DoctorCheck{
				Name:   "permissions",
				Status: "PASS",
				Detail: fmt.Sprintf("non-TPROXY mode (uid=%d, CapEff=0x%x)", os.Geteuid(), capEff),
			})
		}

		if needLowPort && !hasNetBind && os.Geteuid() != 0 {
			checks = append(checks, DoctorCheck{
				Name:   "privileged-port",
				Status: "WARN",
				Detail: "listener port < 1024 configured without CAP_NET_BIND_SERVICE",
			})
		}
	}

	if cur, max, ok := getNofileLimit(); ok {
		st := "PASS"
		hint := ""
		if cur < 4096 {
			st = "WARN"
			hint = "raise LimitNOFILE=65536 in systemd or ulimit -n for long-running proxy stability"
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
	lbl := "tproxy://" + addr
	tcpLC := &net.ListenConfig{Control: tproxyListenControl(false)}
	ln, tcpErr := tcpLC.Listen(context.Background(), "tcp", addr)
	if ln != nil {
		_ = ln.Close()
	}

	udpLC := &net.ListenConfig{Control: tproxyListenControl(true)}
	pc, udpErr := udpLC.ListenPacket(context.Background(), "udp", addr)
	if pc != nil {
		_ = pc.Close()
	}

	if tcpErr == nil && udpErr == nil {
		return DoctorCheck{
			Name:   "listen:" + lbl,
			Status: "PASS",
			Detail: fmt.Sprintf("TCP IP_TRANSPARENT and UDP IP_RECVORIGDSTADDR verified on %s", addr),
		}
	}

	if isAddrInUseErr(tcpErr) || isAddrInUseErr(udpErr) {
		probeTCP, probeTCPErr := tcpLC.Listen(context.Background(), "tcp4", "127.0.0.1:0")
		if probeTCP != nil {
			_ = probeTCP.Close()
		}
		probeUDP, probeUDPErr := udpLC.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
		if probeUDP != nil {
			_ = probeUDP.Close()
		}
		if probeTCPErr == nil && probeUDPErr == nil {
			return DoctorCheck{
				Name:   "listen:" + lbl,
				Status: "WARN",
				Detail: fmt.Sprintf("port %s already in use; ephemeral socket probe confirms IP_TRANSPARENT+IP_RECVORIGDSTADDR supported", addr),
			}
		}
		return DoctorCheck{
			Name:   "listen:" + lbl,
			Status: "FAIL",
			Detail: fmt.Sprintf("port %s in use and ephemeral TPROXY socket failed: tcp=%v udp=%v", addr, probeTCPErr, probeUDPErr),
			Hint:   "verify CAP_NET_ADMIN / kernel xt_TPROXY support",
		}
	}

	return DoctorCheck{
		Name:   "listen:" + lbl,
		Status: "FAIL",
		Detail: fmt.Sprintf("TPROXY socket bind failed on %s: tcp=%v udp=%v", addr, tcpErr, udpErr),
		Hint:   "verify CAP_NET_ADMIN permissions and kernel IP_TRANSPARENT support",
	}
}

func doctorCheckSOMark() DoctorCheck {
	if config.TProxyMark <= 0 {
		if hasTProxyListenerConfigured() {
			return DoctorCheck{
				Name:   "so-mark",
				Status: "WARN",
				Detail: "tproxyMark is 0 (disabled)",
				Hint:   "if intercepting local host OUTPUT chain traffic, configure tproxyMark = 255",
			}
		}
		return DoctorCheck{
			Name:   "so-mark",
			Status: "SKIP",
			Detail: "tproxyMark disabled (0)",
		}
	}

	pc, err := listenOutboundPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return DoctorCheck{
			Name:   "so-mark",
			Status: "FAIL",
			Detail: fmt.Sprintf("SO_MARK=%d probe failed: %v", config.TProxyMark, err),
			Hint:   "CAP_NET_ADMIN is required for SO_MARK",
		}
	}
	_ = pc.Close()
	return DoctorCheck{
		Name:   "so-mark",
		Status: "PASS",
		Detail: fmt.Sprintf("SO_MARK=%d verified on outbound socket", config.TProxyMark),
	}
}

func runDoctorCommand(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	return string(out)
}

func doctorCheckPolicyRouting() DoctorCheck {
	if !hasTProxyListenerConfigured() {
		return DoctorCheck{
			Name:   "policy-routing",
			Status: "SKIP",
			Detail: "no tproxy:// listener configured",
		}
	}

	ipRuleOut := runDoctorCommand("ip", "rule", "show")
	if strings.TrimSpace(ipRuleOut) == "" {
		return DoctorCheck{
			Name:   "policy-routing",
			Status: "WARN",
			Detail: "unable to inspect policy routing (`ip rule show` unavailable or empty)",
			Hint:   "ensure `ip rule add fwmark 1 table 100` and `ip route add local 0.0.0.0/0 dev lo table 100` are active",
		}
	}

	tableName, _, _ := parsePolicyRoutingOutput(ipRuleOut, "", "")
	if tableName == "" {
		return DoctorCheck{
			Name:   "policy-routing",
			Status: "WARN",
			Detail: "no fwmark policy rule found in `ip rule show`",
			Hint:   "configure `ip rule add fwmark 1 table 100` and `ip route add local 0.0.0.0/0 dev lo table 100`",
		}
	}

	ipRouteOut := runDoctorCommand("ip", "route", "show", "table", tableName)
	fwOut := runDoctorCommand("nft", "list", "ruleset")
	if !strings.Contains(strings.ToLower(fwOut), "tproxy") {
		if ipt := runDoctorCommand("iptables-save", "-t", "mangle"); ipt != "" {
			fwOut += "\n" + ipt
		}
	}
	_, hasLocal, hasFW := parsePolicyRoutingOutput(ipRuleOut, ipRouteOut, fwOut)
	if !hasLocal {
		return DoctorCheck{
			Name:   "policy-routing",
			Status: "WARN",
			Detail: fmt.Sprintf("fwmark rule uses table %s, but missing `local ... dev lo` route", tableName),
			Hint:   fmt.Sprintf("run `ip route add local 0.0.0.0/0 dev lo table %s`", tableName),
		}
	}
	if !hasFW {
		return DoctorCheck{
			Name:   "policy-routing",
			Status: "WARN",
			Detail: fmt.Sprintf("policy route table %s -> dev lo OK, but no active nftables/iptables TPROXY rule detected", tableName),
			Hint:   "verify your nftables/iptables mangle rules redirect traffic to the tproxy:// port",
		}
	}
	return DoctorCheck{
		Name:   "policy-routing",
		Status: "PASS",
		Detail: fmt.Sprintf("fwmark rule (table %s -> local dev lo) and firewall TPROXY rule present", tableName),
	}
}
