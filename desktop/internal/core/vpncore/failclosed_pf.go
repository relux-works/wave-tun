package vpncore

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
)

type failClosedState struct {
	Enabled    bool     `json:"enabled"`
	Interfaces []string `json:"interfaces,omitempty"`
	Entries    []string `json:"entries,omitempty"`
	Table      []string `json:"table,omitempty"`
	Token      string   `json:"token,omitempty"`
}

var physicalIfaceRE, pfEnableTokenRE, pfctlVPNCore, netInterfacesVPNCore = regexp.MustCompile(`^(en|bridge)[0-9]{1,3}$`), regexp.MustCompile(`Token\s*:\s*([0-9]{1,20})`), execPFCTL, net.Interfaces

func execPFCTL(args []string, stdin string) ([]byte, error) {
	out, stderr, err := runTypedCommandSplit("/sbin/pfctl", args, stdin)
	if err != nil || (len(args) > 0 && args[0] == "-E") {
		out = append(append(out, '\n'), stderr...)
	}
	return out, err
}
func loadFailClosedState() (st failClosedState, entries []string, err error) {
	if raw, rerr := readStateFile(legacyFailClosedStatePathVPNCore); rerr != nil {
		return st, nil, rerr
	} else if err = json.Unmarshal(raw, &st); err == nil {
		return st, slices.Concat(st.Entries, st.Table), nil
	}
	return st, nil, err
}
func normalizeFailClosedEntries(entries []string) ([]string, error) {
	cgnat, set := netip.MustParsePrefix("100.64.0.0/10"), map[string]struct{}{}
	for _, s := range entries {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if a, e := netip.ParseAddr(s); err != nil && e == nil {
			p, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if err != nil {
			return nil, fmt.Errorf("invalid fail_closed entry %q", s)
		} else if p = p.Masked(); p.Addr().Is4In6() || (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) || p.Addr().IsLoopback() || p.Addr().IsPrivate() || p.Addr().IsLinkLocalUnicast() || p.Addr().IsLinkLocalMulticast() || p.Addr().IsMulticast() || p.Addr().IsUnspecified() || (p.Addr().Is4() && cgnat.Overlaps(p)) {
			return nil, fmt.Errorf("refused non-public or broad prefix %q", p)
		}
		set[p.String()] = struct{}{}
	}
	if len(set) == 0 || len(set) > 4096 {
		return nil, fmt.Errorf("fail_closed requires 1..4096 entries, got %d", len(set))
	}
	return slices.Sorted(maps.Keys(set)), nil
}
func (d *serviceDaemon) applyFailClosed(interfaces, entries []string) (FailClosedStatus, error) {
	ifs := append([]string(nil), interfaces...)
	if disc, err := netInterfacesVPNCore(); err == nil {
		for _, i := range disc {
			if physicalIfaceRE.MatchString(i.Name) {
				ifs = append(ifs, i.Name)
			}
		}
	}
	slices.Sort(ifs)
	norm, err := normalizeFailClosedEntries(entries)
	if err != nil {
		return FailClosedStatus{}, err
	} else if ifs = slices.Compact(ifs); len(ifs) == 0 || slices.ContainsFunc(interfaces, func(i string) bool { return !physicalIfaceRE.MatchString(i) }) {
		return FailClosedStatus{}, errors.New("fail_closed requires valid en* or bridge* interfaces")
	} else if pre, _ := json.Marshal(failClosedState{Enabled: true, Interfaces: ifs, Entries: norm, Token: strings.Repeat("9", 20)}); len(pre) > maxRecoveryBytes {
		return FailClosedStatus{}, fmt.Errorf("fail_closed state exceeds %d bytes", maxRecoveryBytes)
	}
	prev, _, _ := loadFailClosedState()
	if out, err := pfctlVPNCore([]string{"-a", legacyFailClosedAnchorVPNCore, "-f", "-"}, fmt.Sprintf("table <failclosed> persist\nblock return out quick on { %s } to <failclosed>\n", strings.Join(ifs, " "))); err != nil {
		return FailClosedStatus{}, fmt.Errorf("load anchor: %w (%s)", err, strings.TrimSpace(string(out)))
	} else if out, err := pfctlVPNCore([]string{"-a", legacyFailClosedAnchorVPNCore, "-t", "failclosed", "-T", "replace", "-f", "-"}, strings.Join(norm, "\n")+"\n"); err != nil {
		return FailClosedStatus{}, fmt.Errorf("replace table: %w (%s)", err, strings.TrimSpace(string(out)))
	} else if out, err := pfctlVPNCore([]string{"-E"}, ""); err != nil {
		return FailClosedStatus{}, fmt.Errorf("enable pf: %w (%s)", err, strings.TrimSpace(string(out)))
	} else {
		token, newToken := prev.Token, ""
		if m := pfEnableTokenRE.FindSubmatch(out); m != nil {
			token, newToken = string(m[1]), string(m[1])
		}
		data, _ := json.Marshal(failClosedState{Enabled: true, Interfaces: ifs, Entries: norm, Token: token})
		werr := writeStateFile(legacyFailClosedStatePathVPNCore, data)
		if werr != nil && newToken != "" && newToken != prev.Token {
			_, _ = pfctlVPNCore([]string{"-X", newToken}, "")
		} else if werr == nil && prev.Token != "" && prev.Token != token {
			_, _ = pfctlVPNCore([]string{"-X", prev.Token}, "")
		}
		return FailClosedStatus{Enabled: werr == nil, Entries: len(norm), AnchorLoaded: werr == nil}, werr
	}
}
func (d *serviceDaemon) clearFailClosed() error {
	raw, rerr := readStateFile(legacyFailClosedStatePathVPNCore)
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return rerr
	}
	_, ferr := pfctlVPNCore([]string{"-a", legacyFailClosedAnchorVPNCore, "-F", "all"}, "")
	if m := legacyPFTokenRE.FindSubmatch(raw); m != nil {
		if out, err := pfctlVPNCore([]string{"-X", string(m[1])}, ""); err != nil && !strings.Contains(strings.ToLower(string(out)), "token") && !strings.Contains(strings.ToLower(string(out)), "invalid") && !strings.Contains(strings.ToLower(string(out)), "not enabled") && !strings.Contains(strings.ToLower(string(out)), "no such") {
			ferr = errors.Join(ferr, err)
		}
	}
	if ferr == nil {
		ferr = removeStateFile(legacyFailClosedStatePathVPNCore)
	}
	return ferr
}
func (d *serviceDaemon) failClosedStatus() FailClosedStatus {
	st, entries, _ := loadFailClosedState()
	info, ierr := pfctlVPNCore([]string{"-s", "info"}, "")
	rules, rerr := pfctlVPNCore([]string{"-a", legacyFailClosedAnchorVPNCore, "-sr"}, "")
	if tbl, terr := pfctlVPNCore([]string{"-a", legacyFailClosedAnchorVPNCore, "-t", "failclosed", "-T", "show"}, ""); ierr == nil && strings.Contains(string(info), "Status: Enabled") && rerr == nil && strings.Contains(string(rules), "block return") && terr == nil && len(strings.Fields(string(tbl))) > 0 {
		return FailClosedStatus{Enabled: st.Enabled, Entries: len(strings.Fields(string(tbl))), AnchorLoaded: true}
	}
	return FailClosedStatus{Enabled: st.Enabled, Entries: len(entries)}
}
func (d *serviceDaemon) rearmFailClosedAtBoot() {
	if st, entries, err := loadFailClosedState(); errors.Is(err, os.ErrNotExist) {
		if rules, e := pfctlVPNCore([]string{"-a", legacyFailClosedAnchorVPNCore, "-sr"}, ""); e == nil && strings.TrimSpace(string(rules)) != "" {
			_, _ = pfctlVPNCore([]string{"-a", legacyFailClosedAnchorVPNCore, "-F", "all"}, "")
		}
	} else if err != nil || !st.Enabled || len(entries) == 0 {
		if err = d.clearFailClosed(); err != nil {
			d.emitAudit(daemonAuditRecord{Event: "boot_failclosed_clear_failed", OK: boolPtr(false), ErrCode: classifyAuditErrCode(err)})
		}
	} else if _, err = d.applyFailClosed(st.Interfaces, entries); err != nil {
		d.emitAudit(daemonAuditRecord{Event: "boot_failclosed_rearm_failed", OK: boolPtr(false), ErrCode: classifyAuditErrCode(err)})
	}
}
