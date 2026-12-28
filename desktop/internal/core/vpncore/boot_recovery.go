package vpncore

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

const (
	maxRecoveryBytes              = 256 * 1024
	legacyFailClosedAnchorVPNCore = "com.apple/works.relux.vpn-core.failclosed"
)

var (
	dnsHandoffStatePathVPNCore       = "/Library/Application Support/works.relux.vpn-core/dns-handoff.json"
	legacyFailClosedStatePathVPNCore = "/Library/Application Support/works.relux.vpn-core/failclosed.json"
	pacBackupPathVPNCore             = "/var/db/openconnect-tun/pac-proxy-backup.tsv"
	legacyPFTokenRE                  = regexp.MustCompile(`"token"\s*:\s*"([0-9]{1,20})"`)
	scutilServiceKeyRE               = regexp.MustCompile(`^(Setup|State):/Network/Service/([^/]+)(?:/(DNS|Proxies))?$`)
	inspectHostNetVPNCore            = inspectHostNetScutil
	liveProcessCheckVPNCore          = func(name string) bool {
		_, err := runTypedCommand("/usr/bin/pgrep", []string{"-x", name}, "")
		var exit *exec.ExitError
		return !(errors.As(err, &exit) && exit.ExitCode() == 1)
	}
	flushDNSCacheVPNCore = func() {
		_, _ = runTypedCommand("/usr/bin/dscacheutil", []string{"-flushcache"}, "")
		_, _ = runTypedCommand("/usr/bin/killall", []string{"-HUP", "mDNSResponder"}, "")
	}
)

type hostNetSnapshot struct {
	valid          bool
	dirtyDNS       map[string][]string
	dirtyPAC       map[string]string
	staleScutilIDs []string
}

func checkStatePath(path string) error {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("state path %s must be absolute", path)
	}
	for cur := filepath.Dir(clean); cur != "/" && cur != "."; cur = filepath.Dir(cur) {
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("state ancestor %s is invalid", cur)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); os.Geteuid() == 0 && (!ok || st.Uid != 0 || info.Mode().Perm()&0o002 != 0) {
			return fmt.Errorf("state ancestor %s has unsafe ownership or mode", cur)
		}
	}
	if info, err := os.Lstat(clean); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state path %s must not be a symlink", clean)
	}
	return nil
}
func readStateFile(path string) ([]byte, error) { return readStateFileStrict(path, 0o022) }
func readStateFileStrict(path string, forbidPerm os.FileMode) ([]byte, error) {
	if err := checkStatePath(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxRecoveryBytes {
		return nil, fmt.Errorf("%s must be a regular file <= %d bytes", path, maxRecoveryBytes)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); os.Geteuid() == 0 && (!ok || st.Uid != 0 || info.Mode().Perm()&forbidPerm != 0) {
		return nil, fmt.Errorf("%s has unsafe ownership or mode", path)
	}
	return io.ReadAll(io.LimitReader(f, maxRecoveryBytes))
}
func removeStateFile(path string) error {
	if err := checkStatePath(path); err != nil {
		return err
	}
	if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
func applyDNSHandoff(service string, servers []string) error {
	_, err := runTypedCommand("/usr/sbin/networksetup", append([]string{"-setdnsservers", service}, servers...), "")
	return err
}
func isWaveTunOrBounceDNS(servers []string) bool {
	return slices.ContainsFunc(servers, func(s string) bool {
		return slices.Contains([]string{"8.8.4.4", "8.8.8.8", "1.1.1.1", "1.0.0.1", "9.9.9.9"}, s) || strings.HasPrefix(s, "172.19.") || strings.HasPrefix(s, "198.18.")
	})
}
func isWaveTunPACURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") && u.Path == "/proxy.pac"
}
func hasControlChar(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}
func inspectHostNetScutil() hostNetSnapshot {
	listOut, err := runTypedCommand("/usr/sbin/scutil", nil, "list Setup:/Network/Service/[^/]+$\nlist Setup:/Network/Service/[^/]+/DNS\nlist Setup:/Network/Service/[^/]+/Proxies\nlist State:/Network/Service/[^/]+/DNS\n")
	if err != nil {
		return hostNetSnapshot{}
	}
	var keys []string
	var q strings.Builder
	for line := range strings.SplitSeq(string(listOut), "\n") {
		if _, k, ok := strings.Cut(line, " = "); ok && scutilServiceKeyRE.MatchString(strings.TrimSpace(k)) {
			k = strings.TrimSpace(k)
			keys = append(keys, k)
			fmt.Fprintf(&q, "show %s\n", k)
		}
	}
	snap := hostNetSnapshot{valid: true, dirtyDNS: map[string][]string{}, dirtyPAC: map[string]string{}}
	if len(keys) == 0 {
		return snap
	}
	showOut, err := runTypedCommand("/usr/sbin/scutil", nil, q.String())
	if err != nil {
		return hostNetSnapshot{}
	}
	ifs, ifsErr := netInterfacesVPNCore()
	liveIfs := map[string]bool{}
	for _, nif := range ifs {
		liveIfs[nif.Name] = true
	}
	names, idx, depth, pacOn, pacURL, stateConfirmed, stateIface := map[string]string{}, 0, 0, false, "", false, ""
	for line := range strings.SplitSeq(string(showOut), "\n") {
		t := strings.TrimSpace(line)
		if idx >= len(keys) || (depth == 0 && (t == "" || strings.Contains(t, "No such key"))) {
			if depth == 0 && t != "" {
				idx++
			}
			continue
		}
		m := scutilServiceKeyRE.FindStringSubmatch(keys[idx])
		if depth > 0 && m != nil {
			switch {
			case m[1] == "Setup" && m[3] == "" && strings.HasPrefix(t, "UserDefinedName : "):
				names[m[2]] = strings.TrimSpace(strings.TrimPrefix(t, "UserDefinedName : "))
			case m[1] == "Setup" && m[3] == "DNS" && names[m[2]] != "":
				if _, v, ok := strings.Cut(t, " : "); ok && allIPs([]string{strings.TrimSpace(v)}, false) {
					snap.dirtyDNS[names[m[2]]] = append(snap.dirtyDNS[names[m[2]]], strings.TrimSpace(v))
				}
			case m[1] == "Setup" && m[3] == "Proxies" && t == "ProxyAutoConfigEnable : 1":
				pacOn = true
			case m[1] == "Setup" && m[3] == "Proxies" && strings.HasPrefix(t, "ProxyAutoConfigURLString : "):
				pacURL = strings.TrimSpace(strings.TrimPrefix(t, "ProxyAutoConfigURLString : "))
			case m[1] == "State" && uuidPatternVPNCore.MatchString(m[2]) && t == "ConfirmedServiceID : "+m[2]:
				stateConfirmed = true
			case m[1] == "State" && uuidPatternVPNCore.MatchString(m[2]) && strings.HasPrefix(t, "InterfaceName : "):
				stateIface = strings.TrimSpace(strings.TrimPrefix(t, "InterfaceName : "))
			}
		}
		if depth += strings.Count(line, "{") - strings.Count(line, "}"); depth <= 0 {
			if m != nil && m[1] == "Setup" && m[3] == "Proxies" && names[m[2]] != "" && pacOn {
				snap.dirtyPAC[names[m[2]]] = pacURL
			} else if m != nil && m[1] == "State" && uuidPatternVPNCore.MatchString(m[2]) && stateConfirmed && names[m[2]] == "" && ifsErr == nil && stateIface != "" && !liveIfs[stateIface] {
				snap.staleScutilIDs = append(snap.staleScutilIDs, m[2])
			}
			pacOn, pacURL, stateConfirmed, stateIface, depth, idx = false, "", false, "", 0, idx+1
		}
	}
	return snap
}
func (d *serviceDaemon) activeKind(kind string) bool {
	return slices.ContainsFunc(d.children.status(ProcStatusRequest{}), func(c ManagedProcessInfo) bool { return c.Kind == kind }) || liveProcessCheckVPNCore(kind)
}
func (d *serviceDaemon) reconcileOrphanedHostStateAtStart() {
	d.rearmFailClosedAtBoot()
	_ = d.restoreIdleHostState()
}
func (d *serviceDaemon) restoreIdleHostState() error {
	var errs []error
	snap, sbActive, ocActive := inspectHostNetVPNCore(), d.activeKind("sing-box"), d.activeKind("openconnect")
	if !sbActive {
		_ = removeStateFile(dnsHandoffStatePathVPNCore)
		changed := false
		for svc, addrs := range snap.dirtyDNS {
			if isWaveTunOrBounceDNS(addrs) {
				err := applyDNSHandoff(svc, []string{"Empty"})
				errs, changed = append(errs, err), changed || err == nil
			}
		}
		if changed {
			flushDNSCacheVPNCore()
		}
	}
	if !ocActive {
		errs = append(errs, cleanupMarkedResolvers(), d.recoverIdlePAC(snap))
	}
	if !sbActive && !ocActive && len(snap.staleScutilIDs) > 0 {
		var stdin strings.Builder
		for _, id := range snap.staleScutilIDs {
			fmt.Fprintf(&stdin, "remove State:/Network/Service/%s/DNS\nremove State:/Network/Service/%s/IPv4\n", id, id)
		}
		_, scErr := runTypedCommand("/usr/sbin/scutil", nil, stdin.String())
		errs = append(errs, scErr)
	}
	return errors.Join(errs...)
}
func (d *serviceDaemon) recoverIdlePAC(snap hostNetSnapshot) error {
	path := strings.Replace(pacBackupPathVPNCore, "/var/db/", "/private/var/db/", 1)
	if !strings.HasPrefix(pacBackupPathVPNCore, "/var/db/") {
		path = pacBackupPathVPNCore
	}
	netsetup := func(args ...string) error { _, err := runTypedCommand("/usr/sbin/networksetup", args, ""); return err }
	handled, errs := map[string]bool{}, []error(nil)
	if raw, err := readStateFile(path); err == nil {
		for line := range strings.SplitSeq(string(raw), "\n") {
			f := strings.Split(strings.TrimSpace(line), "\t")
			if len(f) != 3 || f[0] == "" || hasControlChar(f[0]) {
				continue
			}
			svc := f[0]
			obsURL, obsOn := snap.dirtyPAC[svc]
			handled[svc] = true
			if u, err := url.Parse(f[2]); f[1] == "Yes" && f[2] != "" && f[2] != "(null)" && err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && !hasControlChar(f[2]) {
				if !snap.valid || !obsOn || obsURL != f[2] {
					errs = append(errs, netsetup("-setautoproxyurl", svc, f[2]), netsetup("-setautoproxystate", svc, "on"))
				}
			} else if !snap.valid || obsOn {
				errs = append(errs, netsetup("-setautoproxystate", svc, "off"))
			}
		}
		if errors.Join(errs...) == nil && !d.activeKind("openconnect") {
			if rmErr := removeStateFile(path); rmErr != nil {
				errs = append(errs, rmErr)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	for svc, u := range snap.dirtyPAC {
		if !handled[svc] && isWaveTunPACURL(u) {
			errs = append(errs, netsetup("-setautoproxystate", svc, "off"))
		}
	}
	return errors.Join(errs...)
}
