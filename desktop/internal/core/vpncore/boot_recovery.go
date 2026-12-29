package vpncore

import (
	"encoding/json"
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

// checkResolverDir validates both all ancestor directories AND the resolver
// directory itself (non-symlink directory; root-owned and not world-writable
// when running as root). Returns os.ErrNotExist when the directory is absent.
func checkResolverDir(dir string) error {
	if err := checkStatePath(dir); err != nil {
		return err
	}
	clean := filepath.Clean(dir)
	info, err := os.Lstat(clean)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("resolver dir %s must be a non-symlink directory", clean)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); os.Geteuid() == 0 && (!ok || st.Uid != 0 || info.Mode().Perm()&0o002 != 0) {
		return fmt.Errorf("resolver dir %s has unsafe ownership or mode", clean)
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
func isWaveTunPrivateBounceAddr(s string) bool {
	return strings.HasPrefix(s, "172.19.") || strings.HasPrefix(s, "198.18.")
}

func stripWaveTunBounceAddrs(servers []string) (kept []string, hadBounce bool) {
	for _, s := range servers {
		if isWaveTunPrivateBounceAddr(s) {
			hadBounce = true
			continue
		}
		kept = append(kept, s)
	}
	return kept, hadBounce
}

type legacyDNSHandoffState struct {
	Services map[string]struct {
		RestoreServers []string `json:"restore_servers"`
	} `json:"services"`
}

func readLegacyDNSHandoffServices(path string) (map[string]bool, bool, error) {
	raw, err := readStateFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var st legacyDNSHandoffState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, true, fmt.Errorf("decode dns-handoff state: %w", err)
	}
	out := make(map[string]bool, len(st.Services))
	for svc := range st.Services {
		if svc != "" && !hasControlChar(svc) {
			out[svc] = true
		}
	}
	return out, true, nil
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
	names, idx, depth, seenBlocks, pacOn, pacURL, stateConfirmed, stateIface := map[string]string{}, 0, 0, 0, false, "", false, ""
	inServerAddresses, serverAddrDepth := false, 0
	for line := range strings.SplitSeq(string(showOut), "\n") {
		t := strings.TrimSpace(line)
		if idx >= len(keys) || (depth == 0 && (t == "" || strings.Contains(t, "No such key"))) {
			if depth == 0 && t != "" {
				seenBlocks++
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
				if t == "ServerAddresses : <array> {" {
					inServerAddresses = true
					serverAddrDepth = depth + 1
				} else if inServerAddresses && depth == serverAddrDepth {
					if _, v, ok := strings.Cut(t, " : "); ok && allIPs([]string{strings.TrimSpace(v)}, false) {
						snap.dirtyDNS[names[m[2]]] = append(snap.dirtyDNS[names[m[2]]], strings.TrimSpace(v))
					}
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
		if depth += strings.Count(line, "{") - strings.Count(line, "}"); depth < serverAddrDepth {
			inServerAddresses = false
		}
		if depth <= 0 {
			if m != nil && m[1] == "Setup" && m[3] == "Proxies" && names[m[2]] != "" && pacOn {
				snap.dirtyPAC[names[m[2]]] = pacURL
			} else if m != nil && m[1] == "State" && uuidPatternVPNCore.MatchString(m[2]) && stateConfirmed && names[m[2]] == "" && ifsErr == nil && stateIface != "" && !liveIfs[stateIface] {
				snap.staleScutilIDs = append(snap.staleScutilIDs, m[2])
			}
			seenBlocks++
			pacOn, pacURL, stateConfirmed, stateIface, inServerAddresses, serverAddrDepth, depth, idx = false, "", false, "", false, 0, 0, idx+1
		}
	}
	if seenBlocks < len(keys) {
		return hostNetSnapshot{}
	}
	return snap
}
func (d *serviceDaemon) activeKind(kind string) bool {
	return slices.ContainsFunc(d.children.status(ProcStatusRequest{}), func(c ManagedProcessInfo) bool { return c.Kind == kind }) || liveProcessCheckVPNCore(kind)
}
func (d *serviceDaemon) reconcileOrphanedHostStateAtStart() {
	d.rearmFailClosedAtBoot()
	err := d.restoreIdleHostState()
	d.emitAudit(daemonAuditRecord{
		Event:   "boot_recovery",
		OK:      boolPtr(err == nil),
		ErrCode: classifyAuditErrCode(err),
	})
}
func (d *serviceDaemon) restoreIdleHostState() error {
	var errs []error
	snap, sbActive, ocActive := inspectHostNetVPNCore(), d.activeKind("sing-box"), d.activeKind("openconnect")
	if !snap.valid {
		return errors.New("host network inspection unavailable")
	}
	dnsChanged := false
	resolversRemoved := 0
	staleScutilRemoved := 0
	if !sbActive {
		ownedServices, hadStateFile, stateErr := readLegacyDNSHandoffServices(dnsHandoffStatePathVPNCore)
		if stateErr != nil {
			errs = append(errs, stateErr)
		}
		dnsRestoreFailed := false
		for svc, addrs := range snap.dirtyDNS {
			if ownedServices[svc] {
				if err := applyDNSHandoff(svc, []string{"Empty"}); err != nil {
					errs = append(errs, err)
					dnsRestoreFailed = true
				} else {
					dnsChanged = true
				}
				continue
			}
			if kept, hadBounce := stripWaveTunBounceAddrs(addrs); hadBounce {
				target := kept
				if len(target) == 0 {
					target = []string{"Empty"}
				}
				if err := applyDNSHandoff(svc, target); err != nil {
					errs = append(errs, err)
					dnsRestoreFailed = true
				} else {
					dnsChanged = true
				}
			}
		}
		if hadStateFile && stateErr == nil && !dnsRestoreFailed {
			if rmErr := removeStateFile(dnsHandoffStatePathVPNCore); rmErr != nil {
				errs = append(errs, rmErr)
			}
		}
	}
	if !ocActive {
		n, resErr := cleanupMarkedResolversCount()
		resolversRemoved = n
		errs = append(errs, resErr, d.recoverIdlePAC(snap))
	}
	if !sbActive && !ocActive && len(snap.staleScutilIDs) > 0 {
		var stdin strings.Builder
		for _, id := range snap.staleScutilIDs {
			fmt.Fprintf(&stdin, "remove State:/Network/Service/%s/DNS\nremove State:/Network/Service/%s/IPv4\n", id, id)
		}
		if _, scErr := runTypedCommand("/usr/sbin/scutil", nil, stdin.String()); scErr != nil {
			errs = append(errs, scErr)
		} else {
			staleScutilRemoved = len(snap.staleScutilIDs)
		}
	}
	if dnsChanged || resolversRemoved > 0 || staleScutilRemoved > 0 {
		flushDNSCacheVPNCore()
	}
	return errors.Join(errs...)
}
func writeStateFileAtomic(path string, data []byte) error {
	if err := checkStatePath(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
func (d *serviceDaemon) recoverIdlePAC(snap hostNetSnapshot) error {
	path := strings.Replace(pacBackupPathVPNCore, "/var/db/", "/private/var/db/", 1)
	if !strings.HasPrefix(pacBackupPathVPNCore, "/var/db/") {
		path = pacBackupPathVPNCore
	}
	netsetup := func(args ...string) error { _, err := runTypedCommand("/usr/sbin/networksetup", args, ""); return err }
	handled, errs := map[string]bool{}, []error(nil)
	if raw, err := readStateFile(path); err == nil {
		var failedLines []string
		for line := range strings.SplitSeq(string(raw), "\n") {
			rawLine := strings.TrimRight(line, "\r")
			if strings.TrimSpace(rawLine) == "" {
				continue
			}
			f := strings.Split(rawLine, "\t")
			if len(f) != 3 || f[0] == "" || hasControlChar(f[0]) {
				errs = append(errs, errors.New("malformed pac backup entry retained"))
				failedLines = append(failedLines, rawLine)
				continue
			}
			svc := f[0]
			obsURL, obsOn := snap.dirtyPAC[svc]
			handled[svc] = true
			if f[1] != "Yes" && f[1] != "No" {
				errs = append(errs, fmt.Errorf("pac backup for %s has invalid enabled state", svc))
				failedLines = append(failedLines, rawLine)
				continue
			}
			u, uerr := url.Parse(f[2])
			hasValidURL := f[2] != "" && f[2] != "(null)" && uerr == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && !hasControlChar(f[2])
			if f[1] == "Yes" {
				if !hasValidURL {
					// Never enable PAC without a valid saved URL; retain unresolved entry.
					errs = append(errs, fmt.Errorf("pac backup for %s has Yes without valid URL", svc))
					failedLines = append(failedLines, rawLine)
				} else if !obsOn || obsURL != f[2] {
					if urlErr := netsetup("-setautoproxyurl", svc, f[2]); urlErr != nil {
						errs = append(errs, urlErr)
						failedLines = append(failedLines, rawLine)
					} else if stateErr := netsetup("-setautoproxystate", svc, "on"); stateErr != nil {
						errs = append(errs, stateErr)
						failedLines = append(failedLines, rawLine)
					}
				}
			} else {
				// Restore saved URL and disabled state independently so a failed URL
				// restore never skips disabling PAC on a currently-enabled service,
				// while retaining the row on either failure.
				lineFailed := false
				urlApplied := false
				if hasValidURL && obsURL != f[2] {
					if urlErr := netsetup("-setautoproxyurl", svc, f[2]); urlErr != nil {
						errs = append(errs, urlErr)
						lineFailed = true
					} else {
						urlApplied = true
					}
				}
				if obsOn || urlApplied {
					if offErr := netsetup("-setautoproxystate", svc, "off"); offErr != nil {
						errs = append(errs, offErr)
						lineFailed = true
					}
				}
				if lineFailed {
					failedLines = append(failedLines, rawLine)
				}
			}
		}
		if len(failedLines) == 0 && !d.activeKind("openconnect") {
			if rmErr := removeStateFile(path); rmErr != nil {
				errs = append(errs, rmErr)
			}
		} else if len(failedLines) > 0 && !d.activeKind("openconnect") {
			if rwErr := writeStateFileAtomic(path, []byte(strings.Join(failedLines, "\n")+"\n")); rwErr != nil {
				errs = append(errs, rwErr)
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
