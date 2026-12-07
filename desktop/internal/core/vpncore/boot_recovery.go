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
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	maxRecoveryBytes     = 64 * 1024
	defaultPACBackupPath = "/var/db/openconnect-tun/pac-proxy-backup.tsv"
)

var (
	dnsHandoffStatePathVPNCore = "/Library/Application Support/works.relux.vpn-core/dns-handoff.json"
	pacBackupPathVPNCore       = defaultPACBackupPath
	networkDNSServersVPNCore   = func(service string) ([]byte, error) {
		return runTypedCommand("/usr/sbin/networksetup", []string{"-getdnsservers", service}, "")
	}
	networkAllServicesVPNCore = func() ([]byte, error) {
		return runTypedCommand("/usr/sbin/networksetup", []string{"-listallnetworkservices"}, "")
	}
	liveProcessCheckVPNCore = func(name string) bool {
		_, err := runTypedCommand("/usr/bin/pgrep", []string{"-x", name}, "")
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return false
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "vpn core: warning: skipping recovery after process check for %s failed: %v\n", name, err)
		}
		return true
	}
	flushDNSCacheVPNCore = func() {
		for _, args := range [][]string{{"/usr/bin/dscacheutil", "-flushcache"}, {"/usr/bin/killall", "-HUP", "mDNSResponder"}} {
			if _, err := runTypedCommand(args[0], args[1:], ""); err != nil {
				fmt.Fprintf(os.Stderr, "vpn core: boot dns-handoff recovery: warning: %s: %v\n", args[0], err)
			}
		}
	}
)

type dnsHandoffState struct {
	Services map[string]dnsHandoffRecord `json:"services"`
}

type dnsHandoffRecord struct {
	AppliedServers []string  `json:"applied_servers"`
	RestoreServers []string  `json:"restore_servers"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func readRecoveryFile(path string) ([]byte, error) {
	data, _, err := readRecoveryFileInfo(path)
	return data, err
}

func readRecoveryFileInfo(path string) ([]byte, os.FileInfo, error) {
	if err := checkStatePath(path); err != nil {
		return nil, nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxRecoveryBytes {
		return nil, nil, fmt.Errorf("%s must be a regular file of at most %d bytes", path, maxRecoveryBytes)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !os.SameFile(info, actual) || actual.Size() > maxRecoveryBytes {
		return nil, nil, fmt.Errorf("%s changed during open", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRecoveryBytes))
	return data, actual, err
}

// quarantineRecoveryFile moves an unparseable regular state file aside to
// <path>.corrupt after verifying neither path nor target is a symlink or
// foreign-owned, so a corrupt journal never wedges subsequent operations.
func quarantineRecoveryFile(path string) error {
	if err := checkStatePath(path); err != nil {
		return err
	}
	dst := path + ".corrupt"
	if err := checkStatePath(dst); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to quarantine non-regular file %s", path)
	}
	if info, err := os.Lstat(dst); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular quarantine file %s", dst)
		}
		if err := os.Remove(dst); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(path, dst)
}

// An empty payload retires the journal. Callers run before socket publication
// or under the RPC mutation lock, including rollback and retry writes.
func writeRecoveryFile(path string, data []byte) error {
	if err := checkStatePath(path); err != nil {
		return err
	}
	if len(data) == 0 {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(data) > maxRecoveryBytes {
		return fmt.Errorf("%s exceeds %d bytes", path, maxRecoveryBytes)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := checkStatePath(tmp); err != nil {
		return err
	}
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

var errCorruptDNSHandoff = errors.New("corrupt DNS handoff state")

func loadDNSHandoff() (dnsHandoffState, error) {
	var st dnsHandoffState
	data, err := readRecoveryFile(dnsHandoffStatePathVPNCore)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("%w: %v", errCorruptDNSHandoff, err)
	}
	if st.Services == nil {
		return st, fmt.Errorf("%w: missing services map", errCorruptDNSHandoff)
	}
	return st, nil
}

func (st dnsHandoffState) save() error {
	var data []byte
	if len(st.Services) > 0 {
		var err error
		data, err = json.Marshal(st)
		if err != nil {
			return err
		}
	}
	return writeRecoveryFile(dnsHandoffStatePathVPNCore, data)
}

func currentDNSServers(service string) ([]string, error) {
	out, err := networkDNSServersVPNCore(service)
	if err != nil {
		return nil, fmt.Errorf("read DNS servers for %q: %w", service, err)
	}
	if strings.Contains(strings.ToLower(string(out)), "there aren't any dns servers set on") {
		return []string{"Empty"}, nil
	}
	var servers []string
	for line := range strings.SplitSeq(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if allIPs([]string{line}, false) {
			servers = append(servers, line)
		}
	}
	if len(servers) == 0 {
		return []string{"Empty"}, nil
	}
	return servers, nil
}

func setNetworkSetting(args ...string) error {
	out, err := runTypedCommand("/usr/sbin/networksetup", args, "")
	if err != nil {
		return fmt.Errorf("networksetup %s %q: %w (%s)", args[0], args[1], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func setDNSServers(service string, servers []string) error {
	return setNetworkSetting(append([]string{"-setdnsservers", service}, servers...)...)
}

func applyDNSHandoff(service string, servers []string) error {
	st, err := loadDNSHandoff()
	if err != nil {
		// Quarantine a corrupt regular JSON journal instead of permanently wedging
		// DNS apply/restore; symlink and ownership refusals still fail closed.
		if errors.Is(err, errCorruptDNSHandoff) {
			if qErr := quarantineRecoveryFile(dnsHandoffStatePathVPNCore); qErr != nil {
				return errors.Join(err, qErr)
			}
			fmt.Fprintf(os.Stderr, "vpn core: dns-handoff: warning: quarantined corrupt journal (%v)\n", err)
			st = dnsHandoffState{}
		} else {
			return err
		}
	}
	record, exists := st.Services[service]
	if slices.Equal(servers, []string{"Empty"}) || slices.Equal(servers, record.RestoreServers) {
		if err := setDNSServers(service, servers); err != nil || !exists {
			return err
		}
		delete(st.Services, service)
		return st.save()
	}
	if !exists {
		record.RestoreServers, err = currentDNSServers(service)
		if err != nil {
			return err
		}
	}
	if st.Services == nil {
		st.Services = make(map[string]dnsHandoffRecord)
	}
	record.AppliedServers = servers
	record.UpdatedAt = time.Now().UTC()
	st.Services[service] = record
	if err := st.save(); err != nil {
		return err
	}
	if err := setDNSServers(service, servers); err != nil {
		if !exists {
			delete(st.Services, service)
			return errors.Join(err, st.save())
		}
		return err
	}
	return nil
}

func (d *serviceDaemon) recoverDNSHandoff() error {
	st, err := loadDNSHandoff()
	if err != nil {
		if errors.Is(err, errCorruptDNSHandoff) {
			if qErr := quarantineRecoveryFile(dnsHandoffStatePathVPNCore); qErr != nil {
				return errors.Join(err, qErr)
			}
			fmt.Fprintf(os.Stderr, "vpn core: boot dns-handoff recovery: warning: quarantined corrupt journal (%v)\n", err)
			return nil
		}
		return err
	}
	if st.Services == nil {
		return nil
	}
	if len(st.Services) == 0 {
		return st.save()
	}
	for _, child := range d.children.status(ProcStatusRequest{}) {
		if child.Kind != "tcpdump" {
			return nil
		}
	}
	if liveProcessCheckVPNCore("sing-box") {
		return nil
	}
	order, err := networkServiceOrderVPNCore()
	if err != nil {
		return fmt.Errorf("list network services: %w", err)
	}
	originalCount := len(st.Services)
	restored := 0
	for service, record := range st.Services {
		if err := validateNetworkService(service, order); err != nil {
			fmt.Fprintf(os.Stderr, "vpn core: boot dns-handoff recovery: skipping service: %v\n", err)
			delete(st.Services, service)
			continue
		}
		if err := validateDNSServers(record.RestoreServers); err != nil {
			fmt.Fprintf(os.Stderr, "vpn core: boot dns-handoff recovery: warning: %q: %v\n", service, err)
			continue
		}
		if err := setDNSServers(service, record.RestoreServers); err != nil {
			fmt.Fprintf(os.Stderr, "vpn core: boot dns-handoff recovery: warning: %v\n", err)
			continue
		}
		delete(st.Services, service)
		restored++
		fmt.Fprintf(os.Stderr, "vpn core: boot dns-handoff recovery: restored %q\n", service)
	}
	if restored > 0 {
		flushDNSCacheVPNCore()
	}
	if len(st.Services) == originalCount {
		return nil
	}
	return st.save()
}

func (d *serviceDaemon) openConnectActive() bool {
	for _, child := range d.children.status(ProcStatusRequest{}) {
		if child.Kind == "openconnect" {
			return true
		}
	}
	return liveProcessCheckVPNCore("openconnect")
}

// restoreIdleHostState is the unified idempotent host-state restoration routine
// shared by vpn-core boot recovery and post-stop/down cleanup when all tunnels
// are stopped:
//  1. Restore Wi-Fi DNS handoff from dns-handoff.json (guarded by 0 managed
//     tunnel children and 0 live sing-box) and remove the journal;
//  2. Clean all openconnect-managed /etc/resolver/* files;
//  3. Restore AutoProxy PAC from pac-proxy-backup.tsv and remove the backup
//     (guarded by 0 managed/live openconnect).
//
// It never touches fail_closed PF rules.
func (d *serviceDaemon) restoreIdleHostState() error {
	var dnsErr, ocErr error
	if err := d.recoverDNSHandoff(); err != nil {
		fmt.Fprintf(os.Stderr, "vpn core: dns-handoff recovery: warning: %v\n", err)
		dnsErr = err
	}
	if !d.openConnectActive() {
		ocErr = errors.Join(cleanupMarkedResolvers(), d.restoreOrphanedPACBackup())
		if ocErr != nil {
			fmt.Fprintf(os.Stderr, "vpn core: resolver/PAC cleanup: warning: %v\n", ocErr)
		}
	}
	return errors.Join(dnsErr, ocErr)
}

func (d *serviceDaemon) reconcileOrphanedHostStateAtStart() {
	_ = d.restoreIdleHostState()
}

func hasControlChar(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}

func validPACURL(raw string) bool {
	if raw == "" || raw == "(null)" {
		return true
	}
	u, err := url.Parse(raw)
	return !hasControlChar(raw) && err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != ""
}

func restorePACService(service, enabled, rawURL string) error {
	if rawURL != "" && rawURL != "(null)" {
		if err := setNetworkSetting("-setautoproxyurl", service, rawURL); err != nil {
			return err
		}
	}
	state := "off"
	if enabled == "Yes" {
		state = "on"
	}
	return setNetworkSetting("-setautoproxystate", service, state)
}

func (d *serviceDaemon) restoreOrphanedPACBackup() error {
	if d.openConnectActive() {
		return nil
	}
	path := pacBackupPathVPNCore
	if path == defaultPACBackupPath {
		// /var on macOS is a symlink. Open only the known physical path,
		// so checkStatePath still refuses every symlink along the way.
		path = "/private" + path
	}
	data, origInfo, err := readRecoveryFileInfo(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	list, err := networkAllServicesVPNCore()
	if err != nil {
		return fmt.Errorf("list network services for PAC recovery: %w", err)
	}
	available := make(map[string]bool)
	for line := range strings.SplitSeq(string(list), "\n") {
		if !strings.HasPrefix(line, "An asterisk (*) denotes") {
			available[strings.TrimPrefix(line, "*")] = true
		}
	}
	var failed []string
	valid := 0
	for n, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 3 || fields[0] == "" || hasControlChar(fields[0]) ||
			(fields[1] != "Yes" && fields[1] != "No") || !validPACURL(fields[2]) {
			fmt.Fprintf(os.Stderr, "vpn core: PAC recovery: warning: skipping malformed backup line %d\n", n+1)
			continue
		}
		valid++
		if !available[fields[0]] {
			continue
		}
		if err := restorePACService(fields[0], fields[1], fields[2]); err != nil {
			fmt.Fprintf(os.Stderr, "vpn core: PAC recovery: warning: %v\n", err)
			failed = append(failed, line)
		}
	}
	// Guard against a concurrent non-helper openconnect session starting or
	// replacing the backup while networksetup calls were running.
	if d.openConnectActive() {
		fmt.Fprintln(os.Stderr, "vpn core: PAC recovery: skipping backup retirement because openconnect became active")
		return nil
	}
	if curInfo, statErr := os.Lstat(path); statErr == nil {
		if !os.SameFile(origInfo, curInfo) || !curInfo.ModTime().Equal(origInfo.ModTime()) {
			fmt.Fprintln(os.Stderr, "vpn core: PAC recovery: skipping backup retirement because backup file changed concurrently")
			return nil
		}
	}
	if valid == 0 {
		if qErr := quarantineRecoveryFile(path); qErr != nil {
			return fmt.Errorf("quarantine unusable PAC backup: %w", qErr)
		}
		fmt.Fprintln(os.Stderr, "vpn core: PAC recovery: warning: quarantined unusable PAC backup with no valid entries")
		return nil
	}
	if len(failed) > 0 {
		err := fmt.Errorf("PAC recovery failed for %d services", len(failed))
		return errors.Join(err, writeRecoveryFile(path, []byte(strings.Join(failed, "\n")+"\n")))
	}
	if err := writeRecoveryFile(path, nil); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "vpn core: restored orphaned PAC proxy settings")
	return nil
}
