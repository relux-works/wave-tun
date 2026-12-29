package vpncore

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Serving fixtures and legacy RPC tests also pass through boot recovery.
// Keep every test daemon's state files, resolver directory and probes off-host.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "vpncore-recovery-")
	if err != nil {
		panic(err)
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		panic(err)
	}
	dnsHandoffStatePathVPNCore = filepath.Join(root, "dns.json")
	legacyFailClosedStatePathVPNCore = filepath.Join(root, "failclosed.json")
	pacBackupPathVPNCore = filepath.Join(root, "pac.tsv")
	resolverDirVPNCore = filepath.Join(root, "resolver")
	childStatePathVPNCore = filepath.Join(root, "children.json")
	liveProcessCheckVPNCore = func(string) bool { return false }
	inspectHostNetVPNCore = func() hostNetSnapshot { return hostNetSnapshot{valid: true} }
	flushDNSCacheVPNCore = func() {}
	pfctlVPNCore = func([]string, string) ([]byte, error) { return nil, nil }
	defaultAuditOutputVPNCore = io.Discard
	status := m.Run()
	os.RemoveAll(dir)
	os.Exit(status)
}

type recoveryFixture struct {
	d       *serviceDaemon
	calls   [][]string
	stdin   []string
	out     func(name string, args []string) string
	fail    func(name string, args []string) bool
	flushes int
}

func newRecoveryFixture(t *testing.T) *recoveryFixture {
	t.Helper()
	dns, fc, pac, resolver := dnsHandoffStatePathVPNCore, legacyFailClosedStatePathVPNCore, pacBackupPathVPNCore, resolverDirVPNCore
	inspect, probe, flush, cmd := inspectHostNetVPNCore, liveProcessCheckVPNCore, flushDNSCacheVPNCore, execCommandContextVPNCore
	t.Cleanup(func() {
		dnsHandoffStatePathVPNCore, legacyFailClosedStatePathVPNCore, pacBackupPathVPNCore, resolverDirVPNCore = dns, fc, pac, resolver
		inspectHostNetVPNCore, liveProcessCheckVPNCore, flushDNSCacheVPNCore, execCommandContextVPNCore = inspect, probe, flush, cmd
	})
	root := resolvedTempDir(t)
	dnsHandoffStatePathVPNCore = filepath.Join(root, "state", "dns.json")
	legacyFailClosedStatePathVPNCore = filepath.Join(root, "state", "failclosed.json")
	pacBackupPathVPNCore = filepath.Join(root, "pac.tsv")
	resolverDirVPNCore = filepath.Join(root, "resolver")
	f := &recoveryFixture{d: newMaintenanceTestDaemon(t)}
	liveProcessCheckVPNCore = func(string) bool { return false }
	inspectHostNetVPNCore = func() hostNetSnapshot { return hostNetSnapshot{valid: true} }
	flushDNSCacheVPNCore = func() { f.flushes++ }
	execCommandContextVPNCore = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		f.calls = append(f.calls, append([]string{name}, args...))
		if f.fail != nil && f.fail(name, args) {
			msg := ""
			if f.out != nil {
				msg = f.out(name, args)
			}
			return exec.CommandContext(ctx, "/bin/sh", "-c", `printf '%s' "$1"; exit 1`, "_", msg)
		}
		if f.out != nil {
			return exec.CommandContext(ctx, "/bin/sh", "-c", `printf '%s' "$1"`, "_", f.out(name, args))
		}
		return exec.CommandContext(ctx, "/usr/bin/true")
	}
	return f
}

func writeRecoveryFixture(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreIdleHostStateDirtyOnlyDNSAndPACAndResolversPreservesFailClosed(t *testing.T) {
	f := newRecoveryFixture(t)
	writeRecoveryFixture(t, legacyFailClosedStatePathVPNCore, `{"enabled":true,"interfaces":["en0"],"entries":["104.18.32.47/32"],"token":"1234567890"}`)
	writeRecoveryFixture(t, dnsHandoffStatePathVPNCore, `{"services":{"Wi-Fi":{"restore_servers":["8.8.4.4"]}}}`)
	writeRecoveryFixture(t, filepath.Join(resolverDirVPNCore, "corp.example"), "# Added by openconnect-tun DNS shim\nnameserver 10.0.0.1\n")
	writeRecoveryFixture(t, filepath.Join(resolverDirVPNCore, "manual.example"), "# User file\nnameserver 1.1.1.1\n")
	writeRecoveryFixture(t, pacBackupPathVPNCore, "Wi-Fi\tNo\t(null)\nEthernet\tYes\thttps://pac.example/proxy.pac\nThunderbolt\tNo\t(null)\n")

	inspectHostNetVPNCore = func() hostNetSnapshot {
		return hostNetSnapshot{
			valid: true,
			dirtyDNS: map[string][]string{
				"Wi-Fi":    {"8.8.4.4"},
				"Ethernet": {"192.168.1.1"}, // custom non-WaveTun DNS must be untouched
				"USB LAN":  {"172.19.0.2"},  // WaveTun DNS must be restored to Empty
			},
			dirtyPAC: map[string]string{
				"Wi-Fi":  "http://127.0.0.1:45123/proxy.pac",
				"Bridge": "http://127.0.0.1:45124/proxy.pac",
				"Manual": "https://pac.manual.example/proxy.pac", // unrelated external PAC must NOT be touched
			},
			staleScutilIDs: []string{"11111111-2222-3333-4444-555555555555"},
		}
	}

	if err := f.d.restoreIdleHostState(); err != nil {
		t.Fatalf("restoreIdleHostState() = %v", err)
	}
	// Armed failclosed.json MUST be preserved across idle restore!
	if _, err := os.Stat(legacyFailClosedStatePathVPNCore); err != nil {
		t.Fatalf("armed failclosed.json was erroneously deleted by restoreIdleHostState: %v", err)
	}
	// Legacy dns-handoff, pac backup, and marked resolver must be removed.
	for _, p := range []string{dnsHandoffStatePathVPNCore, pacBackupPathVPNCore, filepath.Join(resolverDirVPNCore, "corp.example")} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s removed, got %v", p, err)
		}
	}
	// Unrelated resolver file must survive.
	if _, err := os.Stat(filepath.Join(resolverDirVPNCore, "manual.example")); err != nil {
		t.Fatalf("unrelated resolver deleted: %v", err)
	}
	if f.flushes != 1 {
		t.Fatalf("expected 1 DNS cache flush, got %d", f.flushes)
	}
	// Verify dirty-only operations: Thunderbolt PAC was clean so NEVER touched; Ethernet DNS was custom so NEVER touched; NEVER writes 8.8.4.4.
	hasCall := func(want ...string) bool {
		return slices.ContainsFunc(f.calls, func(c []string) bool { return reflect.DeepEqual(c, want) })
	}
	for _, want := range [][]string{
		{"/usr/sbin/networksetup", "-setdnsservers", "Wi-Fi", "Empty"},
		{"/usr/sbin/networksetup", "-setdnsservers", "USB LAN", "Empty"},
		{"/usr/sbin/networksetup", "-setautoproxystate", "Wi-Fi", "off"},
		{"/usr/sbin/networksetup", "-setautoproxystate", "Bridge", "off"},
		{"/usr/sbin/networksetup", "-setautoproxyurl", "Ethernet", "https://pac.example/proxy.pac"},
		{"/usr/sbin/networksetup", "-setautoproxystate", "Ethernet", "on"},
		{"/usr/sbin/scutil"},
	} {
		if !hasCall(want...) {
			t.Fatalf("missing expected call %v in %v", want, f.calls)
		}
	}
	for _, c := range f.calls {
		if slices.Contains(c, "8.8.4.4") || slices.Contains(c, "Thunderbolt") || slices.Contains(c, "Manual") || (slices.Contains(c, "-setdnsservers") && slices.Contains(c, "Ethernet")) {
			t.Fatalf("unexpected dirty/forbidden networksetup call: %v", c)
		}
	}
	// Second idle pass MUST NOT disable the restored Ethernet PAC or custom Wi-Fi private DNS.
	f.calls = nil
	inspectHostNetVPNCore = func() hostNetSnapshot {
		return hostNetSnapshot{
			valid:    true,
			dirtyDNS: map[string][]string{"Wi-Fi": {"192.168.1.53"}},
			dirtyPAC: map[string]string{"Ethernet": "https://pac.example/proxy.pac"},
		}
	}
	if err := f.d.restoreIdleHostState(); err != nil {
		t.Fatalf("second restoreIdleHostState() = %v", err)
	}
	for _, c := range f.calls {
		if c[0] == "/usr/sbin/networksetup" {
			t.Fatalf("second idle pass mutated custom DNS or restored PAC: %v", f.calls)
		}
	}
}

func TestRestoreIdleHostStateCleanFastPathMakesZeroNetworksetupCalls(t *testing.T) {
	f := newRecoveryFixture(t)
	if err := f.d.restoreIdleHostState(); err != nil {
		t.Fatalf("restoreIdleHostState() = %v", err)
	}
	for _, c := range f.calls {
		if c[0] == "/usr/sbin/networksetup" || c[0] == "/usr/sbin/scutil" {
			t.Fatalf("clean host should not call networksetup/scutil, got %v", f.calls)
		}
	}
	if f.flushes != 0 {
		t.Fatalf("clean host should not flush DNS cache, got %d", f.flushes)
	}
}

func TestClearFailClosedHandlesOrphanRulesAndStaleRebootToken(t *testing.T) {
	t.Run("orphan rules without state file are flushed at boot", func(t *testing.T) {
		f := newRecoveryFixture(t)
		oldPF := pfctlVPNCore
		t.Cleanup(func() { pfctlVPNCore = oldPF })
		var pfCalls [][]string
		pfctlVPNCore = func(args []string, stdin string) ([]byte, error) {
			pfCalls = append(pfCalls, slices.Clone(args))
			if slices.Contains(args, "-sr") {
				return []byte("block drop out quick on en0 to <failclosed>\n"), nil
			}
			return nil, nil
		}
		f.d.rearmFailClosedAtBoot()
		want := [][]string{
			{"-a", legacyFailClosedAnchorVPNCore, "-sr"},
			{"-a", legacyFailClosedAnchorVPNCore, "-F", "all"},
		}
		if !reflect.DeepEqual(pfCalls, want) {
			t.Fatalf("calls = %v, want %v", pfCalls, want)
		}
	})

	t.Run("stale token after reboot still removes state file on clear", func(t *testing.T) {
		f := newRecoveryFixture(t)
		writeRecoveryFixture(t, legacyFailClosedStatePathVPNCore, `{"enabled":true,"entries":["104.18.32.47/32"],"token":"99999"}`)
		oldPF := pfctlVPNCore
		t.Cleanup(func() { pfctlVPNCore = oldPF })
		pfctlVPNCore = func(args []string, stdin string) ([]byte, error) {
			if slices.Contains(args, "-X") {
				return []byte("pfctl: Invalid token\n"), errors.New("exit 1")
			}
			return nil, nil
		}
		if err := f.d.clearFailClosed(); err != nil {
			t.Fatalf("stale token should not fail clearFailClosed: %v", err)
		}
		if _, err := os.Lstat(legacyFailClosedStatePathVPNCore); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failclosed.json should be deleted after flush + stale token")
		}
	})
}

func TestRestoreIdleHostStateSkipsActiveTunnels(t *testing.T) {
	f := newRecoveryFixture(t)
	liveProcessCheckVPNCore = func(name string) bool { return name == "sing-box" || name == "openconnect" }
	inspectHostNetVPNCore = func() hostNetSnapshot {
		return hostNetSnapshot{valid: true, dirtyDNS: map[string][]string{"Wi-Fi": {"172.19.0.2"}}, dirtyPAC: map[string]string{"Wi-Fi": "http://127.0.0.1:45123/proxy.pac"}, staleScutilIDs: []string{"11111111-2222-3333-4444-555555555555"}}
	}
	if err := f.d.restoreIdleHostState(); err != nil {
		t.Fatalf("restoreIdleHostState() = %v", err)
	}
	for _, c := range f.calls {
		if c[0] == "/usr/sbin/networksetup" || c[0] == "/usr/sbin/scutil" {
			t.Fatalf("must not touch DNS/PAC/scutil while tunnels are active: %v", f.calls)
		}
	}
}

func TestInspectHostNetScutilParsesDirtyDNSAndPACAndStaleKeys(t *testing.T) {
	f := newRecoveryFixture(t)
	oldIfs := netInterfacesVPNCore
	t.Cleanup(func() { netInterfacesVPNCore = oldIfs })
	netInterfacesVPNCore = func() ([]net.Interface, error) {
		return []net.Interface{{Name: "en0"}, {Name: "utun4"}}, nil
	}
	inspectHostNetVPNCore = inspectHostNetScutil
	callIdx := 0
	f.out = func(name string, args []string) string {
		callIdx++
		if callIdx == 1 {
			return strings.Join([]string{
				"  subKey [0] = Setup:/Network/Service/SVC-WIFI",
				"  subKey [1] = Setup:/Network/Service/SVC-ETH",
				"  subKey [2] = Setup:/Network/Service/SVC-WIFI/DNS",
				"  subKey [3] = Setup:/Network/Service/SVC-WIFI/Proxies",
				"  subKey [4] = State:/Network/Service/11111111-2222-3333-4444-555555555555/DNS",
				"  subKey [5] = State:/Network/Service/22222222-2222-3333-4444-555555555555/DNS",
			}, "\n")
		}
		return strings.Join([]string{
			"<dictionary> {",
			"  UserDefinedName : Wi-Fi",
			"}",
			"<dictionary> {",
			"  UserDefinedName : Ethernet",
			"}",
			"<dictionary> {",
			"  ServerAddresses : <array> {",
			"    0 : 8.8.4.4",
			"  }",
			"}",
			"<dictionary> {",
			"  ProxyAutoConfigEnable : 1",
			"  ProxyAutoConfigURLString : http://127.0.0.1:45123/proxy.pac",
			"}",
			"<dictionary> {",
			"  ConfirmedServiceID : 11111111-2222-3333-4444-555555555555",
			"  InterfaceName : utun9",
			"}",
			"<dictionary> {",
			"  ConfirmedServiceID : 22222222-2222-3333-4444-555555555555",
			"  InterfaceName : utun4",
			"}",
		}, "\n")
	}
	snap := inspectHostNetScutil()
	if !snap.valid || !slices.Equal(snap.dirtyDNS["Wi-Fi"], []string{"8.8.4.4"}) || snap.dirtyPAC["Wi-Fi"] != "http://127.0.0.1:45123/proxy.pac" || !slices.Equal(snap.staleScutilIDs, []string{"11111111-2222-3333-4444-555555555555"}) {
		t.Fatalf("unexpected snapshot (live foreign utun4 must NOT be flagged stale): %+v", snap)
	}
	if _, ok := snap.dirtyDNS["Ethernet"]; ok {
		t.Fatalf("clean Ethernet falsely marked dirty: %+v", snap)
	}
	if _, ok := snap.dirtyPAC["Ethernet"]; ok {
		t.Fatalf("clean Ethernet PAC falsely marked dirty: %+v", snap)
	}
	// If netInterfacesVPNCore fails, NO State:/Network/Service/<UUID> key may be classified as stale!
	callIdx = 0
	netInterfacesVPNCore = func() ([]net.Interface, error) { return nil, errors.New("if err") }
	if errSnap := inspectHostNetScutil(); len(errSnap.staleScutilIDs) != 0 {
		t.Fatalf("must preserve scutil keys when net.Interfaces fails: %+v", errSnap.staleScutilIDs)
	}
}

func TestCheckStatePathRejectsSymlinksAndRelativePaths(t *testing.T) {
	root := resolvedTempDir(t)
	target := filepath.Join(root, "real.json")
	link := filepath.Join(root, "link.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := checkStatePath("relative.json"); err == nil {
		t.Fatal("relative path accepted")
	}
	if _, err := readStateFile(link); err == nil {
		t.Fatal("symlink read accepted")
	}
	if err := removeStateFile(link); err == nil {
		t.Fatal("symlink remove accepted")
	}
}

func TestRestoreIdleHostStatePreservesUnownedCustomPublicDNSAndFailsClosedOnInvalidSnapshot(t *testing.T) {
	t.Run("unowned custom public DNS preserved while private bounce cleared", func(t *testing.T) {
		f := newRecoveryFixture(t)
		inspectHostNetVPNCore = func() hostNetSnapshot {
			return hostNetSnapshot{
				valid: true,
				dirtyDNS: map[string][]string{
					"Wi-Fi":    {"9.9.9.9", "8.8.4.4"},
					"Ethernet": {"1.1.1.1"},
					"USB LAN":  {"198.18.0.1"},
					"Dock LAN": {"198.18.0.1", "9.9.9.9"},
				},
			}
		}
		if err := f.d.restoreIdleHostState(); err != nil {
			t.Fatalf("restoreIdleHostState() = %v", err)
		}
		if f.flushes != 1 {
			t.Fatalf("flushes = %d, want 1", f.flushes)
		}
		for _, c := range f.calls {
			if slices.Contains(c, "Wi-Fi") || slices.Contains(c, "Ethernet") {
				t.Fatalf("must preserve unowned custom public DNS on Wi-Fi/Ethernet, got call %v", c)
			}
			if slices.Contains(c, "Dock LAN") && slices.Contains(c, "Empty") {
				t.Fatalf("mixed bounce+public DNS on Dock LAN must preserve 9.9.9.9 instead of wiping to Empty: %v", c)
			}
		}
		want := []string{"/usr/sbin/networksetup", "-setdnsservers", "USB LAN", "Empty"}
		if !slices.ContainsFunc(f.calls, func(c []string) bool { return reflect.DeepEqual(c, want) }) {
			t.Fatalf("expected private bounce restore %v in %v", want, f.calls)
		}
		wantMixed := []string{"/usr/sbin/networksetup", "-setdnsservers", "Dock LAN", "9.9.9.9"}
		if !slices.ContainsFunc(f.calls, func(c []string) bool { return reflect.DeepEqual(c, wantMixed) }) {
			t.Fatalf("expected mixed bounce+public DNS restore %v in %v", wantMixed, f.calls)
		}
	})

	t.Run("invalid snapshot fails closed with zero mutations and preserves state files", func(t *testing.T) {
		f := newRecoveryFixture(t)
		writeRecoveryFixture(t, dnsHandoffStatePathVPNCore, `{"services":{"Wi-Fi":{"restore_servers":[]}}}`)
		writeRecoveryFixture(t, pacBackupPathVPNCore, "Wi-Fi\tYes\thttps://pac.example/proxy.pac\n")
		writeRecoveryFixture(t, filepath.Join(resolverDirVPNCore, "corp.example"), "# Added by openconnect-tun DNS shim\nnameserver 10.0.0.1\n")
		inspectHostNetVPNCore = func() hostNetSnapshot { return hostNetSnapshot{valid: false} }
		if err := f.d.restoreIdleHostState(); err == nil {
			t.Fatal("expected error on !snap.valid")
		}
		if len(f.calls) != 0 || f.flushes != 0 {
			t.Fatalf("must perform zero mutations on !snap.valid: calls=%v flushes=%d", f.calls, f.flushes)
		}
		for _, p := range []string{dnsHandoffStatePathVPNCore, pacBackupPathVPNCore, filepath.Join(resolverDirVPNCore, "corp.example")} {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("state file %s must be preserved on !snap.valid: %v", p, err)
			}
		}
	})

	t.Run("flushes DNS cache when only marked resolvers or stale scutil keys are cleaned", func(t *testing.T) {
		f := newRecoveryFixture(t)
		writeRecoveryFixture(t, filepath.Join(resolverDirVPNCore, "corp.example"), "# Added by openconnect-tun DNS shim (split)\nnameserver 10.0.0.1\n")
		if err := f.d.restoreIdleHostState(); err != nil {
			t.Fatalf("restoreIdleHostState() = %v", err)
		}
		if f.flushes != 1 {
			t.Fatalf("expected DNS flush on resolver removal, got %d", f.flushes)
		}
		f.flushes = 0
		inspectHostNetVPNCore = func() hostNetSnapshot {
			return hostNetSnapshot{valid: true, staleScutilIDs: []string{"11111111-2222-3333-4444-555555555555"}}
		}
		if err := f.d.restoreIdleHostState(); err != nil {
			t.Fatalf("restoreIdleHostState() scutil = %v", err)
		}
		if f.flushes != 1 {
			t.Fatalf("expected DNS flush on stale scutil removal, got %d", f.flushes)
		}
	})
}

func TestRecoverIdlePACGatesOnBehindURLSuccessAndRetainsOnlyFailedLines(t *testing.T) {
	f := newRecoveryFixture(t)
	writeRecoveryFixture(t, pacBackupPathVPNCore, "Wi-Fi\tYes\thttps://pac.example/wifi.pac\nEthernet\tYes\thttps://pac.example/eth.pac\n")
	f.fail = func(name string, args []string) bool {
		return name == "/usr/sbin/networksetup" && len(args) >= 2 && args[0] == "-setautoproxyurl" && args[1] == "Wi-Fi"
	}
	err := f.d.recoverIdlePAC(hostNetSnapshot{valid: true, dirtyPAC: map[string]string{}})
	if err == nil {
		t.Fatal("expected error when Wi-Fi -setautoproxyurl fails")
	}
	for _, c := range f.calls {
		if reflect.DeepEqual(c, []string{"/usr/sbin/networksetup", "-setautoproxystate", "Wi-Fi", "on"}) {
			t.Fatalf("must NEVER enable PAC state on Wi-Fi after -setautoproxyurl failure: %v", f.calls)
		}
	}
	wantEthOn := []string{"/usr/sbin/networksetup", "-setautoproxystate", "Ethernet", "on"}
	if !slices.ContainsFunc(f.calls, func(c []string) bool { return reflect.DeepEqual(c, wantEthOn) }) {
		t.Fatalf("expected Ethernet restore to succeed: %v", f.calls)
	}
	remaining, rerr := os.ReadFile(pacBackupPathVPNCore)
	if rerr != nil {
		t.Fatalf("expected failed backup retained: %v", rerr)
	}
	if strings.TrimSpace(string(remaining)) != "Wi-Fi\tYes\thttps://pac.example/wifi.pac" {
		t.Fatalf("expected ONLY failed Wi-Fi line retained in backup, got %q", string(remaining))
	}

	// Previously disabled service with a saved URL must still have its saved URL restored
	// even when PAC is currently off, and a Yes/(null) line must fail closed without enabling.
	f2 := newRecoveryFixture(t)
	writeRecoveryFixture(t, pacBackupPathVPNCore, "Bridge\tNo\thttps://pac.example/saved-disabled.pac\nUSB\tYes\t(null)\n")
	err = f2.d.recoverIdlePAC(hostNetSnapshot{valid: true, dirtyPAC: map[string]string{}})
	if err == nil {
		t.Fatal("expected error for Yes/(null) backup entry")
	}
	wantBridgeURL := []string{"/usr/sbin/networksetup", "-setautoproxyurl", "Bridge", "https://pac.example/saved-disabled.pac"}
	wantBridgeOff := []string{"/usr/sbin/networksetup", "-setautoproxystate", "Bridge", "off"}
	if !slices.ContainsFunc(f2.calls, func(c []string) bool { return reflect.DeepEqual(c, wantBridgeURL) }) ||
		!slices.ContainsFunc(f2.calls, func(c []string) bool { return reflect.DeepEqual(c, wantBridgeOff) }) {
		t.Fatalf("expected disabled service URL restored + kept off, calls=%v", f2.calls)
	}
	for _, c := range f2.calls {
		if reflect.DeepEqual(c, []string{"/usr/sbin/networksetup", "-setautoproxystate", "USB", "on"}) {
			t.Fatalf("must never enable PAC on Yes/(null): %v", f2.calls)
		}
	}
	rem2, rerr2 := os.ReadFile(pacBackupPathVPNCore)
	if rerr2 != nil || strings.TrimSpace(string(rem2)) != "USB\tYes\t(null)" {
		t.Fatalf("expected ONLY unresolved USB line retained, got %q (%v)", string(rem2), rerr2)
	}
}

func TestCheckResolverDirRejectsSymlinkDirectory(t *testing.T) {
	f := newRecoveryFixture(t)
	targetDir := filepath.Join(filepath.Dir(resolverDirVPNCore), "real-target")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(targetDir, "corp.example")
	if err := os.WriteFile(targetFile, []byte("# Added by openconnect-tun DNS shim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetDir, resolverDirVPNCore); err != nil {
		t.Fatal(err)
	}
	if err := f.d.restoreIdleHostState(); err == nil {
		t.Fatal("expected symlinked resolver directory to fail closed")
	}
	if _, err := os.Stat(targetFile); err != nil {
		t.Fatalf("file behind symlinked resolver dir was deleted: %v", err)
	}
}

func TestInspectHostNetScutilParsesOnlyServerAddressesAndRejectsTruncatedOutput(t *testing.T) {
	f := newRecoveryFixture(t)
	oldIfs := netInterfacesVPNCore
	t.Cleanup(func() { netInterfacesVPNCore = oldIfs })
	netInterfacesVPNCore = func() ([]net.Interface, error) { return []net.Interface{{Name: "en0"}}, nil }
	inspectHostNetVPNCore = inspectHostNetScutil

	// Non-ServerAddresses IP field inside Setup:/.../DNS must NOT be misread as dirtyDNS.
	callIdx := 0
	f.out = func(name string, args []string) string {
		callIdx++
		if callIdx == 1 {
			return "  subKey [0] = Setup:/Network/Service/SVC-WIFI\n  subKey [1] = Setup:/Network/Service/SVC-WIFI/DNS\n"
		}
		return strings.Join([]string{
			"<dictionary> {",
			"  UserDefinedName : Wi-Fi",
			"}",
			"<dictionary> {",
			"  OtherField : 198.18.0.1",
			"  ServerAddresses : <array> {",
			"    0 : 192.168.1.1",
			"  }",
			"}",
		}, "\n")
	}
	snap := inspectHostNetScutil()
	if !snap.valid || !slices.Equal(snap.dirtyDNS["Wi-Fi"], []string{"192.168.1.1"}) {
		t.Fatalf("expected only ServerAddresses [192.168.1.1], got %+v", snap)
	}

	// Truncated showOut (fewer blocks than listed keys) must return valid=false.
	callIdx = 0
	f.out = func(name string, args []string) string {
		callIdx++
		if callIdx == 1 {
			return "  subKey [0] = Setup:/Network/Service/SVC-WIFI\n  subKey [1] = Setup:/Network/Service/SVC-WIFI/DNS\n"
		}
		return "<dictionary> {\n  UserDefinedName : Wi-Fi\n}\n"
	}
	if trunc := inspectHostNetScutil(); trunc.valid {
		t.Fatalf("expected truncated scutil showOut to return valid=false, got %+v", trunc)
	}
}

func TestRecoverIdlePACPreservesTrailingEmptyURLAndDisablesOnURLFailure(t *testing.T) {
	t.Run("trailing empty URL on Yes row is retained and never enables PAC", func(t *testing.T) {
		f := newRecoveryFixture(t)
		writeRecoveryFixture(t, pacBackupPathVPNCore, "Wi-Fi\tYes\t\n")
		snap := hostNetSnapshot{valid: true, dirtyPAC: map[string]string{"Wi-Fi": "http://127.0.0.1:45123/proxy.pac"}}
		if err := f.d.recoverIdlePAC(snap); err == nil {
			t.Fatal("expected error for Yes row with trailing empty URL")
		}
		for _, c := range f.calls {
			if slices.Contains(c, "on") {
				t.Fatalf("must NEVER enable PAC for Yes with empty URL: %v", c)
			}
		}
		kept, err := os.ReadFile(pacBackupPathVPNCore)
		if err != nil || string(kept) != "Wi-Fi\tYes\t\n" {
			t.Fatalf("backup must retain unresolved trailing-tab row, got %q (err=%v)", kept, err)
		}
	})

	t.Run("disabled service still runs off when URL restore fails and retains row", func(t *testing.T) {
		f := newRecoveryFixture(t)
		const savedURL = "https://prev.example.invalid/wpad.pac"
		writeRecoveryFixture(t, pacBackupPathVPNCore, "Wi-Fi\tNo\t"+savedURL+"\n")
		f.fail = func(name string, args []string) bool {
			return name == "/usr/sbin/networksetup" && len(args) >= 3 && args[0] == "-setautoproxyurl" && args[1] == "Wi-Fi" && args[2] == savedURL
		}
		snap := hostNetSnapshot{valid: true, dirtyPAC: map[string]string{"Wi-Fi": "http://127.0.0.1:45123/proxy.pac"}}
		if err := f.d.recoverIdlePAC(snap); err == nil {
			t.Fatal("expected error when URL restore fails")
		}
		wantOff := []string{"/usr/sbin/networksetup", "-setautoproxystate", "Wi-Fi", "off"}
		if !slices.ContainsFunc(f.calls, func(c []string) bool { return reflect.DeepEqual(c, wantOff) }) {
			t.Fatalf("expected -setautoproxystate off despite URL failure, got %v", f.calls)
		}
		kept, err := os.ReadFile(pacBackupPathVPNCore)
		if err != nil || string(kept) != "Wi-Fi\tNo\t"+savedURL+"\n" {
			t.Fatalf("backup must retain failed disabled row for URL retry, got %q (err=%v)", kept, err)
		}
	})

	t.Run("invalid enabled state value is retained without mutating PAC", func(t *testing.T) {
		f := newRecoveryFixture(t)
		const badRow = "Wi-Fi\tMaybe\thttps://prev.example.invalid/wpad.pac\n"
		writeRecoveryFixture(t, pacBackupPathVPNCore, badRow)
		snap := hostNetSnapshot{valid: true, dirtyPAC: map[string]string{"Wi-Fi": "http://127.0.0.1:45123/proxy.pac"}}
		if err := f.d.recoverIdlePAC(snap); err == nil {
			t.Fatal("expected error for invalid PAC enabled state value")
		}
		if len(f.calls) != 0 {
			t.Fatalf("must NOT mutate PAC on invalid enabled-state row, got calls %v", f.calls)
		}
		kept, err := os.ReadFile(pacBackupPathVPNCore)
		if err != nil || string(kept) != badRow {
			t.Fatalf("backup must retain invalid enabled-state row verbatim, got %q (err=%v)", kept, err)
		}
	})
}
