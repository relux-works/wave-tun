package vpncore

import (
	"context"
	"errors"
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
