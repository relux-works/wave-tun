package vpncore

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Serving fixtures and legacy RPC tests also pass through boot recovery.
// Keep every test daemon's journals, resolver directory and probes off-host.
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
	pacBackupPathVPNCore = filepath.Join(root, "pac.tsv")
	resolverDirVPNCore = filepath.Join(root, "resolver")
	networkDNSServersVPNCore = func(string) ([]byte, error) { return nil, nil }
	liveProcessCheckVPNCore = func(string) bool { return false }
	status := m.Run()
	os.RemoveAll(dir)
	os.Exit(status)
}

type recoveryFixture struct {
	d       *serviceDaemon
	calls   [][]string
	fail    func([]string) bool
	flushes int
}

func newRecoveryFixture(t *testing.T) *recoveryFixture {
	t.Helper()
	dns, pac, resolver := dnsHandoffStatePathVPNCore, pacBackupPathVPNCore, resolverDirVPNCore
	query, order, list := networkDNSServersVPNCore, networkServiceOrderVPNCore, networkAllServicesVPNCore
	probe, flush, cmd := liveProcessCheckVPNCore, flushDNSCacheVPNCore, execCommandContextVPNCore
	t.Cleanup(func() {
		dnsHandoffStatePathVPNCore, pacBackupPathVPNCore, resolverDirVPNCore = dns, pac, resolver
		networkDNSServersVPNCore, networkServiceOrderVPNCore, networkAllServicesVPNCore = query, order, list
		liveProcessCheckVPNCore, flushDNSCacheVPNCore, execCommandContextVPNCore = probe, flush, cmd
	})
	root := resolvedTempDir(t)
	dnsHandoffStatePathVPNCore = filepath.Join(root, "state", "dns.json")
	pacBackupPathVPNCore = filepath.Join(root, "pac.tsv")
	resolverDirVPNCore = filepath.Join(root, "resolver")
	f := &recoveryFixture{d: newMaintenanceTestDaemon(t)}
	networkServiceOrderVPNCore = func() ([]byte, error) { return []byte("(1) Wi-Fi\n(2) Ethernet\n"), nil }
	networkAllServicesVPNCore = func() ([]byte, error) {
		return []byte("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Ethernet\n"), nil
	}
	flushDNSCacheVPNCore = func() { f.flushes++ }
	execCommandContextVPNCore = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		if name != "/usr/sbin/networksetup" {
			t.Errorf("unexpected command %q", name)
			return exec.CommandContext(ctx, "/usr/bin/false")
		}
		f.calls = append(f.calls, slices.Clone(args))
		if f.fail != nil && f.fail(args) {
			return exec.CommandContext(ctx, "/usr/bin/false")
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

func assertRecoveryFileAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to be absent, got %v", path, err)
	}
}

func TestDNSHandoffPreservesOriginalUntilRestoreSucceeds(t *testing.T) {
	f := newRecoveryFixture(t)
	const original, handoff = "198.51.100.10", "203.0.113.10"
	queries := 0
	networkDNSServersVPNCore = func(string) ([]byte, error) {
		queries++
		return []byte(original + "\n"), nil
	}
	apply := func(servers ...string) error {
		return f.d.handleNetworkSetup(Request{Service: "Wi-Fi", Servers: servers})
	}
	fail := false
	f.fail = func(args []string) bool {
		st, err := loadDNSHandoff()
		record := st.Services["Wi-Fi"]
		if err != nil || !slices.Equal(record.RestoreServers, []string{original}) || record.UpdatedAt.IsZero() {
			t.Errorf("journal at command time = %+v, error = %v", st, err)
		}
		if args[2] != original && !slices.Equal(record.AppliedServers, args[2:]) {
			t.Errorf("journal lists %v before applying %v", record.AppliedServers, args[2:])
		}
		return fail
	}
	writeRecoveryFixture(t, dnsHandoffStatePathVPNCore+".tmp", "stale")
	if err := apply(handoff); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dnsHandoffStatePathVPNCore); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("handoff file must be mode 0600")
	}
	if err := apply(handoff, original); err != nil {
		t.Fatal(err)
	}
	fail = true
	if err := apply(handoff); err == nil {
		t.Fatal("bounce failure was hidden")
	}
	if err := apply(original); err == nil {
		t.Fatal("restore failure was hidden")
	}
	fail = false
	if err := apply(original); err != nil {
		t.Fatal(err)
	}
	if queries != 1 {
		t.Fatalf("original settings queried %d times", queries)
	}
	assertRecoveryFileAbsent(t, dnsHandoffStatePathVPNCore)
	assertRecoveryFileAbsent(t, dnsHandoffStatePathVPNCore+".tmp")
}

func TestDNSHandoffRollbackAndBootRetry(t *testing.T) {
	f := newRecoveryFixture(t)
	networkDNSServersVPNCore = func(service string) ([]byte, error) {
		return []byte("THERE AREN'T ANY DNS SERVERS SET ON " + service + ".\n"), nil
	}
	apply := func(service string) error {
		return f.d.handleNetworkSetup(Request{Service: service, Servers: []string{"203.0.113.10"}})
	}
	f.fail = func(args []string) bool { return args[1] == "Ethernet" }
	if err := apply("Ethernet"); err == nil {
		t.Fatal("first apply should have failed")
	}
	assertRecoveryFileAbsent(t, dnsHandoffStatePathVPNCore)
	if err := apply("Wi-Fi"); err != nil {
		t.Fatal(err)
	}
	if err := apply("Ethernet"); err == nil {
		t.Fatal("expected failure on second service")
	}
	st, err := loadDNSHandoff()
	if err != nil || len(st.Services) != 1 || !slices.Equal(st.Services["Wi-Fi"].RestoreServers, []string{"Empty"}) {
		t.Fatalf("rollback lost existing service: %+v, %v", st, err)
	}
	f.fail = nil
	if err := apply("Ethernet"); err != nil {
		t.Fatal(err)
	}
	st, err = loadDNSHandoff()
	if err != nil {
		t.Fatal(err)
	}
	st.Services["Gone"] = st.Services["Wi-Fi"]
	if err := st.save(); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	f.fail = func(args []string) bool { return args[1] == "Ethernet" }
	startMaintenanceFixture(t, f.d)
	st, err = loadDNSHandoff()
	if err != nil || len(st.Services) != 1 || st.Services["Ethernet"].UpdatedAt.IsZero() || f.flushes != 1 || len(f.calls) != 2 {
		t.Fatalf("partial restore = %+v, %v, flushes=%d, calls=%v", st, err, f.flushes, f.calls)
	}
	f.calls = nil
	f.fail = nil
	f.d.reconcileOrphanedHostStateAtStart()
	if !reflect.DeepEqual(f.calls, [][]string{{"-setdnsservers", "Ethernet", "Empty"}}) || f.flushes != 2 {
		t.Fatalf("retry = %v, flushes=%d", f.calls, f.flushes)
	}
	assertRecoveryFileAbsent(t, dnsHandoffStatePathVPNCore)
}

func TestRecoveryGuards(t *testing.T) {
	for _, tc := range []struct {
		kind     string
		managed  bool
		dns, pac bool
	}{
		{"sing-box", true, false, true}, {"sing-box", false, false, true},
		{"openconnect", true, false, false}, {"openconnect", false, true, false},
	} {
		name := tc.kind + "/external"
		if tc.managed {
			name = tc.kind + "/managed"
		}
		t.Run(name, func(t *testing.T) {
			f := newRecoveryFixture(t)
			if tc.managed {
				if _, err := f.d.children.add(1, false, "", tc.kind); err != nil {
					t.Fatal(err)
				}
			}
			liveProcessCheckVPNCore = func(name string) bool { return !tc.managed && name == tc.kind }
			if err := (dnsHandoffState{Services: map[string]dnsHandoffRecord{"Wi-Fi": {RestoreServers: []string{"Empty"}}}}).save(); err != nil {
				t.Fatal(err)
			}
			writeRecoveryFixture(t, pacBackupPathVPNCore, "Wi-Fi\tNo\t(null)\n")
			marker := filepath.Join(resolverDirVPNCore, "corp.example.invalid")
			writeRecoveryFixture(t, marker, "# Added by openconnect-tun DNS shim\n")
			f.d.reconcileOrphanedHostStateAtStart()
			for path, removed := range map[string]bool{dnsHandoffStatePathVPNCore: tc.dns, pacBackupPathVPNCore: tc.pac, marker: tc.pac} {
				if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) != removed {
					t.Fatalf("removed=%v for %s: %v", removed, path, err)
				}
			}
		})
	}
}

func TestPACResolverRPCPartialAndRetry(t *testing.T) {
	const url = "https://corp-pac.example.invalid/proxy.pac"
	const retry = "Ethernet\tYes\t" + url + "\n"
	for _, req := range []Request{{Action: "resolver.cleanup"}, {Action: "net.dns", NetDNS: &NetDNSRequest{Op: "resolver_cleanup"}}} {
		t.Run(req.Action, func(t *testing.T) {
			f := newRecoveryFixture(t)
			writeRecoveryFixture(t, pacBackupPathVPNCore, "Wi-Fi\tNo\t(null)\nGone\tYes\t"+url+"\n"+retry+
				"Wi-Fi\tMaybe\t(null)\nWi-Fi\tYes\tfile:///proxy.pac\nWi-Fi\tYes\t"+url+"\r\nWi-\x7fFi\tNo\t\n")
			f.fail = func(args []string) bool { return args[0] == "-setautoproxyurl" }
			if r := primitiveRPC(t, f.d, req); r.OK {
				t.Fatal("PAC restore failure was hidden")
			}
			if !reflect.DeepEqual(f.calls, [][]string{{"-setautoproxystate", "Wi-Fi", "off"}, {"-setautoproxyurl", "Ethernet", url}}) {
				t.Fatalf("partial restore = %v", f.calls)
			}
			data, err := os.ReadFile(pacBackupPathVPNCore)
			if err != nil || string(data) != retry {
				t.Fatalf("remaining backup = %q, %v", data, err)
			}
			if info, err := os.Stat(pacBackupPathVPNCore); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatal("PAC retry file must be mode 0600")
			}
			f.calls, f.fail = nil, nil
			if r := primitiveRPC(t, f.d, req); !r.OK {
				t.Fatal(r.Error)
			}
			if !reflect.DeepEqual(f.calls, [][]string{{"-setautoproxyurl", "Ethernet", url}, {"-setautoproxystate", "Ethernet", "on"}}) {
				t.Fatalf("retry = %v", f.calls)
			}
			assertRecoveryFileAbsent(t, pacBackupPathVPNCore)
		})
	}
}

func TestRecoveryRejectsUnsafeOrCorruptFiles(t *testing.T) {
	f := newRecoveryFixture(t)
	for _, path := range []string{dnsHandoffStatePathVPNCore, pacBackupPathVPNCore} {
		target := path + ".original"
		writeRecoveryFixture(t, target, "unchanged")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	startMaintenanceFixture(t, f.d)
	for _, path := range []string{dnsHandoffStatePathVPNCore, pacBackupPathVPNCore} {
		if data, err := os.ReadFile(path); err != nil || string(data) != "unchanged" {
			t.Fatal("link target changed")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	// Corrupt regular JSON/TSV recovery files are safely quarantined to .corrupt
	// so they never wedge subsequent boot/connect/DNS operations, whereas
	// oversized files (rejected before parsing) remain untouched for inspection.
	writeRecoveryFixture(t, dnsHandoffStatePathVPNCore, "corrupt")
	writeRecoveryFixture(t, pacBackupPathVPNCore, "corrupt")
	f.d.reconcileOrphanedHostStateAtStart()
	for _, path := range []string{dnsHandoffStatePathVPNCore, pacBackupPathVPNCore} {
		assertRecoveryFileAbsent(t, path)
		if data, err := os.ReadFile(path + ".corrupt"); err != nil || string(data) != "corrupt" {
			t.Fatalf("expected quarantined %s.corrupt, got %q (%v)", path, data, err)
		}
		if err := os.Remove(path + ".corrupt"); err != nil {
			t.Fatal(err)
		}
	}
	oversized := strings.Repeat(" ", maxRecoveryBytes+1)
	writeRecoveryFixture(t, dnsHandoffStatePathVPNCore, oversized)
	writeRecoveryFixture(t, pacBackupPathVPNCore, oversized)
	f.d.reconcileOrphanedHostStateAtStart()
	for _, path := range []string{dnsHandoffStatePathVPNCore, pacBackupPathVPNCore} {
		if data, err := os.ReadFile(path); err != nil || string(data) != oversized {
			t.Fatal("oversized recovery state changed")
		}
	}
	if err := os.Remove(dnsHandoffStatePathVPNCore); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pacBackupPathVPNCore, dnsHandoffStatePathVPNCore+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := f.d.handleNetworkSetup(Request{Service: "Wi-Fi", Servers: []string{"198.51.100.10"}}); err == nil {
		t.Fatal("accepted symlink temporary file")
	}
	link := filepath.Join(filepath.Dir(pacBackupPathVPNCore), "link")
	if err := os.Symlink(filepath.Dir(dnsHandoffStatePathVPNCore), link); err != nil {
		t.Fatal(err)
	}
	dnsHandoffStatePathVPNCore = filepath.Join(link, "dns.json")
	if err := f.d.handleNetworkSetup(Request{Service: "Wi-Fi", Servers: []string{"198.51.100.10"}}); err == nil {
		t.Fatal("accepted symlink ancestor")
	}
	if len(f.calls) != 0 || f.flushes != 0 {
		t.Fatalf("unexpected host operations: %v", f.calls)
	}
}

func TestRecoveryServiceListingFailuresAndInvalidDNS(t *testing.T) {
	f := newRecoveryFixture(t)
	const backup = "Wi-Fi\tNo\t(null)\n"
	writeRecoveryFixture(t, pacBackupPathVPNCore, backup)
	failedList := func() ([]byte, error) { return nil, errors.New("list unavailable") }
	networkAllServicesVPNCore = failedList
	if err := f.d.restoreOrphanedPACBackup(); err == nil {
		t.Fatal("listing failure was hidden")
	}
	if data, err := os.ReadFile(pacBackupPathVPNCore); err != nil || string(data) != backup {
		t.Fatal("listing failure changed the PAC backup")
	}
	if err := (dnsHandoffState{Services: map[string]dnsHandoffRecord{"Wi-Fi": {RestoreServers: []string{"invalid"}}}}).save(); err != nil {
		t.Fatal(err)
	}
	order := networkServiceOrderVPNCore
	networkServiceOrderVPNCore = failedList
	if err := f.d.recoverDNSHandoff(); err == nil {
		t.Fatal("listing failure was hidden")
	}
	networkServiceOrderVPNCore = order
	f.d.reconcileOrphanedHostStateAtStart()
	st, err := loadDNSHandoff()
	if err != nil || len(st.Services) != 1 || len(f.calls) != 0 || f.flushes != 0 {
		t.Fatalf("invalid DNS restore = %+v, %v, calls=%v", st, err, f.calls)
	}
}

func TestDNSCaptureAndExplicitReset(t *testing.T) {
	f := newRecoveryFixture(t)
	const handoff = "203.0.113.10"
	req := Request{Service: "Wi-Fi", Servers: []string{handoff}}
	networkDNSServersVPNCore = func(string) ([]byte, error) { return nil, errors.New("query failed") }
	if err := f.d.handleNetworkSetup(req); err == nil || len(f.calls) != 0 {
		t.Fatalf("set DNS after query failure: %v, calls=%v", err, f.calls)
	}
	assertRecoveryFileAbsent(t, dnsHandoffStatePathVPNCore)
	for _, tc := range []struct {
		output  string
		restore []string
	}{
		{"\n", []string{"Empty"}},
		{"invalid\n", []string{"Empty"}},
		{"198.51.100.10\n\n203.0.113.10\n", []string{"198.51.100.10", "203.0.113.10"}},
		{"198.51.100.10\ninvalid\n", []string{"198.51.100.10"}},
	} {
		networkDNSServersVPNCore = func(string) ([]byte, error) { return []byte(tc.output), nil }
		f.calls = nil
		if err := f.d.handleNetworkSetup(req); err != nil {
			t.Fatal(err)
		}
		st, err := loadDNSHandoff()
		if err != nil || !slices.Equal(st.Services["Wi-Fi"].RestoreServers, tc.restore) {
			t.Fatalf("snapshot = %+v, %v", st, err)
		}
		if err := f.d.handleNetworkSetup(Request{Service: "Wi-Fi", Servers: []string{"Empty"}}); err != nil {
			t.Fatal(err)
		}
		assertRecoveryFileAbsent(t, dnsHandoffStatePathVPNCore)
	}
	// A corrupt handoff journal is quarantined and must not block an explicit rollback to Empty (DHCP).
	writeRecoveryFixture(t, dnsHandoffStatePathVPNCore, "{not-json")
	f.calls = nil
	if err := f.d.handleNetworkSetup(Request{Service: "Wi-Fi", Servers: []string{"Empty"}}); err != nil {
		t.Fatalf("corrupt journal blocked Empty rollback: %v", err)
	}
	if !reflect.DeepEqual(f.calls, [][]string{{"-setdnsservers", "Wi-Fi", "Empty"}}) {
		t.Fatalf("rollback calls = %v", f.calls)
	}
	assertRecoveryFileAbsent(t, dnsHandoffStatePathVPNCore)
	if data, err := os.ReadFile(dnsHandoffStatePathVPNCore + ".corrupt"); err != nil || string(data) != "{not-json" {
		t.Fatalf("corrupt DNS journal not quarantined: %q (%v)", data, err)
	}
}

func TestPACRecoverySkipsRetirementWhenBackupChangesConcurrently(t *testing.T) {
	f := newRecoveryFixture(t)
	writeRecoveryFixture(t, pacBackupPathVPNCore, "Wi-Fi\tNo\t(null)\n")
	origExec := execCommandContextVPNCore
	execCommandContextVPNCore = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		if name == "/usr/sbin/networksetup" && len(args) >= 2 && args[0] == "-setautoproxystate" {
			// Simulate a concurrent non-helper openconnect replacing the PAC backup mid-restore.
			next := pacBackupPathVPNCore + ".replacement"
			writeRecoveryFixture(t, next, "Wi-Fi\tYes\thttps://corp-pac.example.invalid/live.pac\n")
			if err := os.Rename(next, pacBackupPathVPNCore); err != nil {
				t.Errorf("replace backup: %v", err)
			}
		}
		return origExec(ctx, name, args...)
	}
	if err := f.d.restoreOrphanedPACBackup(); err != nil {
		t.Fatalf("restoreOrphanedPACBackup() error = %v", err)
	}
	if data, err := os.ReadFile(pacBackupPathVPNCore); err != nil || !strings.Contains(string(data), "live.pac") {
		t.Fatalf("concurrent live PAC backup was clobbered: %q (%v)", data, err)
	}
}

func TestQuarantineRefusesSymlinkDestination(t *testing.T) {
	f := newRecoveryFixture(t)
	target := filepath.Join(filepath.Dir(pacBackupPathVPNCore), "victim.txt")
	writeRecoveryFixture(t, target, "keep")
	writeRecoveryFixture(t, pacBackupPathVPNCore, "corrupt")
	if err := os.Symlink(target, pacBackupPathVPNCore+".corrupt"); err != nil {
		t.Fatal(err)
	}
	if err := f.d.restoreOrphanedPACBackup(); err == nil {
		t.Fatal("quarantine accepted symlink destination")
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "keep" {
		t.Fatalf("symlink quarantine target modified: %q (%v)", data, err)
	}
}

func TestRestoreIdleHostStateRPCUnifiesDNSResolversAndPAC(t *testing.T) {
	// Proves RestoreIdleHostState / net.dns resolver_cleanup (used by wave-tun stop
	// and wave-tun down <last>) executes the exact same unified idempotent routine
	// as vpn-core boot recovery: restoring DNS handoff, PAC backup, and managed
	// /etc/resolver/* files with zero persistent residue while preserving fail-closed PF.
	f := newRecoveryFixture(t)
	restoreReq := Request{Action: "net.dns", NetDNS: &NetDNSRequest{Op: "resolver_cleanup"}}

	// 1. Seed DNS handoff journal, PAC backup, managed + foreign /etc/resolver/* files.
	if err := (dnsHandoffState{Services: map[string]dnsHandoffRecord{
		"Wi-Fi": {AppliedServers: []string{"203.0.113.10"}, RestoreServers: []string{"Empty"}},
	}}).save(); err != nil {
		t.Fatal(err)
	}
	const oldPAC = "https://corp-pac.example.invalid/original.pac"
	writeRecoveryFixture(t, pacBackupPathVPNCore, "Wi-Fi\tYes\t"+oldPAC+"\n")
	ownedResolver := filepath.Join(resolverDirVPNCore, "corp.example.invalid")
	foreignResolver := filepath.Join(resolverDirVPNCore, "other.example.invalid")
	writeRecoveryFixture(t, ownedResolver, "# Added by openconnect-tun DNS shim\nnameserver 198.51.100.10\n")
	writeRecoveryFixture(t, foreignResolver, "# Foreign resolver\nnameserver 198.51.100.20\n")

	// 2. While a sing-box tunnel is still live, idle restore must NOT strip Wi-Fi DNS,
	//    but still cleans orphaned OpenConnect resolvers and PAC when openconnect is down.
	liveProcessCheckVPNCore = func(name string) bool { return name == "sing-box" }
	if r := primitiveRPC(t, f.d, restoreReq); !r.OK {
		t.Fatalf("restore RPC (sing-box live) error = %s", r.Error)
	}
	assertRecoveryFileAbsent(t, ownedResolver)
	assertRecoveryFileAbsent(t, pacBackupPathVPNCore)
	if _, err := os.Stat(dnsHandoffStatePathVPNCore); err != nil {
		t.Fatalf("dns-handoff.json was removed while sing-box is live: %v", err)
	}
	if !reflect.DeepEqual(f.calls, [][]string{
		{"-setautoproxyurl", "Wi-Fi", oldPAC},
		{"-setautoproxystate", "Wi-Fi", "on"},
	}) {
		t.Fatalf("unexpected calls while sing-box live: %v", f.calls)
	}

	// 3. Re-seed PAC + resolver, stop all tunnels -> unified restore cleans ALL 3 artifacts.
	writeRecoveryFixture(t, pacBackupPathVPNCore, "Wi-Fi\tNo\t(null)\n")
	writeRecoveryFixture(t, ownedResolver, "# Added by openconnect-tun public bypass\n")
	f.calls, f.flushes = nil, 0
	liveProcessCheckVPNCore = func(string) bool { return false }
	if r := primitiveRPC(t, f.d, restoreReq); !r.OK {
		t.Fatalf("restore RPC (all idle) error = %s", r.Error)
	}
	assertRecoveryFileAbsent(t, dnsHandoffStatePathVPNCore)
	assertRecoveryFileAbsent(t, pacBackupPathVPNCore)
	assertRecoveryFileAbsent(t, ownedResolver)
	if data, err := os.ReadFile(foreignResolver); err != nil || !strings.Contains(string(data), "Foreign resolver") {
		t.Fatalf("foreign resolver altered: %q (%v)", data, err)
	}
	if !reflect.DeepEqual(f.calls, [][]string{
		{"-setdnsservers", "Wi-Fi", "Empty"},
		{"-setautoproxystate", "Wi-Fi", "off"},
	}) || f.flushes != 1 {
		t.Fatalf("idle restore calls=%v flushes=%d", f.calls, f.flushes)
	}

	// 4. Repeat call when already clean is a strict idempotent no-op.
	f.calls, f.flushes = nil, 0
	if r := primitiveRPC(t, f.d, restoreReq); !r.OK {
		t.Fatalf("second restore RPC error = %s", r.Error)
	}
	if len(f.calls) != 0 || f.flushes != 0 {
		t.Fatalf("idempotent repeat mutated host state: calls=%v flushes=%d", f.calls, f.flushes)
	}
}
