package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnect"
	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/stack"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/session"
)

func TestIsWaveTunSubcommandRowStrictlyExcludesAmneziaApp(t *testing.T) {
	t.Parallel()
	positive := []string{
		"/Users/test/.local/bin/wave-tun _awg-proxy -c /tmp/awg.json",
		"tun-wave _watchdog --config /tmp/c.json",
		"/usr/local/bin/openconnect-tun __pac-serve --port 1234",
		"vless-tun _awg-proxy -c /tmp/a.json",
	}
	for _, cmd := range positive {
		if !isWaveTunSubcommandRow(cmd) {
			t.Fatalf("expected match for %q", cmd)
		}
	}
	negative := []string{
		"/Applications/AmneziaVPN.app/Contents/MacOS/AmneziaVPN",
		"/Applications/AmneziaVPN.app/Contents/MacOS/amneziawg-go utun4",
		"/opt/homebrew/bin/amneziawg-go utun9",
		"/usr/local/bin/sing-box run -c /tmp/s.json",
		"/usr/local/bin/openconnect vpn.example",
		"wave-tun status",
		"wave-tun cleanup",
	}
	for _, cmd := range negative {
		if isWaveTunSubcommandRow(cmd) {
			t.Fatalf("must NOT match non-WaveTun/protected process %q", cmd)
		}
	}
}

func TestRunCleanupIdempotentAndStopsHelperAndUserlandOrphans(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	// Seed stale state + legacy junk + unheld lock.
	for _, rel := range []string{"active-stack.json", "watchdog-1.pid", "awg-dead-endpoints.json", "awg-lkg-us.json", "active-stack.json.lock", filepath.Join("runtime", "legacy-session.lock")} {
		p := filepath.Join(cfg.CacheDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		body := "{}"
		if rel == "active-stack.json" {
			body = `{"Version":1}`
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	oldAvail, oldRestore := vpncoreAvailableCLI, restoreIdleHostStateCLI
	oldQuery, oldStop := cleanupQueryHelperFunc, cleanupStopHelperFunc
	oldStopSess, oldStopOC := cleanupStopSessionFunc, cleanupStopOpenConnectFunc
	oldPS, oldIdent, oldSig, oldGrace := cleanupProcessListFunc, cleanupIdentityFunc, cleanupSignalFunc, cleanupGraceTimeout
	oldFCStatus, oldFCClear := failClosedStatusCLI, failClosedClearCLI
	t.Cleanup(func() {
		vpncoreAvailableCLI, restoreIdleHostStateCLI = oldAvail, oldRestore
		cleanupQueryHelperFunc, cleanupStopHelperFunc = oldQuery, oldStop
		cleanupStopSessionFunc, cleanupStopOpenConnectFunc = oldStopSess, oldStopOC
		cleanupProcessListFunc, cleanupIdentityFunc, cleanupSignalFunc, cleanupGraceTimeout = oldPS, oldIdent, oldSig, oldGrace
		failClosedStatusCLI, failClosedClearCLI = oldFCStatus, oldFCClear
	})
	cleanupStopSessionFunc = func(string, session.CurrentSession, config.PrivilegedLaunchConfig, bool, time.Duration) (session.CurrentSession, string, error) {
		t.Fatal("unexpected session stop")
		return session.CurrentSession{}, "", nil
	}
	cleanupStopOpenConnectFunc = func(string, openconnect.CurrentSession, time.Duration) (openconnect.CurrentSession, string, error) {
		t.Fatal("unexpected openconnect stop")
		return openconnect.CurrentSession{}, "", nil
	}
	cleanupGraceTimeout = 50 * time.Millisecond
	vpncoreAvailableCLI = func() bool { return true }
	restoreCalls := 0
	restoreIdleHostStateCLI = func(context.Context) error { restoreCalls++; return nil }
	fcArmed := true
	failClosedStatusCLI = func(vpncore.ServiceConfig) (vpncore.FailClosedStatus, error) {
		return vpncore.FailClosedStatus{Enabled: fcArmed, Entries: 2, AnchorLoaded: fcArmed}, nil
	}
	failClosedClearCLI = func(vpncore.ServiceConfig) error { fcArmed = false; return nil }

	helperProcs := []vpncore.ManagedProcessInfo{{Kind: "sing-box", PID: 5001, Running: true}}
	var stopReqs []vpncore.ProcStopRequest
	cleanupQueryHelperFunc = func(vpncore.ServiceConfig, vpncore.ProcStatusRequest) ([]vpncore.ManagedProcessInfo, error) {
		return helperProcs, nil
	}
	cleanupStopHelperFunc = func(_ vpncore.ServiceConfig, req vpncore.ProcStopRequest) (vpncore.ProcStopResult, error) {
		stopReqs = append(stopReqs, req)
		helperProcs = nil
		return vpncore.ProcStopResult{Stopped: true}, nil
	}

	procStart := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	uid := os.Getuid()
	cleanupProcessListFunc = func() ([]byte, error) {
		return []byte(fmt.Sprintf(
			"6001 %d Tue Dec  8 09:00:00 2026 /Users/test/.local/bin/wave-tun _awg-proxy -c /tmp/a.json\n"+
				"6002 %d Tue Dec  8 09:00:00 2026 /Applications/AmneziaVPN.app/Contents/MacOS/amneziawg-go utun4\n"+
				"6003 %d Tue Dec  8 09:00:00 2026 /Users/test/.local/bin/wave-tun _watchdog --config /tmp/c.json\n",
			uid, uid, uid,
		)), nil
	}
	var signaled []int
	alive6001 := true
	cleanupIdentityFunc = func(pid int) (string, time.Time, error) {
		switch pid {
		case 6001:
			if !alive6001 {
				return "", time.Time{}, syscall.ESRCH
			}
			return "wave-tun", procStart, nil
		case 6003:
			// Simulate fast 1s PID reuse to unrelated process (`amneziawg-go`) -> MUST NOT signal.
			return "amneziawg-go", procStart.Add(time.Second), nil
		default:
			return "amneziawg-go", procStart, nil
		}
	}
	cleanupSignalFunc = func(pid int, sig syscall.Signal) error {
		signaled = append(signaled, pid)
		if pid == 6001 {
			alive6001 = false
		}
		return nil
	}

	// Default cleanup MUST preserve armed fail_closed (`pf_failclosed=armed(return)`).
	var stdout, stderr bytes.Buffer
	code := New(&stdout, &stderr).Run([]string{"cleanup", "--config", cfgPath})
	if code != 0 {
		t.Fatalf("cleanup exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	wantArmed := "tunnels=0 pf_failclosed=armed(return) dns=automatic pac=off resolvers=clean state=clean\n"
	if stdout.String() != wantArmed || !fcArmed {
		t.Fatalf("stdout = %q fcArmed=%t, want %q", stdout.String(), fcArmed, wantArmed)
	}
	if len(stopReqs) != 1 || !stopReqs[0].All || stopReqs[0].Signal != "-TERM" {
		t.Fatalf("helper stop reqs = %+v, want All/-TERM", stopReqs)
	}
	if !slices.Equal(signaled, []int{6001}) {
		t.Fatalf("signaled userland PIDs = %v, want [6001] (never AmneziaVPN 6002 or reused 6003)", signaled)
	}
	if restoreCalls != 1 {
		t.Fatalf("restoreCalls = %d, want 1", restoreCalls)
	}
	for _, rel := range []string{"active-stack.json", "watchdog-1.pid", "awg-dead-endpoints.json", "awg-lkg-us.json"} {
		if _, err := os.Lstat(filepath.Join(cfg.CacheDir, rel)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s removed, got %v", rel, err)
		}
	}
	// Lock files MUST NOT be unlinked (prevents flock inode split-brain).
	if _, err := os.Stat(filepath.Join(cfg.CacheDir, "active-stack.json.lock")); err != nil {
		t.Fatalf("active-stack.json.lock must NOT be unlinked: %v", err)
	}

	// Second run is idempotent and `--disable-failclosed` explicitly disarms fail_closed.
	stdout.Reset()
	wantOff := "tunnels=0 pf_failclosed=off dns=automatic pac=off resolvers=clean state=clean\n"
	if code := New(&stdout, &stderr).Run([]string{"cleanup", "--config", cfgPath, "--disable-failclosed"}); code != 0 || stdout.String() != wantOff || fcArmed {
		t.Fatalf("--disable-failclosed failed: code=%d out=%q fcArmed=%t err=%q", code, stdout.String(), fcArmed, stderr.String())
	}

	// Explicit `--disable-failclosed` when helper is unreachable MUST exit non-zero (never falsely succeed).
	vpncoreAvailableCLI = func() bool { return false }
	stdout.Reset()
	stderr.Reset()
	if code := New(&stdout, &stderr).Run([]string{"cleanup", "--config", cfgPath, "--disable-failclosed"}); code == 0 {
		t.Fatalf("--disable-failclosed falsely exited 0 when helper unreachable: out=%q err=%q", stdout.String(), stderr.String())
	}
}

func TestCleanupPreservesHealthySiblingDuringPreStartAndIdleCleanup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	if err := os.MkdirAll(cfg.CacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	activeStack := filepath.Join(cfg.CacheDir, "active-stack.json")
	legacyJunk := filepath.Join(cfg.CacheDir, "awg-dead-endpoints.json")
	if err := os.WriteFile(activeStack, []byte(`{"members":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyJunk, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	oldAvail, oldQuery, oldStop, oldRestore := vpncoreAvailableCLI, cleanupQueryHelperFunc, cleanupStopHelperFunc, restoreIdleHostStateCLI
	t.Cleanup(func() {
		vpncoreAvailableCLI, cleanupQueryHelperFunc, cleanupStopHelperFunc, restoreIdleHostStateCLI = oldAvail, oldQuery, oldStop, oldRestore
	})
	vpncoreAvailableCLI = func() bool { return true }
	cleanupQueryHelperFunc = func(vpncore.ServiceConfig, vpncore.ProcStatusRequest) ([]vpncore.ManagedProcessInfo, error) {
		return []vpncore.ManagedProcessInfo{{Kind: "openconnect", PID: 7001, Running: true}}, nil
	}
	cleanupStopHelperFunc = func(vpncore.ServiceConfig, vpncore.ProcStopRequest) (vpncore.ProcStopResult, error) {
		t.Fatal("must not stop live sibling tunnel")
		return vpncore.ProcStopResult{}, nil
	}
	restoreIdleHostStateCLI = func(context.Context) error { return nil }

	app := New(&bytes.Buffer{}, &bytes.Buffer{})
	if err := app.preStartCleanup(context.Background(), cfg); err != nil {
		t.Fatalf("preStartCleanup() with live sibling err = %v", err)
	}
	if _, err := os.Stat(activeStack); err != nil {
		t.Fatalf("live sibling active-stack.json was wiped: %v", err)
	}
	if _, err := os.Lstat(legacyJunk); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy junk should be removed even with live sibling")
	}
	// cleanupAfterIdle (stopTunnels=false) must also preserve active-stack.json when sibling is still live.
	_, _, err := app.executeCleanup(context.Background(), cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(activeStack); err != nil {
		t.Fatalf("cleanupAfterIdle wiped live sibling active-stack.json: %v", err)
	}
}

func TestLegacySessionLockTimesOutWhenContended(t *testing.T) {
	dir := t.TempDir()
	release, err := acquireLegacySessionLock(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	oldTimeout := legacySessionLockTimeout
	legacySessionLockTimeout = 80 * time.Millisecond
	t.Cleanup(func() { legacySessionLockTimeout = oldTimeout })

	start := time.Now()
	_, err = acquireLegacySessionLock(context.Background(), dir)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error on contended lock, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("contended lock took too long: %s", time.Since(start))
	}
}

func TestCleanupRefusesMalformedActiveStackStateAndPreservesPendingDNSHandoff(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.CacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Version-0 malformed active-stack.json must fail closed (never silently deleted).
	stackPath := filepath.Join(cfg.CacheDir, "active-stack.json")
	if err := os.WriteFile(stackPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	oldAvail, oldRestore, oldPS := vpncoreAvailableCLI, restoreIdleHostStateCLI, cleanupProcessListFunc
	oldStopSess, oldStopOC := cleanupStopSessionFunc, cleanupStopOpenConnectFunc
	t.Cleanup(func() {
		vpncoreAvailableCLI, restoreIdleHostStateCLI, cleanupProcessListFunc = oldAvail, oldRestore, oldPS
		cleanupStopSessionFunc, cleanupStopOpenConnectFunc = oldStopSess, oldStopOC
	})
	cleanupStopOpenConnectFunc = func(string, openconnect.CurrentSession, time.Duration) (openconnect.CurrentSession, string, error) {
		t.Fatal("unexpected openconnect stop")
		return openconnect.CurrentSession{}, "", nil
	}
	vpncoreAvailableCLI = func() bool { return false }
	restoreIdleHostStateCLI = func(context.Context) error { return nil }
	cleanupProcessListFunc = func() ([]byte, error) { return nil, nil }

	var stdout, stderr bytes.Buffer
	if code := New(&stdout, &stderr).Run([]string{"cleanup", "--config", cfgPath}); code == 0 {
		t.Fatalf("cleanup should fail closed on version-0 malformed active-stack.json: out=%q err=%q", stdout.String(), stderr.String())
	}
	if _, err := os.Stat(stackPath); err != nil {
		t.Fatalf("malformed active-stack.json was deleted: %v", err)
	}

	// clearLegacySessionIfInactive must NEVER remove a dead record with pending DNSHandoffServers.
	pendingCache := filepath.Join(dir, "pending-cache")
	pendingSess := session.CurrentSession{
		ID:                "pending-dns-1",
		PID:               0,
		LaunchMode:        config.LaunchModeHelper,
		DNSHandoffMode:    "networksetup",
		DNSHandoffService: "Wi-Fi",
		DNSHandoffServers: []string{"1.1.1.1"},
	}
	if err := session.SaveCurrent(pendingCache, pendingSess); err != nil {
		t.Fatal(err)
	}
	clearLegacySessionIfInactive(context.Background(), pendingCache)
	if got, err := session.LoadCurrent(pendingCache); err != nil || got.ID != pendingSess.ID {
		t.Fatalf("clearLegacySessionIfInactive deleted record with pending DNS handoff: got=%+v err=%v", got, err)
	}

	// preStartCleanup must propagate pending-handoff restore failure EVEN WHEN a sibling overlay is live!
	oldQuery := cleanupQueryHelperFunc
	t.Cleanup(func() { cleanupQueryHelperFunc = oldQuery })
	vpncoreAvailableCLI = func() bool { return true }
	cleanupQueryHelperFunc = func(vpncore.ServiceConfig, vpncore.ProcStatusRequest) ([]vpncore.ManagedProcessInfo, error) {
		return []vpncore.ManagedProcessInfo{{Kind: "openconnect", PID: 7777, Running: true}}, nil
	}
	cleanupStopSessionFunc = func(string, session.CurrentSession, config.PrivilegedLaunchConfig, bool, time.Duration) (session.CurrentSession, string, error) {
		return session.CurrentSession{}, "", errors.New("dns restore failed")
	}
	cfgPending := config.Default()
	cfgPending.CacheDir = pendingCache
	app := New(&bytes.Buffer{}, &bytes.Buffer{})
	if err := app.preStartCleanup(context.Background(), cfgPending); err == nil {
		t.Fatal("preStartCleanup must fail closed on pending egress DNS handoff even when sibling overlay is live")
	}
}

func TestFinalizeIdleStopDeferredWebKitAndFailClosedNotice(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	trueVal := true
	cfg.DNS.FlushWebKitNetworking = &trueVal
	if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	oldAvail, oldQuery, oldFCStatus, oldWebKit, oldTimeout := vpncoreAvailableCLI, cleanupQueryHelperFunc, failClosedStatusCLI, restartWebKitNetworkingCLI, stopFailClosedNoticeTimeout
	t.Cleanup(func() {
		vpncoreAvailableCLI, cleanupQueryHelperFunc, failClosedStatusCLI, restartWebKitNetworkingCLI, stopFailClosedNoticeTimeout = oldAvail, oldQuery, oldFCStatus, oldWebKit, oldTimeout
	})
	vpncoreAvailableCLI = func() bool { return true }
	cleanupQueryHelperFunc = func(vpncore.ServiceConfig, vpncore.ProcStatusRequest) ([]vpncore.ManagedProcessInfo, error) {
		return nil, nil
	}
	stopFailClosedNoticeTimeout = 150 * time.Millisecond
	failClosedStatusCLI = func(vpncore.ServiceConfig) (vpncore.FailClosedStatus, error) {
		return vpncore.FailClosedStatus{Enabled: true, Entries: 10, AnchorLoaded: true}, nil
	}
	webkitCalls := 0
	restartWebKitNetworkingCLI = func(string, int) { webkitCalls++ }

	// No-op stop (transitioned=false) must NOT restart WebKit.Networking or print armed notice.
	var stdout, stderr bytes.Buffer
	app := New(&stdout, &stderr)
	app.finalizeIdleStop(context.Background(), cfgPath, false, true)
	if webkitCalls != 0 || stderr.Len() != 0 {
		t.Fatalf("no-op finalizeIdleStop should do nothing: webkit=%d stderr=%q", webkitCalls, stderr.String())
	}

	// Actual idle transition runs RestartWebKitNetworking ONCE and prints armed fail_closed notice.
	app.finalizeIdleStop(context.Background(), cfgPath, true, true)
	if webkitCalls != 1 {
		t.Fatalf("expected 1 deferred RestartWebKitNetworking call, got %d", webkitCalls)
	}
	if !strings.Contains(stderr.String(), "fail_closed PF anchor remains armed") {
		t.Fatalf("expected fail_closed armed stop notice in stderr, got %q", stderr.String())
	}

	// If another tunnel became live before finalizeIdleStop, skip WebKit recycle!
	webkitCalls = 0
	cleanupQueryHelperFunc = func(vpncore.ServiceConfig, vpncore.ProcStatusRequest) ([]vpncore.ManagedProcessInfo, error) {
		return []vpncore.ManagedProcessInfo{{Kind: "sing-box", PID: 8888, Running: true}}, nil
	}
	app.finalizeIdleStop(context.Background(), cfgPath, true, true)
	if webkitCalls != 0 {
		t.Fatalf("must skip WebKit recycle when another tunnel is live, got %d", webkitCalls)
	}

	// Single bounded 2s budget covers vpncoreAvailableCLI() too.
	blockCh := make(chan struct{})
	t.Cleanup(func() { close(blockCh) })
	vpncoreAvailableCLI = func() bool { <-blockCh; return true }
	start := time.Now()
	app.finalizeIdleStop(context.Background(), cfgPath, true, false)
	if time.Since(start) > time.Second {
		t.Fatalf("finalizeIdleStop exceeded bounded notice timeout: %s", time.Since(start))
	}
}

func TestExecuteCleanupStopsRecordedTunnelsBeforeBulkHelperStopAndPreservesReplacementB(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	pending := session.CurrentSession{
		ID:                "pending-order-1",
		PID:               0,
		Handle:            strings.Repeat("e", 48),
		LaunchMode:        config.LaunchModeHelper,
		ProcessComm:       "sing-box",
		ProcessStart:      time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC),
		DNSHandoffMode:    "networksetup",
		DNSHandoffService: "Wi-Fi",
		DNSHandoffServers: []string{"1.1.1.1"},
	}
	if err := session.SaveCurrent(cfg.CacheDir, pending); err != nil {
		t.Fatal(err)
	}
	oldAvail, oldQuery, oldStop, oldStopSess, oldStopOC, oldRestore, oldPS := vpncoreAvailableCLI, cleanupQueryHelperFunc, cleanupStopHelperFunc, cleanupStopSessionFunc, cleanupStopOpenConnectFunc, restoreIdleHostStateCLI, cleanupProcessListFunc
	t.Cleanup(func() {
		vpncoreAvailableCLI, cleanupQueryHelperFunc, cleanupStopHelperFunc, cleanupStopSessionFunc, cleanupStopOpenConnectFunc, restoreIdleHostStateCLI, cleanupProcessListFunc = oldAvail, oldQuery, oldStop, oldStopSess, oldStopOC, oldRestore, oldPS
	})
	cleanupStopOpenConnectFunc = func(string, openconnect.CurrentSession, time.Duration) (openconnect.CurrentSession, string, error) {
		t.Fatal("unexpected openconnect stop")
		return openconnect.CurrentSession{}, "", nil
	}
	vpncoreAvailableCLI = func() bool { return true }
	var order []string
	helperStopped := false
	cleanupStopSessionFunc = func(_ string, expected session.CurrentSession, _ config.PrivilegedLaunchConfig, _ bool, _ time.Duration) (session.CurrentSession, string, error) {
		order = append(order, "recorded:"+expected.ID)
		return session.CurrentSession{}, "", errors.New("dns restore failed")
	}
	cleanupQueryHelperFunc = func(vpncore.ServiceConfig, vpncore.ProcStatusRequest) ([]vpncore.ManagedProcessInfo, error) {
		if helperStopped {
			return nil, nil
		}
		return []vpncore.ManagedProcessInfo{{Kind: "sing-box", PID: 5001, Running: true}}, nil
	}
	cleanupStopHelperFunc = func(vpncore.ServiceConfig, vpncore.ProcStopRequest) (vpncore.ProcStopResult, error) {
		order = append(order, "helper_bulk_stop")
		helperStopped = true
		return vpncore.ProcStopResult{Stopped: true}, nil
	}
	restoreIdleHostStateCLI = func(context.Context) error { return nil }
	cleanupProcessListFunc = func() ([]byte, error) { return nil, nil }

	app := New(&bytes.Buffer{}, &bytes.Buffer{})
	rem, _, err := app.executeCleanup(context.Background(), cfg, true)
	if err == nil || rem == 0 {
		t.Fatalf("expected recorded pending-DNS stop error, got rem=%d err=%v", rem, err)
	}
	if !slices.Equal(order, []string{"recorded:pending-order-1", "helper_bulk_stop"}) {
		t.Fatalf("cleanup order = %v, want [recorded:pending-order-1 helper_bulk_stop]", order)
	}
	// Record must still be retained on disk because DNS restoration failed.
	if got, lerr := session.LoadCurrent(cfg.CacheDir); lerr != nil || got.ID != pending.ID {
		t.Fatalf("pending DNS handoff record lost after cleanup failure: got=%+v err=%v", got, lerr)
	}

	// Verify stopHelperTunnelsExcluding never sends All:true when a live replacement B exists.
	liveSlotB := "egress:live-b"
	orphanSlot := "egress:orphan-a"
	orphanAlive := true
	var stopReqs []vpncore.ProcStopRequest
	cleanupQueryHelperFunc = func(vpncore.ServiceConfig, vpncore.ProcStatusRequest) ([]vpncore.ManagedProcessInfo, error) {
		out := []vpncore.ManagedProcessInfo{{Kind: "sing-box", PID: 6001, Slot: liveSlotB, Running: true}}
		if orphanAlive {
			out = append(out, vpncore.ManagedProcessInfo{Kind: "sing-box", PID: 6002, Slot: orphanSlot, Running: true})
		}
		return out, nil
	}
	cleanupStopHelperFunc = func(_ vpncore.ServiceConfig, req vpncore.ProcStopRequest) (vpncore.ProcStopResult, error) {
		stopReqs = append(stopReqs, req)
		if req.All || req.Slot == liveSlotB {
			t.Fatalf("must NEVER send All:true or signal live replacement B: %+v", req)
		}
		if req.Slot == orphanSlot {
			orphanAlive = false
		}
		return vpncore.ProcStopResult{Stopped: true}, nil
	}
	if rem, serr := stopHelperTunnelsExcluding(50*time.Millisecond, map[int]bool{6001: true}); serr != nil || rem != 0 {
		t.Fatalf("stopHelperTunnelsExcluding = (%d, %v), want (0, nil)", rem, serr)
	}
	if len(stopReqs) != 1 || stopReqs[0].Slot != orphanSlot {
		t.Fatalf("expected ONLY orphan slot stopped, got %+v", stopReqs)
	}

	// Verify targetAlive propagates non-ESRCH identity lookup errors instead of claiming exit,
	// while Darwin EIO + kill(0)==ESRCH confirms exit cleanly.
	oldIdent, oldSig := cleanupIdentityFunc, cleanupSignalFunc
	t.Cleanup(func() { cleanupIdentityFunc, cleanupSignalFunc = oldIdent, oldSig })
	identErr := errors.New("sysctl EPERM")
	cleanupIdentityFunc = func(int) (string, time.Time, error) { return "", time.Time{}, identErr }
	if alive, err := targetAlive(cleanupProcTarget{pid: 9999, comm: "wave-tun", start: time.Now()}); alive || !errors.Is(err, identErr) {
		t.Fatalf("targetAlive(EPERM) = (%v, %v), want (false, %v)", alive, err, identErr)
	}
	cleanupIdentityFunc = func(int) (string, time.Time, error) { return "", time.Time{}, syscall.EIO }
	cleanupSignalFunc = func(int, syscall.Signal) error { return syscall.ESRCH }
	if alive, err := targetAlive(cleanupProcTarget{pid: 9999, comm: "wave-tun", start: time.Now()}); alive || err != nil {
		t.Fatalf("targetAlive(EIO+ESRCH) = (%v, %v), want (false, nil)", alive, err)
	}

	// Verify discoverUserlandWaveTunTargets propagates ps failure and unreadable identity errors.
	psErr := errors.New("ps failed")
	cleanupProcessListFunc = func() ([]byte, error) { return nil, psErr }
	if _, err := discoverUserlandWaveTunTargets(context.Background(), nil); !errors.Is(err, psErr) {
		t.Fatalf("discoverUserlandWaveTunTargets(ps err) = %v, want %v", err, psErr)
	}
	nowPS := time.Now().UTC().Format("Mon Jan _2 15:04:05 2006")
	cleanupProcessListFunc = func() ([]byte, error) {
		return []byte(fmt.Sprintf("%d %d %s wave-tun _watchdog\n", 8888, os.Getuid(), nowPS)), nil
	}
	cleanupIdentityFunc = func(int) (string, time.Time, error) { return "", time.Time{}, identErr }
	if _, err := discoverUserlandWaveTunTargets(context.Background(), nil); !errors.Is(err, identErr) {
		t.Fatalf("discoverUserlandWaveTunTargets(ident err) = %v, want %v", err, identErr)
	}
}

func TestPreStartCleanupRefusesStaleDNSRecoveryWhenAnotherEgressIsLive(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))
	cacheA := filepath.Join(dir, "cache-a")
	cacheB := filepath.Join(dir, "cache-b")
	cfg := config.Default()
	cfg.CacheDir = cacheA
	cfg.Servers = map[string]config.ServerConfig{
		"a": {CacheDir: cacheA},
		"b": {CacheDir: cacheB},
	}

	// Cache A has stale dead egress with pending DNS handoff; Cache B has live egress (current test PID).
	pid := os.Getpid()
	comm, start, err := cleanupIdentityFunc(pid)
	if err != nil {
		t.Skipf("processidentity unavailable: %v", err)
	}
	staleA := session.CurrentSession{
		ID:                "stale-egress-a",
		PID:               999998,
		ProcessComm:       "sing-box",
		ProcessStart:      time.Now().Add(-time.Hour),
		DNSHandoffServers: []string{"1.1.1.1"},
	}
	liveB := session.CurrentSession{
		ID:           "live-egress-b",
		PID:          pid,
		ProcessComm:  comm,
		ProcessStart: start,
	}
	if err := session.SaveCurrent(cacheA, staleA); err != nil {
		t.Fatal(err)
	}
	if err := session.SaveCurrent(cacheB, liveB); err != nil {
		t.Fatal(err)
	}
	prevStop := cleanupStopSessionFunc
	prevAvail := vpncoreAvailableCLI
	t.Cleanup(func() { cleanupStopSessionFunc, vpncoreAvailableCLI = prevStop, prevAvail })
	vpncoreAvailableCLI = func() bool { return false }
	stopCalls := 0
	cleanupStopSessionFunc = func(string, session.CurrentSession, config.PrivilegedLaunchConfig, bool, time.Duration) (session.CurrentSession, string, error) {
		stopCalls++
		return session.CurrentSession{}, "", nil
	}

	app := New(&bytes.Buffer{}, &bytes.Buffer{})
	if err := app.preStartCleanup(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "another egress session is live") {
		t.Fatalf("expected fail-closed refusal when another egress is live, got %v", err)
	}
	if stopCalls != 0 {
		t.Fatalf("must NOT restore stale egress A DNS over live egress B (stopCalls=%d)", stopCalls)
	}

	// Unreadable/corrupt session record in cache B must also block stale DNS recovery in cache A.
	if err := os.WriteFile(session.CurrentPath(cacheB), []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := recoverStalePendingDNSHandoffs([]string{cacheA, cacheB}, time.Second); err == nil {
		t.Fatal("expected fail-closed refusal on unreadable session record in cache B")
	}
	if stopCalls != 0 {
		t.Fatalf("must NOT restore stale egress A when cache B record is unreadable (stopCalls=%d)", stopCalls)
	}

	// Unrecorded live helper sing-box must block stale DNS recovery, whereas helper openconnect alone permits it.
	_ = os.Remove(session.CurrentPath(cacheB))
	prevQuery := cleanupQueryHelperFunc
	t.Cleanup(func() { cleanupQueryHelperFunc = prevQuery })
	vpncoreAvailableCLI = func() bool { return true }
	cleanupQueryHelperFunc = func(vpncore.ServiceConfig, vpncore.ProcStatusRequest) ([]vpncore.ManagedProcessInfo, error) {
		return []vpncore.ManagedProcessInfo{{Kind: "sing-box", PID: 7777, Running: true}}, nil
	}
	if err := recoverStalePendingDNSHandoffs([]string{cacheA, cacheB}, time.Second); err == nil {
		t.Fatal("expected fail-closed refusal when helper reports live sing-box egress")
	}
	if stopCalls != 0 {
		t.Fatalf("must NOT restore stale egress A when helper sing-box is live (stopCalls=%d)", stopCalls)
	}
	cleanupQueryHelperFunc = func(vpncore.ServiceConfig, vpncore.ProcStatusRequest) ([]vpncore.ManagedProcessInfo, error) {
		return []vpncore.ManagedProcessInfo{{Kind: "openconnect", PID: 8888, Running: true}}, nil
	}
	cleanupStopSessionFunc = func(d string, expected session.CurrentSession, _ config.PrivilegedLaunchConfig, _ bool, _ time.Duration) (session.CurrentSession, string, error) {
		stopCalls++
		_ = session.ClearCurrent(d)
		return expected, "stale", nil
	}
	if err := recoverStalePendingDNSHandoffs([]string{cacheA, cacheB}, time.Second); err != nil {
		t.Fatalf("live helper openconnect overlay must not block stale egress DNS recovery: %v", err)
	}
	if stopCalls != 1 {
		t.Fatalf("expected 1 stale egress recovery with live helper overlay, got %d", stopCalls)
	}
}

func TestExecuteCleanupIdleAndReconnectSerializeOnActiveStackLock(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	cfgPath := filepath.Join(dir, "config.json")
	if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	stackPath := filepath.Join(cfg.CacheDir, "active-stack.json")

	// Hold active-stack.json.lock externally; idle cleanup (stopTunnels=false) must block until context expires.
	done := make(chan struct{})
	locked := make(chan struct{})
	go func() {
		_ = stack.WithStateLock(context.Background(), stackPath, func() error {
			close(locked)
			<-done
			return nil
		})
	}()
	<-locked
	t.Cleanup(func() { close(done) })

	shortCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	app := New(&bytes.Buffer{}, &bytes.Buffer{})
	if _, _, err := app.executeCleanup(shortCtx, cfg, false); err == nil {
		t.Fatal("expected idle executeCleanup(stopTunnels=false) to serialize on active-stack.json.lock")
	}
}

func TestRecoverStalePendingDNSHandoffsHelperProbeIndeterminateAndDanglingSymlinkGuard(t *testing.T) {
	// R4-P0-1: When vpncoreAvailableCLI() is false (e.g. transient ping timeout),
	// presence or unreadability of the helper socket MUST fail closed and refuse
	// stale DNS recovery; ONLY confirmed ENOENT absence permits recovery.
	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	stale := session.CurrentSession{
		ID:                "stale-r4-p0-1",
		PID:               999997,
		ProcessComm:       "sing-box",
		ProcessStart:      time.Now().Add(-time.Hour),
		DNSHandoffServers: []string{"1.1.1.1"},
	}
	if err := session.SaveCurrent(cache, stale); err != nil {
		t.Fatal(err)
	}
	prevAvail, prevLstat, prevStop := vpncoreAvailableCLI, cleanupHelperSocketLstatFunc, cleanupStopSessionFunc
	t.Cleanup(func() {
		vpncoreAvailableCLI, cleanupHelperSocketLstatFunc, cleanupStopSessionFunc = prevAvail, prevLstat, prevStop
	})
	vpncoreAvailableCLI = func() bool { return false }
	stopCalls := 0
	cleanupStopSessionFunc = func(d string, expected session.CurrentSession, _ config.PrivilegedLaunchConfig, _ bool, _ time.Duration) (session.CurrentSession, string, error) {
		stopCalls++
		_ = session.ClearCurrent(d)
		return expected, "stale", nil
	}

	fakeSock := filepath.Join(dir, "vpn-core.sock")
	if err := os.WriteFile(fakeSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cleanupHelperSocketLstatFunc = func() (os.FileInfo, error) { return os.Lstat(fakeSock) }
	if err := recoverStalePendingDNSHandoffs([]string{cache}, time.Second); err == nil || !strings.Contains(err.Error(), "helper socket present") {
		t.Fatalf("expected fail-closed refusal when helper socket exists despite ping failure, got %v", err)
	}
	if stopCalls != 0 {
		t.Fatalf("must NOT recover stale DNS when helper socket exists and ping failed (stopCalls=%d)", stopCalls)
	}

	cleanupHelperSocketLstatFunc = func() (os.FileInfo, error) { return nil, syscall.EACCES }
	if err := recoverStalePendingDNSHandoffs([]string{cache}, time.Second); err == nil {
		t.Fatal("expected fail-closed refusal on EACCES lstat of helper socket")
	}
	if stopCalls != 0 {
		t.Fatalf("must NOT recover stale DNS on EACCES lstat (stopCalls=%d)", stopCalls)
	}

	cleanupHelperSocketLstatFunc = func() (os.FileInfo, error) { return nil, os.ErrNotExist }
	if err := recoverStalePendingDNSHandoffs([]string{cache}, time.Second); err != nil {
		t.Fatalf("expected confirmed ENOENT helper absence to permit stale DNS recovery, got %v", err)
	}
	if stopCalls != 1 {
		t.Fatalf("expected 1 stale DNS recovery when helper socket confirmed absent, got %d", stopCalls)
	}

	// R4-P0-2: Dangling symlink at current-session.json returns ENOENT on LoadCurrent
	// but fails O_CREATE|O_EXCL with EEXIST; ensureCacheSlotVacantBeforeStart must refuse it.
	symlinkCache := filepath.Join(dir, "symlink-cache")
	if err := os.MkdirAll(session.RuntimeDir(symlinkCache), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "nonexistent-target.json"), session.CurrentPath(symlinkCache)); err != nil {
		t.Fatal(err)
	}
	if err := ensureCacheSlotVacantBeforeStart(symlinkCache); err == nil || !strings.Contains(err.Error(), "dangling") {
		t.Fatalf("expected ensureCacheSlotVacantBeforeStart to refuse dangling symlink, got %v", err)
	}
}

func TestFinalizeIdleStopFailsClosedOnMissingConfigAndBoundsWebKitProbe(t *testing.T) {
	prevAvail, prevFC, prevRestart, prevTimeout := vpncoreAvailableCLI, failClosedStatusCLI, restartWebKitNetworkingCLI, stopFailClosedNoticeTimeout
	t.Cleanup(func() {
		vpncoreAvailableCLI, failClosedStatusCLI, restartWebKitNetworkingCLI, stopFailClosedNoticeTimeout = prevAvail, prevFC, prevRestart, prevTimeout
	})
	restarts := 0
	restartWebKitNetworkingCLI = func(string, int) { restarts++ }
	vpncoreAvailableCLI = func() bool { return false }
	failClosedStatusCLI = func(vpncore.ServiceConfig) (vpncore.FailClosedStatus, error) {
		return vpncore.FailClosedStatus{}, nil
	}
	stopFailClosedNoticeTimeout = 100 * time.Millisecond

	// Missing/corrupt config path must NOT authorize WebKit recycling.
	app := New(&bytes.Buffer{}, &bytes.Buffer{})
	app.finalizeIdleStop(context.Background(), filepath.Join(t.TempDir(), "missing.json"), true, true)
	if restarts != 0 {
		t.Fatalf("must skip WebKit recycle on config load failure, got %d restarts", restarts)
	}

	// Slow helper availability with flushWebKit=true must still respect stopFailClosedNoticeTimeout.
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	vpncoreAvailableCLI = func() bool {
		<-block
		return true
	}
	start := time.Now()
	app.finalizeIdleStop(context.Background(), filepath.Join(t.TempDir(), "missing.json"), true, true)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("finalizeIdleStop(flushWebKit=true) exceeded single bounded deadline: %s", elapsed)
	}
}
