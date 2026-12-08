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

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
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
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	oldAvail, oldRestore := vpncoreAvailableCLI, restoreIdleHostStateCLI
	oldQuery, oldStop := cleanupQueryHelperFunc, cleanupStopHelperFunc
	oldPS, oldIdent, oldSig, oldGrace := cleanupProcessListFunc, cleanupIdentityFunc, cleanupSignalFunc, cleanupGraceTimeout
	oldFCStatus, oldFCClear := failClosedStatusCLI, failClosedClearCLI
	t.Cleanup(func() {
		vpncoreAvailableCLI, restoreIdleHostStateCLI = oldAvail, oldRestore
		cleanupQueryHelperFunc, cleanupStopHelperFunc = oldQuery, oldStop
		cleanupProcessListFunc, cleanupIdentityFunc, cleanupSignalFunc, cleanupGraceTimeout = oldPS, oldIdent, oldSig, oldGrace
		failClosedStatusCLI, failClosedClearCLI = oldFCStatus, oldFCClear
	})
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
	app.preStartCleanup(context.Background(), cfg)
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
