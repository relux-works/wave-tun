package session

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
)

func helperStartOptions(sidecars ...SidecarOptions) StartOptions {
	return StartOptions{Mode: config.RenderModeTun, PrivilegedLaunch: config.PrivilegedLaunchConfig{Mode: config.LaunchModeHelper}, Sidecars: sidecars}
}

func writeStartConfig(t *testing.T) (string, string) {
	t.Helper()
	cache := t.TempDir()
	path := filepath.Join(cache, "config.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return cache, path
}

// Claim: a helper start error carries ErrNothingStarted only when the helper itself answered with
// a refusal; a lost or broken reply (the helper may have started sing-box and still hold it) and a
// timeout return no session and no marker, so a caller cannot read them as "nothing runs".
// Limit: the helper RPC is a fake returning each error shape.
func TestStartMarksOnlyHelperRefusalAsNothingStarted(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{"helper refusal", &vpncore.RefusedError{Message: "sing-box key $.x is not allowed"}, true},
		{"lost reply", io.ErrUnexpectedEOF, false},
		{"timeout", &vpncore.RPCTimeoutError{Action: "singbox.start"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			previous := vpnCoreStartSingBoxSession
			vpnCoreStartSingBoxSession = func([]byte, string, int, bool) (int, string, error) { return 0, "", tt.err }
			t.Cleanup(func() { vpnCoreStartSingBoxSession = previous })
			cache, path := writeStartConfig(t)
			got, err := Start(cache, path, model.Profile{}, helperStartOptions())
			if err == nil || got.ID != "" || got.PID != 0 {
				t.Fatalf("session %+v err %v, want an error and no session", got, err)
			}
			if errors.Is(err, ErrNothingStarted) != tt.want {
				t.Fatalf("ErrNothingStarted = %v, want %v (err %v)", !tt.want, tt.want, err)
			}
		})
	}
}

// Claim: when a sidecar start fails, the start carries ErrNothingStarted only if the cleanup after
// it succeeded; if that cleanup fails, a started sidecar may survive, so the error has no marker.
// The main sing-box is never started in either case. Limit: the sidecar fails before exec (its
// executable is not found) and the cleanup's process listing is a fake.
func TestStartSidecarFailureMarkedOnlyAfterCleanup(t *testing.T) {
	for _, tt := range []struct {
		name       string
		cleanupErr error
		want       bool
	}{{"cleanup succeeds", nil, true}, {"cleanup fails", errors.New("ps failed"), false}} {
		t.Run(tt.name, func(t *testing.T) {
			prevLook, prevList, prevStart := execLookPath, sidecarProcessListSession, vpnCoreStartSingBoxSession
			execLookPath = func(file string) (string, error) { return "", errors.New("not found: " + file) }
			lists := 0
			sidecarProcessListSession = func() ([]byte, error) {
				lists++
				if lists == 2 {
					return nil, tt.cleanupErr
				}
				return nil, nil
			}
			vpnCoreStartSingBoxSession = func([]byte, string, int, bool) (int, string, error) {
				t.Fatal("main sing-box started after a sidecar failure")
				return 0, "", nil
			}
			t.Cleanup(func() {
				execLookPath, sidecarProcessListSession, vpnCoreStartSingBoxSession = prevLook, prevList, prevStart
			})
			cache, path := writeStartConfig(t)
			_, err := Start(cache, path, model.Profile{}, helperStartOptions(SidecarOptions{Name: "xray", Executable: "xray-lab", Args: []string{"run", "-c", filepath.Join(cache, "xray.json")}}))
			if err == nil || lists != 2 {
				t.Fatalf("err %v, process listings %d (want the pre-start and the post-failure cleanup)", err, lists)
			}
			if errors.Is(err, ErrNothingStarted) != tt.want {
				t.Fatalf("ErrNothingStarted = %v, want %v (err %v)", !tt.want, tt.want, err)
			}
		})
	}
}

// Claim: SessionStopped is true only when the main process and every sidecar are gone; a dead main
// with a live sidecar is not stopped, and a sidecar liveness error is returned, never read as gone.
// Limit: process liveness and identity are fakes.
func TestSessionStoppedChecksSidecars(t *testing.T) {
	started := time.Now()
	current := CurrentSession{PID: 4242, ProcessComm: "sing-box", ProcessStart: started,
		Sidecars: []SidecarSession{{Name: "xray", PID: 5151, ProcessComm: "xray", ProcessStart: started, Command: []string{"/opt/xray"}}}}
	for _, tt := range []struct {
		name        string
		sidecarLive bool
		sidecarErr  error
		want        bool
		wantErr     bool
	}{
		{"main and sidecar gone", false, nil, true, false},
		{"main gone, sidecar alive", true, nil, false, false},
		{"sidecar liveness unknown", false, errors.New("lookup denied"), false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			prevMain, prevSide := processAliveSession, sidecarProcessAliveSession
			processAliveSession = func(int) (bool, error) { return false, nil }
			sidecarProcessAliveSession = func(int) (bool, error) { return tt.sidecarLive, tt.sidecarErr }
			t.Cleanup(func() { processAliveSession, sidecarProcessAliveSession = prevMain, prevSide })
			withProcessIdentity(t, "xray", started, nil)
			got, err := SessionStopped(current)
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Fatalf("SessionStopped = %v, %v; want %v, error %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// Claim: SaveCurrentIfAbsent never overwrites a current record: with another session's record
// present it fails with fs.ErrExist and the record bytes stay the same; with no record it writes
// the session (positive control).
func TestSaveCurrentIfAbsentNeverOverwrites(t *testing.T) {
	cache := t.TempDir()
	if err := SaveCurrent(cache, CurrentSession{ID: "other", PID: 7777}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(CurrentPath(cache))
	if err := SaveCurrentIfAbsent(cache, CurrentSession{ID: "replacement", PID: 9999}); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("save over another record: %v, want fs.ErrExist", err)
	}
	if after, _ := os.ReadFile(CurrentPath(cache)); !bytes.Equal(before, after) {
		t.Fatalf("another session's record changed:\n%s", after)
	}
	fresh := t.TempDir()
	if err := SaveCurrentIfAbsent(fresh, CurrentSession{ID: "replacement", PID: 9999}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(CurrentPath(fresh)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("SaveCurrentIfAbsent mode = %o (err=%v), want 0600 per SPEC-002", info.Mode().Perm(), err)
	}
	if got, err := LoadCurrent(fresh); err != nil || got.ID != "replacement" {
		t.Fatalf("written record %+v err %v", got, err)
	}
}

// Claim: StopIfCurrent leaves a record of any other session alone: a different ID, and also the
// same (one-second) ID held by a different process, helper handle or process start. Each returns
// an error, sends no signal, makes no liveness probe and leaves the record bytes unchanged.
// Positive control: the expected session's own record goes on to the normal stop. Limit: signals
// and liveness are fakes.
func TestStopIfCurrentLeavesAnotherSessionAlone(t *testing.T) {
	prevSignal, prevAlive := vpnCoreSignalSession, processAliveSession
	signals, probes := 0, 0
	vpnCoreSignalSession = func(string, string) error { signals++; return nil }
	processAliveSession = func(int) (bool, error) { probes++; return false, nil }
	t.Cleanup(func() { vpnCoreSignalSession, processAliveSession = prevSignal, prevAlive })
	launch := config.PrivilegedLaunchConfig{Mode: config.LaunchModeHelper}
	started := time.Date(2026, 11, 25, 22, 0, 0, 0, time.UTC)
	expected := CurrentSession{ID: "20261125T220000Z", PID: 9999, Handle: "own-handle", LaunchMode: config.LaunchModeHelper, ProcessComm: "sing-box", ProcessStart: started}
	for name, other := range map[string]CurrentSession{
		"different ID":           {ID: "other", PID: 7777, Handle: "other-handle", LaunchMode: config.LaunchModeHelper, ProcessComm: "sing-box", ProcessStart: started},
		"same ID, other process": {ID: expected.ID, PID: 7777, Handle: "other-handle", LaunchMode: config.LaunchModeHelper, ProcessComm: "sing-box", ProcessStart: started},
		"same ID, other handle":  {ID: expected.ID, PID: 9999, Handle: "other-handle", LaunchMode: config.LaunchModeHelper, ProcessComm: "sing-box", ProcessStart: started},
		"same ID, other start":   {ID: expected.ID, PID: 9999, Handle: "own-handle", LaunchMode: config.LaunchModeHelper, ProcessComm: "sing-box", ProcessStart: started.Add(time.Second)},
	} {
		cache := t.TempDir()
		if err := SaveCurrent(cache, other); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(CurrentPath(cache))
		if _, _, err := StopIfCurrent(cache, expected, launch, true, time.Second); err == nil || !strings.Contains(err.Error(), "left alone") {
			t.Fatalf("%s: stop of another record: %v", name, err)
		}
		if after, _ := os.ReadFile(CurrentPath(cache)); !bytes.Equal(before, after) || signals != 0 || probes != 0 {
			t.Fatalf("%s: record changed=%v signals=%d probes=%d", name, !bytes.Equal(before, after), signals, probes)
		}
	}

	own := t.TempDir()
	if err := SaveCurrent(own, expected); err != nil {
		t.Fatal(err)
	}
	if _, _, err := StopIfCurrent(own, expected, launch, true, time.Second); err != nil && strings.Contains(err.Error(), "left alone") {
		t.Fatalf("own record refused: %v", err)
	}
	if probes == 0 {
		t.Fatal("own record did not reach the normal stop")
	}
}

// Claim: StopReturned stops a helper session only through its own opaque handle and refuses one
// without a handle (no PID fallback); a direct-mode session whose main process is already gone gets
// no signal. Limit: the helper signal and liveness are fakes; a live direct-mode process is not
// exercised here because that path sends a real signal.
func TestStopReturnedUsesOwnHandleOnly(t *testing.T) {
	prevSignal, prevAlive := vpnCoreSignalSession, processAliveSession
	var handles []string
	vpnCoreSignalSession = func(handle, signal string) error { handles = append(handles, handle+" "+signal); return nil }
	processAliveSession = func(int) (bool, error) { return false, nil }
	t.Cleanup(func() { vpnCoreSignalSession, processAliveSession = prevSignal, prevAlive })

	if err := StopReturned(CurrentSession{ID: "r", PID: 9999, Handle: "own-handle", LaunchMode: config.LaunchModeHelper}); err != nil || strings.Join(handles, ",") != "own-handle -KILL" {
		t.Fatalf("helper stop err %v signals %v", err, handles)
	}
	handles = nil
	if err := StopReturned(CurrentSession{ID: "r", PID: 9999, LaunchMode: config.LaunchModeHelper}); err == nil || len(handles) != 0 {
		t.Fatalf("helper stop without handle err %v signals %v", err, handles)
	}
	if err := StopReturned(CurrentSession{ID: "r", PID: 9999, LaunchMode: config.LaunchModeDirect}); err != nil || len(handles) != 0 {
		t.Fatalf("direct stop of a gone process err %v signals %v", err, handles)
	}
}

// Claim: StopIfCurrent acts on the record it checked even when another start replaces the current
// record right after the ID check: the other session gets no signal and keeps its record
// byte-for-byte, whether the checked session is still running (stopped through its own handle) or
// already gone (stale path, no signal at all). The replacement happens deterministically inside
// the first liveness probe, which runs after the ID check. Limit: signals, liveness and process
// identity are fakes; the write between the compare and the remove is TestClearCurrentIfSameHoldsTheLock's.
func TestStopIfCurrentBindsToTheCheckedRecord(t *testing.T) {
	started := time.Now()
	for _, checkedAlive := range []bool{true, false} {
		name := "checked session running"
		if !checkedAlive {
			name = "checked session already gone"
		}
		t.Run(name, func(t *testing.T) {
			cache := t.TempDir()
			own := CurrentSession{ID: "replacement", PID: 9999, Handle: "own-handle", LaunchMode: config.LaunchModeHelper, ProcessComm: "sing-box", ProcessStart: started}
			other := CurrentSession{ID: "other", PID: 7777, Handle: "other-handle", LaunchMode: config.LaunchModeHelper, ProcessComm: "sing-box", ProcessStart: started}
			if err := SaveCurrent(cache, own); err != nil {
				t.Fatal(err)
			}
			var otherBytes []byte
			prevSignal, prevAlive := vpnCoreSignalSession, processAliveSession
			var signals []string
			vpnCoreSignalSession = func(handle, signal string) error { signals = append(signals, handle+" "+signal); return nil }
			probes := 0
			processAliveSession = func(pid int) (bool, error) {
				probes++
				if probes == 1 {
					// Another start records itself right after the ID check.
					if err := SaveCurrent(cache, other); err != nil {
						t.Fatal(err)
					}
					otherBytes, _ = os.ReadFile(CurrentPath(cache))
					return checkedAlive, nil
				}
				return false, nil
			}
			t.Cleanup(func() { vpnCoreSignalSession, processAliveSession = prevSignal, prevAlive })
			withProcessIdentity(t, "sing-box", started, nil)
			stopped, _, err := StopIfCurrent(cache, own, config.PrivilegedLaunchConfig{Mode: config.LaunchModeHelper}, true, time.Second)
			if err != nil || stopped.ID != "replacement" {
				t.Fatalf("stop of the checked session: %+v err %v", stopped, err)
			}
			for _, sig := range signals {
				if !strings.HasPrefix(sig, "own-handle ") {
					t.Fatalf("signal to another session: %v", signals)
				}
			}
			if checkedAlive != (len(signals) > 0) {
				t.Fatalf("checked alive=%v but signals %v", checkedAlive, signals)
			}
			if after, err := os.ReadFile(CurrentPath(cache)); err != nil || !bytes.Equal(after, otherBytes) {
				t.Fatalf("other session's record changed or removed: %v\n%s", err, after)
			}
		})
	}
}

// Claim: the conditional clear holds the record lock from its read through its remove: another
// session's record written exactly between the compare and the remove waits for the lock and
// survives (bytes intact, still loadable), so that session stays tracked. Positive control in the
// same test: the checked record itself is removed. Limit: the writer is a goroutine in this process
// using SaveCurrent; a writer in another process takes the same flock.
func TestClearCurrentIfSameHoldsTheLock(t *testing.T) {
	cache := t.TempDir()
	started := time.Date(2026, 11, 25, 22, 0, 0, 0, time.UTC)
	own := CurrentSession{ID: "20261125T220000Z", PID: 9999, Handle: "own-handle", LaunchMode: config.LaunchModeHelper, ProcessComm: "sing-box", ProcessStart: started}
	other := CurrentSession{ID: "20261125T220000Z", PID: 7777, Handle: "other-handle", LaunchMode: config.LaunchModeHelper, ProcessComm: "sing-box", ProcessStart: started}
	if err := SaveCurrent(cache, own); err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	prev := afterCurrentRecordCompare
	afterCurrentRecordCompare = func() {
		go func() { wrote <- SaveCurrent(cache, other) }()
		select {
		case err := <-wrote:
			// The write got in before the remove: put the result back for the final check.
			wrote <- err
		case <-time.After(300 * time.Millisecond):
			// The writer is blocked on the lock, as it must be.
		}
	}
	t.Cleanup(func() { afterCurrentRecordCompare = prev })
	if err := clearCurrentIfSame(cache, own); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	got, err := LoadCurrent(cache)
	if err != nil || !SameSession(got, other) {
		t.Fatalf("record after the clear: %+v err %v, want the other session's", got, err)
	}
}

// Claim: SameSession matches only complete, equal identities. A record missing any one part (ID,
// PID, launch mode, process name, process start, the helper handle in helper mode, the launchd label
// in launchd mode) matches nothing, not even an identical copy of itself, and two complete records
// that differ only in launch mode or only in process name do not match. Positive controls: complete
// helper, direct and launchd identities match their copies.
func TestSameSessionRequiresCompleteIdentity(t *testing.T) {
	started := time.Date(2026, 11, 25, 22, 0, 0, 0, time.UTC)
	helper := CurrentSession{ID: "20261125T220000Z", PID: 9999, LaunchMode: config.LaunchModeHelper, ProcessComm: "sing-box", ProcessStart: started, Handle: "own-handle"}
	direct := CurrentSession{ID: "20261125T220000Z", PID: 9999, LaunchMode: config.LaunchModeDirect, ProcessComm: "sing-box", ProcessStart: started}
	launchd := CurrentSession{ID: "20261125T220000Z", PID: 9999, LaunchMode: config.LaunchModeLaunchd, ProcessComm: "sing-box", ProcessStart: started, LaunchLabel: "works.relux.test"}
	for name, s := range map[string]CurrentSession{"helper": helper, "direct": direct, "launchd": launchd} {
		if !SameSession(s, s) {
			t.Errorf("complete %s identity does not match its copy", name)
		}
	}
	missing := map[string]CurrentSession{}
	add := func(name string, base CurrentSession, edit func(*CurrentSession)) {
		c := base
		edit(&c)
		missing[name] = c
	}
	add("no ID", helper, func(c *CurrentSession) { c.ID = "" })
	add("no PID", helper, func(c *CurrentSession) { c.PID = 0 })
	add("no launch mode", helper, func(c *CurrentSession) { c.LaunchMode = "" })
	add("no process name", direct, func(c *CurrentSession) { c.ProcessComm = "" })
	add("no process start", direct, func(c *CurrentSession) { c.ProcessStart = time.Time{} })
	add("helper without handle", helper, func(c *CurrentSession) { c.Handle = "" })
	add("launchd without label", launchd, func(c *CurrentSession) { c.LaunchLabel = "" })
	for name, c := range missing {
		t.Run(name, func(t *testing.T) {
			if SameSession(c, c) {
				t.Fatalf("incomplete identity %+v matches its copy", c)
			}
		})
	}
	t.Run("launch mode differs", func(t *testing.T) {
		other := helper
		other.LaunchMode = config.LaunchModeDirect
		if SameSession(helper, other) || SameSession(other, helper) {
			t.Fatal("identities that differ only in launch mode match")
		}
	})
	t.Run("process name differs", func(t *testing.T) {
		other := direct
		other.ProcessComm = "xray"
		if SameSession(direct, other) {
			t.Fatal("identities that differ only in process name match")
		}
	})
}

func TestStartPreIdentityFailureKillsAndReapsOwnedChild(t *testing.T) {
	prevLook, prevExec, prevIdent, prevRetry, prevSig := execLookPath, execCommand, processIdentitySession, identityRetryDelay, signalProcessGroupSession
	t.Cleanup(func() {
		execLookPath, execCommand, processIdentitySession, identityRetryDelay, signalProcessGroupSession = prevLook, prevExec, prevIdent, prevRetry, prevSig
	})
	identityRetryDelay = 10 * time.Millisecond
	execLookPath = func(string) (string, error) { return "/bin/sleep", nil }
	execCommand = func(_ string, _ ...string) *exec.Cmd {
		return exec.Command("/bin/sleep", "60")
	}
	processIdentitySession = func(int) (string, time.Time, error) {
		return "", time.Time{}, errors.New("identity read failed")
	}
	signalProcessGroupSession = signalGroup

	cache, cfgPath := writeStartConfig(t)
	started, err := Start(cache, cfgPath, model.Profile{}, StartOptions{
		Mode:             config.RenderModeTun,
		PrivilegedLaunch: config.PrivilegedLaunchConfig{Mode: config.LaunchModeDirect},
	})
	if err == nil || started.PID <= 0 {
		t.Fatalf("expected failed start with spawned PID, got session=%+v err=%v", started, err)
	}
	if strings.Contains(err.Error(), "stopping the failed start also failed") {
		t.Fatalf("owned child pre-identity termination should succeed without SessionAlive error: %v", err)
	}
	// Process must be dead AND reaped (kill -0 returns ESRCH).
	if kerr := syscall.Kill(started.PID, 0); !errors.Is(kerr, syscall.ESRCH) {
		t.Fatalf("spawned child pid %d survived pre-identity cleanup: kill(0)=%v", started.PID, kerr)
	}
}

func TestStopOwnedStartedSessionClearsRestoredHandoffAndStopReturnedSkipsDeadHelper(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS-specific DNS handoff")
	}
	started := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)

	t.Run("successful DNS rollback clears returned DNSHandoff fields", func(t *testing.T) {
		prevAlive, prevIdent, prevSig, prevSetDNS := processAliveSession, processIdentitySession, vpnCoreSignalSession, setDNSServersPrivilegedSession
		t.Cleanup(func() {
			processAliveSession, processIdentitySession, vpnCoreSignalSession, setDNSServersPrivilegedSession = prevAlive, prevIdent, prevSig, prevSetDNS
		})
		alive := true
		processAliveSession = func(int) (bool, error) { return alive, nil }
		processIdentitySession = func(int) (string, time.Time, error) { return "sing-box", started, nil }
		vpnCoreSignalSession = func(string, string) error { alive = false; return nil }
		setDNSServersPrivilegedSession = func(string, string, int, string, []string) error { return nil }

		s := CurrentSession{
			ID: "r1", PID: 4001, LaunchMode: config.LaunchModeHelper, Handle: strings.Repeat("c", 48),
			ProcessComm: "sing-box", ProcessStart: started,
			DNSHandoffMode: dnsHandoffModeFallback, DNSHandoffService: "Wi-Fi", DNSHandoffServers: []string{"1.1.1.1"},
		}
		if err := stopOwnedStartedSession(nil, &s); err != nil {
			t.Fatalf("stopOwnedStartedSession() = %v", err)
		}
		if len(s.DNSHandoffServers) != 0 || s.DNSHandoffService != "" {
			t.Fatalf("expected DNSHandoff fields cleared after confirmed rollback, got %+v", s)
		}
	})

	t.Run("StopReturned on confirmed-dead helper child restores DNS without re-signaling consumed handle", func(t *testing.T) {
		prevAlive, prevIdent, prevSig, prevSetDNS := processAliveSession, processIdentitySession, vpnCoreSignalSession, setDNSServersPrivilegedSession
		t.Cleanup(func() {
			processAliveSession, processIdentitySession, vpnCoreSignalSession, setDNSServersPrivilegedSession = prevAlive, prevIdent, prevSig, prevSetDNS
		})
		processAliveSession = func(int) (bool, error) { return false, nil }
		processIdentitySession = func(int) (string, time.Time, error) { return "sing-box", started, nil }
		signalCalls := 0
		vpnCoreSignalSession = func(string, string) error {
			signalCalls++
			return errors.New("handle was already consumed")
		}
		dnsErr := errors.New("dns restore still failing")
		dnsCalls := 0
		setDNSServersPrivilegedSession = func(string, string, int, string, []string) error {
			dnsCalls++
			return dnsErr
		}

		s := CurrentSession{
			ID: "r2", PID: 4002, LaunchMode: config.LaunchModeHelper, Handle: strings.Repeat("d", 48),
			ProcessComm: "sing-box", ProcessStart: started,
			DNSHandoffMode: dnsHandoffModeFallback, DNSHandoffService: "Wi-Fi", DNSHandoffServers: []string{"1.1.1.1"},
		}
		err := StopReturned(s)
		if !errors.Is(err, dnsErr) {
			t.Fatalf("StopReturned() err = %v, want %v", err, dnsErr)
		}
		if signalCalls != 0 {
			t.Fatalf("must NOT re-signal already-dead helper handle, got %d signal calls", signalCalls)
		}
		if dnsCalls != 1 {
			t.Fatalf("expected 1 DNS restore attempt, got %d", dnsCalls)
		}
	})

	t.Run("StopReturned preflights uncertain sidecar identity before mutating DNS", func(t *testing.T) {
		prevAlive, prevSideAlive, prevIdent, prevSetDNS := processAliveSession, sidecarProcessAliveSession, processIdentitySession, setDNSServersPrivilegedSession
		t.Cleanup(func() {
			processAliveSession, sidecarProcessAliveSession, processIdentitySession, setDNSServersPrivilegedSession = prevAlive, prevSideAlive, prevIdent, prevSetDNS
		})
		processAliveSession = func(int) (bool, error) { return false, nil }
		sidecarProcessAliveSession = func(int) (bool, error) { return true, nil }
		processIdentitySession = func(int) (string, time.Time, error) { return "", time.Time{}, errors.New("sidecar identity unknown") }
		dnsCalls := 0
		setDNSServersPrivilegedSession = func(string, string, int, string, []string) error {
			dnsCalls++
			return nil
		}
		s := CurrentSession{
			ID: "r3", PID: 4003, LaunchMode: config.LaunchModeHelper, Handle: strings.Repeat("f", 48),
			ProcessComm: "sing-box", ProcessStart: started,
			DNSHandoffMode: dnsHandoffModeFallback, DNSHandoffService: "Wi-Fi", DNSHandoffServers: []string{"1.1.1.1"},
			Sidecars: []SidecarSession{{Name: "xray", PID: 4004, ProcessComm: "xray", ProcessStart: started}},
		}
		if err := StopReturned(s); err == nil {
			t.Fatal("expected StopReturned to fail on uncertain sidecar identity")
		}
		if dnsCalls != 0 {
			t.Fatalf("StopReturned mutated DNS despite uncertain sidecar identity (calls=%d)", dnsCalls)
		}
	})

	t.Run("failed child termination after successful DNS rollback still persists recovery record", func(t *testing.T) {
		prevStart, prevSig, prevAlive, prevSetDNS, prevRoute, prevOrder, prevGetDNS := vpnCoreStartSingBoxSession, vpnCoreSignalSession, processAliveSession, setDNSServersPrivilegedSession, defaultRouteGetSession, networkServiceOrderSession, networkDNSServersSession
		prevResolve := startupResolveHost
		t.Cleanup(func() {
			vpnCoreStartSingBoxSession, vpnCoreSignalSession, processAliveSession, setDNSServersPrivilegedSession, defaultRouteGetSession, networkServiceOrderSession, networkDNSServersSession = prevStart, prevSig, prevAlive, prevSetDNS, prevRoute, prevOrder, prevGetDNS
			startupResolveHost = prevResolve
		})
		vpnCoreStartSingBoxSession = func([]byte, string, int, bool) (int, string, error) { return 4242, strings.Repeat("e", 48), nil }
		processAliveSession = func(int) (bool, error) { return true, nil }
		withProcessIdentity(t, "sing-box", started, nil)
		defaultRouteGetSession = func() ([]byte, error) { return []byte("interface: en0\n"), nil }
		networkServiceOrderSession = func() ([]byte, error) {
			return []byte("(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n"), nil
		}
		networkDNSServersSession = func(string) ([]byte, error) {
			return []byte("There aren't any DNS Servers set on Wi-Fi.\n"), nil
		}
		setDNSServersPrivilegedSession = func(string, string, int, string, []string) error { return nil }
		startupResolveHost = func(context.Context, string) ([]string, error) { return nil, errors.New("probe failed") }
		vpnCoreSignalSession = func(string, string) error { return errors.New("kill refused") }

		oldWait := startupResolveTimeout
		oldInterval := startupResolveInterval
		startupResolveTimeout = 20 * time.Millisecond
		startupResolveInterval = 5 * time.Millisecond
		t.Cleanup(func() { startupResolveTimeout, startupResolveInterval = oldWait, oldInterval })

		cache, cfgPath := writeStartConfig(t)
		_, err := Start(cache, cfgPath, model.Profile{}, StartOptions{
			Mode:             config.RenderModeTun,
			PrivilegedLaunch: config.PrivilegedLaunchConfig{Mode: config.LaunchModeHelper},
			SystemDNSServers: []string{"1.1.1.1"},
			ReadinessHosts:   []string{"probe.example.test"},
		})
		if err == nil {
			t.Fatal("expected Start failure")
		}
		got, lerr := LoadCurrent(cache)
		if lerr != nil || got.PID != 4242 {
			t.Fatalf("unresolved failed start must persist recovery record even when DNS rollback succeeded: got=%+v err=%v", got, lerr)
		}
		if info, serr := os.Stat(CurrentPath(cache)); serr != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("persisted recovery record mode = %o (err=%v), want 0600", info.Mode().Perm(), serr)
		}
		if dinfo, serr := os.Stat(RuntimeDir(cache)); serr != nil || dinfo.Mode().Perm() != 0o700 {
			t.Fatalf("runtime dir mode = %o (err=%v), want 0700", dinfo.Mode().Perm(), serr)
		}
		if !errors.Is(err, ErrCleanupUnresolved) {
			t.Fatalf("expected ErrCleanupUnresolved on unresolved failed start, got %v", err)
		}
	})

	t.Run("failed start propagates ErrExist when unrelated stale record occupies cache", func(t *testing.T) {
		prevStart, prevSig, prevAlive := vpnCoreStartSingBoxSession, vpnCoreSignalSession, processAliveSession
		t.Cleanup(func() {
			vpnCoreStartSingBoxSession, vpnCoreSignalSession, processAliveSession = prevStart, prevSig, prevAlive
		})
		vpnCoreStartSingBoxSession = func([]byte, string, int, bool) (int, string, error) { return 4243, strings.Repeat("d", 48), nil }
		processAliveSession = func(int) (bool, error) { return false, nil }
		withProcessIdentity(t, "sing-box", started, nil)
		vpnCoreSignalSession = func(string, string) error { return errors.New("kill refused") }

		cache, cfgPath := writeStartConfig(t)
		existing := CurrentSession{ID: "stale-other", PID: 1111, ProcessComm: "sing-box", ProcessStart: started}
		if err := SaveCurrent(cache, existing); err != nil {
			t.Fatal(err)
		}
		_, err := Start(cache, cfgPath, model.Profile{}, StartOptions{
			Mode:             config.RenderModeTun,
			PrivilegedLaunch: config.PrivilegedLaunchConfig{Mode: config.LaunchModeHelper},
		})
		if err == nil || !errors.Is(err, ErrCleanupUnresolved) || !errors.Is(err, os.ErrExist) {
			t.Fatalf("expected ErrCleanupUnresolved + os.ErrExist, got %v", err)
		}
		if got, lerr := LoadCurrent(cache); lerr != nil || got.ID != existing.ID {
			t.Fatalf("existing record was overwritten: got=%+v err=%v", got, lerr)
		}
	})

	t.Run("StopReturned skips consumed helper handle when dead with cleared DNS and surviving sidecars", func(t *testing.T) {
		prevSig, prevAlive, prevSideAlive, prevSideSig := vpnCoreSignalSession, processAliveSession, sidecarProcessAliveSession, sidecarSignalGroupSession
		t.Cleanup(func() {
			vpnCoreSignalSession, processAliveSession, sidecarProcessAliveSession, sidecarSignalGroupSession = prevSig, prevAlive, prevSideAlive, prevSideSig
		})
		withProcessIdentity(t, "xray", started, nil)
		helperSignals := 0
		vpnCoreSignalSession = func(string, string) error {
			helperSignals++
			return errors.New("handle already consumed")
		}
		processAliveSession = func(int) (bool, error) { return false, nil }
		sidecarRunning := true
		sidecarProcessAliveSession = func(int) (bool, error) { return sidecarRunning, nil }
		sidecarSignals := 0
		sidecarSignalGroupSession = func(int, syscall.Signal) error {
			sidecarSignals++
			sidecarRunning = false
			return nil
		}
		s := CurrentSession{
			ID: "r-dead-cleared-dns", PID: 4009, LaunchMode: config.LaunchModeHelper, Handle: strings.Repeat("a", 48),
			ProcessComm: "sing-box", ProcessStart: started,
			Sidecars: []SidecarSession{{Name: "xray", PID: 4010, ProcessComm: "xray", ProcessStart: started}},
		}
		if err := StopReturned(s); err != nil {
			t.Fatalf("StopReturned() = %v, want nil", err)
		}
		if helperSignals != 0 {
			t.Fatalf("must NOT signal consumed helper handle when main process is confirmed dead (got %d)", helperSignals)
		}
		if sidecarSignals == 0 {
			t.Fatal("expected surviving sidecar to be stopped")
		}
	})
}
