package openconnect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
)

func holdStartupFlockForTest(t *testing.T, cache string) {
	t.Helper()
	if err := os.MkdirAll(RuntimeDir(cache), 0o755); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(filepath.Join(RuntimeDir(cache), startupLockFileName), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
}

func TestStopCleanupStartupLock(t *testing.T) {
	// Proves held/error locks preserve each cleanup branch's record and artifacts; free locks retain statuses and are held through cleanup, then released.
	for _, branch := range []struct {
		name, status string
		current      *CurrentSession
		clear        bool
	}{
		{"missing_session", "cleaned_orphaned", nil, false},
		{"no_session", "cleaned_orphaned", &CurrentSession{}, false},
		{"starting_record", "cleared_starting_cleaned", &CurrentSession{ID: "starting"}, true},
		{"stale_session", "stale_cleaned", &CurrentSession{ID: "stale", PID: 4242}, true},
	} {
		for _, lockState := range []string{"held", "free", "open_error"} {
			t.Run(branch.name+"/"+lockState, func(t *testing.T) {
				cache := t.TempDir()
				if branch.current != nil {
					if err := SaveCurrent(cache, *branch.current); err != nil {
						t.Fatal(err)
					}
				}
				before, beforeErr := os.ReadFile(CurrentPath(cache))
				if beforeErr != nil && !errors.Is(beforeErr, os.ErrNotExist) {
					t.Fatal(beforeErr)
				}
				artifact := filepath.Join(cache, "resolver-fixture")
				if err := os.WriteFile(artifact, []byte("owned resolver\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				previousAlive, previousExec := processAliveOpenConnect, execCommandOpenConnect
				previousCleanup := cleanupOrphanedResolverStateOpenConnect
				t.Cleanup(func() {
					processAliveOpenConnect, execCommandOpenConnect = previousAlive, previousExec
					cleanupOrphanedResolverStateOpenConnect = previousCleanup
				})
				processAliveOpenConnect = func(int) (bool, error) { return false, nil }
				execCommandOpenConnect = func(name string, args ...string) *exec.Cmd {
					if branch.current != nil || name != "pgrep" || strings.Join(args, " ") != "-x openconnect" {
						t.Fatalf("unexpected command: %s %q", name, args)
					}
					return exec.Command("/usr/bin/false")
				}
				cleanupCalls := 0
				cleanupOrphanedResolverStateOpenConnect = func(gotCache string) (bool, error) {
					cleanupCalls++
					if gotCache != cache {
						t.Fatalf("cleanup cache=%q, want %q", gotCache, cache)
					}
					lock, err := acquireOpenConnectStartupLock(cache)
					if err == nil {
						_ = lock.Close()
						t.Fatal("cleanup ran without holding startup lock")
					}
					if !errors.Is(err, errOpenConnectStartupInProgress) {
						t.Fatalf("cleanup lock error=%v", err)
					}
					return true, os.Remove(artifact)
				}
				switch lockState {
				case "held":
					holdStartupFlockForTest(t, cache)
				case "open_error":
					if err := os.MkdirAll(filepath.Join(RuntimeDir(cache), startupLockFileName), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				_, status, stopErr := Stop(cache, time.Second)
				after, afterErr := os.ReadFile(CurrentPath(cache))
				if lockState != "free" {
					if stopErr == nil || status != "" || cleanupCalls != 0 {
						t.Fatalf("err=%v status=%q cleanup=%d", stopErr, status, cleanupCalls)
					}
					if lockState == "held" {
						if !strings.Contains(stopErr.Error(), "openconnect startup is already in progress for this cache") || !strings.Contains(stopErr.Error(), "retry stop after it finishes") {
							t.Fatalf("missing startup/retry explanation: %v", stopErr)
						}
					} else if !strings.Contains(stopErr.Error(), "open openconnect startup lock") || errors.Is(stopErr, errOpenConnectStartupInProgress) {
						t.Fatalf("wrong lock error: %v", stopErr)
					}
					if !bytes.Equal(before, after) || errors.Is(beforeErr, os.ErrNotExist) != errors.Is(afterErr, os.ErrNotExist) || (afterErr != nil && !errors.Is(afterErr, os.ErrNotExist)) {
						t.Fatalf("record changed: before=%q (%v), after=%q (%v)", before, beforeErr, after, afterErr)
					}
					if raw, err := os.ReadFile(artifact); err != nil || string(raw) != "owned resolver\n" {
						t.Fatalf("artifact changed: %q (%v)", raw, err)
					}
					return
				}
				if stopErr != nil || status != branch.status || cleanupCalls != 1 {
					t.Fatalf("err=%v status=%q cleanup=%d; want %q/1", stopErr, status, cleanupCalls, branch.status)
				}
				if branch.clear || branch.current == nil {
					if !errors.Is(afterErr, os.ErrNotExist) {
						t.Fatalf("record still present: %v", afterErr)
					}
				} else if afterErr != nil || !bytes.Equal(before, after) {
					t.Fatalf("empty record changed: %q (%v)", after, afterErr)
				}
				if _, err := os.Stat(artifact); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("artifact not removed: %v", err)
				}
				lock, err := acquireOpenConnectStartupLock(cache)
				if err != nil {
					t.Fatalf("Stop leaked lock: %v", err)
				}
				_ = lock.Close()
			})
		}
	}
}

func TestStopLiveSessionIgnoresStartupLock(t *testing.T) {
	// Proves a held startup lock does not block verified live Stop's interrupt, cleanup wait, or record removal, using only seams.
	started := time.Now().Add(-time.Hour)
	signals := withIdentitySeams(t, "openconnect", started, nil)
	cleanupCalls := withStopCleanupSeams(t)
	cache := t.TempDir()
	current := CurrentSession{ID: "live", PID: 4242, ProcessComm: "openconnect", ProcessStart: started}
	if err := SaveCurrent(cache, current); err != nil {
		t.Fatal(err)
	}
	holdStartupFlockForTest(t, cache)
	processAliveOpenConnect = func(int) (bool, error) { return len(*signals) == 0, nil }
	cleanupOrphanedResolverStateOpenConnect = func(string) (bool, error) {
		t.Fatal("live Stop invoked orphan cleanup")
		return false, nil
	}
	_, status, err := Stop(cache, time.Second)
	if err != nil || status != "stopped" || !reflect.DeepEqual(*signals, []string{"-INT"}) || *cleanupCalls != 1 {
		t.Fatalf("err=%v status=%q signals=%v cleanup=%d", err, status, *signals, *cleanupCalls)
	}
	if _, err := os.ReadFile(CurrentPath(cache)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("live record not cleared: %v", err)
	}
}

func TestStopCleanupRevalidatesSession(t *testing.T) {
	// Proves publication before lock acquisition preserves a newly verified live session and its marked resolver, refusing Stop without signals or cleanup.
	// Non-live replacements select their new cleanup status under lock; malformed records and identity errors preserve all state without cleanup.
	started := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	identityErr := errors.New("fixture identity unavailable")
	for _, initial := range []struct {
		name    string
		current *CurrentSession
	}{
		{"missing_session", nil},
		{"no_session", &CurrentSession{}},
		{"starting_record", &CurrentSession{ID: "old-starting"}},
		{"stale_session", &CurrentSession{ID: "old-stale", PID: 4242}},
	} {
		for _, next := range []struct {
			name, status string
			current      CurrentSession
			preserve     bool
		}{
			{"live", "", CurrentSession{ID: "new-live", PID: 4244, ProcessComm: "openconnect", ProcessStart: started}, true},
			{"starting", "cleared_starting_cleaned", CurrentSession{ID: "new-starting"}, false},
			{"stale", "stale_cleaned", CurrentSession{ID: "new-stale", PID: 4243}, false},
			{"reused_pid", "stale_cleaned", CurrentSession{ID: "new-reused", PID: 4244, ProcessComm: "openconnect", ProcessStart: started.Add(-time.Hour)}, false},
			{"missing", "cleaned_orphaned", CurrentSession{}, false},
			{"empty", "cleaned_orphaned", CurrentSession{}, false},
			{"identity_error", "", CurrentSession{ID: "new-uncertain", PID: 4245}, true},
			{"malformed", "", CurrentSession{}, true},
		} {
			t.Run(initial.name+"/"+next.name, func(t *testing.T) {
				cache, resolverDir := resolverHistoryForTest(t, "new.test")
				if initial.current != nil {
					if err := SaveCurrent(cache, *initial.current); err != nil {
						t.Fatal(err)
					}
				}
				signals := withIdentitySeams(t, "openconnect", started, nil)
				processAliveOpenConnect = func(pid int) (bool, error) { return pid == 4244 || pid == 4245, nil }
				identityCalls := 0
				processIdentityOpenConnect = func(pid int) (string, time.Time, error) {
					identityCalls++
					if pid == 4245 {
						return "", time.Time{}, identityErr
					}
					return "openconnect", started, nil
				}
				previousLock, previousExec := acquireStopCleanupLockOpenConnect, execCommandOpenConnect
				t.Cleanup(func() {
					acquireStopCleanupLockOpenConnect, execCommandOpenConnect = previousLock, previousExec
				})
				execCommandOpenConnect = func(name string, args ...string) *exec.Cmd {
					if name != "pgrep" || strings.Join(args, " ") != "-x openconnect" {
						t.Fatalf("unexpected command: %s %q", name, args)
					}
					return exec.Command("/usr/bin/false")
				}
				artifact := filepath.Join(resolverDir, "new.test")
				const resolver = "# Added by openconnect-tun DNS shim\nnameserver 192.0.2.53\n"
				var published []byte
				lockCalls := 0
				acquireStopCleanupLockOpenConnect = func(gotCache string) (*openConnectStartupLock, error) {
					lockCalls++
					// Model Connect's complete publication after Stop's read and before its lock.
					lock, err := acquireOpenConnectStartupLock(gotCache)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = lock.Close() })
					if err := SaveCurrent(cache, next.current); err != nil {
						t.Fatal(err)
					}
					if next.name == "missing" {
						if err := ClearCurrent(cache); err != nil {
							t.Fatal(err)
						}
					} else {
						if next.name == "malformed" {
							if err := os.WriteFile(CurrentPath(cache), []byte("{broken"), 0o600); err != nil {
								t.Fatal(err)
							}
						}
						published, err = os.ReadFile(CurrentPath(cache))
						if err != nil {
							t.Fatal(err)
						}
					}
					if err := os.WriteFile(artifact, []byte(resolver), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := lock.Close(); err != nil {
						t.Fatal(err)
					}
					return acquireOpenConnectStopCleanupLock(gotCache)
				}
				cleanupCalls := 0
				cleanupOrphanedResolverStateOpenConnect = func(string) (bool, error) {
					cleanupCalls++
					lock, err := acquireOpenConnectStartupLock(cache)
					if err == nil {
						_ = lock.Close()
						t.Fatal("cleanup ran without startup lock")
					}
					if !errors.Is(err, errOpenConnectStartupInProgress) {
						t.Fatalf("unexpected lock error: %v", err)
					}
					return true, os.Remove(artifact)
				}
				got, status, stopErr := Stop(cache, time.Second)
				if lockCalls != 1 || len(*signals) != 0 {
					t.Fatalf("lock calls=%d signals=%v", lockCalls, *signals)
				}
				if next.preserve {
					after, err := os.ReadFile(CurrentPath(cache))
					if err != nil || !bytes.Equal(after, published) {
						t.Errorf("published record changed: %q (%v)", after, err)
					}
					if raw, err := os.ReadFile(artifact); err != nil || string(raw) != resolver {
						t.Errorf("published resolver changed: %q (%v)", raw, err)
					}
					if cleanupCalls != 0 || stopErr == nil || status != "" {
						t.Errorf("cleanup=%d err=%v status=%q", cleanupCalls, stopErr, status)
					}
					switch next.name {
					case "live":
						if stopErr == nil || !strings.Contains(stopErr.Error(), "session started while stop was running") || !strings.Contains(stopErr.Error(), "retry stop") || !reflect.DeepEqual(got, next.current) || identityCalls != 1 {
							t.Errorf("wrong live refusal: current=%+v err=%v identity calls=%d", got, stopErr, identityCalls)
						}
					case "identity_error":
						if !errors.Is(stopErr, identityErr) {
							t.Errorf("wrong identity error: %v", stopErr)
						}
					case "malformed":
						var syntaxErr *json.SyntaxError
						if !errors.As(stopErr, &syntaxErr) {
							t.Errorf("wrong record error: %v", stopErr)
						}
					}
				} else {
					if stopErr != nil || status != next.status || cleanupCalls != 1 || !reflect.DeepEqual(got, next.current) {
						t.Errorf("current=%+v err=%v status=%q cleanup=%d; want %+v/%q/1", got, stopErr, status, cleanupCalls, next.current, next.status)
					}
					after, err := os.ReadFile(CurrentPath(cache))
					if next.name == "empty" {
						if err != nil || !bytes.Equal(after, published) {
							t.Errorf("empty record changed: %q (%v)", after, err)
						}
					} else if !errors.Is(err, os.ErrNotExist) {
						t.Errorf("non-live record remains: %q (%v)", after, err)
					}
					if _, err := os.Stat(artifact); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("orphan resolver remains: %v", err)
					}
				}
				lock, err := acquireOpenConnectStartupLock(cache)
				if err != nil {
					t.Fatalf("Stop leaked lock: %v", err)
				}
				_ = lock.Close()
			})
		}
	}
}

func resolverHistoryForTest(t *testing.T, domains ...string) (string, string) {
	t.Helper()
	cache, dir := t.TempDir(), isolateOrphanCleanupForTest(t)
	if err := os.MkdirAll(SessionsDir(cache), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveMetadata(CurrentSession{
		ID: "fixture", MetadataPath: filepath.Join(SessionsDir(cache), metadataFilePrefix+"fixture.json"),
		Server: "corp.example.invalid/outside", Mode: ConnectModeSplitInclude,
		VPNDomains: domains, VPNNameservers: []string{"198.51.100.10"},
	}); err != nil {
		t.Fatal(err)
	}
	return cache, dir
}

func isolateOrphanCleanupForTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	previousResolver, previousPAC := resolverDirOpenConnect, pacBackupPath
	previousList := listOpenConnectProcessesOpenConnect
	resolverDirOpenConnect = dir
	pacBackupPath = filepath.Join(dir, "pac-proxy-backup.tsv")
	listOpenConnectProcessesOpenConnect = func() ([]openConnectProcess, error) { return nil, nil }
	t.Cleanup(func() {
		resolverDirOpenConnect, pacBackupPath = previousResolver, previousPAC
		listOpenConnectProcessesOpenConnect = previousList
	})
	return dir
}

func TestOrphanedResolverPresenceRequiresMarkedRegularFile(t *testing.T) {
	// Proves both first-line marker families count; foreign, later-line markers, missing files, symlinks, directories and FIFOs do not.
	for _, tc := range []struct {
		name, contents string
		want           bool
	}{
		{"dns", "# Added by openconnect-tun DNS shim (fixture)\nnameserver 192.0.2.53\n", true},
		{"bypass", "# Added by openconnect-tun public bypass\n", true},
		{"no_newline", "# Added by openconnect-tun DNS shim", true},
		{"foreign", "# Added by another VPN\nnameserver 192.0.2.53\n", false},
		{"second_line", "# foreign\n# Added by openconnect-tun DNS shim\n", false},
		{"missing", "", false},
		{"symlink", "", false},
		{"directory", "", false},
		{"fifo", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache, dir := resolverHistoryForTest(t, "example.test")
			path := filepath.Join(dir, "example.test")
			var err error
			switch tc.name {
			case "missing":
			case "symlink":
				target := filepath.Join(t.TempDir(), "marked")
				if err := os.WriteFile(target, []byte("# Added by openconnect-tun DNS shim\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(target, path)
			case "directory":
				err = os.Mkdir(path, 0o700)
			case "fifo":
				err = syscall.Mkfifo(path, 0o600)
			default:
				err = os.WriteFile(path, []byte(tc.contents), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := orphanedResolverArtifactsPresent(cache); got != tc.want {
				t.Fatalf("present=%t, want %t", got, tc.want)
			}
		})
	}
}

func TestStopPreservesForeignHistoricalResolver(t *testing.T) {
	// Proves a foreign historical resolver neither triggers cleanup alone nor fails the post-cleanup check when another owned file is removed.
	for _, marked := range []bool{false, true} {
		t.Run(fmt.Sprintf("marked=%t", marked), func(t *testing.T) {
			cache, dir := resolverHistoryForTest(t, "foreign.test", "owned.test")
			foreign := filepath.Join(dir, "foreign.test")
			const content = "# Managed by another VPN\nnameserver 192.0.2.53\n"
			if err := os.WriteFile(foreign, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			owned := filepath.Join(dir, "owned.test")
			if marked {
				if err := os.WriteFile(owned, []byte("# Added by openconnect-tun DNS shim\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := SaveCurrent(cache, CurrentSession{ID: "starting"}); err != nil {
				t.Fatal(err)
			}
			previousState, previousAvailable := detectStateOpenConnect, vpnCoreAvailableOpenConnect
			previousCleanup, previousExec := vpnCoreCleanupResolversOpenConnect, execCommandOpenConnect
			t.Cleanup(func() {
				detectStateOpenConnect, vpnCoreAvailableOpenConnect = previousState, previousAvailable
				vpnCoreCleanupResolversOpenConnect, execCommandOpenConnect = previousCleanup, previousExec
			})
			stateCalls, cleanupCalls := 0, 0
			detectStateOpenConnect = func() (State, string, error) { stateCalls++; return StateDisconnected, "", nil }
			vpnCoreAvailableOpenConnect = func(vpncore.ServiceConfig) bool { return true }
			vpnCoreCleanupResolversOpenConnect = func(vpncore.ServiceConfig) error { cleanupCalls++; return os.Remove(owned) }
			execCommandOpenConnect = func(name string, args ...string) *exec.Cmd {
				t.Fatalf("unexpected real command: %s %q", name, args)
				return nil
			}
			_, status, err := Stop(cache, time.Second)
			wantStatus, wantCalls := "cleared_starting", 0
			if marked {
				wantStatus, wantCalls = "cleared_starting_cleaned", 1
			}
			if err != nil || status != wantStatus || stateCalls != wantCalls || cleanupCalls != wantCalls {
				t.Fatalf("err=%v status=%q state=%d cleanup=%d", err, status, stateCalls, cleanupCalls)
			}
			if raw, err := os.ReadFile(foreign); err != nil || string(raw) != content {
				t.Fatalf("foreign resolver changed: %q (%v)", raw, err)
			}
		})
	}
}

func TestOrphanedResolverCleanupScriptSkipsSymlinks(t *testing.T) {
	// Proves generated shell cleanup checks symlinks before reading, removes both marker families, and preserves foreign files, links and their targets in a temp dir.
	dir := filepath.Join(isolateOrphanCleanupForTest(t), "resolver's dir")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	resolverDirOpenConnect = dir
	contents := map[string]string{
		"dns":     "# Added by openconnect-tun DNS shim (fixture)\nnameserver 192.0.2.53\n",
		"bypass":  "# Added by openconnect-tun public bypass\n",
		"foreign": "# foreign\n# Added by openconnect-tun DNS shim\n",
	}
	for name, content := range contents {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(t.TempDir(), "marked-target")
	const targetContent = "# Added by openconnect-tun public bypass\n"
	if err := os.WriteFile(target, []byte(targetContent), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "directory"), 0o700); err != nil {
		t.Fatal(err)
	}
	script := orphanedResolverCleanupScript()
	guard, read := strings.Index(script, `[ -L "$f" ] && continue`), strings.Index(script, "first_line=")
	if guard < 0 || read < 0 || guard > read || strings.Contains(script, "/etc/resolver") || !strings.Contains(script, shellQuote(dir)) {
		t.Fatalf("unsafe generated script: %s", script)
	}
	if out, err := exec.Command("/bin/sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("temp-only script: %v: %s", err, out)
	}
	for _, name := range []string{"dns", "bypass"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("owned %s not removed: %v", name, err)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "foreign")); err != nil || string(raw) != contents["foreign"] {
		t.Fatalf("foreign changed: %q (%v)", raw, err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink removed: %v", err)
	}
	if raw, err := os.ReadFile(target); err != nil || string(raw) != targetContent {
		t.Fatalf("target changed: %q (%v)", raw, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "directory")); err != nil || !info.IsDir() {
		t.Fatalf("directory removed: %v", err)
	}
}

func TestCleanupOrphanedPACBackupWithHelper(t *testing.T) {
	for _, tc := range []struct {
		name                                  string
		blocked, helper, wantCalled, keepFile bool
	}{
		{name: "visible", helper: true, wantCalled: true},
		{name: "permission denied with helper", blocked: true, helper: true, wantCalled: true},
		{name: "permission denied without helper", blocked: true},
		{name: "missing removal", helper: true, wantCalled: true, keepFile: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(isolateOrphanCleanupForTest(t), "root")
			pacBackupPath = filepath.Join(dir, "pac-proxy-backup.tsv")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pacBackupPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.blocked {
				if os.Geteuid() == 0 {
					t.Skip("directory search permission is required for this fixture")
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
				if err := os.Chmod(dir, 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Lstat(pacBackupPath); !errors.Is(err, syscall.EACCES) {
					t.Fatalf("Lstat error = %v, want EACCES", err)
				}
			}

			previousState, previousAvailable := detectStateOpenConnect, vpnCoreAvailableOpenConnect
			previousCleanup, previousExec := vpnCoreCleanupResolversOpenConnect, execCommandOpenConnect
			t.Cleanup(func() {
				detectStateOpenConnect, vpnCoreAvailableOpenConnect = previousState, previousAvailable
				vpnCoreCleanupResolversOpenConnect, execCommandOpenConnect = previousCleanup, previousExec
			})
			detectStateOpenConnect = func() (State, string, error) { return StateDisconnected, "", nil }
			vpnCoreAvailableOpenConnect = func(vpncore.ServiceConfig) bool { return tc.helper }
			calls := 0
			vpnCoreCleanupResolversOpenConnect = func(vpncore.ServiceConfig) error {
				calls++
				if tc.keepFile {
					return nil
				}
				if tc.blocked {
					if err := os.Chmod(dir, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				return os.Remove(pacBackupPath)
			}
			execCommandOpenConnect = func(name string, args ...string) *exec.Cmd {
				t.Fatalf("unexpected shell/sudo fallback when helper is available: %s %q", name, args)
				return nil
			}
			wantCleaned := tc.wantCalled && !tc.blocked
			cleaned, err := cleanupOrphanedResolverState(t.TempDir())
			wantCalls := 0
			if tc.wantCalled {
				wantCalls = 1
			}
			if cleaned != wantCleaned || calls != wantCalls || (err != nil) != tc.keepFile {
				t.Fatalf("cleaned=%t helper calls=%d err=%v", cleaned, calls, err)
			}
			if tc.keepFile && !strings.Contains(err.Error(), "verify removal") {
				t.Fatalf("unexpected cleanup error: %v", err)
			}
		})
	}
}

func TestOrphanedResolverCleanupScriptRestoresPAC(t *testing.T) {
	for _, tc := range []string{"restored", "retry", "symlink"} {
		t.Run(tc, func(t *testing.T) {
			dir := isolateOrphanCleanupForTest(t)
			resolverDirOpenConnect = filepath.Join(dir, "missing resolver directory")
			fake := newFakeProxyHost(t)
			previousNetworksetup := orphanCleanupNetworksetupOpenConnect
			orphanCleanupNetworksetupOpenConnect = fake.networksetup
			t.Cleanup(func() { orphanCleanupNetworksetupOpenConnect = previousNetworksetup })
			const oldURL = "https://corp.example.invalid/previous.pac"
			const currentURL = "https://corp-pac.example.invalid/current.pac"
			fake.seed("Wi-Fi", currentURL, "Yes")
			fake.seed("USB 10/100/1000 LAN", currentURL, "No")
			backup := pacBackupPath
			if tc == "symlink" {
				backup = filepath.Join(dir, "target.tsv")
				if err := os.Symlink(backup, pacBackupPath); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(backup, []byte("Wi-Fi\tNo\t"+oldURL+"\nUSB 10/100/1000 LAN\tYes\t"+oldURL+"\nRemoved Service\tYes\t"+oldURL+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			fake.flag("fail-set-"+fake.key("Wi-Fi"), tc == "retry")
			cmd := exec.Command("/bin/sh", "-c", orphanedResolverCleanupScript())
			cmd.Env = fake.env()
			if out, err := cmd.CombinedOutput(); (err != nil) != (tc == "retry") {
				t.Fatalf("cleanup script error=%v output=%s", err, out)
			}
			if tc == "symlink" {
				info, err := os.Lstat(pacBackupPath)
				if err != nil || info.Mode()&os.ModeSymlink == 0 || fake.state("Wi-Fi") != currentURL+"|Yes" {
					t.Fatalf("symlink backup changed proxy state or was removed: %v", err)
				}
				return
			}
			if got := fake.state("USB 10/100/1000 LAN"); got != oldURL+"|Yes" {
				t.Fatalf("enabled PAC state = %q", got)
			}
			if tc == "retry" {
				if got, err := os.ReadFile(backup); err != nil || string(got) != "Wi-Fi\tNo\t"+oldURL+"\n" {
					t.Fatalf("retained backup = %q, err=%v", got, err)
				}
				return
			}
			if got := fake.state("Wi-Fi"); got != oldURL+"|No" {
				t.Fatalf("disabled PAC state = %q", got)
			}
			if _, err := os.Lstat(backup); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("PAC backup still present: %v", err)
			}
		})
	}
}

func TestStopOpenConnectHelperModeNoDuplicateSIGTERMAndEscalates(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	withIdentitySeams(t, "openconnect", started, nil)
	cleanupCalls := withStopCleanupSeams(t)

	prevSignal := vpnCoreSignalHandleOpenConnect
	prevAvail := vpnCoreAvailableOpenConnect
	prevCoreCleanup := vpnCoreCleanupResolversOpenConnect
	t.Cleanup(func() {
		vpnCoreSignalHandleOpenConnect = prevSignal
		vpnCoreAvailableOpenConnect = prevAvail
		vpnCoreCleanupResolversOpenConnect = prevCoreCleanup
	})

	cache := t.TempDir()
	handle := strings.Repeat("a", 48)
	current := CurrentSession{
		ID:             "helper-stop-1",
		PID:            4242,
		Handle:         handle,
		PrivilegedMode: PrivilegedModeHelper,
		ProcessComm:    "openconnect",
		ProcessStart:   started,
	}
	if err := SaveCurrent(cache, current); err != nil {
		t.Fatal(err)
	}

	var helperSignals []string
	alive := true
	vpnCoreSignalHandleOpenConnect = func(_ vpncore.ServiceConfig, gotHandle, sig string) (string, error) {
		if gotHandle != handle {
			t.Fatalf("handle = %q, want %q", gotHandle, handle)
		}
		helperSignals = append(helperSignals, sig)
		if sig == "-KILL" {
			alive = false
		}
		return "", nil
	}
	processAliveOpenConnect = func(int) (bool, error) { return alive, nil }
	orphanCalls := 0
	cleanupOrphanedResolverStateOpenConnect = func(string) (bool, error) {
		orphanCalls++
		return true, nil
	}
	coreCleanupCalls := 0
	vpnCoreAvailableOpenConnect = func(vpncore.ServiceConfig) bool { return true }
	vpnCoreCleanupResolversOpenConnect = func(vpncore.ServiceConfig) error {
		coreCleanupCalls++
		return nil
	}

	start := time.Now()
	_, status, err := Stop(cache, 800*time.Millisecond)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
	if status != "stopped_forced" {
		t.Fatalf("status = %q, want stopped_forced", status)
	}
	// Helper mode maps -INT to -TERM once and MUST NOT re-send a duplicate -TERM
	// mid-grace before escalating to -KILL.
	wantSignals := []string{"-TERM", "-KILL"}
	if !reflect.DeepEqual(helperSignals, wantSignals) {
		t.Fatalf("helper signals = %v, want %v", helperSignals, wantSignals)
	}
	if *cleanupCalls != 1 || orphanCalls != 1 || coreCleanupCalls != 1 {
		t.Fatalf("cleanupCalls=%d orphanCalls=%d coreCleanupCalls=%d, want 1/1/1", *cleanupCalls, orphanCalls, coreCleanupCalls)
	}
	if _, err := LoadCurrent(cache); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("current session not cleared: %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("Stop() took %s, expected tight bounded completion", elapsed)
	}
}

func TestStopOpenConnectEscalatesHungHelperScriptAndConvergesOnFirstStop(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	signals := withIdentitySeams(t, "openconnect", started, nil)

	cache := t.TempDir()
	sessionID := "hung-helper-1"
	helperPath := sessionHelperScriptPath(cache, sessionID)
	if err := os.MkdirAll(filepath.Dir(helperPath), 0o755); err != nil {
		t.Fatal(err)
	}
	// Fake hung disconnect wrapper that ignores SIGTERM (requires SIGKILL escalation).
	if err := os.WriteFile(helperPath, []byte("#!/bin/sh\ntrap '' TERM\nwhile :; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	child := exec.Command("/bin/sh", helperPath)
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := child.Start(); err != nil {
		t.Fatalf("start fake hung helper: %v", err)
	}
	done := make(chan struct{})
	go func() {
		_ = child.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		if child.Process != nil {
			_ = syscall.Kill(-child.Process.Pid, syscall.SIGKILL)
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})

	// Wait briefly until ps + kernel identity verification observe the fake helper process.
	seenHelper := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		procs, err := sessionHelperProcs(context.Background(), helperPath)
		if err == nil && len(procs) > 0 {
			seenHelper = true
			break
		}
	}
	if !seenHelper {
		t.Fatalf("fake helper process %s never became visible in ps", helperPath)
	}

	current := CurrentSession{
		ID:             sessionID,
		PID:            4242,
		PrivilegedMode: PrivilegedModeDirect,
		ProcessComm:    "openconnect",
		ProcessStart:   started,
	}
	if err := SaveCurrent(cache, current); err != nil {
		t.Fatal(err)
	}
	// Simulate openconnect exiting immediately on -INT while script-wrapper.sh hangs.
	processAliveOpenConnect = func(int) (bool, error) { return len(*signals) == 0, nil }
	orphanCalls := 0
	cleanupOrphanedResolverStateOpenConnect = func(string) (bool, error) {
		orphanCalls++
		return true, nil
	}

	start := time.Now()
	_, status, err := Stop(cache, 2500*time.Millisecond)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("first Stop() failed on hung helper script: %v", err)
	}
	if status != "stopped_forced" {
		t.Fatalf("status = %q, want stopped_forced", status)
	}
	if orphanCalls != 1 {
		t.Fatalf("orphan cleanup calls = %d, want 1", orphanCalls)
	}
	if _, err := LoadCurrent(cache); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("current session record survived first Stop(): %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("fake hung helper process was not terminated by SIGKILL escalation")
	}
	if elapsed > 4*time.Second {
		t.Fatalf("Stop() took %s, expected bounded escalation convergence", elapsed)
	}
}

func TestTerminateSessionHelpersVerifiesIdentityAndPreservesEPERM(t *testing.T) {
	started := time.Now().Add(-time.Minute).UTC()
	prevProcs := sessionHelperProcsOpenConnect
	prevIdentity := helperProcessIdentityOpenConnect
	prevSignal := signalHelperProcessOpenConnect
	t.Cleanup(func() {
		sessionHelperProcsOpenConnect = prevProcs
		helperProcessIdentityOpenConnect = prevIdentity
		signalHelperProcessOpenConnect = prevSignal
	})

	t.Run("reused_pid_is_never_signaled", func(t *testing.T) {
		sessionHelperProcsOpenConnect = func(context.Context, string) ([]sessionHelperProc, error) {
			return []sessionHelperProc{{pid: 99991, comm: "sh", start: started}}, nil
		}
		helperProcessIdentityOpenConnect = func(int) (string, time.Time, error) {
			return "unrelated", started.Add(time.Hour), nil
		}
		signalCalls := 0
		signalHelperProcessOpenConnect = func(int, syscall.Signal) error {
			signalCalls++
			return nil
		}
		if err := terminateSessionHelpers(t.TempDir(), CurrentSession{ID: "reuse-1"}, 200*time.Millisecond); err != nil {
			t.Fatalf("terminateSessionHelpers() error = %v", err)
		}
		if signalCalls != 0 {
			t.Fatalf("signaled reused PID %d times, want 0", signalCalls)
		}
	})

	t.Run("eperm_helper_fails_closed_when_still_pending", func(t *testing.T) {
		cache := t.TempDir()
		sigOpen := withIdentitySeams(t, "openconnect", started, nil)
		processAliveOpenConnect = func(int) (bool, error) { return len(*sigOpen) == 0, nil }
		sessionHelperProcsOpenConnect = func(context.Context, string) ([]sessionHelperProc, error) {
			return []sessionHelperProc{{pid: 99992, comm: "sh", start: started}}, nil
		}
		helperProcessIdentityOpenConnect = func(int) (string, time.Time, error) {
			return "sh", started, nil
		}
		signalHelperProcessOpenConnect = func(int, syscall.Signal) error {
			return syscall.EPERM
		}
		current := CurrentSession{ID: "eperm-1", PID: 4242, PrivilegedMode: PrivilegedModeDirect, ProcessComm: "openconnect", ProcessStart: started}
		if err := SaveCurrent(cache, current); err != nil {
			t.Fatal(err)
		}
		_, _, err := Stop(cache, 300*time.Millisecond)
		if !errors.Is(err, errHelperPermissionDenied) {
			t.Fatalf("Stop() err = %v, want errHelperPermissionDenied", err)
		}
		if _, loadErr := LoadCurrent(cache); loadErr != nil {
			t.Fatalf("current record was cleared despite surviving EPERM helper: %v", loadErr)
		}
	})

	t.Run("sigkill_confirm_window_survives_slow_discovery", func(t *testing.T) {
		var sigs []syscall.Signal
		checksAfterKill := 0
		sessionHelperProcsOpenConnect = func(ctx context.Context, _ string) ([]sessionHelperProc, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("expected bounded discovery deadline")
			}
			time.Sleep(80 * time.Millisecond)
			return []sessionHelperProc{{pid: 99993, comm: "sh", start: started}}, nil
		}
		helperProcessIdentityOpenConnect = func(int) (string, time.Time, error) {
			if len(sigs) > 0 && sigs[len(sigs)-1] == syscall.SIGKILL {
				checksAfterKill++
				if checksAfterKill >= 2 {
					return "", time.Time{}, syscall.ESRCH
				}
			}
			return "sh", started, nil
		}
		signalHelperProcessOpenConnect = func(_ int, sig syscall.Signal) error {
			sigs = append(sigs, sig)
			return nil
		}
		const budget = 240 * time.Millisecond
		start := time.Now()
		if err := terminateSessionHelpers(t.TempDir(), CurrentSession{ID: "slow-disc-1"}, budget); err != nil {
			t.Fatalf("terminateSessionHelpers() error = %v", err)
		}
		if elapsed := time.Since(start); elapsed > budget+40*time.Millisecond {
			t.Fatalf("terminateSessionHelpers exceeded original budget %s (elapsed=%s)", budget, elapsed)
		}
		if len(sigs) != 2 || sigs[0] != syscall.SIGTERM || sigs[1] != syscall.SIGKILL {
			t.Fatalf("signals = %v, want [SIGTERM SIGKILL]", sigs)
		}
	})

	t.Run("vpnc_wrapper_contains_zero_unguarded_etc_resolver_paths", func(t *testing.T) {
		script := scriptDiagnosticsWrapperScript(
			filepath.Join(t.TempDir(), "session.log"),
			"/usr/bin/true",
			&supplementalResolverSpec{
				Label:                "corp",
				Domains:              []string{"corp.example"},
				Nameservers:          []string{"10.0.0.53"},
				BypassDomains:        []string{"bypass.example"},
				ManageSearchResolver: true,
			},
			"",
			nil,
			nil,
		)
		for line := range strings.SplitSeq(script, "\n") {
			if strings.Contains(line, "/etc/resolver") && !strings.Contains(line, "/private/etc/resolver") {
				t.Fatalf("wrapper script contains uncanonical /etc/resolver line: %q", line)
			}
		}
		if !strings.Contains(script, "ensure_private_resolver_dir") || !strings.Contains(script, "resolver_owned_or_absent") || !strings.Contains(script, "[ ! -L /private/etc/resolver ] && [ -d /private/etc/resolver ]") {
			t.Fatal("wrapper script missing canonical /private/etc/resolver symlink and foreign-owner guards")
		}
		// Execute apply_dns_shim against an isolated temp dir to prove foreign unmarked
		// regular resolvers are preserved while absent and marked entries are written.
		tmpRoot := t.TempDir()
		fakeResolverDir := filepath.Join(tmpRoot, "resolver")
		if err := os.MkdirAll(fakeResolverDir, 0o755); err != nil {
			t.Fatal(err)
		}
		foreignFile := filepath.Join(fakeResolverDir, "foreign.example")
		const foreignContent = "nameserver 192.0.2.53\n"
		if err := os.WriteFile(foreignFile, []byte(foreignContent), 0o644); err != nil {
			t.Fatal(err)
		}
		ownedFile := filepath.Join(fakeResolverDir, "owned.example")
		if err := os.WriteFile(ownedFile, []byte("# Added by openconnect-tun DNS shim (old)\nnameserver 10.0.0.1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		logFile := filepath.Join(tmpRoot, "wrapper.log")
		testScript := strings.ReplaceAll(script, "/private/etc/resolver", fakeResolverDir)
		// Trim trailing main execution by extracting function definitions and calling apply_dns_shim directly.
		fnIdx := strings.Index(testScript, "ensure_private_resolver_dir()")
		endIdx := strings.Index(testScript, "apply_scutil_state()")
		if fnIdx < 0 || endIdx <= fnIdx {
			t.Fatal("failed to locate apply_dns_shim helpers in wrapper script")
		}
		harness := fmt.Sprintf(
			"use_scutil_state=0\nshim_label=corp\nshim_domains='foreign.example\nowned.example\nnew.example'\nshim_nameservers='10.0.0.53'\nlog_file=%q\nbackup_search_resolver() { :; }\nrestore_search_resolver() { :; }\nsanitize_search_resolver() { :; }\n%s\napply_dns_shim\n",
			logFile, testScript[fnIdx:endIdx],
		)
		if out, err := exec.Command("/bin/sh", "-c", harness).CombinedOutput(); err != nil {
			t.Fatalf("apply_dns_shim harness failed: %v\n%s", err, out)
		}
		if got, err := os.ReadFile(foreignFile); err != nil || string(got) != foreignContent {
			t.Fatalf("foreign unmarked resolver was overwritten: %q (err=%v)", got, err)
		}
		if got, err := os.ReadFile(ownedFile); err != nil || !strings.Contains(string(got), "nameserver 10.0.0.53") {
			t.Fatalf("owned resolver was not updated: %q (err=%v)", got, err)
		}
		if got, err := os.ReadFile(filepath.Join(fakeResolverDir, "new.example")); err != nil || !strings.Contains(string(got), "nameserver 10.0.0.53") {
			t.Fatalf("absent resolver was not created: %q (err=%v)", got, err)
		}
		// R4-P1-1: Conflicting foreign resolver must emit vpnc_wrapper_dns_shim_conflict
		// (NOT vpnc_wrapper_dns_shim: apply) so connect convergence does not report DNSShimSeen.
		logRaw, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(logRaw), "vpnc_wrapper_dns_shim_conflict: corp") || strings.Contains(string(logRaw), "vpnc_wrapper_dns_shim: apply corp") {
			t.Fatalf("expected conflict marker without apply marker on foreign resolver conflict, got:\n%s", logRaw)
		}
		convLog := filepath.Join(tmpRoot, "conv.log")
		if err := os.WriteFile(convLog, append([]byte("vpnc_wrapper_reason: connect\n"), logRaw...), 0o600); err != nil {
			t.Fatal(err)
		}
		convState, err := readConnectConvergenceState(convLog)
		if err != nil {
			t.Fatal(err)
		}
		if convState.DNSShimSeen {
			t.Fatal("readConnectConvergenceState must NOT report DNSShimSeen=true on foreign resolver conflict")
		}
	})

	t.Run("vpnc_wrapper_adopts_fresh_vpnslice_resolvers_and_preserves_preexisting_foreign_and_symlinks", func(t *testing.T) {
		script := scriptDiagnosticsWrapperScript(
			filepath.Join(t.TempDir(), "session.log"),
			"/usr/bin/true",
			&supplementalResolverSpec{
				Label:                "split-include",
				Domains:              []string{"corp.example", "svc.example"},
				Nameservers:          []string{"198.51.100.53", "2001:db8::53"},
				BypassDomains:        []string{"bypass.example"},
				ManageSearchResolver: false,
			},
			"",
			nil,
			nil,
		)
		fnIdx := strings.Index(script, "ensure_private_resolver_dir()")
		endIdx := strings.Index(script, "apply_scutil_state()")
		if fnIdx < 0 || endIdx <= fnIdx {
			t.Fatal("failed to locate resolver helpers in wrapper script")
		}
		helpers := script[fnIdx:endIdx]

		// 1. Positive: resolver dir is empty before connect; base script (vpn-slice) writes raw
		// unmarked 'nameserver <ip>' files matching VPN DNS; apply_dns_shim adopts & marks them.
		// Non-shim bypass.example unmarked file is NOT adopted (strictly marker/absent only).
		posRoot := t.TempDir()
		posResolverDir := filepath.Join(posRoot, "resolver")
		if err := os.MkdirAll(posResolverDir, 0o755); err != nil {
			t.Fatal(err)
		}
		posLog := filepath.Join(posRoot, "pos.log")
		posHelpers := strings.ReplaceAll(helpers, "/private/etc/resolver", posResolverDir)
		posHarness := fmt.Sprintf(`
helper_dir=%q
use_scutil_state=0
shim_label=split-include
shim_domains='corp.example
svc.example'
shim_nameservers='198.51.100.53'
INTERNAL_IP4_DNS='198.51.100.53'
INTERNAL_IP6_DNS='2001:db8::53'
bypass_domains='bypass.example'
log_file=%q
pre_base_owned_domains=""
trap 'if [ -n "$pre_base_owned_domains" ]; then rm -f "$pre_base_owned_domains"; fi' EXIT
backup_search_resolver() { :; }
restore_search_resolver() { :; }
sanitize_search_resolver() { :; }
load_public_nameservers() { printf '192.0.2.53\n'; }
%s
snapshot_pre_base_resolver_ownership
# Simulate vpn-slice creating unmarked raw nameserver files during connect:
printf 'nameserver 198.51.100.53\n' > %q/corp.example
printf 'nameserver 198.51.100.53\nnameserver 2001:0db8::53\n' > %q/svc.example
apply_dns_shim
apply_public_bypass_shim
`, posRoot, posLog, posHelpers, posResolverDir, posResolverDir)
		if out, err := exec.Command("/bin/sh", "-c", posHarness).CombinedOutput(); err != nil {
			t.Fatalf("positive vpn-slice adoption harness failed: %v\n%s", err, out)
		}
		if matches, _ := filepath.Glob(filepath.Join(posRoot, "openconnect-tun-prebase.*")); len(matches) != 0 {
			t.Fatalf("expected pre-base snapshot temp file to be cleaned on EXIT, left: %v", matches)
		}
		if matches, _ := filepath.Glob(filepath.Join(posResolverDir, ".openconnect-tun-*")); len(matches) != 0 {
			t.Fatalf("expected zero stray resolver temp files, left: %v", matches)
		}
		for _, dom := range []string{"corp.example", "svc.example"} {
			p := filepath.Join(posResolverDir, dom)
			info, err := os.Stat(p)
			if err != nil {
				t.Fatalf("stat adopted %s: %v", dom, err)
			}
			if info.Mode().Perm() != 0o644 {
				t.Fatalf("adopted %s mode = %o, want 0644", dom, info.Mode().Perm())
			}
			got, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read adopted %s: %v", dom, err)
			}
			wantPrefix := "# Added by openconnect-tun DNS shim (split-include)\n"
			if !strings.HasPrefix(string(got), wantPrefix) || !strings.Contains(string(got), "nameserver 198.51.100.53\n") {
				t.Fatalf("adopted %s content = %q, want marker prefix + nameserver", dom, got)
			}
		}
		if got, err := os.ReadFile(filepath.Join(posResolverDir, "bypass.example")); err != nil || !strings.HasPrefix(string(got), "# Added by openconnect-tun public bypass\n") {
			t.Fatalf("created bypass.example = %q (err=%v), want public bypass marker", got, err)
		}
		posLogRaw, err := os.ReadFile(posLog)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(posLogRaw), "vpnc_wrapper_dns_shim: apply split-include") || strings.Contains(string(posLogRaw), "vpnc_wrapper_dns_shim_conflict") || strings.Contains(string(posLogRaw), "vpnc_wrapper_resolver_skip_foreign") {
			t.Fatalf("positive vpn-slice adoption emitted conflict/skip or missed apply:\n%s", posLogRaw)
		}
		convPos := filepath.Join(posRoot, "conv.log")
		if err := os.WriteFile(convPos, append([]byte("vpnc_wrapper_reason: connect\n"), posLogRaw...), 0o600); err != nil {
			t.Fatal(err)
		}
		if cs, err := readConnectConvergenceState(convPos); err != nil || !cs.DNSShimSeen {
			t.Fatalf("expected DNSShimSeen=true after vpn-slice adoption, got %+v err=%v", cs, err)
		}

		// 2. Negative: pre-existing unmarked foreign regular file BEFORE base runs (even if strictly
		// matching VPN DNS), pre/post symlinks, malformed IPv4/IPv6, unexpected DNS IP, non-vpnslice
		// custom file, and unmarked bypass domain MUST all be skipped fail-closed.
		negRoot := t.TempDir()
		negResolverDir := filepath.Join(negRoot, "resolver")
		if err := os.MkdirAll(negResolverDir, 0o755); err != nil {
			t.Fatal(err)
		}
		preForeign := filepath.Join(negResolverDir, "pre-foreign.example")
		const preForeignBody = "nameserver 198.51.100.53\n"
		if err := os.WriteFile(preForeign, []byte(preForeignBody), 0o644); err != nil {
			t.Fatal(err)
		}
		symTarget := filepath.Join(negRoot, "target.txt")
		const symTargetBody = "nameserver 192.0.2.99\n"
		if err := os.WriteFile(symTarget, []byte(symTargetBody), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(symTarget, filepath.Join(negResolverDir, "symlink.example")); err != nil {
			t.Fatal(err)
		}
		negLog := filepath.Join(negRoot, "neg.log")
		negHelpers := strings.ReplaceAll(helpers, "/private/etc/resolver", negResolverDir)
		negHarness := fmt.Sprintf(`
helper_dir=%q
use_scutil_state=0
shim_label=split-include
shim_domains='pre-foreign.example
symlink.example
post-symlink.example
bad-ipv4.example
bad-ipv6-short.example
bad-ipv6-wide.example
bad-ipv6-mapped.example
bad-ipv6-mapped-zero.example
unexpected-dns.example
custom-non-vpnslice.example'
shim_nameservers='198.51.100.53'
INTERNAL_IP4_DNS='198.51.100.53'
INTERNAL_IP6_DNS='2001:db8::53 ::ffff:198.51.100.53'
bypass_domains='bypass-foreign.example'
log_file=%q
pre_base_owned_domains=""
trap 'if [ -n "$pre_base_owned_domains" ]; then rm -f "$pre_base_owned_domains"; fi' EXIT
backup_search_resolver() { :; }
restore_search_resolver() { :; }
sanitize_search_resolver() { :; }
load_public_nameservers() { printf '192.0.2.53\n'; }
%s
snapshot_pre_base_resolver_ownership
# Simulate symlink dropped AFTER snapshot on a pre-base-absent domain:
ln -s %q %q/post-symlink.example
# Simulate malformed IPv4/IPv6 & non-VPN DNS files dropped AFTER snapshot:
printf 'nameserver 999.0.0.1\n' > %q/bad-ipv4.example
printf 'nameserver 2001:db8\n' > %q/bad-ipv6-short.example
printf 'nameserver 2001:db8:12345::1\n' > %q/bad-ipv6-wide.example
printf 'nameserver ::ffff:999.0.0.1\n' > %q/bad-ipv6-mapped.example
printf 'nameserver ::ffff:198.51.100.0053\n' > %q/bad-ipv6-mapped-zero.example
printf 'nameserver 192.0.2.88\n' > %q/unexpected-dns.example
# Simulate non-vpnslice custom file dropped after snapshot (contains option/comment):
printf '# Third-party tool\nnameserver 198.51.100.53\nport 5353\n' > %q/custom-non-vpnslice.example
# Simulate unmarked file dropped on bypass domain (must NOT be adopted):
printf 'nameserver 198.51.100.53\n' > %q/bypass-foreign.example
apply_dns_shim
apply_public_bypass_shim
`, negRoot, negLog, negHelpers, symTarget, negResolverDir, negResolverDir, negResolverDir, negResolverDir, negResolverDir, negResolverDir, negResolverDir, negResolverDir, negResolverDir)
		if out, err := exec.Command("/bin/sh", "-c", negHarness).CombinedOutput(); err != nil {
			t.Fatalf("negative foreign/symlink harness failed: %v\n%s", err, out)
		}
		if got, err := os.ReadFile(preForeign); err != nil || string(got) != preForeignBody {
			t.Fatalf("pre-existing foreign regular resolver was mutated: %q (err=%v)", got, err)
		}
		if got, err := os.ReadFile(symTarget); err != nil || string(got) != symTargetBody {
			t.Fatalf("symlink target was mutated: %q (err=%v)", got, err)
		}
		for dom, wantBody := range map[string]string{
			"bad-ipv4.example":             "nameserver 999.0.0.1\n",
			"bad-ipv6-short.example":       "nameserver 2001:db8\n",
			"bad-ipv6-wide.example":        "nameserver 2001:db8:12345::1\n",
			"bad-ipv6-mapped.example":      "nameserver ::ffff:999.0.0.1\n",
			"bad-ipv6-mapped-zero.example": "nameserver ::ffff:198.51.100.0053\n",
			"unexpected-dns.example":       "nameserver 192.0.2.88\n",
			"bypass-foreign.example":       "nameserver 198.51.100.53\n",
			"custom-non-vpnslice.example":  "# Third-party tool\nnameserver 198.51.100.53\nport 5353\n",
		} {
			if got, err := os.ReadFile(filepath.Join(negResolverDir, dom)); err != nil || string(got) != wantBody {
				t.Fatalf("untrusted file %s was overwritten: %q (err=%v)", dom, got, err)
			}
		}
		negLogRaw, err := os.ReadFile(negLog)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"vpnc_wrapper_resolver_skip_foreign: pre-foreign.example",
			"vpnc_wrapper_resolver_skip_foreign: symlink.example",
			"vpnc_wrapper_resolver_skip_foreign: post-symlink.example",
			"vpnc_wrapper_resolver_skip_foreign: bad-ipv4.example",
			"vpnc_wrapper_resolver_skip_foreign: bad-ipv6-short.example",
			"vpnc_wrapper_resolver_skip_foreign: bad-ipv6-wide.example",
			"vpnc_wrapper_resolver_skip_foreign: bad-ipv6-mapped.example",
			"vpnc_wrapper_resolver_skip_foreign: bad-ipv6-mapped-zero.example",
			"vpnc_wrapper_resolver_skip_foreign: unexpected-dns.example",
			"vpnc_wrapper_resolver_skip_foreign: custom-non-vpnslice.example",
			"vpnc_wrapper_resolver_skip_foreign: bypass-foreign.example",
			"vpnc_wrapper_dns_shim_conflict: split-include",
		} {
			if !strings.Contains(string(negLogRaw), want) {
				t.Fatalf("negative harness log missing %q:\n%s", want, negLogRaw)
			}
		}
		if strings.Contains(string(negLogRaw), "vpnc_wrapper_dns_shim: apply split-include") {
			t.Fatalf("negative harness must NOT emit apply marker:\n%s", negLogRaw)
		}
	})
}

func TestStopStaleSessionPreservesRecordOnCleanupFailureForRetry(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	withIdentitySeams(t, "openconnect", started, nil)
	processAliveOpenConnect = func(int) (bool, error) { return false, nil }
	cache := t.TempDir()
	current := CurrentSession{ID: "stale-retry-1", PID: 4242, ProcessComm: "openconnect", ProcessStart: started}
	if err := SaveCurrent(cache, current); err != nil {
		t.Fatal(err)
	}
	failCleanup := true
	cleanupErr := errors.New("resolver cleanup failed")
	cleanupOrphanedResolverStateOpenConnect = func(string) (bool, error) {
		if failCleanup {
			return false, cleanupErr
		}
		return true, nil
	}
	if _, _, err := Stop(cache, time.Second); !errors.Is(err, cleanupErr) {
		t.Fatalf("first Stop() err = %v, want %v", err, cleanupErr)
	}
	if saved, err := LoadCurrent(cache); err != nil || saved.ID != current.ID {
		t.Fatalf("record lost before cleanup succeeded: saved=%+v err=%v", saved, err)
	}
	failCleanup = false
	if _, status, err := Stop(cache, time.Second); err != nil || status != "stale_cleaned" {
		t.Fatalf("retry Stop() status=%q err=%v, want stale_cleaned/nil", status, err)
	}
	if _, err := LoadCurrent(cache); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record survived successful retry cleanup: %v", err)
	}
}

func TestStopLiveSessionDoesNotDeleteReplacedCurrentRecord(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	signals := withIdentitySeams(t, "openconnect", started, nil)
	prevWait := waitForSessionCleanupOpenConnect
	t.Cleanup(func() { waitForSessionCleanupOpenConnect = prevWait })

	cache := t.TempDir()
	oldSession := CurrentSession{ID: "old-live-1", PID: 4242, PrivilegedMode: PrivilegedModeDirect, ProcessComm: "openconnect", ProcessStart: started}
	newSession := CurrentSession{ID: "new-live-2", PID: 5252, PrivilegedMode: PrivilegedModeDirect, ProcessComm: "openconnect", ProcessStart: started.Add(time.Minute)}
	if err := SaveCurrent(cache, oldSession); err != nil {
		t.Fatal(err)
	}
	processAliveOpenConnect = func(int) (bool, error) { return len(*signals) == 0, nil }
	waitForSessionCleanupOpenConnect = func(c string, _ CurrentSession, _ time.Duration) error {
		return SaveCurrent(c, newSession)
	}
	if _, status, err := Stop(cache, time.Second); err != nil || status != "stopped" {
		t.Fatalf("Stop() status=%q err=%v, want stopped/nil", status, err)
	}
	got, err := LoadCurrent(cache)
	if err != nil || got.ID != newSession.ID {
		t.Fatalf("replacement record was overwritten/deleted: got=%+v err=%v", got, err)
	}
}

func TestStopOpenConnectCleanupFallbackErrorFailsClosed(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	signals := withIdentitySeams(t, "openconnect", started, nil)
	prevWait := waitForSessionCleanupOpenConnect
	prevTerm := terminateSessionHelpersOpenConnect
	t.Cleanup(func() {
		waitForSessionCleanupOpenConnect = prevWait
		terminateSessionHelpersOpenConnect = prevTerm
	})

	cache := t.TempDir()
	current := CurrentSession{
		ID:             "fallback-fail-1",
		PID:            4242,
		PrivilegedMode: PrivilegedModeDirect,
		ProcessComm:    "openconnect",
		ProcessStart:   started,
	}
	if err := SaveCurrent(cache, current); err != nil {
		t.Fatal(err)
	}
	processAliveOpenConnect = func(int) (bool, error) { return len(*signals) == 0, nil }
	waitForSessionCleanupOpenConnect = func(string, CurrentSession, time.Duration) error {
		return errors.New("timeout waiting for openconnect session fallback-fail-1 cleanup to finish")
	}
	termCalls := 0
	terminateSessionHelpersOpenConnect = func(string, CurrentSession, time.Duration) error {
		termCalls++
		return nil
	}
	cleanupErr := errors.New("orphaned openconnect resolver artifacts still present after cleanup")
	cleanupOrphanedResolverStateOpenConnect = func(string) (bool, error) {
		return true, cleanupErr
	}

	_, _, err := Stop(cache, 300*time.Millisecond)
	if !errors.Is(err, cleanupErr) {
		t.Fatalf("Stop() err = %v, want %v", err, cleanupErr)
	}
	if termCalls != 1 {
		t.Fatalf("terminateSessionHelpers calls = %d, want 1", termCalls)
	}
	if _, loadErr := LoadCurrent(cache); loadErr != nil {
		t.Fatalf("current session record was cleared despite fallback cleanup failure: %v", loadErr)
	}
}

func TestWaitForSessionCleanupBoundsHungProbeCommands(t *testing.T) {
	prevExec := execCommandContextOpenConnect
	t.Cleanup(func() { execCommandContextOpenConnect = prevExec })
	execCommandContextOpenConnect = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/sleep", "30")
	}

	start := time.Now()
	err := waitForSessionCleanup(t.TempDir(), CurrentSession{ID: "bounded-probe"}, 250*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "timeout waiting for openconnect session bounded-probe cleanup to finish") {
		t.Fatalf("waitForSessionCleanup() err = %v, want bounded timeout", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("waitForSessionCleanup() hung for %s despite 250ms bound", elapsed)
	}
}

func TestHelperDiscoveryOwnershipAndFailClosedChecks(t *testing.T) {
	helperPath := "/tmp/cache/sessions/openconnect-session-abc-helpers/script-wrapper.sh"
	for _, tc := range []struct {
		cmd  string
		want bool
	}{
		{helperPath, true},
		{helperPath + " --probe-sync-apply", true},
		{"/bin/sh " + helperPath, true},
		{"sh " + helperPath + " --probe-sync-apply", true},
		{"cat " + helperPath, false},
		{"/usr/bin/grep foo " + helperPath, false},
		{"tail -f " + helperPath, false},
	} {
		if got := commandHasHelperPathArg(tc.cmd, helperPath); got != tc.want {
			t.Fatalf("commandHasHelperPathArg(%q) = %v, want %v", tc.cmd, got, tc.want)
		}
	}

	t.Run("identity_error_fails_closed", func(t *testing.T) {
		prevExec := execCommandContextOpenConnect
		prevID := helperProcessIdentityOpenConnect
		t.Cleanup(func() {
			execCommandContextOpenConnect = prevExec
			helperProcessIdentityOpenConnect = prevID
		})
		now := time.Now().UTC().Format(openConnectHelperPSStartLayout)
		row := fmt.Sprintf("42424 %d %s /bin/sh %s\n", os.Getuid(), now, helperPath)
		execCommandContextOpenConnect = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
			return exec.CommandContext(ctx, "/bin/sh", "-c", "printf '%s' "+shellQuote(row))
		}
		helperProcessIdentityOpenConnect = func(int) (string, time.Time, error) {
			return "", time.Time{}, syscall.EACCES
		}
		if _, err := sessionHelperProcs(context.Background(), helperPath); !errors.Is(err, syscall.EACCES) {
			t.Fatalf("sessionHelperProcs() err = %v, want EACCES", err)
		}
	})

	t.Run("starting_pid_zero_eperm_helper_fails_closed", func(t *testing.T) {
		cache := t.TempDir()
		started := time.Now().Add(-time.Minute).UTC()
		prevProcs := sessionHelperProcsOpenConnect
		prevID := helperProcessIdentityOpenConnect
		prevSig := signalHelperProcessOpenConnect
		prevAvail := vpnCoreAvailableOpenConnect
		t.Cleanup(func() {
			sessionHelperProcsOpenConnect = prevProcs
			helperProcessIdentityOpenConnect = prevID
			signalHelperProcessOpenConnect = prevSig
			vpnCoreAvailableOpenConnect = prevAvail
		})
		_ = isolateOrphanCleanupForTest(t)
		vpnCoreAvailableOpenConnect = func(vpncore.ServiceConfig) bool { return false }
		sessionHelperProcsOpenConnect = func(context.Context, string) ([]sessionHelperProc, error) {
			return []sessionHelperProc{{pid: 99993, comm: "sh", start: started}}, nil
		}
		helperProcessIdentityOpenConnect = func(int) (string, time.Time, error) {
			return "sh", started, nil
		}
		signalHelperProcessOpenConnect = func(int, syscall.Signal) error { return syscall.EPERM }
		if err := SaveCurrent(cache, CurrentSession{ID: "starting-eperm", PID: 0, StartedAt: started}); err != nil {
			t.Fatal(err)
		}
		_, _, err := Stop(cache, 300*time.Millisecond)
		if !errors.Is(err, errHelperPermissionDenied) {
			t.Fatalf("Stop() err = %v, want errHelperPermissionDenied", err)
		}
		if _, loadErr := LoadCurrent(cache); loadErr != nil {
			t.Fatalf("starting record cleared despite surviving EPERM helper: %v", loadErr)
		}
	})

	t.Run("stale_skipped_cleanup_preserves_record_when_pac_or_resolver_pending", func(t *testing.T) {
		_ = isolateOrphanCleanupForTest(t)
		cache := t.TempDir()
		started := time.Now().Add(-time.Hour).UTC()
		withIdentitySeams(t, "openconnect", started, nil)
		// Restore production orphan cleanup seam so this fixture exercises the
		// real deadline-aware path against the mocked live-process list.
		cleanupOrphanedResolverStateOpenConnect = cleanupOrphanedResolverState
		prevAvail, prevState := vpnCoreAvailableOpenConnect, detectStateOpenConnect
		t.Cleanup(func() {
			vpnCoreAvailableOpenConnect, detectStateOpenConnect = prevAvail, prevState
		})
		vpnCoreAvailableOpenConnect = func(vpncore.ServiceConfig) bool { return false }
		detectStateOpenConnect = func() (State, string, error) { return StateDisconnected, "", nil }
		processAliveOpenConnect = func(int) (bool, error) { return false, nil }
		// Simulate another live OpenConnect process causing orphan cleanup to skip with (false, false, nil).
		listOpenConnectProcessesOpenConnect = func() ([]openConnectProcess, error) {
			return []openConnectProcess{{PID: 7777, Args: []string{"openconnect", "https://other.example"}}}, nil
		}
		if err := os.WriteFile(pacBackupPath, []byte("Wi-Fi\tNo\t(null)\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		current := CurrentSession{ID: "stale-pac-1", PID: 4242, PAC: "http://pac.example/wpad.pac", ProcessComm: "openconnect", ProcessStart: started}
		if err := SaveCurrent(cache, current); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Stop(cache, 400*time.Millisecond); err == nil {
			t.Fatal("Stop() succeeded despite retained PAC backup and skipped orphan cleanup")
		}
		if saved, err := LoadCurrent(cache); err != nil || saved.ID != current.ID {
			t.Fatalf("stale record lost despite pending PAC backup: saved=%+v err=%v", saved, err)
		}
	})
}

func TestCleanupSessionProbeRoutesSiblingSafeAndRetryable(t *testing.T) {
	prevExec := execCommandContextOpenConnect
	prevAvail := vpnCoreAvailableOpenConnect
	prevRoute := vpnCoreApplyNetRouteOpenConnect
	t.Cleanup(func() {
		execCommandContextOpenConnect = prevExec
		vpnCoreAvailableOpenConnect = prevAvail
		vpnCoreApplyNetRouteOpenConnect = prevRoute
	})

	cache := t.TempDir()
	current := CurrentSession{ID: "probe-retry-1", Interface: "utun9", PrivilegedMode: PrivilegedModeHelper}
	ipsPath, ifacePath := sessionProbeRouteFiles(cache, current.ID)
	if err := os.MkdirAll(filepath.Dir(ipsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	// 198.51.100.10 belongs to utun1 (owned -> delete);
	// 198.51.100.20 belongs to utun10 (prefix collision must NOT match utun1!).
	current.Interface = "utun1"
	if err := os.WriteFile(ipsPath, []byte("198.51.100.10\n198.51.100.20\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ifacePath, []byte("utun1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	execCommandContextOpenConnect = func(ctx context.Context, _ string, args ...string) *exec.Cmd {
		addr := args[len(args)-1]
		if addr == "198.51.100.10" {
			return exec.CommandContext(ctx, "/bin/sh", "-c", "printf '  interface: utun1\\n'")
		}
		return exec.CommandContext(ctx, "/bin/sh", "-c", "printf '  interface: utun10\\n'")
	}
	vpnCoreAvailableOpenConnect = func(vpncore.ServiceConfig) bool { return true }

	// First pass: delete fails -> 198.51.100.10 retained, utun10 route 198.51.100.20 never deleted.
	var deleted []vpncore.NetRouteRequest
	failDelete := true
	vpnCoreApplyNetRouteOpenConnect = func(_ vpncore.ServiceConfig, req vpncore.NetRouteRequest) error {
		deleted = append(deleted, req)
		if failDelete {
			return errors.New("route busy")
		}
		return nil
	}
	if err := cleanupSessionProbeRoutes(cache, current, time.Now().Add(2*time.Second)); err == nil {
		t.Fatal("first cleanupSessionProbeRoutes() = nil, want error")
	}
	if len(deleted) != 1 || deleted[0].CIDR != "198.51.100.10" || deleted[0].Interface != "utun1" {
		t.Fatalf("unexpected delete calls = %+v", deleted)
	}
	raw, err := os.ReadFile(ipsPath)
	if err != nil || strings.TrimSpace(string(raw)) != "198.51.100.10" {
		t.Fatalf("retained probe-route-ips = %q, err=%v", raw, err)
	}

	// Second pass: delete succeeds -> probe-route-ips and probe-route-iface removed cleanly.
	failDelete = false
	if err := cleanupSessionProbeRoutes(cache, current, time.Now().Add(2*time.Second)); err != nil {
		t.Fatalf("retry cleanupSessionProbeRoutes() error = %v", err)
	}
	if _, err := os.Lstat(ipsPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("probe-route-ips survived successful retry: %v", err)
	}
}

func TestClearCurrentIfInactivePreservesLiveSession(t *testing.T) {
	started := time.Now().Add(-time.Minute).UTC()
	withIdentitySeams(t, "openconnect", started, nil)
	cache := t.TempDir()
	live := CurrentSession{ID: "live-keep", PID: 4242, Server: "https://vpn.example", ProcessComm: "openconnect", ProcessStart: started}
	if err := SaveCurrent(cache, live); err != nil {
		t.Fatal(err)
	}
	processAliveOpenConnect = func(int) (bool, error) { return true, nil }
	if err := ClearCurrentIfInactive(cache); err != nil {
		t.Fatalf("ClearCurrentIfInactive(live) error = %v", err)
	}
	if got, err := LoadCurrent(cache); err != nil || got.ID != live.ID {
		t.Fatalf("live record was deleted: got=%+v err=%v", got, err)
	}

	// Connecting OpenConnect preconnect record must NOT be deleted even when PID==0 / !alive.
	processAliveOpenConnect = func(int) (bool, error) { return false, nil }
	connecting := CurrentSession{ID: "preconnect-1", PID: 0, Server: "https://vpn.example", Connecting: true}
	if err := SaveCurrent(cache, connecting); err != nil {
		t.Fatal(err)
	}
	if err := ClearCurrentIfInactive(cache); err != nil {
		t.Fatalf("ClearCurrentIfInactive(connecting) error = %v", err)
	}
	if got, err := LoadCurrent(cache); err != nil || got.ID != connecting.ID {
		t.Fatalf("connecting record was deleted: got=%+v err=%v", got, err)
	}

	// Non-OpenConnect (e.g. VLESS) record sharing runtime/current-session.json must NOT be deleted.
	vlessRecord := CurrentSession{ID: "vless-1", PID: 5555, ProcessComm: "sing-box"}
	if err := SaveCurrent(cache, vlessRecord); err != nil {
		t.Fatal(err)
	}
	if err := ClearCurrentIfInactive(cache); err != nil {
		t.Fatalf("ClearCurrentIfInactive(vless) error = %v", err)
	}
	if got, err := LoadCurrent(cache); err != nil || got.ID != vlessRecord.ID {
		t.Fatalf("non-openconnect record was deleted: got=%+v err=%v", got, err)
	}

	// Inactive OpenConnect record IS cleared cleanly.
	if err := SaveCurrent(cache, live); err != nil {
		t.Fatal(err)
	}
	if err := ClearCurrentIfInactive(cache); err != nil {
		t.Fatalf("ClearCurrentIfInactive(dead) error = %v", err)
	}
	if _, err := LoadCurrent(cache); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inactive record survived ClearCurrentIfInactive: %v", err)
	}
}

func TestRunCmdWithTimeoutZeroFailsClosedWithoutRunning(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "should-not-exist")
	cmd := exec.Command("/bin/sh", "-c", "touch "+shellQuote(marker))
	if err := runCmdWithTimeout(cmd, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("runCmdWithTimeout(0) = %v, want context.DeadlineExceeded", err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("command executed despite zero timeout: %v", err)
	}
	if err := runOrphanedOpenConnectCleanup(t.TempDir(), "true", 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("runOrphanedOpenConnectCleanup(0) = %v, want context.DeadlineExceeded", err)
	}
}

func TestSudoOnlyPACConvergenceAndSiblingPACVerification(t *testing.T) {
	t.Run("sudo_only_pac_session_routes_uncertain_eacces_through_sudo", func(t *testing.T) {
		_ = isolateOrphanCleanupForTest(t)
		prevPAC := orphanedPACBackupPresentOpenConnect
		prevAvail := vpnCoreAvailableOpenConnect
		prevState := detectStateOpenConnect
		prevExec := execCommandOpenConnect
		t.Cleanup(func() {
			orphanedPACBackupPresentOpenConnect = prevPAC
			vpnCoreAvailableOpenConnect = prevAvail
			detectStateOpenConnect = prevState
			execCommandOpenConnect = prevExec
		})
		orphanedPACBackupPresentOpenConnect = func(checkUncertain bool) (bool, bool) {
			return false, checkUncertain
		}
		vpnCoreAvailableOpenConnect = func(vpncore.ServiceConfig) bool { return false }
		detectStateOpenConnect = func() (State, string, error) { return StateDisconnected, "", nil }
		sudoCalls := 0
		execCommandOpenConnect = func(name string, args ...string) *exec.Cmd {
			sudoCalls++
			return exec.Command("/usr/bin/true")
		}
		cache := t.TempDir()
		// Without requirePACCheck, EACCES without helper does not invoke sudo (preserves non-PAC behavior).
		if _, verified, err := cleanupOrphanedResolverStateWithDeadline(cache, time.Second, false); err != nil || verified || sudoCalls != 0 {
			t.Fatalf("requirePACCheck=false: verified=%v sudoCalls=%d err=%v", verified, sudoCalls, err)
		}
		// With requirePACCheck (PAC session), EACCES routes through bounded sudo verification.
		if _, verified, err := cleanupOrphanedResolverStateWithDeadline(cache, time.Second, true); err != nil || !verified || sudoCalls == 0 {
			t.Fatalf("requirePACCheck=true: verified=%v sudoCalls=%d err=%v", verified, sudoCalls, err)
		}
	})

	t.Run("direct_helper_cleanup_does_not_mark_pac_verified_while_other_openconnect_runs", func(t *testing.T) {
		_ = isolateOrphanCleanupForTest(t)
		started := time.Now().Add(-time.Hour).UTC()
		signals := withIdentitySeams(t, "openconnect", started, nil)
		cleanupOrphanedResolverStateOpenConnect = cleanupOrphanedResolverState
		prevPAC := orphanedPACBackupPresentOpenConnect
		prevAvail := vpnCoreAvailableOpenConnect
		prevCleanup := vpnCoreCleanupResolversOpenConnect
		prevState := detectStateOpenConnect
		prevSignal := vpnCoreSignalHandleOpenConnect
		prevWait := waitForSessionCleanupOpenConnect
		t.Cleanup(func() {
			orphanedPACBackupPresentOpenConnect = prevPAC
			vpnCoreAvailableOpenConnect = prevAvail
			vpnCoreCleanupResolversOpenConnect = prevCleanup
			detectStateOpenConnect = prevState
			vpnCoreSignalHandleOpenConnect = prevSignal
			waitForSessionCleanupOpenConnect = prevWait
		})
		orphanedPACBackupPresentOpenConnect = func(checkUncertain bool) (bool, bool) { return false, checkUncertain }
		vpnCoreAvailableOpenConnect = func(vpncore.ServiceConfig) bool { return true }
		vpnCoreCleanupResolversOpenConnect = func(vpncore.ServiceConfig) error { return nil }
		detectStateOpenConnect = func() (State, string, error) { return StateDisconnected, "", nil }
		listOpenConnectProcessesOpenConnect = func() ([]openConnectProcess, error) {
			return []openConnectProcess{{PID: 8888, Args: []string{"openconnect", "https://other.example"}}}, nil
		}
		sigCount := 0
		vpnCoreSignalHandleOpenConnect = func(vpncore.ServiceConfig, string, string) (string, error) {
			sigCount++
			return "", nil
		}
		_ = signals
		processAliveOpenConnect = func(int) (bool, error) { return sigCount == 0, nil }
		waitForSessionCleanupOpenConnect = func(string, CurrentSession, time.Duration) error {
			return errors.New("timeout waiting for cleanup")
		}
		cache := t.TempDir()
		current := CurrentSession{
			ID: "pac-other-live", PID: 4242, Handle: strings.Repeat("b", 48),
			PrivilegedMode: PrivilegedModeHelper, PAC: "http://pac.example/wpad.pac",
			ProcessComm: "openconnect", ProcessStart: started,
		}
		if err := SaveCurrent(cache, current); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Stop(cache, 500*time.Millisecond); err == nil {
			t.Fatal("Stop() succeeded despite inaccessible PAC backup while another OpenConnect process was active")
		}
		if saved, err := LoadCurrent(cache); err != nil || saved.ID != current.ID {
			t.Fatalf("record was cleared despite unverified PAC restoration: saved=%+v err=%v", saved, err)
		}
	})
}

func TestOrphanedResolverCleanupScriptEnforcesExactMarkerAndRejectsSymlinkDir(t *testing.T) {
	t.Run("exact marker grammar preserves near-matches", func(t *testing.T) {
		root := isolateOrphanCleanupForTest(t)
		dir := filepath.Join(root, "resolver")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		resolverDirOpenConnect = dir
		files := map[string]string{
			"owned-plain":   "# Added by openconnect-tun DNS shim\nnameserver 10.0.0.1\n",
			"owned-labeled": "# Added by openconnect-tun DNS shim (corp-outside)\nnameserver 10.0.0.1\n",
			"owned-bypass":  "# Added by openconnect-tun public bypass\nnameserver 1.1.1.1\n",
			"near-shim":     "# Added by openconnect-tun DNS shim-foreign\nnameserver 8.8.8.8\n",
			"near-bypass":   "# Added by openconnect-tun public bypass extra\nnameserver 8.8.8.8\n",
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if out, err := exec.Command("/bin/sh", "-c", orphanedResolverCleanupScript()).CombinedOutput(); err != nil {
			t.Fatalf("script failed: %v: %s", err, out)
		}
		for _, gone := range []string{"owned-plain", "owned-labeled", "owned-bypass"} {
			if _, err := os.Lstat(filepath.Join(dir, gone)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s removed, got %v", gone, err)
			}
		}
		for _, kept := range []string{"near-shim", "near-bypass"} {
			if _, err := os.Stat(filepath.Join(dir, kept)); err != nil {
				t.Fatalf("near-match file %s was erroneously deleted: %v", kept, err)
			}
		}
	})

	t.Run("symlinked resolver directory is skipped without traversing target", func(t *testing.T) {
		root := isolateOrphanCleanupForTest(t)
		targetDir := filepath.Join(root, "real-resolver")
		if err := os.MkdirAll(targetDir, 0o700); err != nil {
			t.Fatal(err)
		}
		owned := filepath.Join(targetDir, "corp.example")
		if err := os.WriteFile(owned, []byte("# Added by openconnect-tun DNS shim\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(root, "resolver-link")
		if err := os.Symlink(targetDir, linkDir); err != nil {
			t.Fatal(err)
		}
		resolverDirOpenConnect = linkDir
		if out, err := exec.Command("/bin/sh", "-c", orphanedResolverCleanupScript()).CombinedOutput(); err != nil {
			t.Fatalf("script failed: %v: %s", err, out)
		}
		if _, err := os.Stat(owned); err != nil {
			t.Fatalf("file inside symlinked resolver dir was deleted: %v", err)
		}
	})
}

func TestStopIfCurrentOpenConnectLeavesReplacementUntouched(t *testing.T) {
	startedA := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	startedB := startedA.Add(time.Minute)
	cache := t.TempDir()
	sessA := CurrentSession{ID: "oc-A", PID: 1001, ProcessComm: "openconnect", ProcessStart: startedA}
	sessB := CurrentSession{ID: "oc-B", PID: 2002, ProcessComm: "openconnect", ProcessStart: startedB}
	if err := SaveCurrent(cache, sessB); err != nil {
		t.Fatal(err)
	}
	if _, _, err := StopIfCurrent(cache, sessA, time.Second); err == nil || !strings.Contains(err.Error(), "left alone") {
		t.Fatalf("StopIfCurrent(sessA) err = %v, want left alone refusal", err)
	}
	got, err := LoadCurrent(cache)
	if err != nil || got.ID != sessB.ID || got.PID != sessB.PID {
		t.Fatalf("replacement record B was modified or cleared: got=%+v err=%v", got, err)
	}
}
