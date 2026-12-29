package vpncore

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type blockingWriter struct {
	block chan struct{}
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	<-w.block
	return len(p), nil
}

func TestDaemonAuditLoggerClosedEnumZeroSecretAndPollSilence(t *testing.T) {
	var out syncBuffer
	d := newMaintenanceTestDaemon(t)
	d.setAuditOutput(&out, nil)
	t.Cleanup(func() { d.closeAudit(daemonAuditDrainTimeout) })

	// Inject high-risk secrets across slot, Service, Stdin, PF token, and errors.
	const (
		secretSlot    = "egress:SECRET_SLOT_TOKEN_9999"
		secretService = "SecretCorpWiFi_8888"
		secretStdin   = "d.add ServerAddresses * SECRET_STDIN_7777\n"
		secretPFToken = "98765432101234"
		secretKey     = "REALITY_PRIVKEY_SECRET_ABCD"
	)

	// Valid read-only polls should produce ZERO audit lines.
	if r := primitiveRPC(t, d, Request{Action: "ping"}); !r.OK {
		t.Fatalf("ping failed: %s", r.Error)
	}
	if r := primitiveRPC(t, d, Request{Action: "proc.status", ProcStatus: &ProcStatusRequest{}}); !r.OK {
		t.Fatalf("proc.status failed: %s", r.Error)
	}
	if r := primitiveRPC(t, d, Request{Action: "pf.anchor", PFAnchor: &PFAnchorRequest{Op: "status"}}); !r.OK {
		t.Fatalf("pf.anchor status failed: %s", r.Error)
	}
	d.flushLogs()
	if got := strings.TrimSpace(out.String()); got != "" {
		t.Fatalf("successful read-only polls must emit zero audit lines, got:\n%s", got)
	}

	// Failed mutating RPCs with embedded secrets in Service/Stdin/ConfigJSON must never leak them.
	_ = primitiveRPC(t, d, Request{Action: "net.dns", NetDNS: &NetDNSRequest{Op: "networksetup", Service: secretService, Servers: []string{"not-an-ip"}}})
	_ = primitiveRPC(t, d, Request{Action: "net.dns", NetDNS: &NetDNSRequest{Op: "scutil", Stdin: secretStdin}})
	_ = primitiveRPC(t, d, Request{Action: "proc.ensure", ProcEnsure: &ProcEnsureRequest{Slot: secretSlot, Kind: "sing-box", ConfigJSON: []byte(`{"secret":"` + secretKey + `"}`)}})

	// Boot fail_closed error with decimal PF token in error output must never leak the token.
	oldPF := pfctlVPNCore
	t.Cleanup(func() { pfctlVPNCore = oldPF })
	pfctlVPNCore = func(args []string, stdin string) ([]byte, error) {
		return []byte("pfctl failed token=" + secretPFToken), errors.New("pfctl exit 1")
	}
	writeRecoveryFixture(t, legacyFailClosedStatePathVPNCore, `{"enabled":true,"interfaces":["en0"],"entries":["192.0.2.10/32"],"token":"`+secretPFToken+`"}`)
	d.rearmFailClosedAtBoot()

	// Child lifecycle: addWithSlot with secretSlot must log monotonic numeric child_id (NEVER raw slot),
	// and proc_started MUST precede proc_exited.
	handle, err := d.children.addWithSlot(42424, false, "", secretSlot, "sing-box")
	if err != nil {
		t.Fatal(err)
	}
	d.children.remove(handle)
	d.children.remove(handle) // second remove must NOT emit duplicate proc_exited

	// Adopted child exit must fire at most once.
	oldProcID := processIdentityVPNCore
	t.Cleanup(func() { processIdentityVPNCore = oldProcID })
	startedAt := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	d.children.mu.Lock()
	d.children.nextID++
	adoptedID := d.children.nextID
	d.children.children["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] = childRecord{
		id:        adoptedID,
		slot:      secretSlot,
		kind:      "openconnect",
		pid:       52525,
		comm:      "openconnect",
		startTime: startedAt,
		adopted:   true,
	}
	if d.children.onEvent != nil {
		d.children.onEvent("proc_adopted", "openconnect", adoptedID, 52525, "")
	}
	d.children.mu.Unlock()
	processIdentityVPNCore = func(int) (string, time.Time, error) { return "unrelated", startedAt.Add(time.Hour), nil }
	d.children.mu.Lock()
	if d.children.verifyAdoptedLocked("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", d.children.children["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]) {
		t.Fatal("expected mismatched adopted child to fail verification")
	}
	d.children.mu.Unlock()
	d.children.remove("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") // must NOT emit a second proc_exited

	// WriteDaemonStartFailure must also emit valid closed-enum JSONL with zero raw errors.
	WriteDaemonStartFailure(&out, "invalid_args")
	WriteDaemonStartFailure(&out, "raw-untrusted-error-"+secretKey)

	d.flushLogs()
	raw := out.String()
	for _, secret := range []string{secretSlot, secretService, secretStdin, secretPFToken, secretKey, "raw-untrusted-error"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("audit log leaked forbidden string %q:\n%s", secret, raw)
		}
	}

	var lines []daemonAuditRecord
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if len(line)+1 > daemonAuditMaxLineBytes {
			t.Fatalf("audit line exceeded %d bytes: %d", daemonAuditMaxLineBytes, len(line)+1)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", line, err)
		}
		if _, hasSlot := m["slot"]; hasSlot {
			t.Fatalf("raw slot field must never be serialized: %s", line)
		}
		var rec daemonAuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, rec)
	}

	var startedIdx, exitedIdx, exitedCount, adoptedExitCount int
	startedIdx, exitedIdx = -1, -1
	for i, rec := range lines {
		if rec.Event == "proc_started" && rec.PID == 42424 {
			startedIdx = i
			if rec.ChildID == 0 {
				t.Fatalf("proc_started missing monotonic child_id: %+v", rec)
			}
		}
		if rec.Event == "proc_exited" && rec.PID == 42424 {
			exitedIdx = i
			exitedCount++
		}
		if rec.Event == "proc_exited" && rec.PID == 52525 {
			adoptedExitCount++
		}
	}
	if startedIdx < 0 || exitedIdx < 0 || startedIdx >= exitedIdx {
		t.Fatalf("expected proc_started before proc_exited, got started=%d exited=%d lines=%+v", startedIdx, exitedIdx, lines)
	}
	if exitedCount != 1 || adoptedExitCount != 1 {
		t.Fatalf("expected exactly 1 proc_exited per child, got spawned=%d adopted=%d", exitedCount, adoptedExitCount)
	}
}

func TestDaemonAuditLoggerNonBlockingOnStalledWriterAndRateLimitSuppression(t *testing.T) {
	t.Run("stalled writer never blocks emit and counts dropped", func(t *testing.T) {
		bw := &blockingWriter{block: make(chan struct{})}
		now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
		clk := func() time.Time {
			now = now.Add(50 * time.Millisecond) // keeps token bucket full so queue fills
			return now
		}
		logger := newDaemonAuditLogger(bw, clk)
		done := make(chan struct{})
		go func() {
			for i := 0; i < daemonAuditQueueCapacity+50; i++ {
				logger.emit(daemonAuditRecord{Event: "rpc", Action: "net.dns", OK: boolPtr(true)})
			}
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			close(bw.block)
			t.Fatal("emit blocked on stalled writer")
		}
		logger.mu.Lock()
		dropped := logger.dropped
		logger.mu.Unlock()
		close(bw.block)
		logger.close(daemonAuditDrainTimeout)
		if dropped == 0 {
			t.Fatal("expected dropped > 0 when audit queue saturated on stalled writer")
		}
	})

	t.Run("rate limit suppresses burst and reports suppressed count on next admitted line", func(t *testing.T) {
		var out syncBuffer
		cur := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
		var mu sync.Mutex
		logger := newDaemonAuditLogger(&out, func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return cur
		})
		defer logger.close(daemonAuditDrainTimeout)
		for i := 0; i < int(daemonAuditBurst)+15; i++ {
			logger.emit(daemonAuditRecord{Event: "rpc", Action: "net.dns", OK: boolPtr(true)})
		}
		mu.Lock()
		cur = cur.Add(time.Second)
		mu.Unlock()
		logger.emit(daemonAuditRecord{Event: "rpc", Action: "net.dns", OK: boolPtr(true)})
		logger.flush(daemonAuditDrainTimeout)

		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != int(daemonAuditBurst)+1 {
			t.Fatalf("expected %d lines (%d burst + 1 post-refill), got %d", int(daemonAuditBurst)+1, int(daemonAuditBurst), len(lines))
		}
		var last daemonAuditRecord
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
			t.Fatal(err)
		}
		if last.Suppressed != 15 {
			t.Fatalf("expected suppressed=15 on post-refill record, got %+v", last)
		}
	})

	t.Run("serve writes daemon_start, proc_reused, and daemon_stop to real os.Stderr with zero secrets", func(t *testing.T) {
		mockSingBox(t)
		fixture := newVerificationFixture(t)
		// Keep socket parent under os.TempDir() (0700 non-world-writable) with a short
		// name so privateSocketDir(cfg) stays well under macOS's 104-byte sun_path limit.
		shortBase, err := os.MkdirTemp("", "v*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortBase) })
		shortRoot, err := filepath.EvalSymlinks(shortBase)
		if err != nil {
			t.Fatal(err)
		}
		helperDir := filepath.Join(shortRoot, "h")
		if err := os.MkdirAll(helperDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := ServiceConfig{
			Label:      "test",
			PlistPath:  filepath.Join(shortRoot, "p.plist"),
			HelperDir:  helperDir,
			SocketPath: filepath.Join(shortRoot, "s.sock"),
			RuntimeDir: filepath.Join(shortRoot, "r"),
		}

		// Redirect real os.Stderr through a pipe and point defaultAuditOutputVPNCore at it.
		rPipe, wPipe, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		origStderr := os.Stderr
		origDefaultAudit := defaultAuditOutputVPNCore
		os.Stderr = wPipe
		defaultAuditOutputVPNCore = wPipe
		var captured bytes.Buffer
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			_, _ = io.Copy(&captured, rPipe)
		}()

		d := newServiceDaemon(cfg, os.Getuid(), os.Getgid())
		d.verify = func() error { return nil }
		d.peerUID = func(*net.UnixConn) (uint32, error) { return uint32(os.Getuid()), nil }
		d.socketVerification = fixture.dependencies
		withRPCServerIdentity(t, uint32(os.Getuid()), func(*net.UnixConn) (uint32, error) { return uint32(os.Getuid()), nil })

		serveErrCh := make(chan error, 1)
		go func() { serveErrCh <- d.serve() }()
		serveStopped := false
		t.Cleanup(func() {
			if !serveStopped {
				_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
				select {
				case <-serveErrCh:
				case <-time.After(3 * time.Second):
				}
			}
			os.Stderr = origStderr
			defaultAuditOutputVPNCore = origDefaultAudit
			_ = wPipe.Close()
			<-readDone
			_ = rPipe.Close()
		})

		// Wait until daemon is serving and ping succeeds.
		ready := false
		var lastPingErr error
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
			select {
			case serr := <-serveErrCh:
				serveStopped = true
				t.Fatalf("serve() exited before becoming ready: %v", serr)
			default:
			}
			if _, perr := call(cfg, Request{Action: "ping"}); perr == nil {
				ready = true
				break
			} else {
				lastPingErr = perr
			}
		}
		if !ready {
			t.Fatalf("serve() did not become ready (last ping err: %v)", lastPingErr)
		}

		// Ensure + reuse the same slot carrying a secret string (must NEVER appear on stderr!).
		const secretSlot = "slot:SECRET_SERVE_REUSE_12345"
		logPath := filepath.Join(shortRoot, "sb.log")
		res1, err := EnsureProcess(cfg, ProcEnsureRequest{Kind: "sing-box", Slot: secretSlot, ConfigJSON: []byte(`{}`)}, logPath)
		if err != nil || !res1.Running {
			t.Fatalf("first EnsureProcess: %+v %v", res1, err)
		}
		res2, err := EnsureProcess(cfg, ProcEnsureRequest{Kind: "sing-box", Slot: secretSlot, ConfigJSON: []byte(`{}`)}, logPath)
		if err != nil || res2.Handle != res1.Handle {
			t.Fatalf("reused EnsureProcess: %+v %v", res2, err)
		}
		if _, err := StopProcess(cfg, ProcStopRequest{Handle: res1.Handle}); err != nil {
			t.Fatalf("StopProcess: %v", err)
		}
		// Wait until the child exit-watcher goroutine completes removeBeforeReap
		// (establishing happens-before on childStatePathVPNCore before next subtest).
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(15 * time.Millisecond) {
			if procs, qerr := QueryProcessStatus(cfg, ProcStatusRequest{}); qerr == nil && len(procs) == 0 {
				break
			}
		}

		// Cleanly shut down serve() via SIGTERM to self (caught by serve's signal.Notify).
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		select {
		case serr := <-serveErrCh:
			serveStopped = true
			if serr != nil {
				t.Fatalf("serve() returned error: %v", serr)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("serve() did not exit after SIGTERM")
		}

		_ = wPipe.Close()
		<-readDone
		raw := captured.String()
		if strings.Contains(raw, secretSlot) {
			t.Fatalf("actual os.Stderr leaked secret slot:\n%s", raw)
		}
		for _, want := range []string{`"event":"daemon_start"`, `"event":"proc_started"`, `"event":"proc_reused"`, `"event":"daemon_stop"`} {
			if !strings.Contains(raw, want) {
				t.Fatalf("actual os.Stderr missing %s:\n%s", want, raw)
			}
		}

		// Also verify peer_rejected audit event on unauthorized peer UID.
		var rejOut syncBuffer
		dRej := newServiceDaemon(cfg, 501, 20)
		dRej.peerUID = func(*net.UnixConn) (uint32, error) { return 9999, nil }
		dRej.setAuditOutput(&rejOut, nil)
		sv, cl, err := unixSocketPairForTest(t)
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		dRej.acceptConnection(sv)
		dRej.flushLogs()
		dRej.closeAudit(daemonAuditDrainTimeout)
		if !strings.Contains(rejOut.String(), `"event":"peer_rejected"`) || !strings.Contains(rejOut.String(), `"err_code":"peer_unauthorized"`) {
			t.Fatalf("expected peer_rejected audit event, got:\n%s", rejOut.String())
		}
	})

	t.Run("adopted observation failures emit proc_observe_failed never proc_exited", func(t *testing.T) {
		var out syncBuffer
		d := newServiceDaemon(DefaultServiceConfig(), 501, 20)
		d.setAuditOutput(&out, nil)
		prevIdent := processIdentityVPNCore
		prevWatch := watchProcessExitVPNCore
		prevStore := childStatePathVPNCore
		t.Cleanup(func() {
			processIdentityVPNCore = prevIdent
			watchProcessExitVPNCore = prevWatch
			childStatePathVPNCore = prevStore
			d.closeAudit(daemonAuditDrainTimeout)
		})

		startedAt := time.Now().Add(-time.Minute).UTC()
		storePath := filepath.Join(resolvedTempDir(t), "children.json")
		childStatePathVPNCore = storePath
		hWatch := strings.Repeat("b", 48)
		hIdent := strings.Repeat("c", 48)
		raw, err := json.Marshal([]persistedChild{
			{Handle: hWatch, Slot: "s-watch", Kind: "sing-box", PID: 61001, Comm: "sing-box", StartTime: startedAt},
			{Handle: hIdent, Slot: "s-ident", Kind: "openconnect", PID: 61002, Comm: "openconnect", StartTime: startedAt},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(storePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		processIdentityVPNCore = func(pid int) (string, time.Time, error) {
			if pid == 61001 {
				return "sing-box", startedAt, nil
			}
			return "openconnect", startedAt, nil
		}
		watchProcessExitVPNCore = func(pid int, _ func()) error {
			if pid == 61001 {
				return errors.New("kqueue watch failed")
			}
			return nil
		}
		d.children.loadPersisted()
		// Now simulate unreadable identity (EPERM, not ESRCH) on the adopted child.
		processIdentityVPNCore = func(int) (string, time.Time, error) {
			return "", time.Time{}, syscall.EPERM
		}
		d.children.mu.Lock()
		if d.children.verifyAdoptedLocked(hIdent, d.children.children[hIdent]) {
			d.children.mu.Unlock()
			t.Fatal("expected EPERM adopted verification to return false")
		}
		d.children.mu.Unlock()
		d.flushLogs()
		d.closeAudit(daemonAuditDrainTimeout)
		logText := out.String()
		if strings.Contains(logText, `"event":"proc_exited"`) {
			t.Fatalf("observation failures must NOT emit proc_exited:\n%s", logText)
		}
		if !strings.Contains(logText, `"event":"proc_observe_failed"`) || !strings.Contains(logText, `"err_code":"watch_failed"`) || !strings.Contains(logText, `"err_code":"identity_error"`) {
			t.Fatalf("expected watch_failed and identity_error proc_observe_failed events:\n%s", logText)
		}
	})

	t.Run("spawned child watch failures emit proc_observe_failed never proc_exited", func(t *testing.T) {
		var out syncBuffer
		d := newServiceDaemon(DefaultServiceConfig(), 501, 20)
		d.setAuditOutput(&out, nil)
		prevWatchErr := watchProcessExitWithErrVPNCore
		t.Cleanup(func() {
			watchProcessExitWithErrVPNCore = prevWatchErr
			d.closeAudit(daemonAuditDrainTimeout)
		})

		// 1. Synchronous watch-registration failure on a spawned child.
		watchProcessExitWithErrVPNCore = func(int, func(), func(error)) error {
			return errors.New("kqueue register failed")
		}
		if _, _, err := d.startManagedChildWithSlot(exec.Command("/bin/sleep", "30"), false, "", "slot:spawn-watch-reg", func() {}, "sing-box"); err == nil {
			t.Fatal("expected startManagedChildWithSlot to fail on watch registration error")
		}

		// 2. Runtime non-EINTR watch error callback.
		runtimeErrFired := make(chan struct{})
		watchProcessExitWithErrVPNCore = func(_ int, _ func(), onErr func(error)) error {
			go func() {
				onErr(syscall.EBADF)
				close(runtimeErrFired)
			}()
			return nil
		}
		pid, _, err := d.startManagedChildWithSlot(exec.Command("/bin/sleep", "30"), false, "", "slot:spawn-watch-rt", func() {}, "sing-box")
		if err != nil {
			t.Fatalf("startManagedChildWithSlot(runtime err) = %v", err)
		}
		<-runtimeErrFired
		_ = syscall.Kill(pid, syscall.SIGKILL)

		d.flushLogs()
		d.closeAudit(daemonAuditDrainTimeout)
		logText := out.String()
		if strings.Contains(logText, `"event":"proc_exited"`) {
			t.Fatalf("watch failures must NEVER emit proc_exited:\n%s", logText)
		}
		if strings.Count(logText, `"event":"proc_observe_failed"`) < 2 || strings.Count(logText, `"err_code":"watch_failed"`) < 2 {
			t.Fatalf("expected 2 proc_observe_failed/watch_failed events:\n%s", logText)
		}
	})

	t.Run("concurrent reuse vs exit preserves per-child_id lifecycle ordering", func(t *testing.T) {
		var out syncBuffer
		d := newServiceDaemon(DefaultServiceConfig(), 501, 20)
		// Isolate ordering test from audit rate-limit suppression using an advancing test clock.
		var clkMu sync.Mutex
		clk := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
		d.setAuditOutput(&out, func() time.Time {
			clkMu.Lock()
			defer clkMu.Unlock()
			clk = clk.Add(100 * time.Millisecond)
			return clk
		})
		prevIdent := processIdentityVPNCore
		t.Cleanup(func() {
			processIdentityVPNCore = prevIdent
			d.closeAudit(daemonAuditDrainTimeout)
		})
		startedAt := time.Now().UTC()
		processIdentityVPNCore = func(int) (string, time.Time, error) { return "sing-box", startedAt, nil }

		const slot = "slot:concurrent-lifecycle"
		for round := 0; round < 20; round++ {
			handle, err := d.children.addWithSlot(70000+round, false, "", slot, "sing-box")
			if err != nil {
				t.Fatal(err)
			}
			// Guarantee at least one deterministic reuse alongside concurrent reuse-vs-exit races.
			if _, _, ok, reused := d.children.lookupOrReuseSlot(slot, "sing-box", false); !ok || !reused {
				t.Fatalf("round %d: expected deterministic reuse hit (ok=%v reused=%v) for slot %q", round, ok, reused, slot)
			}
			var wg sync.WaitGroup
			startGate := make(chan struct{})
			for g := 0; g < 4; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-startGate
					_, _, _, _ = d.children.lookupOrReuseSlot(slot, "sing-box", false)
				}()
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startGate
				d.children.remove(handle)
			}()
			close(startGate)
			wg.Wait()
		}
		d.flushLogs()
		d.closeAudit(daemonAuditDrainTimeout)

		seenStart := map[uint64]bool{}
		seenExit := map[uint64]bool{}
		reuseByChild := map[uint64]int{}
		for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var rec daemonAuditRecord
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("invalid JSONL %q: %v", line, err)
			}
			switch rec.Event {
			case "proc_started":
				seenStart[rec.ChildID] = true
			case "proc_reused":
				reuseByChild[rec.ChildID]++
				if !seenStart[rec.ChildID] {
					t.Fatalf("proc_reused before proc_started for child_id=%d", rec.ChildID)
				}
				if seenExit[rec.ChildID] {
					t.Fatalf("proc_reused emitted AFTER proc_exited for child_id=%d", rec.ChildID)
				}
			case "proc_exited":
				if !seenStart[rec.ChildID] {
					t.Fatalf("proc_exited before proc_started for child_id=%d", rec.ChildID)
				}
				seenExit[rec.ChildID] = true
			}
		}
		if len(seenStart) != 20 || len(seenExit) != 20 {
			t.Fatalf("expected 20 started and 20 exited child_ids, got %d / %d", len(seenStart), len(seenExit))
		}
		for id := range seenStart {
			if reuseByChild[id] < 1 {
				t.Fatalf("child_id=%d had %d ordered proc_reused events, want >= 1", id, reuseByChild[id])
			}
		}
	})
}

func unixSocketPairForTest(t *testing.T) (*net.UnixConn, *net.UnixConn, error) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "vc-pair-*")
	if err != nil {
		return nil, nil, err
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "p.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return nil, nil, err
	}
	defer ln.Close()
	clCh := make(chan *net.UnixConn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, derr := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
		if derr != nil {
			errCh <- derr
			return
		}
		clCh <- c
	}()
	sv, err := ln.AcceptUnix()
	if err != nil {
		return nil, nil, err
	}
	select {
	case cerr := <-errCh:
		_ = sv.Close()
		return nil, nil, cerr
	case cl := <-clCh:
		return sv, cl, nil
	}
}
