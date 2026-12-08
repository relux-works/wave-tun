package vpncore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestChildrenStorePersistAdoptVerifyAndSignalAll(t *testing.T) {
	root := resolvedTempDir(t)
	statePath := filepath.Join(root, "children.json")
	oldPath, oldIdent, oldSig, oldPGID, oldWatch := childStatePathVPNCore, processIdentityVPNCore, signalPIDVPNCore, getPGIDVPNCore, watchProcessExitVPNCore
	t.Cleanup(func() {
		childStatePathVPNCore, processIdentityVPNCore, signalPIDVPNCore, getPGIDVPNCore, watchProcessExitVPNCore = oldPath, oldIdent, oldSig, oldPGID, oldWatch
	})
	childStatePathVPNCore = statePath
	started := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

	identities := map[int]struct {
		comm  string
		start time.Time
	}{
		1001: {"sing-box", started},
		1002: {"openconnect", started.Add(time.Second)},
		1003: {"some-reused-daemon", started.Add(time.Hour)}, // reused PID!
	}
	processIdentityVPNCore = func(pid int) (string, time.Time, error) {
		if id, ok := identities[pid]; ok {
			return id.comm, id.start, nil
		}
		return "", time.Time{}, syscall.ESRCH
	}
	getPGIDVPNCore = func(pid int) (int, error) { return pid, nil }
	watchProcessExitVPNCore = func(int, func()) error { return nil }

	var signaled []int
	signalPIDVPNCore = func(pid int, sig syscall.Signal) error {
		signaled = append(signaled, pid)
		return nil
	}

	// Write a persisted children.json with 2 valid tunnels + 1 reused PID.
	h1 := "000000000000000000000000000000000000000000000001"
	h2 := "000000000000000000000000000000000000000000000002"
	h3 := "000000000000000000000000000000000000000000000003"
	entries := []persistedChild{
		{Handle: h1, Slot: "egress", Kind: "sing-box", PID: 1001, PGID: 1001, SetPGID: true, Comm: "sing-box", StartTime: started, StartedAt: started},
		{Handle: h2, Slot: "overlay", Kind: "openconnect", PID: 1002, PGID: 1002, Comm: "openconnect", StartTime: started.Add(time.Second), StartedAt: started},
		{Handle: h3, Slot: "stale", Kind: "sing-box", PID: 1003, PGID: 1003, Comm: "sing-box", StartTime: started, StartedAt: started},
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeStateFile(statePath, raw); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(statePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("children.json mode = %v, err = %v; want 0600", info, err)
	}

	reg := newChildRegistry()
	reg.loadPersisted()
	status := reg.status(ProcStatusRequest{})
	if len(status) != 2 {
		t.Fatalf("adopted status len = %d, want 2 (%+v)", len(status), status)
	}

	// Simulate PID reuse AFTER adoption before signaling h2.
	identities[1002] = struct {
		comm  string
		start time.Time
	}{"unrelated", started.Add(2 * time.Hour)}

	// Also add a non-tunnel child (tcpdump) — signalAllTunnels MUST NOT touch it.
	reg.mu.Lock()
	reg.children["000000000000000000000000000000000000000000000004"] = childRecord{kind: "tcpdump", pid: 2001, comm: "tcpdump", startTime: started, adopted: true}
	reg.mu.Unlock()

	if err := reg.signalAllTunnels(syscall.SIGTERM); err != nil {
		t.Fatalf("signalAllTunnels() = %v", err)
	}
	// Only -1001 (SetPGID=true) should be signaled; 1002 was reused, 1003 was pruned on load, 2001 is tcpdump.
	if !slices.Equal(signaled, []int{-1001}) {
		t.Fatalf("signaled = %v, want [-1001]", signaled)
	}
	// Verify pruned children.json no longer contains h3 or reused h2.
	afterRaw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var after []persistedChild
	if err := json.Unmarshal(afterRaw, &after); err != nil || len(after) != 1 || after[0].Handle != h1 {
		t.Fatalf("persisted after prune = %+v (err=%v), want only h1", after, err)
	}
}
