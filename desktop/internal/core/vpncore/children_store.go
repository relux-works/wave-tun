package vpncore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/processidentity"
)

const defaultChildStatePathVPNCore = "/Library/Application Support/works.relux.vpn-core/children.json"

var (
	childStatePathVPNCore  = defaultChildStatePathVPNCore
	processIdentityVPNCore = processidentity.Read
	signalPIDVPNCore       = syscall.Kill
	getPGIDVPNCore         = syscall.Getpgid
)

type persistedChild struct {
	Handle    string    `json:"handle"`
	Slot      string    `json:"slot,omitempty"`
	Kind      string    `json:"kind"`
	PID       int       `json:"pid"`
	PGID      int       `json:"pgid"`
	SetPGID   bool      `json:"set_pgid,omitempty"`
	Comm      string    `json:"comm"`
	StartTime time.Time `json:"start_time"`
	StartedAt time.Time `json:"started_at"`
}

func (r *childRegistry) persistPathActive() string {
	if childStatePathVPNCore == "" || (childStatePathVPNCore == defaultChildStatePathVPNCore && os.Geteuid() != 0) {
		return ""
	}
	return childStatePathVPNCore
}

func writeStateFile(path string, data []byte) error {
	if len(data) == 0 {
		return removeStateFile(path)
	}
	if err := checkStatePath(path); err != nil {
		return err
	}
	if len(data) > maxRecoveryBytes {
		return fmt.Errorf("%s exceeds %d bytes", path, maxRecoveryBytes)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if err = errors.Join(werr, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func (r *childRegistry) persistLocked() {
	path := r.persistPathActive()
	if path == "" {
		return
	}
	var list []persistedChild
	for handle, c := range r.children {
		if (c.kind == "sing-box" || c.kind == "openconnect") && c.comm != "" && !c.startTime.IsZero() {
			list = append(list, persistedChild{handle, c.slot, c.kind, c.pid, c.pgid, c.setPGID, c.comm, c.startTime, c.startedAt})
		}
	}
	if len(list) == 0 {
		_ = removeStateFile(path)
		return
	}
	if data, err := json.Marshal(list); err == nil {
		_ = writeStateFile(path, data)
	}
}

// loadPersisted re-adopts live sing-box/openconnect children across vpn-core
// restarts only when PID + comm + kernel start time match verbatim.
func (r *childRegistry) loadPersisted() {
	path := r.persistPathActive()
	if path == "" {
		return
	}
	raw, err := readStateFileStrict(path, 0o077)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && r.onEvent != nil {
			r.onEvent("children_load_failed", "", 0, 0, classifyAuditErrCode(err))
		}
		return
	}
	var list []persistedChild
	if err := json.Unmarshal(raw, &list); err != nil {
		if r.onEvent != nil {
			r.onEvent("children_load_failed", "", 0, 0, "state_error")
		}
		_ = removeStateFile(path)
		return
	}
	pruned := false
	for _, e := range list {
		if !handlePatternVPNCore.MatchString(e.Handle) || e.PID <= 0 || (e.Kind != "sing-box" && e.Kind != "openconnect") || e.Comm == "" || e.StartTime.IsZero() {
			pruned = true
			continue
		}
		comm, started, err := processIdentityVPNCore(e.PID)
		if err != nil || !processidentity.Matches(comm, started, e.Comm, e.StartTime, "") {
			pruned = true
			continue
		}
		r.mu.Lock()
		r.nextID++
		id := r.nextID
		r.children[e.Handle] = childRecord{id: id, slot: e.Slot, startedAt: e.StartedAt, kind: e.Kind, pid: e.PID, pgid: e.PGID, setPGID: e.SetPGID, comm: e.Comm, startTime: e.StartTime, adopted: true}
		if r.onEvent != nil {
			r.onEvent("proc_adopted", e.Kind, id, e.PID, "")
		}
		r.mu.Unlock()
		handle := e.Handle
		if err := watchProcessExitWithErrVPNCore(e.PID, func() { r.remove(handle) }, func(error) {
			r.removeWithEvent(handle, "proc_observe_failed", "watch_failed")
		}); err != nil {
			r.removeWithEvent(handle, "proc_observe_failed", "watch_failed")
			pruned = true
		}
	}
	if pruned {
		r.mu.Lock()
		r.persistLocked()
		r.mu.Unlock()
	}
}

func isAdoptedProcessExited(pid int, err error) bool {
	if errors.Is(err, syscall.ESRCH) {
		return true
	}
	if errors.Is(err, syscall.EIO) {
		if serr := signalPIDVPNCore(pid, 0); errors.Is(serr, syscall.ESRCH) {
			return true
		}
	}
	return false
}

func (r *childRegistry) verifyAdoptedLocked(handle string, child childRecord) bool {
	comm, started, err := processIdentityVPNCore(child.pid)
	if err == nil && processidentity.Matches(comm, started, child.comm, child.startTime, "") {
		return true
	}
	delete(r.children, handle)
	r.persistLocked()
	if r.onEvent != nil {
		if err == nil || isAdoptedProcessExited(child.pid, err) {
			r.onEvent("proc_exited", child.kind, child.id, child.pid, "")
		} else {
			r.onEvent("proc_observe_failed", child.kind, child.id, child.pid, "identity_error")
		}
	}
	return false
}

func (r *childRegistry) signalAllTunnels(sig syscall.Signal) error {
	r.mu.Lock()
	var handles []string
	for h, c := range r.children {
		if c.kind == "sing-box" || c.kind == "openconnect" {
			handles = append(handles, h)
		}
	}
	r.mu.Unlock()
	var errs []error
	for _, h := range handles {
		if _, err := r.signal(h, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
