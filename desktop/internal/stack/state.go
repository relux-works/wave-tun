package stack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type ActiveStackState struct {
	Version   int
	Members   []MemberState
	UpdatedAt time.Time
}

var stackLockTimeout = 5 * time.Second

// lockState holds the same stable inode across atomic state-file renames. The
// lock spans inspection, effects and publication, including across processes.
func lockState(ctx context.Context, path string) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	lockCtx, cancel := context.WithTimeout(ctx, stackLockTimeout)
	defer cancel()
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, err
		}
		select {
		case <-lockCtx.Done():
			_ = f.Close()
			if errors.Is(lockCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				return nil, fmt.Errorf("timed out waiting %s for %s.lock", stackLockTimeout, filepath.Base(path))
			}
			return nil, lockCtx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func readState(path string) (ActiveStackState, error) {
	if path == "" {
		return ActiveStackState{Version: 1}, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ActiveStackState{Version: 1}, nil
	}
	if err != nil {
		return ActiveStackState{}, err
	}
	var state ActiveStackState
	if err := json.Unmarshal(data, &state); err != nil {
		return state, err
	}
	if state.Version != 1 {
		return state, fmt.Errorf("unsupported active stack state version %d", state.Version)
	}
	return state, nil
}
func writeState(path string, state ActiveStackState) error {
	if path == "" {
		return nil
	}
	state.Version, state.UpdatedAt = 1, time.Now().UTC()
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".stack-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func removeState(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// WithStateLock holds the active-stack flock for path while fn runs so
// destructive cleanup and stack activation serialize on the same lock inode.
func WithStateLock(ctx context.Context, path string, fn func() error) error {
	if path == "" {
		return fn()
	}
	unlock, err := lockState(ctx, path)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// StateHasActiveOrUpdatedMembersLocked reports whether the persisted
// active-stack state at path tracks any active member or was updated after
// since while the caller ALREADY holds WithStateLock on path. Retained
// inactive members written before since return false so idle host restoration
// is not suppressed. Unreadable or malformed state fails closed.
func StateHasActiveOrUpdatedMembersLocked(path string, since time.Time) (bool, error) {
	if path == "" {
		return false, nil
	}
	state, err := readState(path)
	if err != nil {
		return true, err
	}
	for _, m := range state.Members {
		if m.Active {
			return true, nil
		}
	}
	return len(state.Members) > 0 && state.UpdatedAt.After(since), nil
}

// RemoveStateLocked validates and conditionally unlinks path while the caller
// ALREADY holds WithStateLock on path. Malformed or unsupported-version state
// files fail closed and are not removed.
func RemoveStateLocked(path string, allow func(ActiveStackState) bool) error {
	if path == "" {
		return nil
	}
	if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
		return nil
	}
	state, err := readState(path)
	if err != nil {
		return err
	}
	if allow != nil && !allow(state) {
		return nil
	}
	return removeState(path)
}

// RemoveStateUnderLock acquires the active-stack flock, reads and validates the
// current state, invokes allow(state) while holding the lock, and unlinks the
// state file (never its .lock companion) only when allow returns true.
// Malformed or unsupported-version state files fail closed and are not removed.
func RemoveStateUnderLock(ctx context.Context, path string, allow func(ActiveStackState) bool) error {
	return WithStateLock(ctx, path, func() error {
		return RemoveStateLocked(path, allow)
	})
}
