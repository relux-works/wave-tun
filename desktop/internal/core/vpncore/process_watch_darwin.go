//go:build darwin

package vpncore

import (
	"fmt"

	"golang.org/x/sys/unix"
)

var (
	watchProcessExitVPNCore        = watchProcessExit
	watchProcessExitWithErrVPNCore = watchProcessExitWithErr
)

func watchProcessExit(pid int, exited func()) error {
	return watchProcessExitKqueue(pid, exited, nil)
}

func watchProcessExitWithErr(pid int, exited func(), onErr func(error)) error {
	if fmt.Sprintf("%p", watchProcessExitVPNCore) != fmt.Sprintf("%p", watchProcessExit) {
		return watchProcessExitVPNCore(pid, exited)
	}
	return watchProcessExitKqueue(pid, exited, onErr)
}

func watchProcessExitKqueue(pid int, exited func(), onErr func(error)) error {
	kqueue, err := unix.Kqueue()
	if err != nil {
		return err
	}
	event := unix.Kevent_t{
		Ident:  uint64(pid),
		Filter: unix.EVFILT_PROC,
		Flags:  unix.EV_ADD | unix.EV_ONESHOT,
		Fflags: unix.NOTE_EXIT,
	}
	if _, err := unix.Kevent(kqueue, []unix.Kevent_t{event}, nil, nil); err != nil {
		_ = unix.Close(kqueue)
		return fmt.Errorf("register EVFILT_PROC NOTE_EXIT: %w", err)
	}
	go func() {
		defer unix.Close(kqueue)
		events := make([]unix.Kevent_t, 1)
		for {
			n, err := unix.Kevent(kqueue, nil, events, nil)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				if onErr != nil {
					onErr(err)
				}
				return
			}
			if n > 0 {
				exited()
				return
			}
		}
	}()
	return nil
}
