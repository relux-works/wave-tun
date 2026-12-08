package awg

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestMonitorHandshakesActiveRecoveryAndBoundedExit(t *testing.T) {
	prevPoll, prevInit, prevStale, prevGrace, prevNow := handshakePollInterval, handshakeTimeoutWindow, handshakeStaleAfter, handshakeRecoverGrace, handshakeNow
	t.Cleanup(func() {
		handshakePollInterval, handshakeTimeoutWindow, handshakeStaleAfter, handshakeRecoverGrace, handshakeNow = prevPoll, prevInit, prevStale, prevGrace, prevNow
	})
	handshakePollInterval = 5 * time.Millisecond
	handshakeTimeoutWindow = 10 * time.Second
	handshakeStaleAfter = 180 * time.Second
	handshakeRecoverGrace = 20 * time.Second

	t.Run("recovers after stale rebind and resets counter", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Unix(1_700_000_000, 0)
		ipcState := "last_handshake_time_sec=" + strconv.FormatInt(now.Unix(), 10) + "\n"
		recovers, unrecovered := 0, 0
		handshakeNow = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			monitorHandshakes(ctx, func() (string, error) {
				mu.Lock()
				defer mu.Unlock()
				return ipcState, nil
			}, true, func(string) {}, func() error {
				mu.Lock()
				recovers++
				ipcState = "last_handshake_time_sec=" + strconv.FormatInt(now.Unix(), 10) + "\n"
				mu.Unlock()
				return nil
			}, func() {
				mu.Lock()
				unrecovered++
				mu.Unlock()
			})
		}()
		t.Cleanup(func() { cancel(); <-done })

		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		now = now.Add(200 * time.Second)
		mu.Unlock()

		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			r, u := recovers, unrecovered
			mu.Unlock()
			if r >= 1 {
				if u != 0 {
					t.Fatalf("unexpected unrecovered exit after successful recovery")
				}
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("expected active recovery callback on stale handshake")
	})

	t.Run("exits cleanly after bounded failed recoveries", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Unix(1_700_000_000, 0)
		ipcState := "last_handshake_time_sec=" + strconv.FormatInt(now.Unix(), 10) + "\n"
		recovers := 0
		exited := make(chan struct{}, 1)
		handshakeNow = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			monitorHandshakes(ctx, func() (string, error) {
				mu.Lock()
				defer mu.Unlock()
				return ipcState, nil
			}, true, func(string) {}, func() error {
				mu.Lock()
				recovers++
				now = now.Add(25 * time.Second)
				mu.Unlock()
				return nil
			}, func() {
				select {
				case exited <- struct{}{}:
				default:
				}
				cancel()
			})
		}()
		t.Cleanup(func() { cancel(); <-done })

		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		now = now.Add(200 * time.Second)
		mu.Unlock()

		select {
		case <-exited:
		case <-time.After(time.Second):
			t.Fatalf("expected bounded clean exit after unrecovered stale handshake (recovers=%d)", recovers)
		}
		mu.Lock()
		defer mu.Unlock()
		if recovers != handshakeMaxRecoverAttempts {
			t.Fatalf("recovers = %d, want %d", recovers, handshakeMaxRecoverAttempts)
		}
	})
}
