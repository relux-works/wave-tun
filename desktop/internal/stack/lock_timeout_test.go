package stack

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLockStateTimesOutWhenContended(t *testing.T) {
	path := filepath.Join(t.TempDir(), "active-stack.json")
	unlock, err := lockState(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	oldTimeout := stackLockTimeout
	stackLockTimeout = 80 * time.Millisecond
	t.Cleanup(func() { stackLockTimeout = oldTimeout })

	start := time.Now()
	_, err = lockState(context.Background(), path)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected bounded lock timeout error, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("contended lock took too long: %s", time.Since(start))
	}
}
