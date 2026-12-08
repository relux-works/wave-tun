package openconnect

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
)

func TestOrphanCleanupCiscoStateControls(t *testing.T) {
	// Proves timeout/exec errors allow marked-artifact cleanup with one state probe; connected Cisco prevents cleanup;
	// absent artifacts skip both cleanup and the Cisco probe. Unrelated files are preserved in every case.
	for _, tc := range []struct {
		name      string
		state     State
		err       error
		marker    string
		wantClean bool
		wantProbe int
	}{
		{"timeout", StateUnknown, errors.New("vpn state timed out after 5s"), "# Added by openconnect-tun DNS shim", true, 1},
		{"exec_error", StateUnknown, errors.New("running vpn state: executable failed"), "# Added by openconnect-tun public bypass", true, 1},
		{"connected", StateConnected, nil, "# Added by openconnect-tun DNS shim", false, 1},
		{"no_artifacts", StateUnknown, errors.New("vpn state timed out after 5s"), "", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cacheDir, resolverDir := resolverHistoryForTest(t, "corp.example.invalid")
			resolverPath := filepath.Join(resolverDir, "corp.example.invalid")
			if tc.marker != "" {
				if err := os.WriteFile(resolverPath, []byte(tc.marker+"\nnameserver 192.0.2.53\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			unrelatedPath := filepath.Join(resolverDir, "unrelated.test")
			const unrelated = "# Managed elsewhere\nnameserver 198.51.100.53\n"
			if err := os.WriteFile(unrelatedPath, []byte(unrelated), 0o600); err != nil {
				t.Fatal(err)
			}
			previousState := detectStateOpenConnect
			previousAvailable := vpnCoreAvailableOpenConnect
			previousCleanup, previousExec := vpnCoreCleanupResolversOpenConnect, execCommandOpenConnect
			t.Cleanup(func() {
				detectStateOpenConnect = previousState
				vpnCoreAvailableOpenConnect = previousAvailable
				vpnCoreCleanupResolversOpenConnect, execCommandOpenConnect = previousCleanup, previousExec
			})
			stateCalls, cleanupCalls := 0, 0
			detectStateOpenConnect = func() (State, string, error) {
				stateCalls++
				return tc.state, "/fake/cisco/vpn", tc.err
			}
			vpnCoreAvailableOpenConnect = func(vpncore.ServiceConfig) bool { return true }
			vpnCoreCleanupResolversOpenConnect = func(vpncore.ServiceConfig) error {
				cleanupCalls++
				return os.Remove(resolverPath)
			}
			execCommandOpenConnect = func(name string, args ...string) *exec.Cmd {
				t.Fatalf("unexpected cleanup command: %s %q", name, args)
				return nil
			}
			cleaned, err := cleanupOrphanedResolverState(cacheDir)
			wantCalls := 0
			if tc.wantClean {
				wantCalls = 1
			}
			if err != nil || cleaned != tc.wantClean || cleanupCalls != wantCalls || stateCalls != tc.wantProbe {
				t.Fatalf("cleaned=%t err=%v cleanup calls=%d state calls=%d; want cleaned=%t cleanup calls=%d state calls=%d", cleaned, err, cleanupCalls, stateCalls, tc.wantClean, wantCalls, tc.wantProbe)
			}
			_, statErr := os.Stat(resolverPath)
			wantPresent := tc.marker != "" && !tc.wantClean
			if (wantPresent && statErr != nil) || (!wantPresent && !errors.Is(statErr, os.ErrNotExist)) {
				t.Fatalf("resolver present=%t: stat error=%v", wantPresent, statErr)
			}
			raw, err := os.ReadFile(unrelatedPath)
			if err != nil || string(raw) != unrelated {
				t.Fatalf("unrelated resolver changed: %q, err=%v", raw, err)
			}
		})
	}
}
