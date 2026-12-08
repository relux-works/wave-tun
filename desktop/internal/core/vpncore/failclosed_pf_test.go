package vpncore

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLeanFailClosedApplyStatusClearAndBootRearm(t *testing.T) {
	root := resolvedTempDir(t)
	statePath := filepath.Join(root, "failclosed.json")
	oldPath, oldPF, oldIfs := legacyFailClosedStatePathVPNCore, pfctlVPNCore, netInterfacesVPNCore
	t.Cleanup(func() {
		legacyFailClosedStatePathVPNCore, pfctlVPNCore, netInterfacesVPNCore = oldPath, oldPF, oldIfs
	})
	legacyFailClosedStatePathVPNCore = statePath
	netInterfacesVPNCore = func() ([]net.Interface, error) {
		return []net.Interface{{Name: "lo0"}, {Name: "en0"}, {Name: "en1"}, {Name: "utun4"}, {Name: "bridge0"}}, nil
	}

	var calls [][]string
	var anchorStdin, tableStdin string
	anchorLoaded, pfEnabled := false, true
	pfctlVPNCore = func(args []string, stdin string) ([]byte, error) {
		calls = append(calls, slices.Clone(args))
		switch {
		case slices.Contains(args, "-f") && !slices.Contains(args, "-t"):
			anchorStdin = stdin
			anchorLoaded = true
			return nil, nil
		case slices.Contains(args, "-T") && slices.Contains(args, "replace"):
			tableStdin = stdin
			return nil, nil
		case slices.Contains(args, "-T") && slices.Contains(args, "show"):
			if anchorLoaded {
				return []byte(tableStdin), nil
			}
			return nil, nil
		case slices.Equal(args, []string{"-s", "info"}):
			if pfEnabled {
				return []byte("Status: Enabled for 0 days\n"), nil
			}
			return []byte("Status: Disabled\n"), nil
		case slices.Equal(args, []string{"-E"}):
			pfEnabled = true
			return []byte("pf enabled\nToken : 987654321\n"), nil
		case slices.Contains(args, "-sr"):
			if anchorLoaded {
				return []byte("block return out quick on en0 to <failclosed>\n"), nil
			}
			return nil, nil
		case slices.Contains(args, "-F"):
			anchorLoaded = false
			tableStdin = ""
			return nil, nil
		case len(args) == 2 && args[0] == "-X":
			return nil, nil
		}
		return nil, nil
	}

	d := newMaintenanceTestDaemon(t)
	st, err := d.applyFailClosed(nil, []string{"104.18.32.47", "160.79.104.0/23"})
	if err != nil {
		t.Fatalf("applyFailClosed() = %v", err)
	}
	if !st.Enabled || !st.AnchorLoaded || st.Entries != 2 {
		t.Fatalf("unexpected status: %+v", st)
	}
	// CRITICAL: MUST use `block return`, NEVER `block drop`, NEVER `user`, NEVER `utun*` or `lo0`.
	if !strings.Contains(anchorStdin, "block return out quick on { bridge0 en0 en1 } to <failclosed>") {
		t.Fatalf("anchor rules wrong: %q", anchorStdin)
	}
	for _, forbidden := range []string{"block drop", "user ", "utun", "lo0"} {
		if strings.Contains(anchorStdin, forbidden) {
			t.Fatalf("anchor rules contain forbidden %q: %q", forbidden, anchorStdin)
		}
	}
	if !strings.Contains(tableStdin, "104.18.32.47/32") || !strings.Contains(tableStdin, "160.79.104.0/23") {
		t.Fatalf("table stdin missing entries: %q", tableStdin)
	}
	if info, err := os.Stat(statePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("failclosed.json perm = %v err=%v, want 0600", info, err)
	}

	got := d.failClosedStatus()
	if !got.Enabled || !got.AnchorLoaded || got.Entries != 2 {
		t.Fatalf("failClosedStatus() = %+v", got)
	}

	// Boot re-arm upgrades legacy `table` JSON format cleanly into `block return` anchor.
	if err := writeStateFile(statePath, []byte(`{"enabled":true,"interfaces":["en0"],"table":["104.18.32.47/32"],"token":"987654321"}`)); err != nil {
		t.Fatal(err)
	}
	anchorLoaded = false
	anchorStdin = ""
	d.rearmFailClosedAtBoot()
	if !anchorLoaded || !strings.Contains(anchorStdin, "block return out quick") {
		t.Fatalf("boot re-arm failed to load block return anchor: loaded=%t rules=%q", anchorLoaded, anchorStdin)
	}

	// Clear flushes anchor, releases token, removes state file — even if failclosed.json is corrupt!
	if err := os.WriteFile(statePath, []byte(`{"enabled":true,"token":"987654321",CORRUPT`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.clearFailClosed(); err != nil {
		t.Fatalf("clearFailClosed(corrupt) = %v", err)
	}
	if anchorLoaded {
		t.Fatal("anchor still loaded after clear")
	}
	if _, err := os.Lstat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("corrupt failclosed.json still present after clear: %v", err)
	}

	// Verify 4096 IPv6 entries fit cleanly within maxRecoveryBytes (256 KiB).
	big := make([]string, 4096)
	for i := range big {
		big[i] = fmt.Sprintf("2001:4860:4860:1111:2222:3333::%x/128", i+1)
	}
	if st, err := d.applyFailClosed(nil, big); err != nil || st.Entries != 4096 {
		t.Fatalf("applyFailClosed(4096 IPv6) = %+v, %v", st, err)
	}
	if got := d.failClosedStatus(); !got.AnchorLoaded || got.Entries != 4096 {
		t.Fatalf("failClosedStatus(4096 IPv6) = %+v", got)
	}
	pfEnabled = false
	if got := d.failClosedStatus(); got.AnchorLoaded {
		t.Fatalf("failClosedStatus must report AnchorLoaded=false when PF disabled: %+v", got)
	}
}

func TestLeanFailClosedRejectsUnsafeInterfacesAndPrefixes(t *testing.T) {
	d := newMaintenanceTestDaemon(t)
	if _, err := d.applyFailClosed([]string{"utun4"}, []string{"104.18.32.47"}); err == nil {
		t.Fatal("accepted utun4 interface")
	}
	if _, err := d.applyFailClosed([]string{"lo0"}, []string{"104.18.32.47"}); err == nil {
		t.Fatal("accepted lo0 interface")
	}
	for _, bad := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "100.64.0.1", "0.0.0.0/0", "1.0.0.0/7", "2001:db8::/16", "not-an-ip"} {
		if _, err := normalizeFailClosedEntries([]string{bad}); err == nil {
			t.Fatalf("accepted unsafe fail_closed entry %q", bad)
		}
	}
	if _, err := normalizeFailClosedEntries(nil); err == nil {
		t.Fatal("accepted empty entries")
	}
}
