package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
)

func TestFailClosedCLIOnOffStatusAndOfflineCacheMerge(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	// Legacy config fields (`when`, `allowed_tunnels`, `catalog`, `rules`) MUST be silently tolerated.
	cfg.FailClosed = json.RawMessage(`{
		"enabled": true,
		"allowed_tunnels": ["amnezia/us"],
		"services": [{"name":"codex","when":"hasSuffix(\"openai.com\")"}, "claude", "google", "antigravity"],
		"hosts": ["custom.example"],
		"cidrs": ["198.51.100.0/24"],
		"rules": [{"name":"legacy","when":"hasSuffix(\"x.example\")"}]
	}`)
	if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	oldLookup, oldApply, oldClear, oldStatus := failClosedLookupCLI, failClosedApplyCLI, failClosedClearCLI, failClosedStatusCLI
	t.Cleanup(func() {
		failClosedLookupCLI, failClosedApplyCLI, failClosedClearCLI, failClosedStatusCLI = oldLookup, oldApply, oldClear, oldStatus
	})

	online := true
	failClosedLookupCLI = func(_ context.Context, _ string, host string) ([]netip.Addr, error) {
		if !online {
			return nil, errors.New("offline")
		}
		if host == "api.openai.com" {
			return []netip.Addr{netip.MustParseAddr("104.18.32.47"), netip.MustParseAddr("127.0.0.1")}, nil
		}
		if host == "custom.example" {
			return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
		}
		return nil, nil
	}
	var applied []string
	armed := false
	failClosedApplyCLI = func(_ vpncore.ServiceConfig, _ []string, entries []string) error {
		applied = slices.Clone(entries)
		armed = true
		return nil
	}
	failClosedClearCLI = func(vpncore.ServiceConfig) error { armed = false; applied = nil; return nil }
	failClosedStatusCLI = func(vpncore.ServiceConfig) (vpncore.FailClosedStatus, error) {
		return vpncore.FailClosedStatus{Enabled: armed, Entries: len(applied), AnchorLoaded: armed}, nil
	}

	// 1. `wave-tun failclosed on --config ...` resolves + caches + applies (ignoring private 127.0.0.1).
	var out, errb bytes.Buffer
	if code := New(&out, &errb).Run([]string{"failclosed", "on", "--config", cfgPath}); code != 0 {
		t.Fatalf("failclosed on exit=%d out=%q err=%q", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "armed (block return") {
		t.Fatalf("unexpected output: %q", out.String())
	}
	for _, want := range []string{"104.18.32.47/32", "160.79.104.0/23", "198.51.100.0/24", "203.0.113.9/32"} {
		if !slices.Contains(applied, want) {
			t.Fatalf("applied missing %s: %v", want, applied)
		}
	}
	if slices.Contains(applied, "127.0.0.1/32") {
		t.Fatalf("private loopback leaked into fail_closed table: %v", applied)
	}
	cachePath := filepath.Join(cfg.CacheDir, "failclosed-cache.json")
	if info, err := os.Stat(cachePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("cache perm = %v err=%v, want 0600", info, err)
	}

	// 2. Offline `guard apply` MUST merge cached entries and never empty the table.
	online = false
	applied = nil
	out.Reset()
	if code := New(&out, &errb).Run([]string{"guard", "--config", cfgPath, "apply"}); code != 0 {
		t.Fatalf("offline guard apply failed: code=%d err=%q", code, errb.String())
	}
	if !slices.Contains(applied, "104.18.32.47/32") || !slices.Contains(applied, "203.0.113.9/32") {
		t.Fatalf("offline apply lost cached entries: %v", applied)
	}

	// 3. `status` reports armed, degraded when saved_enabled=true & anchor_loaded=false, and `off` clears cleanly.
	out.Reset()
	if code := New(&out, &errb).Run([]string{"failclosed", "status", "--config", cfgPath}); code != 0 || !strings.Contains(out.String(), "armed (block return") {
		t.Fatalf("status failed: code=%d out=%q err=%q", code, out.String(), errb.String())
	}
	failClosedStatusCLI = func(vpncore.ServiceConfig) (vpncore.FailClosedStatus, error) {
		return vpncore.FailClosedStatus{Enabled: true, Entries: 2, AnchorLoaded: false}, nil
	}
	out.Reset()
	if code := New(&out, &errb).Run([]string{"failclosed", "status"}); code != 0 || !strings.Contains(out.String(), "degraded") || strings.Contains(out.String(), "armed") {
		t.Fatalf("degraded status wrong: code=%d out=%q err=%q", code, out.String(), errb.String())
	}
	out.Reset()
	if code := New(&out, &errb).Run([]string{"failclosed", "off"}); code != 0 || !strings.Contains(out.String(), "fail_closed: off") {
		t.Fatalf("off failed: code=%d out=%q err=%q", code, out.String(), errb.String())
	}

	// 4. Legacy $XDG_CACHE_HOME/vless-tun/failclosed-table.json is imported even with a custom cache_dir.
	_ = os.Remove(cachePath)
	xdgDir := filepath.Join(dir, "xdg")
	t.Setenv("XDG_CACHE_HOME", xdgDir)
	legacyPath := filepath.Join(xdgDir, "vless-tun", "failclosed-table.json")
	if err := os.MkdirAll(filepath.Dir(legacyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyPath, []byte(`{"entries":{"198.51.100.77/32":"2026-12-08T00:00:00Z"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	applied = nil
	out.Reset()
	if code := New(&out, &errb).Run([]string{"failclosed", "apply", "--config", cfgPath}); code != 0 || !slices.Contains(applied, "198.51.100.77/32") {
		t.Fatalf("legacy failclosed-table.json not imported from XDG cache: code=%d applied=%v err=%q", code, applied, errb.String())
	}

	// 5. Malformed fail_closed field type (`"services":"claude"`) fails instead of silently falling back to codex.
	if _, _, _, err := parseFailClosedSpec(json.RawMessage(`{"enabled":true,"services":"claude"}`)); err == nil {
		t.Fatal("malformed fail_closed services string accepted")
	}

	// 6. >4096 entries returns an explicit overflow error instead of silently truncating.
	overflow := make([]string, 4097)
	for i := range overflow {
		overflow[i] = fmt.Sprintf("2001:4860:4860::%x/128", i+1)
	}
	if _, err := resolveFailClosedEntries(context.Background(), filepath.Join(dir, "empty-cache"), nil, overflow); err == nil {
		t.Fatal("expected overflow error for 4097 entries")
	}
}

func TestFailClosedCanonicalTablePrecedenceAndReadOnlyLegacyFallback(t *testing.T) {
	oldLookup := failClosedLookupCLI
	t.Cleanup(func() { failClosedLookupCLI = oldLookup })
	failClosedLookupCLI = func(_ context.Context, _ string, _ string) ([]netip.Addr, error) {
		return nil, errors.New("offline")
	}

	xdg := filepath.Join(t.TempDir(), "xdg-cache")
	t.Setenv("XDG_CACHE_HOME", xdg)
	writeTable := func(dirName, body string) string {
		p := filepath.Join(xdg, dirName, "failclosed-table.json")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. Canonical wave-tun/failclosed-table.json takes precedence over tun-wave and vless-tun.
	canonicalPath := writeTable("wave-tun", `["198.51.100.10/32"]`)
	tunWavePath := writeTable("tun-wave", `["198.51.100.20/32"]`)
	vlessPath := writeTable("vless-tun", `{"entries":{"198.51.100.30/32":"2026-12-09T00:00:00Z"}}`)
	customCache := filepath.Join(t.TempDir(), "cache-out")

	got, err := resolveFailClosedEntries(context.Background(), customCache, []string{"api.example.test"}, nil)
	if err != nil {
		t.Fatalf("resolveFailClosedEntries canonical failed: %v", err)
	}
	if !slices.Equal(got, []string{"198.51.100.10/32"}) {
		t.Fatalf("canonical precedence got %v, want [198.51.100.10/32]", got)
	}
	if _, err := os.Stat(filepath.Join(customCache, "failclosed-cache.json")); err != nil {
		t.Fatalf("expected cache write in cacheDir: %v", err)
	}

	// 2. When canonical is absent, falls back read-only to tun-wave before vless-tun.
	if err := os.Remove(canonicalPath); err != nil {
		t.Fatal(err)
	}
	got, err = resolveFailClosedEntries(context.Background(), "", []string{"api.example.test"}, nil)
	if err != nil {
		t.Fatalf("resolveFailClosedEntries tun-wave fallback failed: %v", err)
	}
	if !slices.Equal(got, []string{"198.51.100.20/32"}) {
		t.Fatalf("tun-wave fallback got %v, want [198.51.100.20/32]", got)
	}

	// 3. When wave-tun and tun-wave are absent, falls back read-only to vless-tun without mutating it.
	if err := os.Remove(tunWavePath); err != nil {
		t.Fatal(err)
	}
	got, err = resolveFailClosedEntries(context.Background(), "", []string{"api.example.test"}, nil)
	if err != nil {
		t.Fatalf("resolveFailClosedEntries vless-tun fallback failed: %v", err)
	}
	if !slices.Equal(got, []string{"198.51.100.30/32"}) {
		t.Fatalf("vless-tun fallback got %v, want [198.51.100.30/32]", got)
	}
	if raw, err := os.ReadFile(vlessPath); err != nil || !strings.Contains(string(raw), "198.51.100.30/32") {
		t.Fatalf("legacy vless-tun table was unexpectedly altered: %q err=%v", string(raw), err)
	}
	if _, err := os.Lstat(filepath.Join(xdg, "vless-tun", "failclosed-cache.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy vless-tun dir received a cache write: %v", err)
	}

	// 4. Negative: malformed or private-only legacy table fails closed and writes nothing.
	for _, body := range []string{`{invalid-json`, `["127.0.0.1/32","10.0.0.1/32"]`} {
		if err := os.WriteFile(vlessPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveFailClosedEntries(context.Background(), "", []string{"api.example.test"}, nil); err == nil {
			t.Fatalf("invalid legacy table %q was accepted", body)
		}
	}
}
