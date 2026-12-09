package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
)

func TestRenderXrayDomainUpstreamResolvesAndExcludesIPs(t *testing.T) {
	oldLookup := lookupUpstreamHostCLI
	t.Cleanup(func() { lookupUpstreamHostCLI = oldLookup })

	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	singboxPath := filepath.Join(dir, "generated", "sing-box_edge.json")
	xrayPath := filepath.Join(dir, "generated", "xray_edge.json")
	cfgPath := filepath.Join(dir, "config.json")

	writeCfg := func(vlessURI string) {
		cfg := config.ProjectConfig{
			Current: &config.CurrentConfig{Server: "edge", Profile: "default"},
			Servers: map[string]config.ServerConfig{
				"edge": {
					Source: config.SourceConfig{
						Mode: config.SourceModeDirect,
						URL:  vlessURI,
					},
					CacheDir: cacheDir,
					Engine:   &config.EngineConfig{Type: config.EngineXray},
					Artifacts: &config.ArtifactsConfig{
						SingboxConfigPath: singboxPath,
						XrayConfigPath:    xrayPath,
					},
					Profiles: map[string]config.ProfileConfig{
						"default": {Selector: "Edge"},
					},
				},
			},
			Network: config.NetworkConfig{
				Mode: config.RenderModeTun,
				TUN: config.TUNConfig{
					InterfaceName: "utun233",
					Addresses:     []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
				},
			},
			DNS: config.Default().DNS,
		}
		if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
			t.Fatalf("SaveConfig() error = %v", err)
		}
	}

	// 1. Positive: domain upstream resolves IPv4 + IPv6 and adds both to tun.route_exclude_address + upstream-direct.
	writeCfg("vless://11111111-1111-1111-1111-111111111111@upstream.example:443?encryption=none&security=reality&sni=cdn.example&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01020304&type=xhttp&path=%2Fedge&mode=auto#Edge")
	lookupCalls := 0
	lookupUpstreamHostCLI = func(_ context.Context, host string) ([]netip.Addr, error) {
		lookupCalls++
		if host != "upstream.example" {
			t.Errorf("lookup host = %q, want upstream.example", host)
		}
		return []netip.Addr{
			netip.MustParseAddr("203.0.113.10"),
			netip.MustParseAddr("2001:db8::10"),
		}, nil
	}

	var out, errb bytes.Buffer
	if code := New(&out, &errb).Run([]string{"render", "--config", cfgPath, "--server", "edge", "--refresh"}); code != 0 {
		t.Fatalf("render domain upstream exit=%d out=%q err=%q", code, out.String(), errb.String())
	}
	if lookupCalls != 1 {
		t.Fatalf("lookupCalls = %d, want 1", lookupCalls)
	}
	if strings.Contains(errb.String(), "warning:") {
		t.Fatalf("unexpected warning on successful resolve: %q", errb.String())
	}
	rawSB, err := os.ReadFile(singboxPath)
	if err != nil {
		t.Fatalf("read sing-box config: %v", err)
	}
	if err := vpncore.ValidateSingBoxConfig(rawSB); err != nil {
		t.Fatalf("ValidateSingBoxConfig refused rendered config: %v", err)
	}
	var root map[string]any
	if err := json.Unmarshal(rawSB, &root); err != nil {
		t.Fatalf("unmarshal sing-box config: %v", err)
	}
	tun := root["inbounds"].([]any)[0].(map[string]any)
	excludes := tun["route_exclude_address"].([]any)
	for _, want := range []string{"2001:db8::10/128", "203.0.113.10/32", config.DefaultDirectDNSRouteExclude} {
		if !slices.Contains(excludes, any(want)) {
			t.Fatalf("tun.route_exclude_address = %v, want %s", excludes, want)
		}
	}

	// 2. Negative: offline/failing DNS fails open on render with a warning and valid config.
	lookupUpstreamHostCLI = func(_ context.Context, _ string) ([]netip.Addr, error) {
		return nil, errors.New("dns offline")
	}
	out.Reset()
	errb.Reset()
	if code := New(&out, &errb).Run([]string{"render", "--config", cfgPath, "--server", "edge"}); code != 0 {
		t.Fatalf("offline render exit=%d out=%q err=%q", code, out.String(), errb.String())
	}
	if !strings.Contains(errb.String(), "warning: could not pre-resolve xray upstream") {
		t.Fatalf("expected pre-resolve warning on stderr, got %q", errb.String())
	}
	rawSB, err = os.ReadFile(singboxPath)
	if err != nil {
		t.Fatalf("read offline sing-box config: %v", err)
	}
	if err := vpncore.ValidateSingBoxConfig(rawSB); err != nil {
		t.Fatalf("ValidateSingBoxConfig refused offline rendered config: %v", err)
	}

	// 3. Positive (IP literal): skips DNS lookup and excludes IP-literal upstream directly.
	writeCfg("vless://11111111-1111-1111-1111-111111111111@203.0.113.77:443?encryption=none&security=reality&sni=cdn.example&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01020304&type=xhttp&path=%2Fedge&mode=auto#Edge")
	lookupUpstreamHostCLI = func(_ context.Context, _ string) ([]netip.Addr, error) {
		t.Fatal("DNS lookup must not run for IP-literal upstream")
		return nil, nil
	}
	out.Reset()
	errb.Reset()
	if code := New(&out, &errb).Run([]string{"render", "--config", cfgPath, "--server", "edge", "--refresh"}); code != 0 {
		t.Fatalf("IP-literal render exit=%d out=%q err=%q", code, out.String(), errb.String())
	}
	rawSB, err = os.ReadFile(singboxPath)
	if err != nil {
		t.Fatalf("read IP-literal sing-box config: %v", err)
	}
	root = nil
	if err := json.Unmarshal(rawSB, &root); err != nil {
		t.Fatalf("unmarshal IP-literal sing-box config: %v", err)
	}
	tun = root["inbounds"].([]any)[0].(map[string]any)
	excludes = tun["route_exclude_address"].([]any)
	if !slices.Contains(excludes, any("203.0.113.77/32")) {
		t.Fatalf("IP-literal tun.route_exclude_address = %v, want 203.0.113.77/32", excludes)
	}
}
