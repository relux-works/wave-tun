package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

func TestConfiguratorDNSTUNCommandsBatchAndLosslessPatching(t *testing.T) {
	cfgPath := setupConfiguratorFixture(t)

	// Inject an unknown extension key and explicit empty bypass_suffixes array into raw JSON
	// to prove DNS/TUN mutations never clobber untouched sections or explicit empty slices.
	rawInit, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var rootInit map[string]any
	if err := json.Unmarshal(rawInit, &rootInit); err != nil {
		t.Fatal(err)
	}
	rootInit["custom_extension"] = map[string]any{"keep": true}
	routingInit := rootInit["routing"].(map[string]any)
	routingInit["bypass_suffixes"] = []any{}
	seededBytes, err := json.MarshalIndent(rootInit, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(seededBytes, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(name string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		app := NewWithName(&stdout, &stderr, name)
		code := app.Run(args)
		return code, stdout.String(), stderr.String()
	}

	// 1. Read defaults via `dns get`, `tun get`, `query dns.get`, `query tun.get`, `preview`, `guide --with-status`, `schema`
	code, out, errOut := run("wave-tun", "config", "dns", "get", "--config", cfgPath, "--json")
	if code != 0 {
		t.Fatalf("dns get code=%d stderr=%s", code, errOut)
	}
	var dnsView map[string]any
	if err := json.Unmarshal([]byte(out), &dnsView); err != nil {
		t.Fatalf("dns get invalid JSON: %v\n%s", err, out)
	}
	dr := dnsView["direct_resolver"].(map[string]any)
	if dr["type"] != "udp" || dr["address"] != "77.88.8.8" || dr["route_exclude_cidr"] != "77.88.8.8/32" {
		t.Fatalf("unexpected default direct_resolver view: %v", dr)
	}

	code, out, errOut = run("wave-tun-configurator", "query", "tun.get", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("query tun.get code=%d stderr=%s", code, errOut)
	}
	var tunView map[string]any
	if err := json.Unmarshal([]byte(out), &tunView); err != nil {
		t.Fatalf("query tun.get invalid JSON: %v", err)
	}
	if tunView["mtu"] != float64(config.DefaultTunMTU) || tunView["direct_dns_route_exclude"] != "77.88.8.8/32" {
		t.Fatalf("unexpected default tun view: %v", tunView)
	}

	// 2. Refusals must return refusal_invalid_dsl and leave zero bytes changed on disk.
	beforeRefusals, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{
			name: "forbid dns direct --type local",
			args: []string{"config", "dns", "direct", "set", "--type", "local", "--config", cfgPath, "--no-apply", "--json"},
		},
		{
			name: "forbid dns direct hostname",
			args: []string{"config", "dns", "direct", "set", "--address", "dns.example.com", "--config", cfgPath, "--no-apply", "--json"},
		},
		{
			name: "forbid incompatible route-exclude-cidr",
			args: []string{"config", "dns", "direct", "set", "--address", "9.9.9.9", "--route-exclude-cidr", "198.51.100.0/24", "--config", cfgPath, "--no-apply", "--json"},
		},
		{
			name: "forbid /0 tun exclude",
			args: []string{"config", "tun", "exclude", "add", "0.0.0.0/0", "--config", cfgPath, "--no-apply", "--json"},
		},
		{
			name: "forbid MTU below 576",
			args: []string{"config", "tun", "set", "--mtu", "400", "--config", cfgPath, "--no-apply", "--json"},
		},
		{
			name: "forbid invalid tun stack with refusal_invalid_dsl",
			args: []string{"config", "tun", "set", "--stack", "bogus", "--config", cfgPath, "--no-apply", "--json"},
		},
		{
			name: "forbid direct DNS equal to proxy DNS (handoff leak)",
			args: []string{"config", "dns", "direct", "set", "--address", "1.1.1.1", "--config", cfgPath, "--no-apply", "--json"},
		},
		{
			name: "forbid mutually exclusive route-exclude-cidr and clear-route-exclude",
			args: []string{"config", "dns", "direct", "set", "--route-exclude-cidr", "77.88.8.8/32", "--clear-route-exclude", "--config", cfgPath, "--no-apply", "--json"},
		},
		{
			name: "forbid tls proxy custom IP without tls-server-name",
			args: []string{"config", "dns", "proxy", "set", "--type", "tls", "--address", "9.9.9.9", "--config", cfgPath, "--no-apply", "--json"},
		},
	} {
		code, out, errOut = run("wave-tun", tc.args...)
		if code == 0 {
			t.Fatalf("%s unexpectedly succeeded: stdout=%s", tc.name, out)
		}
		if !strings.Contains(out, string(dsl.RefusalInvalidDSL)) && !strings.Contains(errOut, string(dsl.RefusalInvalidDSL)) {
			t.Fatalf("%s missing %s: stdout=%s stderr=%s", tc.name, dsl.RefusalInvalidDSL, out, errOut)
		}
		afterRefusal, rerr := os.ReadFile(cfgPath)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if !bytes.Equal(beforeRefusals, afterRefusal) {
			t.Fatalf("%s mutated config file on refusal!", tc.name)
		}
	}

	// 3. Valid DNS mutations: set direct resolver with explicit broader subnet, then change address + --clear-route-exclude
	code, out, errOut = run("wave-tun", "config", "dns", "direct", "set",
		"--type", "tcp",
		"--address", "198.51.100.53",
		"--port", "5353",
		"--route-exclude-cidr", "198.51.100.0/24",
		"--config", cfgPath, "--no-apply", "--json")
	if code != 0 {
		t.Fatalf("dns direct set failed code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	// Changing address alone while 198.51.100.0/24 is still set MUST refuse (invariant check)!
	code, out, errOut = run("wave-tun", "config", "dns", "direct", "set",
		"--address", "77.88.8.1",
		"--config", cfgPath, "--no-apply", "--json")
	if code == 0 || (!strings.Contains(out, string(dsl.RefusalInvalidDSL)) && !strings.Contains(errOut, string(dsl.RefusalInvalidDSL))) {
		t.Fatalf("expected refusal when address moves outside explicit route_exclude_cidr: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	// Passing --clear-route-exclude lets it re-derive 77.88.8.1/32 cleanly.
	code, out, errOut = run("wave-tun", "config", "dns", "direct", "set",
		"--address", "77.88.8.1",
		"--clear-route-exclude",
		"--config", cfgPath, "--no-apply", "--json")
	if code != 0 {
		t.Fatalf("dns direct set --clear-route-exclude failed code=%d stdout=%s stderr=%s", code, out, errOut)
	}

	// 4. Proxy DNS + DNS strategy + TUN mutations (switching to tcp without --port must auto-default to 53, NOT 853!)
	code, _, errOut = run("wave-tun", "config", "dns", "proxy", "set",
		"--type", "tcp", "--address", "8.8.4.4",
		"--config", cfgPath, "--no-apply")
	if code != 0 {
		t.Fatalf("dns proxy set failed code=%d stderr=%s", code, errOut)
	}
	code, _, errOut = run("wave-tun", "config", "dns", "strategy", "set", "ipv4_only",
		"--config", cfgPath, "--no-apply")
	if code != 0 {
		t.Fatalf("dns strategy set failed code=%d stderr=%s", code, errOut)
	}
	code, out, errOut = run("wave-tun", "config", "dns", "webkit-flush", "set", "not-a-bool",
		"--config", cfgPath, "--no-apply", "--json")
	if code == 0 || !strings.Contains(out, string(dsl.RefusalInvalidDSL)) {
		t.Fatalf("expected refusal for invalid webkit-flush bool: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	code, _, errOut = run("wave-tun", "config", "dns", "webkit-flush", "set", "true",
		"--config", cfgPath, "--no-apply")
	if code != 0 {
		t.Fatalf("dns webkit-flush set true failed code=%d stderr=%s", code, errOut)
	}
	code, _, errOut = run("wave-tun", "config", "tun", "set",
		"--mtu", "1380", "--stack", "mixed", "--fallback-address", "198.18.10.1/30",
		"--config", cfgPath, "--no-apply")
	if code != 0 {
		t.Fatalf("tun set failed code=%d stderr=%s", code, errOut)
	}
	code, _, errOut = run("wave-tun", "config", "tun", "exclude", "add",
		"192.0.2.5/24", "198.51.100.0/24",
		"--config", cfgPath, "--no-apply")
	if code != 0 {
		t.Fatalf("tun exclude add failed code=%d stderr=%s", code, errOut)
	}
	// Adding same CIDR again with different host bits must deduplicate cleanly.
	code, _, errOut = run("wave-tun", "config", "tun", "exclude", "add",
		"192.0.2.99/24",
		"--config", cfgPath, "--no-apply")
	if code != 0 {
		t.Fatalf("tun exclude add dedup failed code=%d stderr=%s", code, errOut)
	}
	code, _, errOut = run("wave-tun", "config", "tun", "exclude", "remove",
		"198.51.100.0/24",
		"--config", cfgPath, "--no-apply")
	if code != 0 {
		t.Fatalf("tun exclude remove failed code=%d stderr=%s", code, errOut)
	}

	// 5. Batch mutation updating routing.direct_process_names + dns.strategy (also test "auto" acceptance in JSON!)
	batchAutoJSON := `[
		{"op":"dns.strategy.set","strategy":"auto"},
		{"op":"tun.set","stack":"auto"}
	]`
	code, out, errOut = run("wave-tun-configurator", "batch", batchAutoJSON, "--config", cfgPath, "--no-apply", "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("batch auto dry-run failed code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	batchJSON := `[
		{"op":"routing.processes.set","process_names":["corp-sync-agent","backup-helper"]},
		{"op":"dns.strategy.set","strategy":"prefer_ipv4"},
		{"op":"dns.webkit_flush.set","flush_webkit_networking":true}
	]`
	code, out, errOut = run("wave-tun-configurator", "batch", batchJSON, "--config", cfgPath, "--no-apply", "--json")
	if code != 0 {
		t.Fatalf("batch failed code=%d stdout=%s stderr=%s", code, out, errOut)
	}

	// 6. Verify 0600 permissions, loaded state, and lossless raw JSON preservation
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %o, want 0600", info.Mode().Perm())
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load() after mutations error: %v", err)
	}
	if got := cfg.DirectResolver(); got.Type != "tcp" || got.Address != "77.88.8.1" || got.Port != 5353 || got.RouteExcludeCIDR != "77.88.8.1/32" {
		t.Fatalf("loaded DirectResolver = %+v", got)
	}
	if got := cfg.ProxyResolver(); got.Type != "tcp" || got.Address != "8.8.4.4" || got.Port != 53 {
		t.Fatalf("loaded ProxyResolver = %+v", got)
	}
	if got := cfg.DNSStrategy(); got != "prefer_ipv4" {
		t.Fatalf("loaded DNSStrategy = %q", got)
	}
	if !cfg.FlushWebKitNetworking() {
		t.Fatal("expected loaded FlushWebKitNetworking = true")
	}
	if cfg.TunMTU() != 1380 || cfg.TunStack() != "mixed" || cfg.TunFallbackAddress() != "198.18.10.1/30" {
		t.Fatalf("loaded TUN = mtu:%d stack:%q fallback:%q", cfg.TunMTU(), cfg.TunStack(), cfg.TunFallbackAddress())
	}
	if !slices.Equal(cfg.TunRouteExcludeAddresses(), []string{"192.0.2.0/24"}) {
		t.Fatalf("loaded TunRouteExcludeAddresses = %v", cfg.TunRouteExcludeAddresses())
	}
	if !slices.Equal(cfg.NormalizedDirectProcessNames(), []string{"corp-sync-agent", "backup-helper"}) {
		t.Fatalf("loaded DirectProcessNames = %v", cfg.NormalizedDirectProcessNames())
	}

	rawFinal, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var rootFinal map[string]any
	if err := json.Unmarshal(rawFinal, &rootFinal); err != nil {
		t.Fatal(err)
	}
	ext, ok := rootFinal["custom_extension"].(map[string]any)
	if !ok || ext["keep"] != true {
		t.Fatalf("unknown extension key was lost during DNS/TUN patching: %v", rootFinal["custom_extension"])
	}
	routingFinal := rootFinal["routing"].(map[string]any)
	byp, ok := routingFinal["bypass_suffixes"].([]any)
	if !ok || len(byp) != 0 {
		t.Fatalf("explicit empty routing.bypass_suffixes was not preserved: %#v", routingFinal["bypass_suffixes"])
	}

	// 7. Verify preview, guide --with-status, schema, and validate --strict all reflect new fields cleanly
	code, out, errOut = run("wave-tun", "config", "preview", "--config", cfgPath, "--json")
	if code != 0 || !strings.Contains(out, "77.88.8.1") || !strings.Contains(out, "192.0.2.0/24") {
		t.Fatalf("preview missing updated DNS/TUN fields: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	code, out, errOut = run("wave-tun", "config", "guide", "--with-status", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "77.88.8.1") || !strings.Contains(out, "mtu=1380") {
		t.Fatalf("guide --with-status missing updated DNS/TUN status: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	code, out, errOut = run("wave-tun", "config", "validate", "--strict", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("validate --strict failed: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
}

func TestConfiguratorDNSHTTPSAndCacheCapacity(t *testing.T) {
	cfgPath := setupConfiguratorFixture(t)
	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		app := NewWithName(&stdout, &stderr, "wave-tun")
		return app.Run(args), stdout.String(), stderr.String()
	}

	// 1. Positive: switch proxy resolver to DoH (https) with custom IP + SNI + custom path, and set cache_capacity.
	code, out, errOut := run("config", "dns", "proxy", "set",
		"--type", "https", "--address", "8.8.4.4", "--tls-server-name", "dns.google", "--path", "/resolve",
		"--config", cfgPath, "--no-apply", "--json")
	if code != 0 {
		t.Fatalf("dns proxy set https failed code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	code, out, errOut = run("config", "dns", "cache-capacity", "set", "4096",
		"--config", cfgPath, "--no-apply", "--json")
	if code != 0 {
		t.Fatalf("dns cache-capacity set 4096 failed code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load() error: %v", err)
	}
	if got := cfg.ProxyResolver(); got.Type != "https" || got.Address != "8.8.4.4" || got.Port != 443 || got.TLSServerName != "dns.google" || got.Path != "/resolve" {
		t.Fatalf("loaded DoH ProxyResolver = %+v", got)
	}
	if cfg.DNSCacheCapacity() != 4096 {
		t.Fatalf("loaded DNSCacheCapacity() = %d, want 4096", cfg.DNSCacheCapacity())
	}

	// `dns get --json` surfaces path and cache_capacity cleanly.
	code, out, errOut = run("config", "dns", "get", "--config", cfgPath, "--json")
	if code != 0 || !strings.Contains(out, `"path": "/resolve"`) || !strings.Contains(out, `"cache_capacity": 4096`) {
		t.Fatalf("dns get missing DoH/cache_capacity: code=%d stdout=%s stderr=%s", code, out, errOut)
	}

	// 2. Negative: invalid path, missing SNI on custom IP, and out-of-range cache_capacity leave config untouched.
	snapshot, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"invalid https path", []string{"config", "dns", "proxy", "set", "--path", "bad-path", "--config", cfgPath, "--no-apply", "--json"}},
		{"path on tls", []string{"config", "dns", "proxy", "set", "--type", "tls", "--path", "/dns-query", "--config", cfgPath, "--no-apply", "--json"}},
		{"cache-capacity 0", []string{"config", "dns", "cache-capacity", "set", "0", "--config", cfgPath, "--no-apply", "--json"}},
		{"cache-capacity negative", []string{"config", "dns", "cache-capacity", "set", "--config", cfgPath, "--no-apply", "--json", "--", "-5"}},
		{"cache-capacity negative via mutate", []string{"config", "mutate", "--config", cfgPath, "--no-apply", "--json", `{"op":"dns.cache_capacity.set","cache_capacity":-5}`}},
		{"cache-capacity over max", []string{"config", "dns", "cache-capacity", "set", "70000", "--config", cfgPath, "--no-apply", "--json"}},
	} {
		code, out, errOut = run(tc.args...)
		if code == 0 || (!strings.Contains(out, string(dsl.RefusalInvalidDSL)) && !strings.Contains(errOut, string(dsl.RefusalInvalidDSL))) {
			t.Fatalf("%s expected %s refusal: code=%d stdout=%s stderr=%s", tc.name, dsl.RefusalInvalidDSL, code, out, errOut)
		}
		after, rerr := os.ReadFile(cfgPath)
		if rerr != nil || !bytes.Equal(snapshot, after) {
			t.Fatalf("%s mutated config on refusal", tc.name)
		}
	}

	// 3. Clearing cache_capacity with `auto` and switching back to `tls` resets port to 853 and drops stale path.
	code, _, errOut = run("config", "dns", "cache-capacity", "set", "auto", "--config", cfgPath, "--no-apply")
	if code != 0 {
		t.Fatalf("dns cache-capacity set auto failed: code=%d stderr=%s", code, errOut)
	}
	code, _, errOut = run("config", "dns", "proxy", "set", "--type", "tls", "--config", cfgPath, "--no-apply")
	if code != 0 {
		t.Fatalf("dns proxy set tls failed: code=%d stderr=%s", code, errOut)
	}
	cfg, err = config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load() after reset error: %v", err)
	}
	if cfg.DNSCacheCapacity() != 0 {
		t.Fatalf("DNSCacheCapacity after auto = %d, want 0", cfg.DNSCacheCapacity())
	}
	if got := cfg.ProxyResolver(); got.Type != "tls" || got.Port != 853 || got.Path != "" {
		t.Fatalf("ProxyResolver after switch back to tls = %+v, want tls:853 empty path", got)
	}

	// 4. Provider switch guardrails: switching IP from non-default provider (8.8.4.4/dns.google) to 9.9.9.9
	// without --tls-server-name MUST refuse (never leak dns.google), and bare hostnames MUST be refused.
	code, _, errOut = run("config", "dns", "proxy", "set",
		"--type", "https", "--address", "8.8.4.4", "--tls-server-name", "dns.google", "--path", "/resolve",
		"--config", cfgPath, "--no-apply")
	if code != 0 {
		t.Fatalf("seed 8.8.4.4 DoH failed: code=%d stderr=%s", code, errOut)
	}
	snapshot, err = os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"switch from non-default IP to 9.9.9.9 without SNI must not inherit dns.google", []string{"config", "dns", "proxy", "set", "--address", "9.9.9.9", "--config", cfgPath, "--no-apply", "--json"}},
		{"https with bare hostname address refused", []string{"config", "dns", "proxy", "set", "--type", "https", "--address", "dns.google", "--tls-server-name", "dns.google", "--config", cfgPath, "--no-apply", "--json"}},
	} {
		code, out, errOut = run(tc.args...)
		if code == 0 || (!strings.Contains(out, string(dsl.RefusalInvalidDSL)) && !strings.Contains(errOut, string(dsl.RefusalInvalidDSL))) {
			t.Fatalf("%s expected %s: code=%d stdout=%s stderr=%s", tc.name, dsl.RefusalInvalidDSL, code, out, errOut)
		}
		after, rerr := os.ReadFile(cfgPath)
		if rerr != nil || !bytes.Equal(snapshot, after) {
			t.Fatalf("%s mutated config on refusal", tc.name)
		}
	}

	// Switching from 8.8.4.4 (/resolve, dns.google) to 1.1.1.1 clears stale SNI and custom path cleanly.
	code, _, errOut = run("config", "dns", "proxy", "set", "--address", "1.1.1.1", "--config", cfgPath, "--no-apply")
	if code != 0 {
		t.Fatalf("switch to 1.1.1.1 failed: code=%d stderr=%s", code, errOut)
	}
	cfg, err = config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load() after switch to 1.1.1.1 error: %v", err)
	}
	if got := cfg.ProxyResolver(); got.Type != "https" || got.Address != "1.1.1.1" || got.Port != 443 || got.TLSServerName != config.DefaultProxyDNSTLSServerName || got.Path != config.DefaultProxyDNSHTTPSPath {
		t.Fatalf("ProxyResolver after switch to 1.1.1.1 = %+v, want https 1.1.1.1:443 /dns-query cloudflare-dns.com", got)
	}

	// 5. Legacy render.proxy_dns CLI transition: switching to https drops port 853 and preserves provider IP/SNI.
	legacyPath := cfgPath + ".legacy.json"
	legacyJSON := `{
  "source": {"mode": "proxy", "url": "https://example.invalid/sub"},
  "render": {
    "proxy_dns": {"address": "8.8.4.4", "port": 853, "tls_server_name": "dns.google"}
  }
}
`
	if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run("config", "dns", "proxy", "set", "--type", "https", "--config", legacyPath, "--no-apply", "--json")
	if code != 0 {
		t.Fatalf("legacy render.proxy_dns switch to https failed: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	legacyCfg, err := config.Load(legacyPath)
	if err != nil {
		t.Fatalf("config.Load(legacy) error: %v", err)
	}
	if got := legacyCfg.ProxyResolver(); got.Type != "https" || got.Address != "8.8.4.4" || got.Port != 443 || got.TLSServerName != "dns.google" || got.Path != "/dns-query" {
		t.Fatalf("legacy CLI switch to https = %+v, want https 8.8.4.4:443 /dns-query dns.google", got)
	}

	// 6. Verify proxyDNSProbeTarget uses port 443 for https even under AWG engine.
	awgDoH := config.Default()
	awgDoH.DNS.ProxyResolver = config.ProxyDNSConfig{Type: "https", Address: "8.8.4.4", TLSServerName: "dns.google"}
	if target := proxyDNSProbeTarget(awgDoH, config.EngineAWG); target != "8.8.4.4:443" {
		t.Fatalf("proxyDNSProbeTarget(AWG, https) = %q, want 8.8.4.4:443", target)
	}
	if target := proxyDNSProbeTarget(awgDoH, config.EngineXray); target != "8.8.4.4:443" {
		t.Fatalf("proxyDNSProbeTarget(Xray, https) = %q, want 8.8.4.4:443", target)
	}
}
