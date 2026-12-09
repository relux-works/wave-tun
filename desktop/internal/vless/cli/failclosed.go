package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
)

type failClosedRaw struct {
	Enabled               *bool
	Name                  string
	Services              []json.RawMessage
	Domains, Hosts, CIDRs []string
}

var failClosedCatalog = map[string][2][]string{
	"codex":       {{"openai.com", "chatgpt.com", "api.openai.com", "auth.openai.com", "api.chatgpt.com", "ab.chatgpt.com", "oaistatic.com", "persistent.oaistatic.com", "oaiusercontent.com"}, nil},
	"claude":      {{"anthropic.com", "api.anthropic.com", "claude.ai", "claude.com", "console.anthropic.com", "mcp-proxy.anthropic.com", "platform.claude.com", "downloads.claude.ai"}, {"160.79.104.0/23"}},
	"google":      {{"generativelanguage.googleapis.com", "aiplatform.googleapis.com", "gemini.google.com", "aistudio.google.com", "accounts.google.com", "oauth2.googleapis.com"}, nil},
	"antigravity": {{"cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com", "oauth2.googleapis.com", "antigravity.google"}, nil},
}
var failClosedLookupCLI, failClosedApplyCLI, failClosedClearCLI, failClosedStatusCLI = net.DefaultResolver.LookupNetIP, vpncore.ApplyPFAnchor, vpncore.ClearPFAnchor, vpncore.QueryPFAnchorStatus

func parseFailClosedSpec(raw json.RawMessage) (bool, []string, []string, error) {
	var doc failClosedRaw
	if strings.TrimSpace(string(raw)) != "" && json.Unmarshal(raw, &doc) != nil {
		return false, nil, nil, errors.New("invalid fail_closed config")
	}
	hosts, cidrs := doc.Hosts, doc.CIDRs
	for _, item := range doc.Services {
		var o failClosedRaw
		if json.Unmarshal(item, &o.Name) != nil && json.Unmarshal(item, &o) != nil {
			return false, nil, nil, errors.New("invalid fail_closed service entry")
		}
		d := failClosedCatalog[strings.ToLower(strings.TrimSpace(o.Name))]
		hosts, cidrs = append(append(append(hosts, d[0]...), o.Domains...), o.Hosts...), append(append(cidrs, d[1]...), o.CIDRs...)
	}
	if doc.Services == nil && len(hosts) == 0 && len(cidrs) == 0 {
		hosts, cidrs = failClosedCatalog["codex"][0], failClosedCatalog["codex"][1]
	}
	return doc.Enabled != nil && *doc.Enabled, hosts, cidrs, nil
}
func resolveFailClosedEntries(ctx context.Context, cacheDir string, hosts, cidrs []string) ([]string, error) {
	cgnat, bench, set, cachePath, rawList := netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("198.18.0.0/15"), map[string]struct{}{}, "", append([]string(nil), cidrs...)
	cacheRoot := firstNonEmptyLocal(os.Getenv("XDG_CACHE_HOME"), filepath.Join(os.Getenv("HOME"), ".cache"))
	cands := []string{
		filepath.Join(cacheRoot, "wave-tun", "failclosed-table.json"),
		filepath.Join(cacheRoot, "tun-wave", "failclosed-table.json"),
		filepath.Join(cacheRoot, "vless-tun", "failclosed-table.json"),
	}
	if dir := strings.TrimSpace(cacheDir); dir != "" {
		cachePath, cands = filepath.Join(dir, "failclosed-cache.json"), append([]string{filepath.Join(dir, "failclosed-cache.json"), filepath.Join(dir, "failclosed-table.json")}, cands...)
	}
	for _, p := range cands {
		list, leg := []string(nil), struct{ Entries map[string]json.RawMessage }{}
		if raw, err := os.ReadFile(p); err == nil && ((json.Unmarshal(raw, &list) == nil && len(list) > 0) || (json.Unmarshal(raw, &leg) == nil && len(leg.Entries) > 0)) {
			rawList = append(append(rawList, list...), slices.Collect(maps.Keys(leg.Entries))...)
			break
		}
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	seen, ch := map[string]bool{}, make(chan []netip.Addr, len(hosts))
	for _, h := range hosts {
		if h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ".")); h != "" && !seen[h] {
			seen[h] = true
			go func(host string) { ips, _ := failClosedLookupCLI(lctx, "ip", host); ch <- ips }(h)
		}
	}
	for range len(seen) {
		for _, ip := range <-ch {
			rawList = append(rawList, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()).String())
		}
	}
	for _, c := range rawList {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil && !p.Addr().Is4In6() && ((p.Addr().Is4() && p.Bits() >= 8) || (p.Addr().Is6() && p.Bits() >= 32)) && !p.Addr().IsLoopback() && !p.Addr().IsPrivate() && !p.Addr().IsLinkLocalUnicast() && !p.Addr().IsLinkLocalMulticast() && !p.Addr().IsMulticast() && !p.Addr().IsUnspecified() && !(p.Addr().Is4() && (cgnat.Overlaps(p.Masked()) || bench.Overlaps(p.Masked()))) {
			set[p.Masked().String()] = struct{}{}
		}
	}
	if len(set) == 0 || len(set) > 4096 {
		return nil, fmt.Errorf("fail_closed requires 1..4096 public entries, got %d", len(set))
	}
	out := slices.Sorted(maps.Keys(set))
	if data, err := json.Marshal(out); cachePath != "" && err == nil && os.MkdirAll(filepath.Dir(cachePath), 0o700) == nil {
		if f, e := os.CreateTemp(filepath.Dir(cachePath), ".fc-*"); e == nil {
			if _, werr := f.Write(data); f.Close() != nil || werr != nil || os.Rename(f.Name(), cachePath) != nil {
				_ = os.Remove(f.Name())
			}
		}
	}
	return out, nil
}
func (a *App) maybeRefreshFailClosedOnStart(ctx context.Context, cfg config.ProjectConfig) {
	if en, h, c, perr := parseFailClosedSpec(cfg.FailClosed); perr == nil && en && vpncoreAvailableCLI() {
		if e, err := resolveFailClosedEntries(ctx, cfg.CacheDir, h, c); err == nil && failClosedApplyCLI(vpncore.DefaultServiceConfig(), nil, e) != nil {
			fmt.Fprintln(a.stderr, "warning: fail_closed refresh failed")
		}
	}
}
func (a *App) runFailClosed(args []string) int {
	fs := flag.NewFlagSet("failclosed", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "Path to config file")
	if err := fs.Parse(reorderStackFlags(args)); err != nil || fs.NArg() != 1 || !slices.Contains([]string{"on", "apply", "off", "status"}, fs.Arg(0)) {
		fmt.Fprintf(a.stderr, "usage: %s failclosed [--config path] <on|apply|off|status>\n", a.programName)
		return 2
	}
	sub, svc, msg, err := fs.Arg(0), vpncore.DefaultServiceConfig(), "", error(nil)
	switch sub {
	case "on", "apply":
		if cfg, cerr := config.Load(*configPath); cerr != nil && (*configPath != "" || !errors.Is(cerr, os.ErrNotExist)) {
			err = cerr
		} else if _, h, c, perr := parseFailClosedSpec(cfg.FailClosed); perr != nil {
			err = perr
		} else if entries, rerr := resolveFailClosedEntries(context.Background(), cfg.CacheDir, h, c); rerr != nil {
			err = rerr
		} else {
			err, msg = failClosedApplyCLI(svc, nil, entries), fmt.Sprintf("fail_closed: armed (block return, entries=%d)", len(entries))
		}
	case "off":
		err, msg = failClosedClearCLI(svc), "fail_closed: off"
	case "status":
		st, serr := failClosedStatusCLI(svc)
		err, msg = serr, fmt.Sprintf("fail_closed: %sentries=%d, anchor_loaded=%t)", map[bool]string{true: "armed (block return, ", false: map[bool]string{true: "degraded (saved_enabled=true, ", false: "off ("}[st.Enabled]}[st.AnchorLoaded], st.Entries, st.AnchorLoaded)
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "failclosed %s failed: %v\n", sub, err)
		return 1
	}
	fmt.Fprintln(a.stdout, msg)
	return 0
}
