package cli

import (
	"flag"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
)

type tunnelListEntry struct {
	Selector string `json:"selector"`
	Server   string `json:"server"`
	Profile  string `json:"profile,omitempty"`
	Role     string `json:"role"`
	Engine   string `json:"engine"`
	InStack  bool   `json:"in_stack"`
}

func (a *App) runConfigTunnel(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(a.stderr, "usage: %s tunnel list | get [selector]\n", a.configCmdPrefix())
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "list", "get", "status", "show":
		norm, err := normalizeConfigArgs(rest, map[string]bool{"config": true})
		if err != nil {
			fmt.Fprintln(a.stderr, err)
			return 2
		}
		fs := flag.NewFlagSet("config tunnel "+sub, flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		configPath := fs.String("config", "", "Path to config file")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(norm); err != nil {
			return 2
		}
		if fs.NArg() > 1 {
			fmt.Fprintf(a.stderr, "usage: %s tunnel %s [selector] [--config path] [--json]\n", a.configCmdPrefix(), sub)
			return 2
		}
		resolvedPath, err := config.ResolveLoadPath(*configPath)
		if err != nil {
			return a.emitRefusal(*asJSON, "", err)
		}
		cfg, err := config.Load(resolvedPath)
		if err != nil {
			return a.emitRefusal(*asJSON, resolvedPath, err)
		}
		if fs.NArg() == 1 {
			view, verr := buildSingleTunnelView(resolvedPath, cfg, strings.TrimSpace(fs.Arg(0)))
			if verr != nil {
				return a.emitRefusal(*asJSON, resolvedPath, verr)
			}
			if *asJSON {
				return writeConfigJSON(a.stdout, view)
			}
			entry := view["tunnel"].(tunnelListEntry)
			fmt.Fprintf(a.stdout, "config: %s\n", resolvedPath)
			fmt.Fprintf(a.stdout, "tunnel: %s (role=%s engine=%s in_stack=%t)\n", entry.Selector, entry.Role, entry.Engine, entry.InStack)
			return 0
		}
		view := buildTunnelList(resolvedPath, cfg)
		if *asJSON {
			return writeConfigJSON(a.stdout, view)
		}
		fmt.Fprintf(a.stdout, "config: %s\n", resolvedPath)
		entries := view["tunnels"].([]tunnelListEntry)
		if len(entries) == 0 {
			fmt.Fprintln(a.stdout, "tunnels: (none)")
			return 0
		}
		for _, e := range entries {
			stackMark := ""
			if e.InStack {
				stackMark = " [stack]"
			}
			fmt.Fprintf(a.stdout, "- %-24s [%-7s %-11s]%s\n", e.Selector, e.Role, e.Engine, stackMark)
		}
		return 0
	case "auto-reconnect", "auto_reconnect", "set":
		fmt.Fprintf(a.stderr, "%s tunnel %s has been removed (auto_reconnect watchdog removed)\n", a.configCmdPrefix(), sub)
		return 1
	default:
		fmt.Fprintf(a.stderr, "unknown tunnel subcommand %q; use list or get\n", sub)
		return 2
	}
}

func resolveTunnelEngineLabel(srv config.ServerConfig, profName string) string {
	if isOpenConnectServerCLI(srv) {
		return config.EngineOpenConnect
	}
	if profName != "" {
		if prof, ok := srv.Profiles[profName]; ok && prof.Engine != nil && strings.TrimSpace(prof.Engine.Type) != "" {
			return strings.TrimSpace(prof.Engine.Type)
		}
	}
	if srv.Engine != nil && strings.TrimSpace(srv.Engine.Type) != "" {
		return strings.TrimSpace(srv.Engine.Type)
	}
	return config.EngineSingbox
}

func buildSingleTunnelView(configPath string, cfg config.ProjectConfig, selector string) (map[string]any, error) {
	srvName, profName, _ := strings.Cut(strings.TrimSpace(selector), "/")
	srv, ok := cfg.Servers[srvName]
	if !ok {
		return nil, fmt.Errorf("unknown tunnel %q", selector)
	}
	if profName != "" {
		if _, ok := srv.Profiles[profName]; !ok {
			return nil, fmt.Errorf("unknown profile %q on server %q", profName, srvName)
		}
	}
	canonical := srvName
	if profName != "" {
		canonical += "/" + profName
	}
	role := "egress"
	if isOpenConnectServerCLI(srv) {
		role = "overlay"
	}
	return map[string]any{
		"config_path": configPath,
		"tunnel": tunnelListEntry{
			Selector: canonical,
			Server:   srvName,
			Profile:  profName,
			Role:     role,
			Engine:   resolveTunnelEngineLabel(srv, profName),
			InStack:  slices.Contains(cfg.Stack, canonical) || slices.Contains(cfg.Stack, srvName),
		},
	}, nil
}

func buildTunnelList(configPath string, cfg config.ProjectConfig) map[string]any {
	srvNames := make([]string, 0, len(cfg.Servers))
	for n := range cfg.Servers {
		srvNames = append(srvNames, n)
	}
	sort.Strings(srvNames)
	entries := make([]tunnelListEntry, 0, len(srvNames)*2)
	for _, srvName := range srvNames {
		srv := cfg.Servers[srvName]
		role := "egress"
		if isOpenConnectServerCLI(srv) {
			role = "overlay"
		}
		if len(srv.Profiles) == 0 {
			entries = append(entries, tunnelListEntry{
				Selector: srvName,
				Server:   srvName,
				Role:     role,
				Engine:   resolveTunnelEngineLabel(srv, ""),
				InStack:  slices.Contains(cfg.Stack, srvName),
			})
			continue
		}
		profNames := make([]string, 0, len(srv.Profiles))
		for p := range srv.Profiles {
			profNames = append(profNames, p)
		}
		sort.Strings(profNames)
		for _, p := range profNames {
			sel := srvName + "/" + p
			entries = append(entries, tunnelListEntry{
				Selector: sel,
				Server:   srvName,
				Profile:  p,
				Role:     role,
				Engine:   resolveTunnelEngineLabel(srv, p),
				InStack:  slices.Contains(cfg.Stack, sel) || slices.Contains(cfg.Stack, srvName),
			})
		}
	}
	return map[string]any{
		"config_path": configPath,
		"stack":       cfg.Stack,
		"tunnels":     entries,
	}
}
