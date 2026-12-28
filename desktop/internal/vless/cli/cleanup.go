package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnect"
	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/processidentity"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/session"
)

var (
	cleanupProcessListFunc                        = defaultCleanupProcessList
	cleanupIdentityFunc, cleanupSignalFunc        = processidentity.Read, syscall.Kill
	cleanupQueryHelperFunc, cleanupStopHelperFunc = vpncore.QueryProcessStatus, vpncore.StopProcess
	cleanupGraceTimeout, cleanupPSRowRE           = 3 * time.Second, regexp.MustCompile(`^\s*(\d+)\s+(\d+)\s+([A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4})\s+(\S.*?)\s*$`)
)

func defaultCleanupProcessList() ([]byte, error) {
	return runBoundedCleanupProcessList(context.Background())
}

func runBoundedCleanupProcessList(parent context.Context) ([]byte, error) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/ps", "-ww", "-axo", "pid=,uid=,lstart=,command=")
	cmd.Env = append(os.Environ(), "LC_ALL=C", "TZ=UTC0")
	cmd.WaitDelay = 500 * time.Millisecond
	return cmd.CombinedOutput()
}

func cleanupProcessListWithContext(parent context.Context) ([]byte, error) {
	if fmt.Sprintf("%p", cleanupProcessListFunc) != fmt.Sprintf("%p", defaultCleanupProcessList) {
		return cleanupProcessListFunc()
	}
	return runBoundedCleanupProcessList(parent)
}

type cleanupProcTarget struct {
	pid   int
	comm  string
	start time.Time
}

func (a *App) runCleanup(args []string) int {
	fs := flag.NewFlagSet("cleanup", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath, disableFC := fs.String("config", "", "Path to config file"), fs.Bool("disable-failclosed", false, "Also disarm fail_closed PF anchor")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintf(a.stderr, "usage: %s cleanup [--config path] [--disable-failclosed]\n", a.programName)
		return 2
	}
	cfg, _ := loadConfig(*configPath)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tunnels, helperOK, err := a.executeCleanup(ctx, cfg, true)
	pf, dns, pac, res, st := "unknown", "unknown", "unknown", "unknown", "partial"
	if helperOK {
		pf, dns, pac, res, st = "off", "automatic", "off", "clean", "clean"
		if *disableFC {
			err = errors.Join(err, failClosedClearCLI(vpncore.DefaultServiceConfig()))
		}
		if fc, ferr := failClosedStatusCLI(vpncore.DefaultServiceConfig()); ferr != nil {
			pf = "unknown"
		} else if fc.AnchorLoaded {
			pf = "armed(return)"
		} else if fc.Enabled {
			pf = "degraded"
		}
	} else if *disableFC {
		err = errors.Join(err, errors.New("cannot disable fail_closed: vpn-core helper unreachable"))
	}
	if err != nil || tunnels > 0 {
		st = "partial"
	}
	fmt.Fprintf(a.stdout, "tunnels=%d pf_failclosed=%s dns=%s pac=%s resolvers=%s state=%s\n", tunnels, pf, dns, pac, res, st)
	if err != nil {
		fmt.Fprintf(a.stderr, "cleanup failed: %v\n", err)
		return 1
	}
	return 0
}
func (a *App) cleanupAfterIdle(ctx context.Context, configPath string) error {
	cfg, _ := loadConfig(configPath)
	_, _, err := a.executeCleanup(ctx, cfg, false)
	return err
}
func (a *App) preStartCleanup(ctx context.Context, cfg config.ProjectConfig) {
	dirs := cleanupCacheDirs(cfg)
	clearRuntimeStateFiles(ctx, dirs, true, false)
	if !hasLiveWaveTunTunnel(dirs) && (len(discoverUserlandWaveTunTargets(ctx, dirs)) > 0 || slices.ContainsFunc(dirs, func(d string) bool {
		return fileExists(filepath.Join(d, "active-stack.json")) || fileExists(session.CurrentPath(d)) || fileExists(openconnect.CurrentPath(d))
	})) {
		_, _, _ = a.executeCleanup(ctx, cfg, true)
	}
}
func (a *App) executeCleanup(ctx context.Context, cfg config.ProjectConfig, stopTunnels bool) (int, bool, error) {
	dirs, helperOK, remaining, errs := cleanupCacheDirs(cfg), vpncoreAvailableCLI(), 0, []error(nil)
	if stopTunnels {
		hn, herr := stopHelperTunnels(cleanupGraceTimeout)
		dn, derr := checkOrStopRecordedTunnels(dirs, true, cleanupGraceTimeout)
		remaining, errs = hn+dn, append(errs, herr, derr)
	}
	restoreErr := restoreIdleHostStateCLI(ctx)
	if remaining == 0 && !hasLiveWaveTunTunnel(dirs) {
		stopOrphanedUserlandWaveTun(ctx, dirs, cleanupGraceTimeout)
		if restoreErr == nil {
			clearRuntimeStateFiles(ctx, dirs, false, stopTunnels)
		}
	}
	return remaining, helperOK, errors.Join(append(errs, restoreErr)...)
}
func checkOrStopRecordedTunnels(dirs []string, stop bool, grace time.Duration) (int, error) {
	rem, errs := 0, []error(nil)
	check := func(ok bool, lerr error, doStop func() error) {
		if lerr != nil || (ok && !stop) {
			rem, errs = rem+1, append(errs, lerr)
		} else if ok {
			if serr := doStop(); serr != nil {
				rem, errs = rem+1, append(errs, serr)
			}
		}
	}
	for _, d := range dirs {
		if oc, err := openconnect.LoadCurrent(d); err == nil && (oc.Server != "" || oc.Script != "" || strings.EqualFold(oc.ProcessComm, "openconnect")) {
			ok, _, lerr := openconnect.SessionAlive(oc)
			check(ok, lerr, func() error { _, _, e := openconnect.Stop(d, grace); return e })
		} else if c, err := session.LoadCurrent(d); err == nil {
			ok, _, lerr := session.SessionAlive(c)
			check(ok, lerr, func() error {
				_, _, e := session.Stop(d, config.PrivilegedLaunchConfig{Mode: c.LaunchMode}, true, grace)
				return e
			})
		}
	}
	return rem, errors.Join(errs...)
}
func activeHelperTunnelCount() (int, error) {
	if !vpncoreAvailableCLI() {
		return 0, nil
	}
	procs, err := cleanupQueryHelperFunc(vpncore.DefaultServiceConfig(), vpncore.ProcStatusRequest{})
	return len(slices.DeleteFunc(slices.Clone(procs), func(p vpncore.ManagedProcessInfo) bool { return p.Kind != "sing-box" && p.Kind != "openconnect" })), err
}
func stopHelperTunnels(grace time.Duration) (int, error) {
	n, err := activeHelperTunnelCount()
	for i, sig := range []string{"-TERM", "-KILL"} {
		if err != nil || n == 0 {
			return n, err
		}
		if _, err = cleanupStopHelperFunc(vpncore.DefaultServiceConfig(), vpncore.ProcStopRequest{All: true, Signal: sig}); err != nil {
			return n, err
		}
		for dl := time.Now().Add([]time.Duration{grace, 1500 * time.Millisecond}[i]); time.Now().Before(dl) && n > 0 && err == nil; time.Sleep(100 * time.Millisecond) {
			n, err = activeHelperTunnelCount()
		}
	}
	if err != nil || n == 0 {
		return n, err
	}
	return n, fmt.Errorf("%d helper-managed tunnel(s) still running after SIGKILL", n)
}
func targetAlive(t cleanupProcTarget) bool {
	comm, start, err := cleanupIdentityFunc(t.pid)
	return err == nil && processidentity.Matches(comm, start, t.comm, t.start, "")
}
func stopOrphanedUserlandWaveTun(ctx context.Context, dirs []string, grace time.Duration) {
	targets := discoverUserlandWaveTunTargets(ctx, dirs)
	if len(targets) == 0 {
		return
	}
	for i, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		for _, t := range targets {
			if targetAlive(t) {
				_ = cleanupSignalFunc(t.pid, sig)
			}
		}
		for dl := time.Now().Add(grace); i == 0 && time.Now().Before(dl); time.Sleep(100 * time.Millisecond) {
			if !slices.ContainsFunc(targets, targetAlive) {
				return
			}
		}
	}
}
func discoverUserlandWaveTunTargets(ctx context.Context, dirs []string) []cleanupProcTarget {
	seen, out := map[int]bool{os.Getpid(): true}, []cleanupProcTarget(nil)
	for _, dir := range dirs {
		if cur, err := session.LoadCurrent(dir); err == nil {
			for _, sc := range cur.Sidecars {
				if sc.PID > 0 && !seen[sc.PID] && sc.ProcessComm != "" && !sc.ProcessStart.IsZero() {
					seen[sc.PID], out = true, append(out, cleanupProcTarget{sc.PID, sc.ProcessComm, sc.ProcessStart})
				}
			}
		}
	}
	raw, err := cleanupProcessListWithContext(ctx)
	if err != nil {
		return out
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if m := cleanupPSRowRE.FindStringSubmatch(line); m != nil && isWaveTunSubcommandRow(m[4]) {
			pid, _ := strconv.Atoi(m[1])
			puid, _ := strconv.Atoi(m[2])
			wantComm := filepath.Base(strings.Fields(m[4])[0])
			if psStart, err := time.Parse("Mon Jan _2 15:04:05 2006", m[3]); err == nil && pid > 0 && puid == os.Getuid() && !seen[pid] {
				if comm, start, err := cleanupIdentityFunc(pid); err == nil && strings.EqualFold(comm, wantComm) && !start.IsZero() && start.Truncate(time.Second).Sub(psStart).Abs() <= time.Second {
					seen[pid], out = true, append(out, cleanupProcTarget{pid, comm, start})
				}
			}
		}
	}
	return out
}
func isWaveTunSubcommandRow(cmdline string) bool {
	f := strings.Fields(cmdline)
	return len(f) >= 2 && slices.Contains([]string{"wave-tun", "tun-wave", "vless-tun", "openconnect-tun"}, filepath.Base(f[0])) &&
		slices.ContainsFunc(f[1:], func(a string) bool { return a == "_awg-proxy" || a == "_watchdog" || a == openconnect.PACServeCommand })
}
func cleanupCacheDirs(cfg config.ProjectConfig) []string {
	dirs := []string{strings.TrimSpace(cfg.CacheDir), strings.TrimSpace(openconnect.DefaultCacheDir())}
	for _, s := range cfg.Servers {
		dirs = append(dirs, strings.TrimSpace(s.CacheDir))
		if s.OpenConnect != nil {
			dirs = append(dirs, strings.TrimSpace(s.OpenConnect.CacheDir))
		}
	}
	dirs = slices.DeleteFunc(dirs, func(s string) bool { return s == "" })
	slices.Sort(dirs)
	return slices.Compact(dirs)
}
func hasLiveWaveTunTunnel(dirs []string) bool {
	if n, err := activeHelperTunnelCount(); err != nil || n > 0 {
		return true
	}
	r, _ := checkOrStopRecordedTunnels(dirs, false, 0)
	return r > 0
}
func clearRuntimeStateFiles(ctx context.Context, dirs []string, legacyOnly, clearStackState bool) {
	for _, d := range dirs {
		pats := []string{filepath.Join(d, "watchdog-*"), filepath.Join(d, "runtime", "watchdog-*"), filepath.Join(d, "awg-dead-endpoints.json"), filepath.Join(d, "awg-dead-servers.json"), filepath.Join(d, "awg-lkg-*.json")}
		for _, pat := range pats {
			matches, _ := filepath.Glob(pat)
			for _, m := range matches {
				_ = os.Remove(m)
			}
		}
		if legacyOnly {
			continue
		}
		// Dispatch conditional locked removal by record provider type so a VLESS
		// record is never evaluated as OpenConnect (or vice versa) and live/connecting
		// replacements published concurrently are always preserved.
		if oc, err := openconnect.LoadCurrent(d); err == nil && (oc.Server != "" || oc.Script != "" || strings.EqualFold(oc.ProcessComm, "openconnect")) {
			_ = openconnect.ClearCurrentIfInactive(d)
		} else {
			clearLegacySessionIfInactive(ctx, d)
		}
		if clearStackState {
			_ = os.Remove(filepath.Join(d, "active-stack.json"))
		}
	}
}

func clearLegacySessionIfInactive(ctx context.Context, cacheDir string) {
	if !fileExists(session.CurrentPath(cacheDir)) {
		return
	}
	lockCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	unlock, err := acquireLegacySessionLock(lockCtx, cacheDir)
	if err != nil {
		return
	}
	defer unlock()
	if oc, ocErr := openconnect.LoadCurrent(cacheDir); ocErr == nil && (oc.Server != "" || oc.Script != "" || strings.EqualFold(oc.ProcessComm, "openconnect")) {
		return
	}
	current, err := session.LoadCurrent(cacheDir)
	if err != nil {
		return
	}
	alive, _, err := session.SessionAlive(current)
	if err == nil && !alive {
		_ = os.Remove(session.CurrentPath(cacheDir))
	}
}
