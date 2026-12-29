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
	"github.com/relux-works/wave-tun/desktop/internal/stack"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/session"
)

var (
	cleanupProcessListFunc                        = defaultCleanupProcessList
	cleanupIdentityFunc, cleanupSignalFunc        = processidentity.Read, syscall.Kill
	cleanupQueryHelperFunc, cleanupStopHelperFunc = vpncore.QueryProcessStatus, vpncore.StopProcess
	cleanupHelperSocketLstatFunc                  = func() (os.FileInfo, error) { return os.Lstat(vpncore.DefaultServiceConfig().SocketPath) }
	cleanupStopSessionFunc                        = session.StopIfCurrent
	cleanupStopOpenConnectFunc                    = openconnect.StopIfCurrent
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
func stackStateLockPath(cfg config.ProjectConfig, dirs []string) string {
	if dir := strings.TrimSpace(cfg.CacheDir); dir != "" {
		return filepath.Join(dir, "active-stack.json")
	}
	if len(dirs) > 0 && strings.TrimSpace(dirs[0]) != "" {
		return filepath.Join(strings.TrimSpace(dirs[0]), "active-stack.json")
	}
	return ""
}

func (a *App) preStartCleanup(ctx context.Context, cfg config.ProjectConfig) error {
	dirs := cleanupCacheDirs(cfg)
	lockedPath := stackStateLockPath(cfg, dirs)
	return stack.WithStateLock(ctx, lockedPath, func() error {
		return a.preStartCleanupLocked(ctx, cfg, lockedPath)
	})
}

func (a *App) preStartCleanupLocked(ctx context.Context, cfg config.ProjectConfig, lockedStackPath string) error {
	dirs := cleanupCacheDirs(cfg)
	_ = clearRuntimeStateFilesLocked(ctx, dirs, true, false, time.Now().UTC(), lockedStackPath)
	// Always serialize pending DNS recovery with activation and refuse stale
	// recovery if another egress session is currently live in any cache dir so
	// recovery never overwrites active egress DNS.
	if err := recoverStalePendingDNSHandoffs(dirs, cleanupGraceTimeout); err != nil {
		return fmt.Errorf("pre-start cleanup failed (pending DNS handoff recovery): %w", err)
	}
	if !hasLiveWaveTunTunnel(dirs) {
		targets, discoverErr := discoverUserlandWaveTunTargets(ctx, dirs)
		if discoverErr != nil {
			return fmt.Errorf("pre-start cleanup failed (userland target discovery): %w", discoverErr)
		}
		if len(targets) > 0 || slices.ContainsFunc(dirs, func(d string) bool {
			return fileExists(filepath.Join(d, "active-stack.json")) || fileExists(session.CurrentPath(d)) || fileExists(openconnect.CurrentPath(d))
		}) {
			remaining, _, err := a.executeCleanupLocked(ctx, cfg, dirs, true, lockedStackPath)
			if err != nil {
				return fmt.Errorf("pre-start cleanup failed (recovery pending): %w", err)
			}
			if remaining > 0 {
				return fmt.Errorf("pre-start cleanup left %d unrecovered tunnel(s)", remaining)
			}
			for _, d := range dirs {
				if c, loadErr := session.LoadCurrent(d); loadErr == nil && len(c.DNSHandoffServers) > 0 {
					return fmt.Errorf("pre-start cleanup left pending DNS handoff recovery record in %s", d)
				}
			}
		}
	}
	return nil
}

func ensureCacheSlotVacantBeforeStart(cacheDir string) error {
	cacheDir = strings.TrimSpace(cacheDir)
	if cacheDir == "" {
		return nil
	}
	if err := session.ClearCurrentIfInactive(cacheDir); err != nil {
		return fmt.Errorf("clear stale session in %s: %w", cacheDir, err)
	}
	cur, err := session.LoadCurrent(cacheDir)
	if errors.Is(err, os.ErrNotExist) {
		// LoadCurrent follows symlinks; verify via Lstat that no dangling
		// symlink or other directory entry occupies current-session.json
		// (which would fail O_CREATE|O_EXCL recovery persistence with EEXIST).
		if _, lerr := os.Lstat(session.CurrentPath(cacheDir)); !errors.Is(lerr, os.ErrNotExist) {
			if lerr != nil {
				return fmt.Errorf("inspect session record entry in %s: %w", cacheDir, lerr)
			}
			return fmt.Errorf("cache %s has dangling or non-regular session entry at %s; refusing launch", cacheDir, session.CurrentPath(cacheDir))
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("unreadable session record occupying %s: %w", cacheDir, err)
	}
	return fmt.Errorf("cache %s is still occupied by session %s (pid=%d); refusing launch", cacheDir, cur.ID, cur.PID)
}

func recoverStalePendingDNSHandoffs(dirs []string, grace time.Duration) error {
	type staleEntry struct {
		dir     string
		current session.CurrentSession
	}
	var (
		stale      []staleEntry
		liveEgress bool
		errs       []error
	)
	for _, d := range dirs {
		if oc, err := openconnect.LoadCurrent(d); err == nil && (oc.Server != "" || oc.Script != "" || strings.EqualFold(oc.ProcessComm, "openconnect")) {
			continue
		}
		c, err := session.LoadCurrent(d)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				// Fail closed on unreadable/corrupt records so stale DNS recovery
				// can never clobber a live egress whose record could not be read.
				liveEgress = true
				errs = append(errs, fmt.Errorf("read session record in %s: %w", d, err))
			}
			continue
		}
		alive, _, lerr := session.SessionAlive(c)
		if lerr != nil {
			liveEgress = true
			errs = append(errs, lerr)
			continue
		}
		if alive {
			liveEgress = true
			continue
		}
		if len(c.DNSHandoffServers) > 0 {
			stale = append(stale, staleEntry{dir: d, current: c})
		}
	}
	if len(stale) == 0 {
		return nil
	}
	// Also refuse recovery if the privileged helper reports any live egress
	// (sing-box) process, if helper status cannot be queried, or if the helper
	// socket exists on disk despite ping failing (transient ping timeout ->
	// indeterminate helper availability). Only confirmed ENOENT socket absence
	// permits proceeding without helper status.
	if !liveEgress {
		if vpncoreAvailableCLI() {
			procs, qerr := cleanupQueryHelperFunc(vpncore.DefaultServiceConfig(), vpncore.ProcStatusRequest{})
			if qerr != nil {
				liveEgress = true
				errs = append(errs, fmt.Errorf("query helper egress liveness before DNS recovery: %w", qerr))
			} else {
				for _, p := range procs {
					if p.Kind == "sing-box" {
						liveEgress = true
						break
					}
				}
			}
		} else if _, lerr := cleanupHelperSocketLstatFunc(); !errors.Is(lerr, os.ErrNotExist) {
			liveEgress = true
			if lerr != nil {
				errs = append(errs, fmt.Errorf("check helper socket presence before DNS recovery: %w", lerr))
			} else {
				errs = append(errs, errors.New("vpn-core helper socket present while ping failed; refusing stale DNS recovery"))
			}
		}
	}
	if liveEgress {
		for _, item := range stale {
			errs = append(errs, fmt.Errorf("refusing stale DNS handoff recovery in %s while another egress session is live or indeterminate", item.dir))
		}
		return errors.Join(errs...)
	}
	for _, item := range stale {
		if _, _, serr := cleanupStopSessionFunc(item.dir, item.current, config.PrivilegedLaunchConfig{Mode: item.current.LaunchMode}, true, grace); serr != nil {
			errs = append(errs, serr)
			continue
		}
		if after, aerr := session.LoadCurrent(item.dir); aerr == nil && session.SameSession(after, item.current) && len(after.DNSHandoffServers) > 0 {
			errs = append(errs, fmt.Errorf("pending DNS handoff record %s remained after recovery", item.current.ID))
		}
	}
	return errors.Join(errs...)
}

func (a *App) executeCleanup(ctx context.Context, cfg config.ProjectConfig, stopTunnels bool) (int, bool, error) {
	dirs := cleanupCacheDirs(cfg)
	lockedPath := stackStateLockPath(cfg, dirs)
	var (
		remaining int
		helperOK  bool
		runErr    error
	)
	if lockErr := stack.WithStateLock(ctx, lockedPath, func() error {
		remaining, helperOK, runErr = a.executeCleanupLocked(ctx, cfg, dirs, stopTunnels, lockedPath)
		return nil
	}); lockErr != nil {
		return 0, vpncoreAvailableCLI(), lockErr
	}
	return remaining, helperOK, runErr
}

func (a *App) executeCleanupLocked(ctx context.Context, cfg config.ProjectConfig, dirs []string, stopTunnels bool, lockedStackPath string) (int, bool, error) {
	cleanupStart := time.Now().UTC()
	helperOK, remaining, errs := vpncoreAvailableCLI(), 0, []error(nil)
	if stopTunnels {
		// Stop recorded sessions FIRST so each recorded tunnel restores its exact
		// saved DNS baseline via identity-conditional StopIfCurrent before helper
		// termination runs.
		dn, derr := checkOrStopRecordedTunnels(dirs, true, cleanupGraceTimeout)
		ownedPIDs := liveRecordedHelperPIDs(dirs)
		hn, herr := stopHelperTunnelsExcluding(cleanupGraceTimeout, ownedPIDs)
		remaining, errs = dn+hn, append(errs, derr, herr)
	}
	restoreErr := restoreIdleHostStateCLI(ctx)
	if remaining == 0 && !hasLiveWaveTunTunnel(dirs) {
		if orphanErr := stopOrphanedUserlandWaveTun(ctx, dirs, cleanupGraceTimeout); orphanErr != nil {
			errs = append(errs, orphanErr)
		} else if restoreErr == nil {
			if clearErr := clearRuntimeStateFilesLocked(ctx, dirs, false, stopTunnels, cleanupStart, lockedStackPath); clearErr != nil {
				errs = append(errs, clearErr)
			}
		}
	}
	errs = append(errs, restoreErr)
	return remaining, helperOK, errors.Join(errs...)
}

func liveRecordedHelperPIDs(dirs []string) map[int]bool {
	pids := map[int]bool{}
	for _, d := range dirs {
		if oc, err := openconnect.LoadCurrent(d); err == nil && (oc.Server != "" || oc.Script != "" || strings.EqualFold(oc.ProcessComm, "openconnect")) {
			if ok, pid, lerr := openconnect.SessionAlive(oc); lerr != nil || ok {
				if pid > 0 {
					pids[pid] = true
				} else if oc.PID > 0 {
					pids[oc.PID] = true
				}
			}
			continue
		}
		if c, err := session.LoadCurrent(d); err == nil {
			if ok, pid, lerr := session.SessionAlive(c); lerr != nil || ok {
				if pid > 0 {
					pids[pid] = true
				} else if c.PID > 0 {
					pids[c.PID] = true
				}
			}
		}
	}
	return pids
}

func stopHelperTunnelsExcluding(grace time.Duration, ownedPIDs map[int]bool) (int, error) {
	if len(ownedPIDs) == 0 {
		return stopHelperTunnels(grace)
	}
	if !vpncoreAvailableCLI() {
		return 0, nil
	}
	listUnowned := func() ([]vpncore.ManagedProcessInfo, error) {
		procs, err := cleanupQueryHelperFunc(vpncore.DefaultServiceConfig(), vpncore.ProcStatusRequest{})
		if err != nil {
			return nil, err
		}
		var out []vpncore.ManagedProcessInfo
		for _, p := range procs {
			if p.Kind != "sing-box" && p.Kind != "openconnect" {
				continue
			}
			if p.PID > 0 && ownedPIDs[p.PID] {
				continue
			}
			out = append(out, p)
		}
		return out, nil
	}
	unowned, err := listUnowned()
	if err != nil || len(unowned) == 0 {
		return len(unowned), err
	}
	for i, sig := range []string{"-TERM", "-KILL"} {
		signaledAny := false
		for _, p := range unowned {
			if strings.TrimSpace(p.Slot) == "" {
				continue
			}
			signaledAny = true
			if _, serr := cleanupStopHelperFunc(vpncore.DefaultServiceConfig(), vpncore.ProcStopRequest{Slot: p.Slot, Signal: sig}); serr != nil {
				return len(unowned), serr
			}
		}
		if !signaledAny {
			return len(unowned), fmt.Errorf("refusing bulk helper stop while live session(s) exist (%d unowned slotless helper tunnel(s) remaining)", len(unowned))
		}
		for dl := time.Now().Add([]time.Duration{grace, 1500 * time.Millisecond}[i]); time.Now().Before(dl); time.Sleep(100 * time.Millisecond) {
			unowned, err = listUnowned()
			if err != nil || len(unowned) == 0 {
				return len(unowned), err
			}
		}
		unowned, err = listUnowned()
		if err != nil || len(unowned) == 0 {
			return len(unowned), err
		}
	}
	return len(unowned), fmt.Errorf("%d unowned helper-managed tunnel(s) still running after SIGKILL", len(unowned))
}
func checkOrStopRecordedTunnels(dirs []string, stop bool, grace time.Duration) (int, error) {
	rem, errs := 0, []error(nil)
	check := func(needsStop bool, lerr error, doStop func() error) {
		if lerr != nil || (needsStop && !stop) {
			rem, errs = rem+1, append(errs, lerr)
		} else if needsStop {
			if serr := doStop(); serr != nil {
				rem, errs = rem+1, append(errs, serr)
			}
		}
	}
	for _, d := range dirs {
		if oc, err := openconnect.LoadCurrent(d); err == nil && (oc.Server != "" || oc.Script != "" || strings.EqualFold(oc.ProcessComm, "openconnect")) {
			ok, _, lerr := openconnect.SessionAlive(oc)
			check(ok, lerr, func() error { _, _, e := cleanupStopOpenConnectFunc(d, oc, grace); return e })
		} else if c, err := session.LoadCurrent(d); err == nil {
			ok, _, lerr := session.SessionAlive(c)
			sidecarLive := false
			if lerr == nil && !ok && len(c.Sidecars) > 0 {
				if stopped, serr := session.SessionStopped(c); serr != nil {
					lerr = serr
				} else {
					sidecarLive = !stopped
				}
			}
			needsStop := ok || sidecarLive
			if stop && len(c.DNSHandoffServers) > 0 {
				needsStop = true
			}
			check(needsStop, lerr, func() error {
				_, _, e := cleanupStopSessionFunc(d, c, config.PrivilegedLaunchConfig{Mode: c.LaunchMode}, true, grace)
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
func isCleanupProcessExited(pid int, idErr error) bool {
	if errors.Is(idErr, syscall.ESRCH) || errors.Is(idErr, os.ErrProcessDone) {
		return true
	}
	// On Darwin, SysctlKinfoProc returns EIO when kern.proc.pid returns 0 bytes
	// for an exited PID. Confirm exit via kill(pid, 0) == ESRCH so unreadable
	// identity on a live process still fails closed.
	if errors.Is(idErr, syscall.EIO) {
		if err := cleanupSignalFunc(pid, 0); errors.Is(err, syscall.ESRCH) {
			return true
		}
	}
	return false
}

func targetAlive(t cleanupProcTarget) (bool, error) {
	comm, start, err := cleanupIdentityFunc(t.pid)
	if err != nil {
		if isCleanupProcessExited(t.pid, err) {
			return false, nil
		}
		return false, err
	}
	return processidentity.Matches(comm, start, t.comm, t.start, ""), nil
}
func anyTargetAlive(targets []cleanupProcTarget) (bool, error) {
	for _, t := range targets {
		alive, err := targetAlive(t)
		if err != nil {
			return false, err
		}
		if alive {
			return true, nil
		}
	}
	return false, nil
}
func stopOrphanedUserlandWaveTun(ctx context.Context, dirs []string, grace time.Duration) error {
	targets, discoverErr := discoverUserlandWaveTunTargets(ctx, dirs)
	if discoverErr != nil {
		return fmt.Errorf("discover orphaned userland wave-tun targets: %w", discoverErr)
	}
	if len(targets) == 0 {
		return nil
	}
	for i, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		for _, t := range targets {
			alive, err := targetAlive(t)
			if err != nil {
				return fmt.Errorf("verify orphaned userland wave-tun pid %d identity: %w", t.pid, err)
			}
			if alive {
				_ = cleanupSignalFunc(t.pid, sig)
			}
		}
		wait := grace
		if i == 1 {
			wait = 1500 * time.Millisecond
		}
		for dl := time.Now().Add(wait); time.Now().Before(dl); time.Sleep(100 * time.Millisecond) {
			alive, err := anyTargetAlive(targets)
			if err != nil {
				return fmt.Errorf("confirm orphaned userland wave-tun exit: %w", err)
			}
			if !alive {
				return nil
			}
		}
		alive, err := anyTargetAlive(targets)
		if err != nil {
			return fmt.Errorf("confirm orphaned userland wave-tun exit: %w", err)
		}
		if !alive {
			return nil
		}
	}
	alive, err := anyTargetAlive(targets)
	if err != nil {
		return fmt.Errorf("confirm orphaned userland wave-tun exit: %w", err)
	}
	if alive {
		return errors.New("orphaned userland wave-tun process did not exit after SIGKILL")
	}
	return nil
}
func discoverUserlandWaveTunTargets(ctx context.Context, dirs []string) ([]cleanupProcTarget, error) {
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
		return out, err
	}
	var idErrs []error
	for line := range strings.SplitSeq(string(raw), "\n") {
		if m := cleanupPSRowRE.FindStringSubmatch(line); m != nil && isWaveTunSubcommandRow(m[4]) {
			pid, _ := strconv.Atoi(m[1])
			puid, _ := strconv.Atoi(m[2])
			wantComm := filepath.Base(strings.Fields(m[4])[0])
			if psStart, err := time.Parse("Mon Jan _2 15:04:05 2006", m[3]); err == nil && pid > 0 && puid == os.Getuid() && !seen[pid] {
				comm, start, idErr := cleanupIdentityFunc(pid)
				if idErr != nil {
					if !isCleanupProcessExited(pid, idErr) {
						idErrs = append(idErrs, fmt.Errorf("verify userland wave-tun pid %d identity: %w", pid, idErr))
					}
					continue
				}
				if strings.EqualFold(comm, wantComm) && !start.IsZero() && start.Truncate(time.Second).Sub(psStart).Abs() <= time.Second {
					seen[pid], out = true, append(out, cleanupProcTarget{pid, comm, start})
				}
			}
		}
	}
	return out, errors.Join(idErrs...)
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
func hasSessionStartedSince(dirs []string, since time.Time) bool {
	for _, d := range dirs {
		if oc, err := openconnect.LoadCurrent(d); err == nil && (oc.Server != "" || oc.Script != "" || strings.EqualFold(oc.ProcessComm, "openconnect")) {
			if oc.StartedAt.After(since) {
				if alive, _, lerr := openconnect.SessionAlive(oc); lerr != nil || alive {
					return true
				}
			}
			continue
		}
		if c, err := session.LoadCurrent(d); err == nil && c.StartedAt.After(since) {
			if alive, _, lerr := session.SessionAlive(c); lerr != nil || alive {
				return true
			}
		}
	}
	return false
}

func hasLiveWaveTunTunnel(dirs []string) bool {
	if n, err := activeHelperTunnelCount(); err != nil || n > 0 {
		return true
	}
	r, _ := checkOrStopRecordedTunnels(dirs, false, 0)
	return r > 0
}
func clearRuntimeStateFiles(ctx context.Context, dirs []string, legacyOnly, clearStackState bool, cleanupStart time.Time) error {
	return clearRuntimeStateFilesLocked(ctx, dirs, legacyOnly, clearStackState, cleanupStart, "")
}

func clearRuntimeStateFilesLocked(ctx context.Context, dirs []string, legacyOnly, clearStackState bool, cleanupStart time.Time, alreadyLockedStackPath string) error {
	var errs []error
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
		stackPath := filepath.Join(d, "active-stack.json")
		allowFn := func(st stack.ActiveStackState) bool {
			if hasLiveWaveTunTunnel(dirs) {
				return false
			}
			if !clearStackState {
				return len(st.Members) == 0
			}
			return len(st.Members) == 0 || !st.UpdatedAt.After(cleanupStart)
		}
		var rmErr error
		if alreadyLockedStackPath != "" && filepath.Clean(stackPath) == filepath.Clean(alreadyLockedStackPath) {
			rmErr = stack.RemoveStateLocked(stackPath, allowFn)
		} else {
			rmErr = stack.RemoveStateUnderLock(ctx, stackPath, allowFn)
		}
		if rmErr != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", stackPath, rmErr))
		}
	}
	return errors.Join(errs...)
}

func clearLegacySessionIfInactive(_ context.Context, cacheDir string) {
	if !fileExists(session.CurrentPath(cacheDir)) {
		return
	}
	if oc, ocErr := openconnect.LoadCurrent(cacheDir); ocErr == nil && (oc.Server != "" || oc.Script != "" || strings.EqualFold(oc.ProcessComm, "openconnect")) {
		return
	}
	// Compare liveness, pending DNS handoff, and unlink atomically under the
	// same withCurrentRecordLock used by SaveCurrent / SaveCurrentIfAbsent /
	// StopIfCurrent so concurrent stack activation cannot be unlinked.
	_ = session.ClearCurrentIfInactive(cacheDir)
}
