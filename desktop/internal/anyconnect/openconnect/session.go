package openconnect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/processidentity"
)

const (
	sessionTimestampFormat          = "20060102T150405Z"
	logFilePrefix                   = "openconnect-session-"
	metadataFilePrefix              = "session-"
	runtimeFileName                 = "current-session.json"
	currentLockFileName             = "current.lock"
	orphanCleanupLogName            = "orphan-cleanup.log"
	startupLockFileName             = "startup.lock"
	openConnectStopGraceDefault     = 3 * time.Second
	openConnectStopGraceMax         = 4 * time.Second
	openConnectStopTotalMax         = 12 * time.Second
	openConnectStopCleanupWaitMax   = 3 * time.Second
	openConnectStopKillWait         = 1500 * time.Millisecond
	openConnectHelperKillWait       = 1500 * time.Millisecond
	openConnectProbeCmdTimeout      = 2 * time.Second
	openConnectSignalCmdTimeout     = 5 * time.Second
	openConnectOrphanCleanupTimeout = 5 * time.Second
	openConnectHelperPSStartLayout  = "Mon Jan _2 15:04:05 2006"
)

var (
	cleanupOrphanedResolverStateOpenConnect         = cleanupOrphanedResolverState
	cleanupOrphanedResolverStateDeadlineOpenConnect = cleanupOrphanedResolverStateWithDeadline
	orphanedPACBackupPresentOpenConnect             = orphanedPACBackupPresent
	orphanCleanupNetworksetupOpenConnect            = defaultNetworksetup
	resolverDirOpenConnect                          = "/private/etc/resolver"
	detectStateOpenConnect                          = DetectState
	waitForSessionCleanupOpenConnect                = waitForSessionCleanup
	terminateSessionHelpersOpenConnect              = terminateSessionHelpers
	sessionHelperProcsOpenConnect                   = sessionHelperProcs
	helperProcessIdentityOpenConnect                = processidentity.Read
	signalHelperProcessOpenConnect                  = syscall.Kill
	dynamicStoreKeyExistsOpenConnect                = dynamicStoreKeyExists
	execCommandContextOpenConnect                   = exec.CommandContext
	acquireStopCleanupLockOpenConnect               = acquireOpenConnectStopCleanupLock
	errOpenConnectStartupInProgress                 = errors.New("another openconnect startup is already in progress for this cache")
	errHelperPermissionDenied                       = errors.New("permission denied terminating openconnect session helper")
	openConnectHelperPSRowRE                        = regexp.MustCompile(`^\s*(\d+)\s+(\d+)\s+([A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4})\s+(\S.*?)\s*$`)
)

type sessionHelperProc struct {
	pid   int
	comm  string
	start time.Time
}

type CurrentSession struct {
	Handle           string    `json:"handle,omitempty"`
	GatewayIPs       []string  `json:"gateway_ips,omitempty"`
	ProcessComm      string    `json:"process_comm,omitempty"`
	ProcessStart     time.Time `json:"process_start,omitempty"`
	ID               string    `json:"id"`
	PID              int       `json:"pid"`
	StartedAt        time.Time `json:"started_at"`
	LogPath          string    `json:"log_path"`
	MetadataPath     string    `json:"metadata_path"`
	PIDFilePath      string    `json:"pid_file_path,omitempty"`
	Server           string    `json:"server"`
	ResolvedFrom     string    `json:"resolved_from,omitempty"`
	Mode             string    `json:"mode"`
	PrivilegedMode   string    `json:"privileged_mode,omitempty"`
	Script           string    `json:"script"`
	Command          []string  `json:"command"`
	Interface        string    `json:"interface,omitempty"`
	Profile          string    `json:"profile,omitempty"`
	IncludeRoutes    []string  `json:"include_routes,omitempty"`
	VPNDomains       []string  `json:"vpn_domains,omitempty"`
	BypassSuffixes   []string  `json:"bypass_suffixes,omitempty"`
	VPNNameservers   []string  `json:"vpn_nameservers,omitempty"`
	PAC              string    `json:"pac,omitempty"`
	HelperSocketPath string    `json:"helper_socket_path,omitempty"`
	Connecting       bool      `json:"connecting,omitempty"`
}

type openConnectStartupLock struct {
	file *os.File
}

type OverlayDNS struct {
	Domains       []string
	BypassDomains []string
	Nameservers   []string
	RouteExcludes []string
	Interface     string
}

type connectConvergenceExpectations struct {
	RouteOverrides bool
	DNSShim        bool
	ProbeSync      bool
}

type connectConvergenceState struct {
	ConnectEventSeen  bool
	ConnectExitSeen   bool
	ConnectExitCode   int
	RouteOverrideSeen bool
	DNSShimSeen       bool
	ProbeSyncSeen     bool
	ProbeSyncSuccess  bool
	PendingProbeSync  int
}

func DefaultCacheDir() string {
	if dir := os.Getenv("XDG_CACHE_HOME"); dir != "" {
		return filepath.Join(dir, "openconnect-tun")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "openconnect-tun")
	}
	return filepath.Join(".cache", "openconnect-tun")
}

func ResolveCacheDir(cacheDir string) string {
	cacheDir = strings.TrimSpace(cacheDir)
	if cacheDir == "" {
		return DefaultCacheDir()
	}
	return cacheDir
}

func SessionsDir(cacheDir string) string {
	return filepath.Join(cacheDir, "sessions")
}

func RuntimeDir(cacheDir string) string {
	return filepath.Join(cacheDir, "runtime")
}

func CurrentPath(cacheDir string) string {
	return filepath.Join(RuntimeDir(cacheDir), runtimeFileName)
}

func newOpenConnectAttemptID(now time.Time) (string, error) {
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("generate openconnect attempt id: %w", err)
	}
	return now.UTC().Format(sessionTimestampFormat) + "-" + hex.EncodeToString(suffix[:]), nil
}

func acquireOpenConnectStartupLock(cacheDir string) (*openConnectStartupLock, error) {
	runtimeDir := RuntimeDir(cacheDir)
	if err := os.MkdirAll(runtimeDir, 0o755); err != nil {
		return nil, fmt.Errorf("create openconnect runtime directory: %w", err)
	}
	lockPath := filepath.Join(runtimeDir, startupLockFileName)
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open openconnect startup lock: %w", err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w; retry after it exits", errOpenConnectStartupInProgress)
		}
		return nil, fmt.Errorf("lock openconnect startup: %w", err)
	}
	return &openConnectStartupLock{file: file}, nil
}

func acquireOpenConnectStopCleanupLock(cacheDir string) (*openConnectStartupLock, error) {
	lock, err := acquireOpenConnectStartupLock(cacheDir)
	if errors.Is(err, errOpenConnectStartupInProgress) {
		return nil, fmt.Errorf("%w; retry stop after it finishes", errOpenConnectStartupInProgress)
	}
	return lock, err
}

func (lock *openConnectStartupLock) Close() error {
	if lock == nil || lock.file == nil {
		return nil
	}
	file := lock.file
	lock.file = nil
	unlockErr := syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	closeErr := file.Close()
	return errors.Join(
		wrapSessionError("unlock openconnect startup", unlockErr),
		wrapSessionError("close openconnect startup lock", closeErr),
	)
}

func LoadCurrent(cacheDir string) (CurrentSession, error) {
	raw, err := os.ReadFile(CurrentPath(cacheDir))
	if err != nil {
		return CurrentSession{}, err
	}

	var current CurrentSession
	if err := json.Unmarshal(raw, &current); err != nil {
		return CurrentSession{}, err
	}
	return current, nil
}

func ActiveOverlayDNS(cacheDir string) (*OverlayDNS, error) {
	current, err := LoadCurrent(ResolveCacheDir(cacheDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var alive bool
	if current.Connecting {
		alive, err = processAliveOpenConnect(current.PID)
	} else {
		alive, _, err = SessionAlive(current)
	}
	if err != nil {
		return nil, err
	}
	if !alive {
		return nil, nil
	}

	return SessionOverlayDNS(current), nil
}

// SessionOverlayDNS derives the routes and resolver settings emitted by an
// identified session without discovering a different session on disk.
func SessionOverlayDNS(current CurrentSession) *OverlayDNS {
	spec := supplementalResolverSpecForConnect(current.Mode, current.Server, ConnectOptions{
		IncludeRoutes:  append([]string(nil), current.IncludeRoutes...),
		VPNDomains:     append([]string(nil), current.VPNDomains...),
		BypassSuffixes: append([]string(nil), current.BypassSuffixes...),
		VPNNameservers: append([]string(nil), current.VPNNameservers...),
	})
	if spec == nil || len(spec.Domains) == 0 || len(spec.Nameservers) == 0 {
		return nil
	}

	bypassDomains := spec.BypassDomains
	if len(bypassDomains) == 0 {
		bypassDomains = normalizeDomainSuffixesOpenConnect(current.BypassSuffixes)
	}

	iface := strings.TrimSpace(current.Interface)
	if iface == "" || iface == "unknown" {
		iface = strings.TrimSpace(ResolveSessionInterface(current))
	}
	return &OverlayDNS{
		BypassDomains: append([]string(nil), bypassDomains...),
		Domains:       append([]string(nil), spec.Domains...),
		Nameservers:   append([]string(nil), spec.Nameservers...),
		RouteExcludes: uniqueStrings(append(append([]string(nil), spec.RouteOverrides...), overlayGatewayRouteExcludes(current)...)),
		Interface:     iface,
	}
}

// withCurrentRecordLockOpenConnect serializes publication and conditional
// removal of current-session.json without conflicting with startup.lock.
// Lock order: Coordinator.mu -> active-stack.json.lock -> startup.lock -> current.lock.
func withCurrentRecordLockOpenConnect(cacheDir string, fn func() error) error {
	return withCurrentRecordLockOpenConnectTimeout(cacheDir, 5*time.Second, fn)
}

func withCurrentRecordLockOpenConnectTimeout(cacheDir string, timeout time.Duration, fn func() error) error {
	runtimeDir := RuntimeDir(cacheDir)
	if err := os.MkdirAll(runtimeDir, 0o755); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(runtimeDir, currentLockFileName), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if timeout <= 0 {
		return context.DeadlineExceeded
	}
	deadline := time.Now().Add(timeout)
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("lock openconnect current-session record: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting %s for openconnect current.lock", timeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return fn()
}

func SaveCurrent(cacheDir string, current CurrentSession) error {
	return withCurrentRecordLockOpenConnect(cacheDir, func() error {
		return saveJSON(CurrentPath(cacheDir), current)
	})
}

func ClearCurrent(cacheDir string) error {
	return withCurrentRecordLockOpenConnect(cacheDir, func() error {
		err := os.Remove(CurrentPath(cacheDir))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	})
}

// ClearCurrentIfInactive removes current-session.json under current.lock only
// when it belongs to an inactive, non-connecting OpenConnect session.
func ClearCurrentIfInactive(cacheDir string) error {
	return withCurrentRecordLockOpenConnectTimeout(cacheDir, time.Second, func() error {
		current, err := LoadCurrent(cacheDir)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !isOpenConnectSessionRecord(current) || current.Connecting {
			return nil
		}
		alive, _, err := SessionAlive(current)
		if err != nil || alive {
			return err
		}
		if err := os.Remove(CurrentPath(cacheDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

func isOpenConnectSessionRecord(current CurrentSession) bool {
	return current.Server != "" || current.Script != "" || strings.EqualFold(current.ProcessComm, "openconnect")
}

func clearCurrentOpenConnectAttempt(cacheDir, attemptID string) error {
	return clearCurrentOpenConnectAttemptTimeout(cacheDir, attemptID, 5*time.Second)
}

func clearCurrentOpenConnectAttemptTimeout(cacheDir, attemptID string, timeout time.Duration) error {
	return withCurrentRecordLockOpenConnectTimeout(cacheDir, timeout, func() error {
		current, err := LoadCurrent(cacheDir)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if current.ID != attemptID {
			return nil
		}
		err = os.Remove(CurrentPath(cacheDir))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	})
}

func wrapSessionError(action string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", action, err)
}

func SaveMetadata(current CurrentSession) error {
	if current.MetadataPath == "" {
		return errors.New("metadata path is required")
	}
	return saveJSON(current.MetadataPath, current)
}

func ProcessAlive(pid int) (bool, error) {
	if pid <= 0 {
		return false, nil
	}
	err := syscall.Kill(pid, 0)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, syscall.ESRCH) {
		return false, nil
	}
	if errors.Is(err, syscall.EPERM) {
		return true, nil
	}
	return false, err
}

func SessionAlive(current CurrentSession) (bool, int, error) {
	alive, err := processAliveOpenConnect(current.PID)
	if err != nil || !alive {
		return false, current.PID, err
	}
	matches, err := sessionProcessMatches(current)
	return matches, current.PID, err
}

func connectConvergenceExpectationsForSession(current CurrentSession) connectConvergenceExpectations {
	spec := supplementalResolverSpecForConnect(current.Mode, current.Server, ConnectOptions{
		IncludeRoutes:  append([]string(nil), current.IncludeRoutes...),
		VPNDomains:     append([]string(nil), current.VPNDomains...),
		BypassSuffixes: append([]string(nil), current.BypassSuffixes...),
		VPNNameservers: append([]string(nil), current.VPNNameservers...),
	})
	if spec == nil {
		return connectConvergenceExpectations{}
	}
	return connectConvergenceExpectations{
		RouteOverrides: len(spec.RouteOverrides) > 0,
		DNSShim:        !spec.UseScutilState && strings.TrimSpace(spec.Label) != "" && len(spec.Domains) > 0 && len(spec.Nameservers) > 0,
	}
}

func (expect connectConvergenceExpectations) required() bool {
	return expect.RouteOverrides || expect.DNSShim || expect.ProbeSync
}

func (state connectConvergenceState) ready(expect connectConvergenceExpectations) (bool, error) {
	if !state.ConnectEventSeen || !state.ConnectExitSeen {
		return false, nil
	}
	if state.ConnectExitCode != 0 {
		return false, fmt.Errorf("split-include wrapper exited with status %d", state.ConnectExitCode)
	}
	if expect.RouteOverrides && !state.RouteOverrideSeen {
		return false, nil
	}
	if expect.DNSShim && !state.DNSShimSeen {
		return false, nil
	}
	if expect.ProbeSync {
		if !state.ProbeSyncSeen || !state.ProbeSyncSuccess || state.PendingProbeSync > 0 {
			return false, nil
		}
	}
	return true, nil
}

func waitForPostConnectConvergence(current CurrentSession, timeout time.Duration) error {
	expect := connectConvergenceExpectationsForSession(current)
	if !expect.required() {
		return nil
	}

	deadline := time.Now().Add(timeout)
	lastState := connectConvergenceState{}
	for {
		alive, pid, err := SessionAlive(current)
		if err != nil {
			return err
		}
		if pid > 0 {
			current.PID = pid
		}
		if !alive {
			return fmt.Errorf("openconnect exited while applying split-include routes and dns")
		}

		state, err := readConnectConvergenceState(current.LogPath)
		if err == nil {
			lastState = state
			ready, readyErr := state.ready(expect)
			if readyErr != nil {
				return readyErr
			}
			if ready {
				return nil
			}
		}

		if time.Now().After(deadline) {
			if lastState.ConnectEventSeen {
				return fmt.Errorf(
					"timed out waiting for split-include routes and dns (route_override=%t dns_shim=%t probe_sync=%t)",
					lastState.RouteOverrideSeen,
					lastState.DNSShimSeen,
					!expect.ProbeSync || (lastState.ProbeSyncSeen && lastState.ProbeSyncSuccess && lastState.PendingProbeSync == 0),
				)
			}
			return fmt.Errorf("timed out waiting for split-include connect hooks to start")
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func probeHostsForSession(current CurrentSession) []string {
	spec := supplementalResolverSpecForConnect(current.Mode, current.Server, ConnectOptions{
		IncludeRoutes:  append([]string(nil), current.IncludeRoutes...),
		VPNDomains:     append([]string(nil), current.VPNDomains...),
		BypassSuffixes: append([]string(nil), current.BypassSuffixes...),
		VPNNameservers: append([]string(nil), current.VPNNameservers...),
	})
	if spec == nil || len(spec.ProbeHosts) == 0 {
		return nil
	}
	return append([]string(nil), spec.ProbeHosts...)
}

func waitForProbeRouteWarmup(current CurrentSession, timeout time.Duration) error {
	hosts := probeHostsForSession(current)
	if len(hosts) == 0 {
		return nil
	}

	deadline := time.Now().Add(timeout)
	for {
		alive, pid, err := SessionAlive(current)
		if err != nil {
			return err
		}
		if pid > 0 {
			current.PID = pid
		}
		if !alive {
			return fmt.Errorf("openconnect exited while warming hostname routes")
		}

		ready, err := probeRouteWarmupReady(current.LogPath, hosts)
		if err == nil && ready {
			return nil
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for hostname route warmup")
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func probeRouteWarmupReady(logPath string, hosts []string) (bool, error) {
	logPath = strings.TrimSpace(logPath)
	if logPath == "" || len(hosts) == 0 {
		return false, nil
	}

	file, err := os.Open(logPath)
	if err != nil {
		return false, err
	}
	defer file.Close()

	remaining := map[string]struct{}{}
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		remaining[host] = struct{}{}
	}
	if len(remaining) == 0 {
		return false, nil
	}

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "vpnc_wrapper_probe_route_sync: apply ") {
			continue
		}
		for host := range remaining {
			if strings.Contains(line, "apply "+host+" ") {
				delete(remaining, host)
			}
		}
		if len(remaining) == 0 {
			return true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return false, err
	}
	return false, nil
}

func readConnectConvergenceState(logPath string) (connectConvergenceState, error) {
	logPath = strings.TrimSpace(logPath)
	if logPath == "" {
		return connectConvergenceState{}, nil
	}

	file, err := os.Open(logPath)
	if err != nil {
		return connectConvergenceState{}, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	state := connectConvergenceState{}
	connectActive := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case strings.HasPrefix(line, "vpnc_wrapper_reason:"):
			reason := strings.TrimSpace(strings.TrimPrefix(line, "vpnc_wrapper_reason:"))
			switch reason {
			case "connect", "reconnect", "attempt-reconnect":
				state = connectConvergenceState{ConnectEventSeen: true}
				connectActive = true
			default:
				connectActive = false
			}
		case !connectActive:
			continue
		case strings.HasPrefix(line, "vpnc_wrapper_route_override: begin"):
			state.RouteOverrideSeen = true
		case strings.HasPrefix(line, "vpnc_wrapper_dns_shim: apply"):
			state.DNSShimSeen = true
		case strings.HasPrefix(line, "vpnc_wrapper_dns_shim_conflict:"):
			state.DNSShimSeen = false
		case strings.HasPrefix(line, "vpnc_wrapper_probe_route_sync_begin: apply "):
			state.ProbeSyncSeen = true
			state.PendingProbeSync++
		case strings.HasPrefix(line, "vpnc_wrapper_probe_route_sync: apply "):
			state.ProbeSyncSeen = true
			state.ProbeSyncSuccess = true
		case strings.HasPrefix(line, "vpnc_wrapper_probe_route_sync_end: apply "):
			state.ProbeSyncSeen = true
			if state.PendingProbeSync > 0 {
				state.PendingProbeSync--
			}
		case strings.HasPrefix(line, "vpnc_wrapper_base_exit:"):
			exitCode, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "vpnc_wrapper_base_exit:")))
			if err != nil {
				return connectConvergenceState{}, fmt.Errorf("parse connect wrapper exit: %w", err)
			}
			state.ConnectExitSeen = true
			state.ConnectExitCode = exitCode
			connectActive = false
		}
	}
	if err := scanner.Err(); err != nil {
		return connectConvergenceState{}, err
	}
	return state, nil
}

func loadOpenConnectStopSession(cacheDir string) (CurrentSession, error) {
	current, err := LoadCurrent(cacheDir)
	if errors.Is(err, os.ErrNotExist) {
		pid, pidErr := findOpenConnectPID()
		if errors.Is(pidErr, errOpenConnectProcessNotFound) {
			current = CurrentSession{}
		} else if pidErr != nil {
			return CurrentSession{}, pidErr
		} else {
			current = CurrentSession{PID: pid}
		}
	} else if err != nil {
		return CurrentSession{}, err
	}
	return current, nil
}

func Stop(cacheDir string, timeout time.Duration) (CurrentSession, string, error) {
	current, status, err := stopOpenConnect(cacheDir, nil, timeout)
	if err == nil {
		_ = reconcileWaveTunOpenConnect(context.Background(), "openconnect-stop")
	}
	return current, status, err
}

// StopWithoutReconcile leaves the unified coordinator responsible for the
// surviving personal tunnel's routes and DNS.
func StopWithoutReconcile(cacheDir string, timeout time.Duration) (CurrentSession, string, error) {
	return stopOpenConnect(cacheDir, nil, timeout)
}

func sameOpenConnectSession(a, b CurrentSession) bool {
	return a.ID == b.ID && a.PID == b.PID && a.Handle == b.Handle && a.ProcessStart.Equal(b.ProcessStart)
}

// StopIfCurrent stops the current OpenConnect session only while its record
// still matches expected (ID, PID, handle, process start). Any concurrently
// started replacement session is left untouched and reported.
func StopIfCurrent(cacheDir string, expected CurrentSession, timeout time.Duration) (CurrentSession, string, error) {
	return stopOpenConnect(cacheDir, &expected, timeout)
}

func stopOpenConnect(cacheDir string, expected *CurrentSession, timeout time.Duration) (CurrentSession, string, error) {
	totalBudget := timeout
	if totalBudget <= 0 {
		totalBudget = openConnectStopTotalMax
	} else if totalBudget > openConnectStopTotalMax {
		totalBudget = openConnectStopTotalMax
	}
	overallDeadline := time.Now().Add(totalBudget)

	current, err := loadOpenConnectStopSession(cacheDir)
	if err != nil {
		return CurrentSession{}, "", err
	}
	if expected != nil && !sameOpenConnectSession(current, *expected) {
		return CurrentSession{}, "", fmt.Errorf("the current openconnect record is session %s (pid %d), not %s (pid %d); left alone", current.ID, current.PID, expected.ID, expected.PID)
	}

	alive, _, err := SessionAlive(current)
	if err != nil {
		return CurrentSession{}, "", err
	}
	if current.PID <= 0 || !alive {
		lock, err := acquireStopCleanupLockOpenConnect(cacheDir)
		if err != nil {
			return CurrentSession{}, "", err
		}
		defer lock.Close()
		// Connect may have published a different session since the initial read.
		current, err = loadOpenConnectStopSession(cacheDir)
		if err != nil {
			return CurrentSession{}, "", err
		}
		if expected != nil && !sameOpenConnectSession(current, *expected) {
			return CurrentSession{}, "", fmt.Errorf("the current openconnect record is session %s (pid %d), not %s (pid %d); left alone", current.ID, current.PID, expected.ID, expected.PID)
		}
		alive, _, err = SessionAlive(current)
		if err != nil {
			return CurrentSession{}, "", err
		}
		if alive {
			return current, "", errors.New("an openconnect session started while stop was running; retry stop to stop the new session")
		}
	}
	if current.PID <= 0 {
		if current.ID != "" {
			helperErr := terminateSessionHelpersOpenConnect(cacheDir, current, remainingBudget(overallDeadline, openConnectHelperKillWait))
			if helperErr != nil && !errors.Is(helperErr, errHelperPermissionDenied) {
				return CurrentSession{}, "", helperErr
			}
			routeErr := cleanupSessionProbeRoutes(cacheDir, current, overallDeadline)
			if routeErr != nil {
				return CurrentSession{}, "", errors.Join(routeErr, helperErr)
			}
			cleaned, pacVerified, cleanupErr := runOrphanCleanupForStop(cacheDir, current, overallDeadline)
			if cleanupErr != nil {
				return CurrentSession{}, "", errors.Join(cleanupErr, helperErr)
			}
			if err := verifySessionCleanupConverged(cacheDir, current, overallDeadline, pacVerified, helperErr, nil); err != nil {
				return CurrentSession{}, "", err
			}
			if err := clearCurrentOpenConnectAttemptTimeout(cacheDir, current.ID, remainingBudget(overallDeadline, time.Second)); err != nil {
				return CurrentSession{}, "", err
			}
			if cleaned {
				return current, "cleared_starting_cleaned", nil
			}
			return current, "cleared_starting", nil
		}
		cleaned, _, cleanupErr := runOrphanCleanupForStop(cacheDir, current, overallDeadline)
		if cleanupErr != nil {
			return CurrentSession{}, "", cleanupErr
		}
		if cleaned {
			return current, "cleaned_orphaned", nil
		}
		return current, "none", nil
	}
	if !alive {
		helperErr := terminateSessionHelpersOpenConnect(cacheDir, current, remainingBudget(overallDeadline, openConnectHelperKillWait))
		if helperErr != nil && !errors.Is(helperErr, errHelperPermissionDenied) {
			return CurrentSession{}, "", helperErr
		}
		routeErr := cleanupSessionProbeRoutes(cacheDir, current, overallDeadline)
		if routeErr != nil {
			return CurrentSession{}, "", errors.Join(routeErr, helperErr)
		}
		cleaned, pacVerified, cleanupErr := runOrphanCleanupForStop(cacheDir, current, overallDeadline)
		if cleanupErr != nil {
			return CurrentSession{}, "", errors.Join(cleanupErr, helperErr)
		}
		if err := verifySessionCleanupConverged(cacheDir, current, overallDeadline, pacVerified, helperErr, nil); err != nil {
			return CurrentSession{}, "", err
		}
		if err := clearCurrentOpenConnectAttemptTimeout(cacheDir, current.ID, remainingBudget(overallDeadline, time.Second)); err != nil {
			return CurrentSession{}, "", err
		}
		if cleaned {
			return current, "stale_cleaned", nil
		}
		return current, "stale", nil
	}

	privilegedMode := current.PrivilegedMode
	if privilegedMode == "" {
		privilegedMode = PrivilegedModeAuto
	}
	helperManaged := privilegedMode == PrivilegedModeHelper && current.Handle != ""
	if err := signalCurrentOpenConnectSessionWithDeadline(current, "-INT", privilegedMode, overallDeadline); err != nil {
		return CurrentSession{}, "", fmt.Errorf("failed to stop openconnect pid %d: %w", current.PID, err)
	}

	// Reserve headroom inside totalBudget so grace never starves SIGKILL, helper
	// termination, host cleanup, or postcondition verification.
	grace := openConnectStopGraceDefault
	if timeout > 0 {
		grace = totalBudget / 3
		if grace > openConnectStopGraceMax {
			grace = openConnectStopGraceMax
		}
	}
	if rem := time.Until(overallDeadline); rem <= 0 {
		return current, "timeout", fmt.Errorf("timeout waiting for openconnect pid %d to stop: %w", current.PID, context.DeadlineExceeded)
	} else if grace > rem {
		grace = rem
	}
	// Helper mode maps -INT to -TERM on the managed process group immediately;
	// sending a second -TERM mid-grace interrupts openconnect's waitpid on
	// script-wrapper.sh (EINTR) and orphans disconnect cleanup.
	termSent := helperManaged
	killSent := false
	termDeadline := time.Now().Add(grace / 2)
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		alive, _, err := SessionAlive(current)
		if err != nil {
			return CurrentSession{}, "", err
		}
		if !alive {
			return finishStoppedOpenConnectSession(cacheDir, current, privilegedMode, totalBudget, overallDeadline, false)
		}
		if !termSent && time.Now().After(termDeadline) {
			if err := signalCurrentOpenConnectSessionWithDeadline(current, "-TERM", privilegedMode, overallDeadline); err != nil {
				return CurrentSession{}, "", err
			}
			termSent = true
		}
		sleep := 150 * time.Millisecond
		if remaining := time.Until(deadline); remaining > 0 && remaining < sleep {
			sleep = remaining
		}
		time.Sleep(sleep)
	}

	if !killSent {
		if err := signalCurrentOpenConnectSessionWithDeadline(current, "-KILL", privilegedMode, overallDeadline); err != nil {
			return CurrentSession{}, "", err
		}
		killSent = true
	}
	killWait := remainingBudget(overallDeadline, openConnectStopKillWait)
	if killWait <= 0 {
		alive, _, err := SessionAlive(current)
		if err != nil {
			return CurrentSession{}, "", err
		}
		if !alive {
			return finishStoppedOpenConnectSession(cacheDir, current, privilegedMode, totalBudget, overallDeadline, true)
		}
		return current, "timeout", fmt.Errorf("timeout waiting for openconnect pid %d to stop: %w", current.PID, context.DeadlineExceeded)
	}
	finalDeadline := time.Now().Add(killWait)
	for time.Now().Before(finalDeadline) {
		alive, _, err := SessionAlive(current)
		if err != nil {
			return CurrentSession{}, "", err
		}
		if !alive {
			return finishStoppedOpenConnectSession(cacheDir, current, privilegedMode, totalBudget, overallDeadline, true)
		}
		sleep := 150 * time.Millisecond
		if remaining := time.Until(finalDeadline); remaining > 0 && remaining < sleep {
			sleep = remaining
		}
		time.Sleep(sleep)
	}

	return current, "timeout", fmt.Errorf("timeout waiting for openconnect pid %d to stop", current.PID)
}

func remainingBudget(deadline time.Time, capDuration time.Duration) time.Duration {
	rem := time.Until(deadline)
	if rem <= 0 {
		return 0
	}
	if capDuration > 0 && rem > capDuration {
		return capDuration
	}
	return rem
}

func runOrphanCleanupForStop(cacheDir string, current CurrentSession, overallDeadline time.Time) (bool, bool, error) {
	if isDefaultOrphanCleanup() {
		rem := remainingBudget(overallDeadline, openConnectOrphanCleanupTimeout)
		if rem <= 0 {
			return false, false, context.DeadlineExceeded
		}
		return cleanupOrphanedResolverStateDeadlineOpenConnect(cacheDir, rem, strings.TrimSpace(current.PAC) != "")
	}
	cleaned, err := cleanupOrphanedResolverStateOpenConnect(cacheDir)
	return cleaned, cleaned && err == nil, err
}

func isDefaultOrphanCleanup() bool {
	return fmt.Sprintf("%p", cleanupOrphanedResolverStateOpenConnect) == fmt.Sprintf("%p", cleanupOrphanedResolverState)
}

func verifySessionCleanupConverged(cacheDir string, current CurrentSession, overallDeadline time.Time, pacVerified bool, helperErr, waitErr error) error {
	if current.ID == "" {
		return nil
	}
	verifyBudget := remainingBudget(overallDeadline, openConnectProbeCmdTimeout)
	if verifyBudget <= 0 {
		return errors.Join(waitErr, helperErr, context.DeadlineExceeded)
	}
	verifyCtx, verifyCancel := context.WithTimeout(context.Background(), verifyBudget)
	stillPending, checkErr := sessionCleanupPendingWithPAC(verifyCtx, cacheDir, current, !pacVerified)
	verifyCancel()
	if checkErr != nil {
		return errors.Join(checkErr, helperErr)
	}
	if stillPending || orphanedResolverArtifactsPresent(cacheDir) {
		return errors.Join(waitErr, helperErr, fmt.Errorf("openconnect session %s cleanup artifacts still pending after escalation", current.ID))
	}
	return nil
}

func finishStoppedOpenConnectSession(cacheDir string, current CurrentSession, privilegedMode string, totalBudget time.Duration, overallDeadline time.Time, forced bool) (CurrentSession, string, error) {
	// Allocate at most 1/3 of remaining deadline to the initial cleanup wait so
	// a stalled helper never starves SIGTERM->SIGKILL escalation, fallback cleanup,
	// or postcondition verification within the single overallDeadline.
	_ = totalBudget
	rem := time.Until(overallDeadline)
	if rem <= 0 {
		return CurrentSession{}, "", context.DeadlineExceeded
	}
	maxWait := openConnectStopCleanupWaitMax
	if forced {
		maxWait = openConnectStopKillWait
	}
	availForWait := rem / 3
	if availForWait > maxWait {
		availForWait = maxWait
	}
	waitErr := waitForSessionCleanupOpenConnect(cacheDir, current, availForWait)
	if !forced && waitErr == nil {
		if current.ID != "" {
			if err := clearCurrentOpenConnectAttemptTimeout(cacheDir, current.ID, remainingBudget(overallDeadline, time.Second)); err != nil {
				return CurrentSession{}, "", err
			}
			return current, "stopped", nil
		}
		return current, "stopped_untracked", nil
	}

	// OpenConnect has exited, either via SIGKILL or with disconnect cleanup still
	// pending/stalled. Escalate any lingering session helper process and converge
	// host resolver/PAC/route/scutil state deterministically within the shared deadline.
	helperCap := openConnectHelperKillWait
	if halfRem := time.Until(overallDeadline) / 2; halfRem > 0 && halfRem < helperCap {
		helperCap = halfRem
	}
	helperErr := terminateSessionHelpersOpenConnect(cacheDir, current, remainingBudget(overallDeadline, helperCap))
	if helperErr != nil && !errors.Is(helperErr, errHelperPermissionDenied) {
		return CurrentSession{}, "", helperErr
	}
	routeErr := cleanupSessionProbeRoutes(cacheDir, current, overallDeadline)
	if routeErr != nil {
		return CurrentSession{}, "", errors.Join(routeErr, helperErr)
	}
	orphanCleaned, pacVerified, orphanErr := runOrphanCleanupForStop(cacheDir, current, overallDeadline)
	if orphanErr != nil {
		return CurrentSession{}, "", errors.Join(orphanErr, helperErr)
	}
	// Only invoke vpn-core directly when default orphan cleanup did not already
	// run through vpn-core (avoids double helper probes within the stop budget).
	// Never mark pacVerified=true if another OpenConnect process is live (daemon
	// skips recoverIdlePAC while another OpenConnect process is active).
	if privilegedMode != PrivilegedModeDirect && (!pacVerified || !isDefaultOrphanCleanup()) {
		if helperCfg, ok := defaultHelperConfigWithBudget(current.HelperSocketPath, overallDeadline, openConnectProbeCmdTimeout); ok && helperAvailable(helperCfg) {
			if cleanupCfg, ok := defaultHelperConfigWithBudget(current.HelperSocketPath, overallDeadline, openConnectOrphanCleanupTimeout); ok {
				if cerr := vpnCoreCleanupResolversOpenConnect(cleanupCfg); cerr != nil {
					return CurrentSession{}, "", errors.Join(cerr, helperErr)
				}
				if strings.TrimSpace(current.PAC) != "" && noOtherOpenConnectActive(overallDeadline) {
					pacVerified = true
				}
			} else {
				return CurrentSession{}, "", errors.Join(context.DeadlineExceeded, helperErr)
			}
		}
	}
	_ = orphanCleaned
	if waitErr != nil || errors.Is(helperErr, errHelperPermissionDenied) {
		if err := verifySessionCleanupConverged(cacheDir, current, overallDeadline, pacVerified, helperErr, waitErr); err != nil {
			return CurrentSession{}, "", err
		}
	}
	if current.ID != "" {
		if err := clearCurrentOpenConnectAttemptTimeout(cacheDir, current.ID, remainingBudget(overallDeadline, time.Second)); err != nil {
			return CurrentSession{}, "", err
		}
		return current, "stopped_forced", nil
	}
	return current, "stopped_untracked_forced", nil
}

func waitForSessionCleanup(cacheDir string, current CurrentSession, timeout time.Duration) error {
	if current.ID == "" || timeout <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for {
		pending, err := sessionCleanupPending(ctx, cacheDir, current)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
				return fmt.Errorf("timeout waiting for openconnect session %s cleanup to finish", current.ID)
			}
			return err
		}
		if !pending {
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("timeout waiting for openconnect session %s cleanup to finish", current.ID)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timeout waiting for openconnect session %s cleanup to finish", current.ID)
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func sessionHelperScriptPath(cacheDir, sessionID string) string {
	if strings.TrimSpace(sessionID) == "" {
		return ""
	}
	return filepath.Join(SessionsDir(cacheDir), logFilePrefix+sessionID+"-helpers", "script-wrapper.sh")
}

func sessionProbeRouteFiles(cacheDir, sessionID string) (ipsPath, ifacePath string) {
	if strings.TrimSpace(sessionID) == "" {
		return "", ""
	}
	dir := filepath.Join(SessionsDir(cacheDir), logFilePrefix+sessionID+"-helpers")
	return filepath.Join(dir, "probe-route-ips"), filepath.Join(dir, "probe-route-iface")
}

func hasPendingProbeRoutes(cacheDir, sessionID string) (bool, error) {
	ipsPath, _ := sessionProbeRouteFiles(cacheDir, sessionID)
	if ipsPath == "" {
		return false, nil
	}
	info, err := os.Lstat(ipsPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("probe route cache %s is not a regular file", ipsPath)
	}
	return info.Size() > 0, nil
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, fmt.Errorf("%s must be a regular file <= %d bytes", path, maxBytes)
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, maxBytes))
}

// cleanupSessionProbeRoutes is the Go retry consumer for probe-route-ips left
// behind when disconnect cleanup was interrupted or failed to remove routes.
func cleanupSessionProbeRoutes(cacheDir string, current CurrentSession, overallDeadline time.Time) error {
	ipsPath, ifacePath := sessionProbeRouteFiles(cacheDir, current.ID)
	if ipsPath == "" {
		return nil
	}
	raw, err := readBoundedRegularFile(ipsPath, 64*1024)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read probe route cache: %w", err)
	}
	var addrs []string
	seen := map[string]bool{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		value := strings.TrimSpace(line)
		if value == "" || seen[value] {
			continue
		}
		parsed, parseErr := netip.ParseAddr(value)
		if parseErr != nil || parsed.Zone() != "" {
			continue
		}
		seen[value] = true
		addrs = append(addrs, parsed.String())
	}
	if len(addrs) == 0 {
		_ = os.Remove(ipsPath)
		_ = os.Remove(ifacePath)
		return nil
	}
	iface := strings.TrimSpace(current.Interface)
	if rawIface, ierr := readBoundedRegularFile(ifacePath, 128); ierr == nil {
		if v := strings.TrimSpace(string(rawIface)); v != "" {
			iface = v
		}
	}
	if iface == "" {
		return fmt.Errorf("cannot verify probe route ownership for session %s without interface", current.ID)
	}

	var remaining []string
	var errs []error
	for _, addr := range addrs {
		rem := remainingBudget(overallDeadline, openConnectProbeCmdTimeout)
		if rem <= 0 {
			remaining = append(remaining, addr)
			errs = append(errs, context.DeadlineExceeded)
			continue
		}
		lookupCtx, lookupCancel := context.WithTimeout(context.Background(), rem)
		lookupCmd := execCommandContextOpenConnect(lookupCtx, "/sbin/route", "-n", "get", "-host", addr)
		lookupCmd.WaitDelay = 500 * time.Millisecond
		out, lookupErr := lookupCmd.CombinedOutput()
		lookupCancel()
		if lookupErr != nil {
			remaining = append(remaining, addr)
			errs = append(errs, fmt.Errorf("inspect probe route %s: %w", addr, lookupErr))
			continue
		}
		// Sibling-safe ownership check: require exact interface token equality
		// so utun1 never matches utun10.
		if !routeOutputMatchesInterface(out, iface) {
			continue
		}
		delErr := deleteSessionProbeRoute(current, addr, iface, overallDeadline)
		if delErr != nil {
			remaining = append(remaining, addr)
			errs = append(errs, fmt.Errorf("delete probe route %s (%s): %w", addr, iface, delErr))
		}
	}
	if len(remaining) == 0 {
		if rmErr := os.Remove(ipsPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return rmErr
		}
		_ = os.Remove(ifacePath)
		return nil
	}
	tmpPath := ipsPath + ".retry"
	content := strings.Join(remaining, "\n") + "\n"
	if writeErr := os.WriteFile(tmpPath, []byte(content), 0o600); writeErr == nil {
		_ = os.Rename(tmpPath, ipsPath)
	}
	return errors.Join(errs...)
}

func routeOutputMatchesInterface(out []byte, iface string) bool {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return false
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "interface:" && fields[1] == iface {
			return true
		}
	}
	return false
}

func noOtherOpenConnectActive(deadline time.Time) bool {
	var (
		processes []openConnectProcess
		err       error
	)
	if fmt.Sprintf("%p", listOpenConnectProcessesOpenConnect) == fmt.Sprintf("%p", listOpenConnectProcesses) {
		rem := remainingBudget(deadline, openConnectProbeCmdTimeout)
		if rem <= 0 {
			return false
		}
		processes, err = listOpenConnectProcessesWithTimeout(rem)
	} else {
		processes, err = listOpenConnectProcessesOpenConnect()
	}
	if err != nil || len(processes) != 0 {
		return false
	}
	var state State
	if fmt.Sprintf("%p", detectStateOpenConnect) == fmt.Sprintf("%p", DetectState) {
		rem := remainingBudget(deadline, openConnectProbeCmdTimeout)
		if rem <= 0 {
			return false
		}
		stateCtx, stateCancel := context.WithTimeout(context.Background(), rem)
		state, _, _ = DetectStateContext(stateCtx)
		stateCancel()
	} else {
		state, _, _ = detectStateOpenConnect()
	}
	return state != StateConnected
}

func deleteSessionProbeRoute(current CurrentSession, addr, iface string, overallDeadline time.Time) error {
	if current.PrivilegedMode != PrivilegedModeDirect {
		if helperCfg, ok := defaultHelperConfigWithBudget(current.HelperSocketPath, overallDeadline, openConnectProbeCmdTimeout); ok && helperAvailable(helperCfg) {
			if delCfg, ok := defaultHelperConfigWithBudget(current.HelperSocketPath, overallDeadline, openConnectProbeCmdTimeout); ok {
				return vpnCoreApplyNetRouteOpenConnect(delCfg, vpncore.NetRouteRequest{
					Op:        "delete",
					CIDR:      addr,
					Interface: iface,
				})
			}
			return context.DeadlineExceeded
		}
	}
	rem := remainingBudget(overallDeadline, openConnectProbeCmdTimeout)
	if rem <= 0 {
		return context.DeadlineExceeded
	}
	if os.Geteuid() == 0 || current.PrivilegedMode == PrivilegedModeDirect {
		ctx, cancel := context.WithTimeout(context.Background(), rem)
		defer cancel()
		cmd := execCommandContextOpenConnect(ctx, "/sbin/route", "-n", "delete", "-host", addr, "-interface", iface)
		cmd.WaitDelay = 500 * time.Millisecond
		return cmd.Run()
	}
	if err := ensureSudoCredentialsNonInteractive(rem); err != nil {
		return err
	}
	rem = remainingBudget(overallDeadline, openConnectProbeCmdTimeout)
	if rem <= 0 {
		return context.DeadlineExceeded
	}
	ctx, cancel := context.WithTimeout(context.Background(), rem)
	defer cancel()
	cmd := execCommandContextOpenConnect(ctx, "sudo", "-n", "/sbin/route", "-n", "delete", "-host", addr, "-interface", iface)
	cmd.WaitDelay = 500 * time.Millisecond
	return cmd.Run()
}

func sessionCleanupPending(ctx context.Context, cacheDir string, current CurrentSession) (bool, error) {
	return sessionCleanupPendingWithPAC(ctx, cacheDir, current, true)
}

func sessionCleanupPendingWithPAC(ctx context.Context, cacheDir string, current CurrentSession, treatInaccessiblePACPending bool) (bool, error) {
	helperPath := sessionHelperScriptPath(cacheDir, current.ID)
	procs, err := sessionHelperProcsOpenConnect(ctx, helperPath)
	if err != nil {
		return false, err
	}
	if len(procs) > 0 {
		if !current.StartedAt.IsZero() {
			minStart := current.StartedAt.Add(-2 * time.Second)
			filtered := procs[:0]
			for _, proc := range procs {
				if !proc.start.Before(minStart) {
					filtered = append(filtered, proc)
				}
			}
			procs = filtered
		}
		if len(procs) > 0 {
			return true, nil
		}
	}

	if hasRoutes, routeErr := hasPendingProbeRoutes(cacheDir, current.ID); routeErr != nil {
		return false, routeErr
	} else if hasRoutes {
		return true, nil
	}

	if strings.TrimSpace(current.PAC) != "" {
		hasPAC, pacUncertain := orphanedPACBackupPresentOpenConnect(treatInaccessiblePACPending)
		if hasPAC || (treatInaccessiblePACPending && pacUncertain) {
			return true, nil
		}
	}

	spec := supplementalResolverSpecForConnect(current.Mode, current.Server, ConnectOptions{
		IncludeRoutes:  append([]string(nil), current.IncludeRoutes...),
		VPNDomains:     append([]string(nil), current.VPNDomains...),
		BypassSuffixes: append([]string(nil), current.BypassSuffixes...),
		VPNNameservers: append([]string(nil), current.VPNNameservers...),
	})
	if spec == nil {
		return false, nil
	}
	if spec.UseScutilState {
		serviceID := supplementalResolverServiceID(current.ID, spec.Label)
		for _, suffix := range []string{"DNS", "IPv4"} {
			exists, err := dynamicStoreKeyExistsOpenConnect(ctx, "State:/Network/Service/"+serviceID+"/"+suffix)
			if err != nil {
				return false, err
			}
			if exists {
				return true, nil
			}
		}
	}
	for _, domain := range append(append([]string(nil), spec.Domains...), spec.BypassDomains...) {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		marked, err := isMarkedOpenConnectResolverFile(filepath.Join(resolverDirOpenConnect, domain))
		if err != nil {
			return false, err
		}
		if marked {
			return true, nil
		}
	}
	return false, nil
}

func isMarkedOpenConnectResolverFile(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, nil
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	line, readErr := bufio.NewReader(io.LimitReader(file, 4096)).ReadString('\n')
	_ = file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return false, readErr
	}
	return vpncore.IsOpenConnectResolverMarker(line), nil
}

func boundedProbeContext(parent context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	if limit <= 0 {
		limit = openConnectProbeCmdTimeout
	}
	return context.WithTimeout(parent, limit)
}

func helperProcessAlive(helperPath string) (bool, error) {
	procs, err := sessionHelperProcs(context.Background(), helperPath)
	return len(procs) > 0, err
}

func commandHasHelperPathArg(cmdline, helperPath string) bool {
	cmdline = strings.TrimSpace(cmdline)
	if cmdline == "" || helperPath == "" {
		return false
	}
	// Accept only direct execution of helperPath or a POSIX shell invoking
	// helperPath as its script argument (never arbitrary viewers like cat/grep).
	if cmdline == helperPath || strings.HasPrefix(cmdline, helperPath+" ") {
		return true
	}
	for _, shellPrefix := range []string{"/bin/sh ", "sh ", "/bin/bash ", "bash ", "/bin/zsh ", "zsh "} {
		if rest, ok := strings.CutPrefix(cmdline, shellPrefix); ok {
			rest = strings.TrimSpace(rest)
			if rest == helperPath || strings.HasPrefix(rest, helperPath+" ") {
				return true
			}
		}
	}
	return false
}

func sessionHelperProcs(ctx context.Context, helperPath string) ([]sessionHelperProc, error) {
	helperPath = strings.TrimSpace(helperPath)
	if helperPath == "" {
		return nil, nil
	}
	cmdCtx, cancel := boundedProbeContext(ctx, openConnectProbeCmdTimeout)
	defer cancel()
	cmd := execCommandContextOpenConnect(cmdCtx, "ps", "-ww", "-axo", "pid=,uid=,lstart=,command=")
	cmd.Env = append(os.Environ(), "LC_ALL=C", "TZ=UTC0")
	cmd.WaitDelay = 500 * time.Millisecond
	out, err := cmd.CombinedOutput()
	if err != nil {
		if cmdCtx.Err() != nil {
			return nil, fmt.Errorf("ps helper lookup: %w", cmdCtx.Err())
		}
		return nil, fmt.Errorf("ps helper lookup: %w", err)
	}
	selfPID := os.Getpid()
	selfUID := os.Getuid()
	var procs []sessionHelperProc
	for _, line := range strings.Split(string(out), "\n") {
		m := openConnectHelperPSRowRE.FindStringSubmatch(line)
		if m == nil || !commandHasHelperPathArg(m[4], helperPath) {
			continue
		}
		pid, parseErr := strconv.Atoi(m[1])
		if parseErr != nil || pid <= 1 || pid == selfPID {
			continue
		}
		uid, uidErr := strconv.Atoi(m[2])
		if uidErr != nil || (uid != 0 && uid != selfUID) {
			continue
		}
		psStart, timeErr := time.Parse(openConnectHelperPSStartLayout, m[3])
		if timeErr != nil {
			continue
		}
		comm, start, idErr := helperProcessIdentityOpenConnect(pid)
		if idErr != nil {
			if isHelperProcessExited(pid, idErr) {
				continue
			}
			// Fail closed on unreadable/unsupported identity for a matched helper
			// rather than silently dropping it from pending-cleanup detection.
			return nil, fmt.Errorf("verify openconnect helper pid %d identity: %w", pid, idErr)
		}
		wantComm := filepath.Base(strings.Fields(m[4])[0])
		commMatches := processidentity.Matches(comm, start, "", time.Time{}, wantComm)
		if !commMatches && (wantComm == "sh" || m[4] == helperPath || strings.HasPrefix(m[4], helperPath+" ")) {
			commMatches = comm == "sh" || comm == "bash" || comm == "dash" || comm == "zsh"
		}
		if !commMatches {
			continue
		}
		if start.IsZero() || start.Truncate(time.Second).Sub(psStart).Abs() > time.Second {
			continue
		}
		procs = append(procs, sessionHelperProc{pid: pid, comm: comm, start: start})
	}
	return procs, nil
}

func isHelperProcessExited(pid int, idErr error) bool {
	if errors.Is(idErr, syscall.ESRCH) {
		return true
	}
	// On Darwin, SysctlKinfoProc returns EIO when kern.proc.pid returns 0 bytes
	// for an exited PID. Confirm exit via kill(pid, 0) == ESRCH so unreadable
	// identity on a live process still fails closed.
	if errors.Is(idErr, syscall.EIO) {
		if err := signalHelperProcessOpenConnect(pid, 0); errors.Is(err, syscall.ESRCH) {
			return true
		}
	}
	return false
}

func verifySessionHelperIdentity(proc sessionHelperProc) (bool, error) {
	if proc.comm == "" || proc.start.IsZero() {
		return false, errors.New("incomplete helper process identity")
	}
	comm, start, err := helperProcessIdentityOpenConnect(proc.pid)
	if err != nil {
		if isHelperProcessExited(proc.pid, err) {
			return false, nil
		}
		return false, err
	}
	return processidentity.Matches(comm, start, proc.comm, proc.start, ""), nil
}

func terminateSessionHelpers(cacheDir string, current CurrentSession, timeout time.Duration) error {
	helperPath := sessionHelperScriptPath(cacheDir, current.ID)
	if helperPath == "" {
		return nil
	}
	if timeout <= 0 {
		return nil
	}
	deadline := time.Now().Add(timeout)
	// Reserve post-SIGKILL exit-confirmation headroom strictly within timeout
	// so discovery never starves escalation or extends past the caller's budget.
	minKillConfirm := 150 * time.Millisecond
	if thirdBudget := timeout / 3; thirdBudget < minKillConfirm {
		minKillConfirm = thirdBudget
	}
	discoveryDeadline := deadline.Add(-minKillConfirm)
	if !discoveryDeadline.After(time.Now()) {
		discoveryDeadline = deadline
	}
	ctx, cancel := context.WithDeadline(context.Background(), discoveryDeadline)
	defer cancel()

	// Capture verified target identities once; never escalate SIGKILL onto a
	// newly discovered PID that was not verified in the initial target set.
	initialProcs, err := sessionHelperProcsOpenConnect(ctx, helperPath)
	if err != nil {
		return err
	}
	if !current.StartedAt.IsZero() && len(initialProcs) > 0 {
		minStart := current.StartedAt.Add(-2 * time.Second)
		filtered := initialProcs[:0]
		for _, proc := range initialProcs {
			if !proc.start.Before(minStart) {
				filtered = append(filtered, proc)
			}
		}
		initialProcs = filtered
	}
	if len(initialProcs) == 0 {
		return nil
	}

	signalList := func(targets []sessionHelperProc, sig syscall.Signal) (signaled int, permDeniedPID int, err error) {
		sigName := "-TERM"
		if sig == syscall.SIGKILL {
			sigName = "-KILL"
		}
		for _, proc := range targets {
			if proc.pid <= 1 || proc.pid == os.Getpid() {
				continue
			}
			matches, idErr := verifySessionHelperIdentity(proc)
			if idErr != nil {
				return signaled, permDeniedPID, fmt.Errorf("verify openconnect helper pid %d identity: %w", proc.pid, idErr)
			}
			if !matches {
				continue
			}
			serr := signalHelperProcessOpenConnect(proc.pid, sig)
			if errors.Is(serr, syscall.EPERM) && current.PrivilegedMode == PrivilegedModeSudo {
				if rem := remainingBudget(deadline, openConnectProbeCmdTimeout); rem > 0 && ensureSudoCredentialsNonInteractive(rem) == nil {
					matchesAgain, recheckErr := verifySessionHelperIdentity(proc)
					if recheckErr == nil && matchesAgain {
						if rem2 := remainingBudget(deadline, openConnectProbeCmdTimeout); rem2 > 0 {
							cmdCtx, cmdCancel := context.WithTimeout(context.Background(), rem2)
							cmd := execCommandContextOpenConnect(cmdCtx, "sudo", "-n", "kill", sigName, strconv.Itoa(proc.pid))
							cmd.WaitDelay = 500 * time.Millisecond
							if cmd.Run() == nil {
								serr = nil
							}
							cmdCancel()
						}
					}
				}
			}
			switch {
			case serr == nil:
				signaled++
			case errors.Is(serr, syscall.ESRCH):
			case errors.Is(serr, syscall.EPERM):
				if permDeniedPID == 0 {
					permDeniedPID = proc.pid
				}
			default:
				return signaled, permDeniedPID, serr
			}
		}
		return signaled, permDeniedPID, nil
	}

	anyAlive := func(targets []sessionHelperProc) (bool, error) {
		for _, proc := range targets {
			matches, idErr := verifySessionHelperIdentity(proc)
			if idErr != nil {
				return true, idErr
			}
			if matches {
				return true, nil
			}
		}
		return false, nil
	}

	signaled, permDeniedPID, err := signalList(initialProcs, syscall.SIGTERM)
	if err != nil {
		return err
	}
	if signaled == 0 {
		if permDeniedPID != 0 {
			return fmt.Errorf("%w: session %s helper pid %d", errHelperPermissionDenied, current.ID, permDeniedPID)
		}
		return nil
	}

	// Split the REMAINING post-discovery budget within the original deadline so
	// SIGTERM sleeping never starves post-SIGKILL exit confirmation.
	remAfterDiscovery := time.Until(deadline)
	half := remAfterDiscovery / 2
	if remAfterDiscovery <= minKillConfirm {
		half = 0
	} else if remAfterDiscovery-half < minKillConfirm {
		half = remAfterDiscovery - minKillConfirm
	}
	termDeadline := time.Now().Add(half)
	if termDeadline.After(deadline) {
		termDeadline = deadline
	}
	for time.Now().Before(termDeadline) {
		alive, err := anyAlive(initialProcs)
		if err != nil || !alive {
			return err
		}
		sleep := 25 * time.Millisecond
		if rem := time.Until(termDeadline); rem < sleep {
			sleep = rem
		}
		if sleep > 0 {
			time.Sleep(sleep)
		}
	}

	alive, err := anyAlive(initialProcs)
	if err != nil || !alive {
		return err
	}
	signaled, killPermPID, err := signalList(initialProcs, syscall.SIGKILL)
	if err != nil {
		return err
	}
	if killPermPID != 0 && permDeniedPID == 0 {
		permDeniedPID = killPermPID
	}
	if signaled == 0 {
		if permDeniedPID != 0 {
			return fmt.Errorf("%w: session %s helper pid %d", errHelperPermissionDenied, current.ID, permDeniedPID)
		}
		return nil
	}

	for time.Now().Before(deadline) {
		alive, err = anyAlive(initialProcs)
		if err != nil || !alive {
			return err
		}
		sleep := 25 * time.Millisecond
		if rem := time.Until(deadline); rem < sleep {
			sleep = rem
		}
		if sleep > 0 {
			time.Sleep(sleep)
		}
	}

	alive, err = anyAlive(initialProcs)
	if err != nil || !alive {
		return err
	}
	if permDeniedPID != 0 {
		return fmt.Errorf("%w: session %s helper pid %d", errHelperPermissionDenied, current.ID, permDeniedPID)
	}
	return fmt.Errorf("openconnect session %s helper process did not exit after SIGKILL", current.ID)
}

func dynamicStoreKeyExists(ctx context.Context, key string) (bool, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return false, nil
	}
	cmdCtx, cancel := boundedProbeContext(ctx, openConnectProbeCmdTimeout)
	defer cancel()
	cmd := execCommandContextOpenConnect(cmdCtx, "scutil")
	cmd.Stdin = strings.NewReader("show " + key + "\n")
	cmd.WaitDelay = 500 * time.Millisecond
	out, err := cmd.CombinedOutput()
	if err != nil {
		if cmdCtx.Err() != nil {
			return false, fmt.Errorf("scutil show %s: %w", key, cmdCtx.Err())
		}
		return false, fmt.Errorf("scutil show %s: %w", key, err)
	}
	text := string(out)
	if strings.Contains(text, "No such key") {
		return false, nil
	}
	return strings.TrimSpace(text) != "", nil
}

func runCmdWithTimeout(cmd *exec.Cmd, timeout time.Duration) error {
	if timeout <= 0 {
		return context.DeadlineExceeded
	}
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = 500 * time.Millisecond
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
		return context.DeadlineExceeded
	}
}

func runCmdOutputWithTimeout(cmd *exec.Cmd, timeout time.Duration) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := runCmdWithTimeout(cmd, timeout)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) == 0 {
			exitErr.Stderr = stderr.Bytes()
		}
	}
	return stdout.Bytes(), err
}

func waitForStableStart(current CurrentSession, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	for {
		alive, pid, err := SessionAlive(current)
		if err != nil {
			return current.PID, err
		}
		if !alive {
			return current.PID, fmt.Errorf("openconnect exited during startup")
		}
		if time.Now().After(deadline) {
			if pid > 0 {
				return pid, nil
			}
			return current.PID, nil
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func writeLogHeader(file *os.File, current CurrentSession) {
	_, _ = fmt.Fprintf(file, "=== openconnect-tun session start ===\n")
	_, _ = fmt.Fprintf(file, "session_id: %s\n", current.ID)
	_, _ = fmt.Fprintf(file, "started_at: %s\n", current.StartedAt.Format(time.RFC3339))
	_, _ = fmt.Fprintf(file, "server: %s\n", current.Server)
	if current.ResolvedFrom != "" {
		_, _ = fmt.Fprintf(file, "resolved_from: %s\n", current.ResolvedFrom)
	}
	if current.Profile != "" {
		_, _ = fmt.Fprintf(file, "profile: %s\n", current.Profile)
	}
	_, _ = fmt.Fprintf(file, "mode: %s\n", current.Mode)
	if current.PrivilegedMode != "" {
		_, _ = fmt.Fprintf(file, "privileged_mode: %s\n", current.PrivilegedMode)
	}
	if current.HelperSocketPath != "" {
		_, _ = fmt.Fprintf(file, "helper_socket: %s\n", current.HelperSocketPath)
	}
	_, _ = fmt.Fprintf(file, "script: %s\n", current.Script)
	_, _ = fmt.Fprintf(file, "routes: %s\n", joinOrNone(current.IncludeRoutes))
	_, _ = fmt.Fprintf(file, "vpn_domains: %s\n", joinOrNone(current.VPNDomains))
	_, _ = fmt.Fprintf(file, "bypass_suffixes: %s\n", joinOrNone(current.BypassSuffixes))
	_, _ = fmt.Fprintf(file, "vpn_nameservers: %s\n", joinOrNone(current.VPNNameservers))
	if current.PAC != "" {
		_, _ = fmt.Fprintf(file, "pac: %s\n", current.PAC)
	}
	_, _ = fmt.Fprintf(file, "command: %s\n", joinOrNone(current.Command))
	_, _ = fmt.Fprintf(file, "--- openconnect output follows ---\n")
}

func saveJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

var ansiRegexp = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func LastRelevantLogLine(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(ansiRegexp.ReplaceAllString(lines[i], ""))
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "==="),
			strings.HasPrefix(line, "session_id:"),
			strings.HasPrefix(line, "started_at:"),
			strings.HasPrefix(line, "server:"),
			strings.HasPrefix(line, "resolved_from:"),
			strings.HasPrefix(line, "profile:"),
			strings.HasPrefix(line, "mode:"),
			strings.HasPrefix(line, "privileged_mode:"),
			strings.HasPrefix(line, "helper_socket:"),
			strings.HasPrefix(line, "script:"),
			strings.HasPrefix(line, "routes:"),
			strings.HasPrefix(line, "vpn_domains:"),
			strings.HasPrefix(line, "bypass_suffixes:"),
			strings.HasPrefix(line, "vpn_nameservers:"),
			strings.HasPrefix(line, "command:"),
			strings.HasPrefix(line, "---"):
			continue
		}
		return line
	}
	return ""
}

func joinOrNone(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, ", ")
}

func cleanupOrphanedResolverState(cacheDir string) (bool, error) {
	cleaned, _, err := cleanupOrphanedResolverStateWithDeadline(cacheDir, openConnectOrphanCleanupTimeout, false)
	return cleaned, err
}

func cleanupOrphanedResolverStateWithDeadline(cacheDir string, timeout time.Duration, requirePACCheck bool) (bool, bool, error) {
	if timeout <= 0 {
		return false, false, context.DeadlineExceeded
	}
	deadline := time.Now().Add(timeout)
	// Skip host probes when neither resolver artifacts nor a local/root-only PAC
	// backup needs privileged inspection.
	hasResolvers := orphanedResolverArtifactsPresent(cacheDir)
	helperCfg, ok := defaultHelperConfigWithBudget("", deadline, openConnectProbeCmdTimeout)
	if !ok {
		return false, false, context.DeadlineExceeded
	}
	helperAvail := helperAvailable(helperCfg)
	hasPAC, pacUncertain := orphanedPACBackupPresentOpenConnect(helperAvail || requirePACCheck)
	if !hasResolvers && !hasPAC && !pacUncertain {
		return false, false, nil
	}
	// The backup is shared by all OpenConnect sessions, including untracked ones.
	var (
		processes []openConnectProcess
		err       error
	)
	if fmt.Sprintf("%p", listOpenConnectProcessesOpenConnect) == fmt.Sprintf("%p", listOpenConnectProcesses) {
		processes, err = listOpenConnectProcessesWithTimeout(remainingBudget(deadline, openConnectProbeCmdTimeout))
	} else {
		processes, err = listOpenConnectProcessesOpenConnect()
	}
	if err != nil {
		return false, false, err
	}
	if len(processes) != 0 {
		return false, false, nil
	}
	var state State
	if fmt.Sprintf("%p", detectStateOpenConnect) == fmt.Sprintf("%p", DetectState) {
		rem := remainingBudget(deadline, openConnectProbeCmdTimeout)
		if rem <= 0 {
			return false, false, context.DeadlineExceeded
		}
		stateCtx, stateCancel := context.WithTimeout(context.Background(), rem)
		state, _, _ = DetectStateContext(stateCtx)
		stateCancel()
	} else {
		state, _, _ = detectStateOpenConnect()
	}
	if state == StateConnected {
		return false, false, nil
	}

	cacheDir = ResolveCacheDir(cacheDir)
	cleaned := hasResolvers || hasPAC
	if helperAvail {
		cleanupCfg, ok := defaultHelperConfigWithBudget("", deadline, timeout)
		if !ok {
			return cleaned, false, context.DeadlineExceeded
		}
		// vpncore's resolver_cleanup RPC owns both marked /etc/resolver/* files
		// and root-only PAC backup restoration without needing sudo.
		if err := vpnCoreCleanupResolversOpenConnect(cleanupCfg); err != nil {
			return cleaned, false, fmt.Errorf("run orphan cleanup via helper: %w", err)
		}
	} else {
		rem := remainingBudget(deadline, timeout)
		if rem <= 0 {
			return cleaned, false, context.DeadlineExceeded
		}
		if err := runOrphanedOpenConnectCleanup(cacheDir, orphanedResolverCleanupScript(), rem); err != nil {
			return cleaned, false, err
		}
	}

	if orphanedResolverArtifactsPresent(cacheDir) {
		return cleaned, false, errors.New("orphaned openconnect resolver artifacts still present after cleanup")
	}
	if hasPAC {
		if _, err := os.Lstat(pacBackupPath); !errors.Is(err, os.ErrNotExist) {
			return cleaned, false, errors.New("could not verify removal of orphaned openconnect PAC backup")
		}
	}
	return cleaned, true, nil
}

func runOrphanedOpenConnectCleanup(cacheDir, script string, timeout time.Duration) error {
	if err := os.MkdirAll(RuntimeDir(cacheDir), 0o755); err != nil {
		return fmt.Errorf("prepare orphan cleanup runtime dir: %w", err)
	}
	if timeout <= 0 {
		return context.DeadlineExceeded
	}
	deadline := time.Now().Add(timeout)
	sudoTimeout := remainingBudget(deadline, openConnectProbeCmdTimeout)
	if sudoTimeout <= 0 {
		return context.DeadlineExceeded
	}
	if err := ensureSudoCredentialsNonInteractive(sudoTimeout); err != nil {
		return fmt.Errorf("sudo authentication for orphan cleanup: %w", err)
	}
	cmdTimeout := remainingBudget(deadline, timeout)
	if cmdTimeout <= 0 {
		return context.DeadlineExceeded
	}
	execName, execArgs := elevatedCommand(PrivilegedModeSudo, "/bin/sh", "-c", script)
	cmd := execCommandOpenConnect(execName, execArgs...)
	logPath := filepath.Join(RuntimeDir(cacheDir), orphanCleanupLogName)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open orphan cleanup log: %w", err)
	}
	defer logFile.Close()
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := runCmdWithTimeout(cmd, cmdTimeout); err != nil {
		return fmt.Errorf("run orphan cleanup: %w; inspect %s", err, logPath)
	}
	return nil
}

func orphanedPACBackupPresent(helperAvail bool) (present bool, uncertain bool) {
	info, err := os.Lstat(pacBackupPath)
	switch {
	case err == nil:
		return info.Mode().IsRegular(), false
	case errors.Is(err, os.ErrPermission):
		return false, helperAvail
	default:
		return false, false
	}
}

func orphanedResolverArtifactsPresent(cacheDir string) bool {
	for _, domain := range orphanedResolverArtifactDomains(cacheDir) {
		path := filepath.Join(resolverDirOpenConnect, domain)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		line, readErr := bufio.NewReader(io.LimitReader(file, 4096)).ReadString('\n')
		_ = file.Close()
		if (readErr == nil || errors.Is(readErr, io.EOF)) && vpncore.IsOpenConnectResolverMarker(line) {
			return true
		}
	}
	return false
}

func orphanedResolverArtifactDomains(cacheDir string) []string {
	entries, err := os.ReadDir(SessionsDir(ResolveCacheDir(cacheDir)))
	if err != nil {
		return nil
	}

	domains := make([]string, 0, 32)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), metadataFilePrefix) || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(SessionsDir(ResolveCacheDir(cacheDir)), entry.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var current CurrentSession
		if err := json.Unmarshal(raw, &current); err != nil {
			continue
		}
		spec := supplementalResolverSpecForConnect(current.Mode, current.Server, ConnectOptions{
			IncludeRoutes:  append([]string(nil), current.IncludeRoutes...),
			VPNDomains:     append([]string(nil), current.VPNDomains...),
			BypassSuffixes: append([]string(nil), current.BypassSuffixes...),
			VPNNameservers: append([]string(nil), current.VPNNameservers...),
		})
		if spec == nil {
			continue
		}
		domains = append(domains, spec.Domains...)
		domains = append(domains, spec.BypassDomains...)
	}
	return uniqueStrings(domains)
}

func orphanedResolverCleanupScript() string {
	return `set -eu

resolver_dir=` + shellQuote(resolverDirOpenConnect) + `
if [ ! -L "$resolver_dir" ] && [ -d "$resolver_dir" ]; then
  for f in "$resolver_dir"/*; do
    [ -L "$f" ] && continue
    [ -f "$f" ] || continue
    first_line=$(head -n 1 "$f" 2>/dev/null || true)
    if printf '%s\n' "$first_line" | grep -Eq '^# Added by openconnect-tun (DNS shim($| \([[:print:]]+\)$)|public bypass$)'; then
      rm -f "$f"
    fi
  done
fi
` + orphanedPACCleanupScript()
}

func orphanedPACCleanupScript() string {
	return `pac_backup_file=` + shellQuote(pacBackupPath) + `
if [ -L "$pac_backup_file" ] || [ ! -f "$pac_backup_file" ]; then
  exit 0
fi
if [ ! -s "$pac_backup_file" ]; then
  rm -f "$pac_backup_file"
  exit 0
fi

helper_dir=$(/usr/bin/mktemp -d /tmp/openconnect-pac.XXXXXXXX)
trap 'rm -rf "$helper_dir"' EXIT
log_file=/dev/stderr
` + pacProxyShellBlock(nil, pacBackupPath, orphanCleanupNetworksetupOpenConnect) + `
restore_pac_proxy
[ ! -e "$pac_backup_file" ] && [ ! -L "$pac_backup_file" ]
`
}

// Use observed gateway addresses without introducing DNS or route changes in a read API.
func overlayGatewayRouteExcludes(current CurrentSession) []string {
	ips := append([]string(nil), current.GatewayIPs...)
	if parsed, err := parseHTTPSURL(current.Server); err == nil {
		ips = append(ips, parsed.Hostname())
	}
	if file, err := os.Open(current.LogPath); err == nil {
		defer file.Close()
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := scanner.Text()
			for _, prefix := range []string{"vpnc_wrapper_vpngateway_route: ", "vpnc_wrapper_vpngateway_route_failed: "} {
				if strings.HasPrefix(line, prefix) {
					fields := strings.Fields(strings.TrimPrefix(line, prefix))
					if len(fields) > 0 {
						ips = append(ips, fields[0])
					}
				}
			}
		}
	}
	var routes []string
	for _, value := range ips {
		if ip := net.ParseIP(value); ip != nil {
			bits := "/128"
			if ip.To4() != nil {
				bits = "/32"
			}
			routes = append(routes, ip.String()+bits)
		}
	}
	return uniqueStrings(routes)
}
