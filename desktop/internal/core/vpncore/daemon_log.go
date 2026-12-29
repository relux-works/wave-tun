package vpncore

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	daemonAuditQueueCapacity = 128
	daemonAuditMaxLineBytes  = 512
	daemonAuditRatePerSecond = 32.0
	daemonAuditBurst         = 64.0
	daemonAuditDrainTimeout  = 250 * time.Millisecond
)

var defaultAuditOutputVPNCore io.Writer = os.Stderr

type daemonAuditRecord struct {
	TS         string `json:"ts"`
	Event      string `json:"event"`
	ReqID      uint64 `json:"req_id,omitempty"`
	Action     string `json:"action,omitempty"`
	Op         string `json:"op,omitempty"`
	Kind       string `json:"kind,omitempty"`
	ChildID    uint64 `json:"child_id,omitempty"`
	PID        int    `json:"pid,omitempty"`
	OK         *bool  `json:"ok,omitempty"`
	DurMS      int64  `json:"dur_ms,omitempty"`
	ErrCode    string `json:"err_code,omitempty"`
	Count      int    `json:"count,omitempty"`
	Dropped    uint64 `json:"dropped,omitempty"`
	Suppressed uint64 `json:"suppressed,omitempty"`
}

var (
	auditAllowedEvents = map[string]bool{
		"daemon_start":                 true,
		"daemon_stop":                  true,
		"daemon_start_failed":          true,
		"peer_rejected":                true,
		"conn_limit":                   true,
		"req_invalid":                  true,
		"rpc":                          true,
		"proc_started":                 true,
		"proc_reused":                  true,
		"proc_adopted":                 true,
		"proc_exited":                  true,
		"proc_observe_failed":          true,
		"boot_recovery":                true,
		"boot_failclosed_clear_failed": true,
		"boot_failclosed_rearm_failed": true,
		"children_load_failed":         true,
		"maintenance_lease_event":      true,
	}
	auditAllowedActions = map[string]bool{
		"ping":                true,
		"maintenance.drain":   true,
		"maintenance.undrain": true,
		"maintenance.renew":   true,
		"singbox.start":       true,
		"openconnect.start":   true,
		"dns.scutil":          true,
		"dns.networksetup":    true,
		"resolver.cleanup":    true,
		"tcpdump.start":       true,
		"signal":              true,
		"proc.ensure":         true,
		"proc.stop":           true,
		"proc.status":         true,
		"net.dns":             true,
		"net.route":           true,
		"pf.anchor":           true,
		"bin.pin":             true,
	}
	auditAllowedOps = map[string]bool{
		"scutil":              true,
		"networksetup":        true,
		"resolver_cleanup":    true,
		"apply":               true,
		"clear":               true,
		"status":              true,
		"replace":             true,
		"ensure":              true,
		"stop":                true,
		"all":                 true,
		"add":                 true,
		"delete":              true,
		"change":              true,
		"lease_expired":       true,
		"lease_discarded":     true,
		"lease_unsafe":        true,
		"lease_unreadable":    true,
		"lease_remove_failed": true,
	}
	auditAllowedKinds = map[string]bool{
		"sing-box":    true,
		"openconnect": true,
		"tcpdump":     true,
		"unknown":     true,
	}
	auditAllowedErrCodes = map[string]bool{
		"invalid_args":          true,
		"self_verify_failed":    true,
		"socket_publish_failed": true,
		"daemon_error":          true,
		"peer_cred_failed":      true,
		"peer_unauthorized":     true,
		"conn_limit":            true,
		"read_failed":           true,
		"draining":              true,
		"validation_failed":     true,
		"exec_failed":           true,
		"not_found":             true,
		"timeout":               true,
		"state_error":           true,
		"unsupported":           true,
		"watch_failed":          true,
		"identity_error":        true,
	}
)

func boolPtr(v bool) *bool { return &v }

func sanitizeClosedEnum(val string, allowed map[string]bool, fallback string) string {
	if val == "" {
		return ""
	}
	if allowed[val] {
		return val
	}
	return fallback
}

func encodeAuditRecord(rec daemonAuditRecord, now time.Time) ([]byte, bool) {
	safe := daemonAuditRecord{
		TS:         now.UTC().Format("2006-01-02T15:04:05.000Z"),
		Event:      sanitizeClosedEnum(rec.Event, auditAllowedEvents, "unknown"),
		ReqID:      rec.ReqID,
		Action:     sanitizeClosedEnum(rec.Action, auditAllowedActions, "unknown"),
		Op:         sanitizeClosedEnum(rec.Op, auditAllowedOps, "unknown"),
		Kind:       sanitizeClosedEnum(rec.Kind, auditAllowedKinds, "unknown"),
		ChildID:    rec.ChildID,
		PID:        rec.PID,
		OK:         rec.OK,
		DurMS:      rec.DurMS,
		ErrCode:    sanitizeClosedEnum(rec.ErrCode, auditAllowedErrCodes, "daemon_error"),
		Count:      rec.Count,
		Dropped:    rec.Dropped,
		Suppressed: rec.Suppressed,
	}
	if safe.Event == "" {
		safe.Event = "unknown"
	}
	if safe.PID < 0 {
		safe.PID = 0
	}
	if safe.DurMS < 0 {
		safe.DurMS = 0
	}
	if safe.Count < 0 {
		safe.Count = 0
	}
	data, err := json.Marshal(safe)
	if err != nil {
		return nil, false
	}
	data = append(data, '\n')
	if len(data) > daemonAuditMaxLineBytes {
		return nil, false
	}
	return data, true
}

// WriteDaemonStartFailure writes a single closed-enum JSONL failure record for
// `_daemon` CLI startup errors without ever emitting raw flags or err.Error().
func WriteDaemonStartFailure(w io.Writer, errCode string) {
	if w == nil {
		return
	}
	line, ok := encodeAuditRecord(daemonAuditRecord{
		Event:   "daemon_start_failed",
		PID:     os.Getpid(),
		OK:      boolPtr(false),
		ErrCode: sanitizeClosedEnum(errCode, auditAllowedErrCodes, "daemon_error"),
	}, time.Now())
	if ok {
		_, _ = w.Write(line)
	}
}

// ClassifyDaemonStartError maps RunDaemon errors strictly to closed enum codes.
func ClassifyDaemonStartError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "self-verification"):
		return "self_verify_failed"
	case strings.Contains(msg, "socket"):
		return "socket_publish_failed"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "daemon_error"
	}
}

func classifyAuditErrCode(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
		return "not_found"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "draining"):
		return "draining"
	case strings.Contains(msg, "timed out") || strings.Contains(msg, "timeout"):
		return "timeout"
	case strings.Contains(msg, "unsupported"):
		return "unsupported"
	case strings.Contains(msg, "not found") || strings.Contains(msg, "already consumed") || strings.Contains(msg, "not present"):
		return "not_found"
	case strings.Contains(msg, "state") || strings.Contains(msg, "inspection unavailable"):
		return "state_error"
	case strings.Contains(msg, "invalid") || strings.Contains(msg, "required") || strings.Contains(msg, "outside") || strings.Contains(msg, "must ") || strings.Contains(msg, "escapes") || strings.Contains(msg, "mismatch"):
		return "validation_failed"
	default:
		return "exec_failed"
	}
}

type auditQueueItem struct {
	line  []byte
	flush chan struct{}
}

type daemonAuditLogger struct {
	mu         sync.Mutex
	out        io.Writer
	now        func() time.Time
	queue      chan auditQueueItem
	done       chan struct{}
	closed     bool
	tokens     float64
	lastRefill time.Time
	dropped    uint64
	suppressed uint64
}

func newDaemonAuditLogger(out io.Writer, now func() time.Time) *daemonAuditLogger {
	if out == nil {
		out = io.Discard
	}
	if now == nil {
		now = time.Now
	}
	l := &daemonAuditLogger{
		out:        out,
		now:        now,
		queue:      make(chan auditQueueItem, daemonAuditQueueCapacity),
		done:       make(chan struct{}),
		tokens:     daemonAuditBurst,
		lastRefill: now(),
	}
	go l.run()
	return l
}

func (l *daemonAuditLogger) run() {
	defer close(l.done)
	for item := range l.queue {
		if item.flush != nil {
			close(item.flush)
			continue
		}
		if len(item.line) > 0 {
			_, _ = l.out.Write(item.line)
		}
	}
}

func (l *daemonAuditLogger) emit(rec daemonAuditRecord) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	now := l.now()
	if elapsed := now.Sub(l.lastRefill).Seconds(); elapsed > 0 {
		l.tokens += elapsed * daemonAuditRatePerSecond
		if l.tokens > daemonAuditBurst {
			l.tokens = daemonAuditBurst
		}
		l.lastRefill = now
	}
	if l.tokens < 1.0 {
		l.suppressed++
		l.mu.Unlock()
		return
	}
	prevDropped, prevSuppressed := l.dropped, l.suppressed
	rec.Dropped += prevDropped
	rec.Suppressed += prevSuppressed
	line, ok := encodeAuditRecord(rec, now)
	if !ok {
		l.dropped++
		l.mu.Unlock()
		return
	}
	select {
	case l.queue <- auditQueueItem{line: line}:
		l.tokens -= 1.0
		l.dropped = 0
		l.suppressed = 0
	default:
		l.dropped++
	}
	l.mu.Unlock()
}

func (l *daemonAuditLogger) flush(timeout time.Duration) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	ch := make(chan struct{})
	select {
	case l.queue <- auditQueueItem{flush: ch}:
	default:
		l.mu.Unlock()
		return
	}
	l.mu.Unlock()
	if timeout <= 0 {
		timeout = daemonAuditDrainTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-l.done:
	case <-timer.C:
	}
}

func (l *daemonAuditLogger) close(timeout time.Duration) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	close(l.queue)
	l.mu.Unlock()
	if timeout <= 0 {
		timeout = daemonAuditDrainTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-l.done:
	case <-timer.C:
	}
}

func shouldSkipSuccessRPCAudit(dispatch Request) bool {
	switch dispatch.Action {
	case "ping", "proc.status", "bin.pin":
		return true
	case "pf.anchor":
		return dispatch.PFAnchor != nil && dispatch.PFAnchor.Op == "status"
	default:
		return false
	}
}

func auditOpForDispatch(dispatch Request) string {
	switch dispatch.Action {
	case "net.dns":
		if dispatch.NetDNS != nil {
			return dispatch.NetDNS.Op
		}
	case "net.route":
		if dispatch.NetRoute != nil {
			return dispatch.NetRoute.Op
		}
	case "pf.anchor":
		if dispatch.PFAnchor != nil {
			return dispatch.PFAnchor.Op
		}
	case "proc.ensure":
		if dispatch.ProcEnsure != nil {
			if dispatch.ProcEnsure.Replace {
				return "replace"
			}
			return "ensure"
		}
	case "proc.stop":
		if dispatch.ProcStop != nil {
			if dispatch.ProcStop.All {
				return "all"
			}
			return "stop"
		}
	}
	return ""
}

func auditKindForDispatch(dispatch Request, response Response) string {
	if response.Kind != "" {
		return response.Kind
	}
	if dispatch.Action == "proc.ensure" && dispatch.ProcEnsure != nil {
		return dispatch.ProcEnsure.Kind
	}
	return ""
}
