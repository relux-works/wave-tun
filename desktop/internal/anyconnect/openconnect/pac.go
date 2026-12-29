package openconnect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnectcfg"
)

const (
	// PACServeCommand is the hidden openconnect-tun subcommand the connect
	// wrapper starts to serve a local PAC script on loopback.
	PACServeCommand = "__pac-serve"

	pacScriptFileName        = "proxy.pac"
	pacMaxScriptBytes        = 1 << 20
	pacMaxRenderedScriptSize = 2 * pacMaxScriptBytes
	pacContentType           = "application/x-ns-proxy-autoconfig"
	defaultNetworksetup      = "/usr/sbin/networksetup"
)

// pacBackupPath keeps the system auto-proxy settings that were active before
// openconnect-tun replaced them. It lives in a root-owned directory so that it
// survives reboots (the replaced settings are persistent too) and a crashed
// session's original values are restored by the next disconnect.
var pacBackupPath = "/var/db/openconnect-tun/pac-proxy-backup.tsv"

// pacProxySpec is the PAC the connect wrapper sets as the system auto-proxy
// URL while the tunnel is up. Exactly one of URL and ScriptPath is set.
type pacProxySpec struct {
	URL             string
	ScriptPath      string
	ServerBinary    string
	UpstreamURL     string
	UpstreamURLPath string
	RewritesPath    string
	Rewrites        []openconnectcfg.PACRewriteRule
	FastPathPath    string
	FastPath        *PACFastPathConfig
}

func pacSpecForConnect(options ConnectOptions) (*pacProxySpec, error) {
	if err := (openconnectcfg.PACConfig{
		URL:           options.PACURL,
		Script:        options.PACScript,
		Rewrites:      options.PACRewrites,
		SplitFastPath: options.PACSplitFastPath,
	}).Validate(); err != nil {
		return nil, err
	}
	fastPath, err := pacFastPathForConnect(options)
	if err != nil {
		return nil, err
	}
	url := strings.TrimSpace(options.PACURL)
	script := options.PACScript
	if url != "" && strings.TrimSpace(script) != "" {
		return nil, errors.New("pac: set only one of url and script")
	}
	if url != "" {
		if strings.ContainsAny(url, "\n\r\t") {
			return nil, errors.New("pac: url must not contain control characters")
		}
		// Route credential/query-bearing PAC URLs through loopback PACServeCommand
		// (0600 URL file) even when rewrites and fast-path are disabled so secrets
		// never reach networksetup argv, system preferences, or logs (TW-NET-005).
		if len(options.PACRewrites) > 0 || fastPath != nil || url != redactPACURL(url) {
			return &pacProxySpec{UpstreamURL: url, Rewrites: options.PACRewrites, FastPath: fastPath}, nil
		}
		return &pacProxySpec{URL: url}, nil
	}
	if strings.TrimSpace(script) == "" && len(options.PACRewrites) == 0 {
		return nil, nil
	}
	if len(script) > pacMaxScriptBytes {
		return nil, fmt.Errorf("pac: script is %d bytes, limit is %d", len(script), pacMaxScriptBytes)
	}
	// Rewrite-only PAC configs (no upstream URL and no inline/file script)
	// perform zero DNS lookups already; never attach FastPath or leave proxy.pac empty.
	if strings.TrimSpace(script) == "" {
		return &pacProxySpec{Rewrites: options.PACRewrites}, nil
	}
	return &pacProxySpec{Rewrites: options.PACRewrites, FastPath: fastPath}, nil
}

// ResolvePAC loads an upstream source; rewrites are applied by Connect once
// the session helper directory exists (and dynamically for HTTP upstreams).
func ResolvePAC(cfg openconnectcfg.PACConfig) (string, string, error) {
	if err := cfg.Validate(); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(cfg.URL) != "" {
		return strings.TrimSpace(cfg.URL), "", nil
	}
	if cfg.File != "" {
		data, err := readPACScript(cfg.File)
		return "", string(data), err
	}
	if len(cfg.Script) > pacMaxScriptBytes {
		return "", "", errors.New("pac: script exceeds 1 MiB")
	}
	return "", cfg.Script, nil
}

// preparePACScript creates the session helper directory and writes the local
// PAC there. An error stops the connect: an unusable pac never starts a tunnel
// without it.
func preparePACScript(spec *pacProxySpec, helperDir string, script string) error {
	if spec == nil {
		return nil
	}
	if spec.URL != "" {
		// Non-sensitive direct PAC URLs stay inline; promote any URL carrying
		// credentials/query/fragment to loopback PACServeCommand (0600 file) so
		// secrets never reach networksetup argv or logs.
		if spec.URL == redactPACURL(spec.URL) {
			return nil
		}
		spec.UpstreamURL = spec.URL
		spec.URL = ""
	}
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		return fmt.Errorf("create script helper dir: %w", err)
	}
	return materializePACScript(spec, helperDir, script)
}

// materializePACScript writes the PAC body next to the wrapper and records the
// binary that serves it.
func materializePACScript(spec *pacProxySpec, helperDir string, script string) error {
	if spec == nil || spec.URL != "" {
		return nil
	}
	path := filepath.Join(helperDir, pacScriptFileName)
	useLocalFastPath := spec.UpstreamURL == "" && strings.TrimSpace(script) != "" && spec.FastPath != nil
	if spec.UpstreamURL != "" || useLocalFastPath {
		// Preflight the minimum viable rendered script before connect so
		// combined script + rewrites overflow fails fast instead of failing
		// silently during helper startup.
		preflightScript := ""
		if useLocalFastPath {
			preflightScript = script
		}
		if len(spec.Rewrites) > 0 || useLocalFastPath {
			if _, err := RewritePACScript(preflightScript, spec.Rewrites); err != nil {
				return err
			}
		}
		if spec.UpstreamURL != "" {
			spec.UpstreamURLPath = filepath.Join(helperDir, "pac-upstream-url")
			if err := os.WriteFile(spec.UpstreamURLPath, []byte(spec.UpstreamURL+"\n"), 0o600); err != nil {
				return fmt.Errorf("write pac upstream url: %w", err)
			}
		}
		if len(spec.Rewrites) > 0 {
			spec.RewritesPath = filepath.Join(helperDir, "pac-rewrites.json")
			data, err := json.Marshal(spec.Rewrites)
			if err != nil {
				return err
			}
			if len(data) > pacMaxScriptBytes {
				return fmt.Errorf("pac: rewrites file is %d bytes, limit is %d", len(data), pacMaxScriptBytes)
			}
			if err := os.WriteFile(spec.RewritesPath, data, 0o644); err != nil {
				return err
			}
		}
		if spec.FastPath != nil {
			spec.FastPathPath = filepath.Join(helperDir, "pac-fast-path.json")
			data, err := json.Marshal(spec.FastPath)
			if err != nil {
				return err
			}
			if len(data) > pacFastPathMaxConfigBytes {
				return fmt.Errorf("pac fast-path: config is %d bytes, limit is %d", len(data), pacFastPathMaxConfigBytes)
			}
			if err := os.WriteFile(spec.FastPathPath, data, 0o644); err != nil {
				return err
			}
		}
	} else if len(spec.Rewrites) > 0 {
		var err error
		script, err = RewritePACScript(script, spec.Rewrites)
		if err != nil {
			return err
		}
	}
	if len(script) > pacMaxScriptBytes {
		return fmt.Errorf("pac: materialized script is %d bytes, limit is %d", len(script), pacMaxScriptBytes)
	}
	if err := os.WriteFile(path, []byte(script), 0o644); err != nil {
		return fmt.Errorf("write pac script: %w", err)
	}
	binary, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate openconnect-tun binary for pac server: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(binary); err == nil {
		binary = resolved
	}
	spec.ScriptPath = path
	spec.ServerBinary = binary
	return nil
}

// pacProxyShellBlock returns the wrapper variables and functions that set the
// PAC on every enabled network service on connect and restore the previous
// auto-proxy settings on disconnect. Restore also runs when this session has no
// PAC, so a backup left by a crashed session is put back.
func pacProxyShellBlock(spec *pacProxySpec, backupPath string, networksetup string) string {
	url, urlLog, scriptPath, serverBinary := "", "", "", ""
	upstreamURLFile, rewritesPath, fastPathPath := "", "", ""
	if spec != nil {
		url, scriptPath, serverBinary = spec.URL, spec.ScriptPath, spec.ServerBinary
		upstreamURLFile, rewritesPath, fastPathPath = spec.UpstreamURLPath, spec.RewritesPath, spec.FastPathPath
		if url != "" {
			urlLog = redactPACURL(url)
		}
	}
	return `pac_upstream_url_file=` + shellQuote(upstreamURLFile) + `
pac_rewrites_file=` + shellQuote(rewritesPath) + `
pac_fast_path_file=` + shellQuote(fastPathPath) + `
pac_url=` + shellQuote(url) + `
pac_url_log=` + shellQuote(urlLog) + `
pac_script_file=` + shellQuote(scriptPath) + `
pac_server_bin=` + shellQuote(serverBinary) + `
pac_backup_file=` + shellQuote(backupPath) + `
pac_networksetup=` + shellQuote(networksetup) + `
pac_port_file="$helper_dir/pac-port"
pac_pid_file="$helper_dir/pac-server.pid"
pac_services_file="$helper_dir/pac-services"
pac_tab=$(printf '\t')
pac_effective_url=""
pac_effective_log_url=""

pac_log() {
  printf 'vpnc_wrapper_pac: %s\n' "$*" >> "$log_file" 2>&1
}

pac_listing() {
  pac_listed=$(/usr/bin/perl -e 'alarm shift @ARGV; exec @ARGV' 3 "$pac_networksetup" -listallnetworkservices < /dev/null 2>/dev/null) || return 1
  printf '%s\n' "$pac_listed" | sed -e 1d -e '/^$/d'
}

# pac_physical_services prints enabled physical hardware services only
# (en*, bridge*, bond*, vlan*), skipping disabled (*) and virtual VPN services
# whose Device is empty or non-physical. Fails closed on non-zero networksetup
# exit, empty output, or malformed/unpaired service-order lines.
pac_physical_services() {
  pac_order=$(/usr/bin/perl -e 'alarm shift @ARGV; exec @ARGV' 3 "$pac_networksetup" -listnetworkserviceorder < /dev/null 2>/dev/null) || return 1
  printf '%s\n' "$pac_order" | /usr/bin/awk '
    /^[[:space:]]*$/ { next }
    /^An asterisk \(\*\) denotes/ { next }
    /^\(([0-9]+|\*)\) / {
      if (expect_hw) { exit 2 }
      enabled = ($0 ~ /^\([0-9]+\) /)
      svc = substr($0, index($0, ") ") + 2)
      if (svc == "") { exit 2 }
      expect_hw = 1
      total++
      next
    }
    /^\(Hardware Port: .*, Device: [^)]*\)$/ {
      if (!expect_hw) { exit 2 }
      dev = $0
      sub(/^.*, Device: /, "", dev)
      sub(/\)$/, "", dev)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", dev)
      if (enabled && dev ~ /^(en|bridge|bond|vlan)[0-9]+$/) {
        print svc
      }
      expect_hw = 0
      next
    }
    { exit 2 }
    END {
      if (expect_hw || total == 0) { exit 2 }
    }
  '
}

# pac_services prints the enabled services. It fails when networksetup fails,
# so a failed listing is never read as "no services".
pac_services() {
  pac_listing > "$pac_services_file.raw" || { rm -f "$pac_services_file.raw"; return 1; }
  sed -e '/^\*/d' "$pac_services_file.raw"
  rm -f "$pac_services_file.raw"
}

# pac_all_services prints every service, disabled ones without their "*".
pac_all_services() {
  pac_listing > "$pac_services_file.raw" || { rm -f "$pac_services_file.raw"; return 1; }
  sed -e 's/^\*//' "$pac_services_file.raw"
  rm -f "$pac_services_file.raw"
}

pac_in_list() {
  while IFS= read -r pac_item; do
    if [ "$pac_item" = "$1" ]; then
      return 0
    fi
  done < "$2"
  return 1
}

pac_in_backup() {
  while IFS="$pac_tab" read -r pac_item pac_rest; do
    if [ "$pac_item" = "$1" ]; then
      return 0
    fi
  done < "$2"
  return 1
}

# pac_backup records the current settings of every enabled service in the
# backup and leaves that service list in $pac_services_file for apply. A
# backup left by a crashed session is kept as is; services that are not in it
# yet are appended with their current settings.
pac_backup() {
  mkdir -p "$(dirname "$pac_backup_file")" || return 1
  chmod 700 "$(dirname "$pac_backup_file")" 2>/dev/null
  pac_svc_tmp="$pac_services_file.new.$$"
  rm -f "$pac_svc_tmp"
  if ! pac_physical_services > "$pac_svc_tmp"; then
    rm -f "$pac_svc_tmp"
    return 1
  fi
  if [ ! -s "$pac_svc_tmp" ]; then
    rm -f "$pac_svc_tmp"
    pac_log "backup_no_services"
    return 1
  fi
  mv -f "$pac_svc_tmp" "$pac_services_file" || { rm -f "$pac_svc_tmp"; return 1; }
  pac_tmp="$pac_backup_file.tmp.$$"
  rm -f "$pac_tmp"
  if [ -s "$pac_backup_file" ]; then
    cp "$pac_backup_file" "$pac_tmp" || { rm -f "$pac_tmp"; return 1; }
    pac_log "backup_kept $pac_backup_file"
  else
    : > "$pac_tmp" || return 1
  fi
  while IFS= read -r pac_svc; do
    [ -n "$pac_svc" ] || continue
    if pac_in_backup "$pac_svc" "$pac_tmp"; then
      continue
    fi
    if ! pac_out=$("$pac_networksetup" -getautoproxyurl "$pac_svc" < /dev/null 2>/dev/null); then
      rm -f "$pac_tmp"
      return 1
    fi
    pac_prev_url=$(printf '%s\n' "$pac_out" | sed -n 's/^URL: //p' | head -n 1)
    pac_prev_enabled=$(printf '%s\n' "$pac_out" | sed -n 's/^Enabled: //p' | head -n 1)
    printf '%s\t%s\t%s\n' "$pac_svc" "${pac_prev_enabled:-No}" "${pac_prev_url:-(null)}" >> "$pac_tmp" || { rm -f "$pac_tmp"; return 1; }
    pac_log "backup_add $pac_svc"
  done < "$pac_services_file"
  mv -f "$pac_tmp" "$pac_backup_file" || { rm -f "$pac_tmp"; return 1; }
  pac_log "backup_saved $pac_backup_file"
}

pac_stop_server() {
  [ -f "$pac_pid_file" ] || return 0
  pac_pid=$(cat "$pac_pid_file" 2>/dev/null)
  case "$pac_pid" in
    ''|*[!0-9]*) ;;
    *)
      case "$(/usr/bin/perl -e 'alarm shift @ARGV; exec @ARGV' 2 ps -ww -p "$pac_pid" -o command= 2>/dev/null)" in
        *` + PACServeCommand + `*) kill "$pac_pid" 2>/dev/null && pac_log "server_stopped $pac_pid" ;;
      esac
      ;;
  esac
  rm -f "$pac_pid_file" "$pac_port_file"
}

pac_start_server() {
  pac_stop_server
  [ -x "$pac_server_bin" ] || return 1
  [ -f "$pac_script_file" ] || return 1
  case "${VPNPID:-}" in
    ''|0|*[!0-9]*)
      pac_log "server_skip: VPNPID is not set"
      return 1
      ;;
  esac
  if [ -n "$pac_upstream_url_file" ]; then
    set -- --upstream-url-file "$pac_upstream_url_file"
    [ -n "$pac_rewrites_file" ] && set -- "$@" --rewrites-file "$pac_rewrites_file"
    [ -n "$pac_fast_path_file" ] && set -- "$@" --fast-path-file "$pac_fast_path_file"
    "$pac_server_bin" ` + PACServeCommand + ` "$@" --port-file "$pac_port_file" --watch-pid "$VPNPID" < /dev/null >> "$log_file" 2>&1 &
  else
    set -- --file "$pac_script_file"
    [ -n "$pac_rewrites_file" ] && set -- "$@" --rewrites-file "$pac_rewrites_file"
    [ -n "$pac_fast_path_file" ] && set -- "$@" --fast-path-file "$pac_fast_path_file"
    "$pac_server_bin" ` + PACServeCommand + ` "$@" --port-file "$pac_port_file" --watch-pid "$VPNPID" < /dev/null >> "$log_file" 2>&1 &
  fi
  printf '%s\n' "$!" > "$pac_pid_file"
  pac_i=0
  while [ "$pac_i" -lt 50 ]; do
    if [ -s "$pac_port_file" ]; then
      pac_port=$(cat "$pac_port_file" 2>/dev/null)
      case "$pac_port" in
        ''|*[!0-9]*) return 1 ;;
      esac
      pac_effective_url="http://127.0.0.1:$pac_port/` + pacScriptFileName + `"
      pac_effective_log_url="$pac_effective_url"
      return 0
    fi
    sleep 0.1
    pac_i=$((pac_i + 1))
  done
  return 1
}

# apply_pac_proxy sets the PAC only on services whose previous settings are in
# the backup, using the same service list the backup was taken from.
apply_pac_proxy() {
  pac_effective_url="$pac_url"
  pac_effective_log_url="$pac_url_log"
  if [ -n "$pac_script_file" ]; then
    if ! pac_start_server; then
      pac_log "server_failed"
      pac_stop_server
      return 0
    fi
  fi
  [ -n "$pac_effective_url" ] || return 0
  if ! pac_backup; then
    pac_log "backup_failed; system proxy left unchanged"
    rm -f "$pac_services_file"
    pac_stop_server
    return 0
  fi
  while IFS= read -r pac_svc; do
    [ -n "$pac_svc" ] || continue
    if ! pac_in_backup "$pac_svc" "$pac_backup_file"; then
      pac_log "set_skip_unsaved $pac_svc"
      continue
    fi
    if "$pac_networksetup" -setautoproxyurl "$pac_svc" "$pac_effective_url" < /dev/null >> "$log_file" 2>&1; then
      pac_log "set $pac_svc ${pac_effective_log_url:-<redacted-pac-url>}"
    else
      pac_log "set_failed $pac_svc"
    fi
  done < "$pac_services_file"
  rm -f "$pac_services_file"
}

# restore_pac_proxy puts back the saved settings. When the services cannot be
# listed it changes nothing and keeps the backup for the next disconnect. A
# service that is gone is dropped; a service that fails to restore stays in
# the backup on its own, so later disconnects never re-apply entries that
# were already restored.
restore_pac_proxy() {
  pac_stop_server
  [ -s "$pac_backup_file" ] || return 0
  if ! pac_all_services > "$pac_services_file.all" || [ ! -s "$pac_services_file.all" ]; then
    rm -f "$pac_services_file.all"
    pac_log "restore_deferred: network services could not be listed; backup kept at $pac_backup_file"
    return 0
  fi
  pac_keep="$pac_backup_file.keep.$$"
  rm -f "$pac_keep"
  pac_failed=0
  pac_keep_ok=1
  while IFS="$pac_tab" read -r pac_svc pac_prev_enabled pac_prev_url; do
    [ -n "$pac_svc" ] || continue
    if ! pac_in_list "$pac_svc" "$pac_services_file.all"; then
      pac_log "restore_skip_missing $pac_svc"
      continue
    fi
    pac_ok=1
    pac_url_ok=0
    if [ -n "$pac_prev_url" ] && [ "$pac_prev_url" != "(null)" ]; then
      if /usr/bin/perl -e 'alarm shift @ARGV; exec @ARGV' 3 "$pac_networksetup" -setautoproxyurl "$pac_svc" "$pac_prev_url" < /dev/null >> "$log_file" 2>&1; then
        pac_url_ok=1
      else
        pac_ok=0
      fi
    fi
    case "$pac_prev_enabled" in
      Yes) pac_state=on ;;
      *) pac_state=off ;;
    esac
    if [ "$pac_state" = "on" ]; then
      if [ "$pac_url_ok" = 1 ]; then
        /usr/bin/perl -e 'alarm shift @ARGV; exec @ARGV' 3 "$pac_networksetup" -setautoproxystate "$pac_svc" on < /dev/null >> "$log_file" 2>&1 || pac_ok=0
      else
        pac_ok=0
      fi
    else
      /usr/bin/perl -e 'alarm shift @ARGV; exec @ARGV' 3 "$pac_networksetup" -setautoproxystate "$pac_svc" off < /dev/null >> "$log_file" 2>&1 || pac_ok=0
    fi
    if [ "$pac_ok" = 1 ]; then
      pac_log "restore $pac_svc $pac_state"
    else
      pac_failed=1
      printf '%s\t%s\t%s\n' "$pac_svc" "$pac_prev_enabled" "$pac_prev_url" >> "$pac_keep" || pac_keep_ok=0
      pac_log "restore_failed $pac_svc"
    fi
  done < "$pac_backup_file"
  rm -f "$pac_services_file.all"
  if [ "$pac_failed" = 0 ]; then
    rm -f "$pac_backup_file" "$pac_keep"
    pac_log "restored"
  elif [ "$pac_keep_ok" = 1 ] && [ -s "$pac_keep" ] && mv -f "$pac_keep" "$pac_backup_file"; then
    pac_log "restore_incomplete; failed services kept at $pac_backup_file"
  else
    rm -f "$pac_keep"
    pac_log "restore_incomplete; backup kept at $pac_backup_file"
  fi
}
`
}

// PACServeOptions configures the loopback PAC server.
type PACServeOptions struct {
	cacheNow        func() time.Time
	File            string
	UpstreamURL     string
	UpstreamURLFile string
	RewritesFile    string
	FastPathFile    string
	PortFile        string
	WatchPID        int
	Listen          string
	LogWriter       io.Writer
}

// ParsePACServeArgs parses the arguments of the hidden PAC serve subcommand.
func ParsePACServeArgs(args []string) (PACServeOptions, error) {
	options := PACServeOptions{Listen: "127.0.0.1:0"}
	for i := 0; i < len(args); i++ {
		if i+1 >= len(args) {
			return options, fmt.Errorf("missing value for %s", args[i])
		}
		value := args[i+1]
		switch args[i] {
		case "--file":
			options.File = value
		case "--upstream-url":
			options.UpstreamURL = value
		case "--upstream-url-file":
			options.UpstreamURLFile = value
		case "--rewrites-file":
			options.RewritesFile = value
		case "--fast-path-file":
			options.FastPathFile = value
		case "--port-file":
			options.PortFile = value
		case "--watch-pid":
			pid, err := strconv.Atoi(value)
			if err != nil || pid <= 0 {
				return options, fmt.Errorf("invalid --watch-pid %q", value)
			}
			options.WatchPID = pid
		default:
			return options, fmt.Errorf("unknown argument %s", args[i])
		}
		i++
	}
	if (options.File == "" && options.UpstreamURL == "" && options.UpstreamURLFile == "" && options.RewritesFile == "") || options.PortFile == "" || options.WatchPID == 0 {
		return options, errors.New("a PAC source, --port-file and --watch-pid are required")
	}
	if options.UpstreamURL != "" && options.UpstreamURLFile != "" {
		return options, errors.New("pac: set only one of --upstream-url and --upstream-url-file")
	}
	if options.UpstreamURLFile != "" && options.File != "" {
		return options, errors.New("pac: set only one of --file and --upstream-url-file")
	}
	if err := (openconnectcfg.PACConfig{URL: options.UpstreamURL, File: options.File}).Validate(); err != nil {
		return options, err
	}
	return options, nil
}

var (
	pacWatchInterval = time.Second
	pacEffectiveUID  = os.Geteuid
	pacProcessAlive  = func(pid int) bool {
		err := syscall.Kill(pid, 0)
		return err == nil || errors.Is(err, syscall.EPERM)
	}
	pacDropPrivileges = dropPrivilegesToNobody
)

// ServePAC reads the PAC file, listens on loopback, publishes the port and
// serves the file until ctx ends or the watched process exits. When started as
// root it drops to the nobody account after binding.
func ServePAC(ctx context.Context, options PACServeOptions, logw io.Writer) error {
	if logw == nil {
		logw = io.Discard
	}
	if options.LogWriter == nil {
		options.LogWriter = logw
	}
	handler, err := newPACServeHandler(options)
	if err != nil {
		return err
	}
	listen := options.Listen
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("pac serve: invalid listen address %q: %w", listen, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("pac serve: listen address %q is not loopback", listen)
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("pac serve: listen: %w", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	// Open the port file before dropping privileges (its directory may not be
	// writable by nobody) but publish the port only after the drop succeeded, so
	// the wrapper never points the system at a server that is about to exit.
	_ = os.Remove(options.PortFile)
	portFile, err := os.OpenFile(options.PortFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("pac serve: open port file: %w", err)
	}
	if pacEffectiveUID() == 0 {
		if err := pacDropPrivileges(); err != nil {
			_ = portFile.Close()
			_ = os.Remove(options.PortFile)
			return fmt.Errorf("pac serve: drop privileges: %w", err)
		}
	}
	_, writeErr := portFile.WriteString(strconv.Itoa(port) + "\n")
	closeErr := portFile.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(options.PortFile)
		return fmt.Errorf("pac serve: publish port: %v", errors.Join(writeErr, closeErr))
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if options.WatchPID > 0 {
		go func() {
			ticker := time.NewTicker(pacWatchInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if !pacProcessAlive(options.WatchPID) {
						fmt.Fprintf(logw, "vpnc_wrapper_pac: server_exit watched pid %d gone\n", options.WatchPID)
						cancel()
						return
					}
				}
			}
		}()
	}

	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutdownCancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	fmt.Fprintf(logw, "vpnc_wrapper_pac: server_listening 127.0.0.1:%d\n", port)
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("pac serve: %w", err)
	}
	return nil
}

// readPACScript runs before the privilege drop, so it opens only a regular
// file and never follows a symlink at the last path component.
func readPACScript(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("pac serve: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("pac serve: stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("pac serve: %s is not a regular file", path)
	}
	body, err := io.ReadAll(io.LimitReader(file, pacMaxScriptBytes+1))
	if err != nil {
		return nil, fmt.Errorf("pac serve: read %s: %w", path, err)
	}
	if len(body) > pacMaxScriptBytes {
		return nil, fmt.Errorf("pac serve: %s exceeds %d bytes", path, pacMaxScriptBytes)
	}
	if strings.TrimSpace(string(body)) == "" {
		return nil, fmt.Errorf("pac serve: %s is empty", path)
	}
	return body, nil
}

func pacHandler(body []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", pacContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
	})
}

// RewritePACScript isolates a cooperative upstream PAC inside a clean base IIFE
// closure and applies explicit rewrite rules (exact-host before domain-suffix,
// TW-NET-005). When rewrites is empty and upstreamScript is non-empty, the
// exact raw upstreamScript bytes (including any UTF-8 BOM) are returned verbatim.
func RewritePACScript(upstreamScript string, rewrites []openconnectcfg.PACRewriteRule) (string, error) {
	if err := (openconnectcfg.PACConfig{Rewrites: rewrites}).Validate(); err != nil {
		return "", err
	}
	if len(upstreamScript) > pacMaxScriptBytes {
		return "", errors.New("pac: upstream script exceeds 1 MiB")
	}
	cleanUpstream := stripUTF8BOM(upstreamScript)
	if len(rewrites) == 0 {
		if strings.TrimSpace(cleanUpstream) != "" {
			return upstreamScript, nil
		}
		return "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n", nil
	}
	return renderWrappedPACScript(cleanUpstream, rewrites, "")
}

// renderWrappedPACScript isolates cleanUpstream inside a single clean IIFE
// closure with optional fastPathJS (defining __wave_tun_fastpath_delegate) and
// explicit rewrites, capturing intrinsic Function.prototype.call before upstream
// executes, passing the script global receiver to upstream initialization,
// keeping the rewrite suffix helper private inside the wrapper body, and
// preserving bound/detached call receivers under the 2 MiB rendered size cap.
func renderWrappedPACScript(cleanUpstream string, rewrites []openconnectcfg.PACRewriteRule, fastPathJS string) (string, error) {
	var out strings.Builder
	out.WriteString("var FindProxyForURL = (function(__wave_tun_g, __wave_tun_call) {\n")
	if fastPathJS != "" {
		out.WriteString(fastPathJS)
	}
	if strings.TrimSpace(cleanUpstream) == "" {
		out.WriteString("  var __wave_tun_fn = function(url, host) { return \"DIRECT\"; };\n")
	} else {
		out.WriteString("  var __wave_tun_prev = __wave_tun_g.FindProxyForURL;\n")
		out.WriteString("  var __wave_tun_fn = __wave_tun_call(function() {\n")
		out.WriteString(cleanUpstream)
		out.WriteString("\n;\n    return (typeof FindProxyForURL === \"function\") ? FindProxyForURL : null;\n  }, __wave_tun_g);\n")
		out.WriteString("  if (__wave_tun_g.FindProxyForURL !== __wave_tun_prev && typeof __wave_tun_g.FindProxyForURL === \"function\") {\n")
		out.WriteString("    __wave_tun_fn = __wave_tun_g.FindProxyForURL;\n")
		out.WriteString("    try { __wave_tun_g.FindProxyForURL = __wave_tun_prev; } catch (e) {}\n  }\n")
		out.WriteString("  if (typeof __wave_tun_fn !== \"function\") {\n    __wave_tun_fn = function(url, host) { return \"DIRECT\"; };\n  }\n")
	}
	out.WriteString("  var __wave_tun_self;\n")
	out.WriteString("  var __wave_tun_upstream_FindProxyForURL = function(url, host) {\n    return __wave_tun_call(__wave_tun_fn, __wave_tun_self, url, host);\n  };\n")
	out.WriteString("  return (function() {\n    \"use strict\";\n    return function(url, host) {\n")
	out.WriteString("      var __prev = __wave_tun_self;\n      __wave_tun_self = this;\n      try {\n")
	writePACRewriteRules(&out, rewrites)
	if fastPathJS != "" {
		out.WriteString("        if (!__wave_tun_fastpath_delegate(host)) return \"DIRECT\";\n")
	}
	out.WriteString("        return __wave_tun_upstream_FindProxyForURL(url, host);\n")
	out.WriteString("      } finally {\n        __wave_tun_self = __prev;\n      }\n")
	out.WriteString("      function dnsDomainIs(h, d) {\n        return h.length >= d.length && h.substring(h.length - d.length) === d;\n      }\n")
	out.WriteString("    };\n  })();\n})(this, Function.prototype.call.bind(Function.prototype.call));\n")
	rendered := out.String()
	if len(rendered) > pacMaxRenderedScriptSize {
		return "", fmt.Errorf("pac: rendered script is %d bytes, limit is %d", len(rendered), pacMaxRenderedScriptSize)
	}
	return rendered, nil
}

// validateUpstreamPACCacheBody applies a lightweight structural gate before an
// HTTP 200 upstream body enters the PAC cache without general ES5 parsing:
// non-empty valid UTF-8, <= 1 MiB, non-HTML, and a top-level FindProxyForURL.
func validateUpstreamPACCacheBody(script string) string {
	if len(script) > pacMaxScriptBytes {
		return pacReasonOversizedScript
	}
	clean := stripUTF8BOM(script)
	switch {
	case !utf8.ValidString(clean):
		return pacReasonInvalidUTF8
	case strings.TrimSpace(clean) == "":
		return pacReasonEmptyScript
	case strings.TrimSpace(clean)[0] == '<':
		return pacReasonHTMLOrXMLBody
	case !hasTopLevelFindProxyForURL(clean):
		return pacReasonMissingEntryPoint
	}
	return ""
}

var (
	pacRegexKeywords = map[string]bool{
		"return": true, "case": true, "typeof": true, "void": true,
		"delete": true, "in": true, "instanceof": true, "else": true, "do": true, "throw": true,
	}
	pacFnExprPrefix = map[string]bool{
		"=": true, "(": true, "[": true, ",": true, ":": true, "?": true,
		"!": true, "~": true, "^": true, "&": true, "|": true, "+": true,
		"-": true, "*": true, "/": true, "%": true, "<": true, ">": true,
		"return": true, "typeof": true, "void": true, "delete": true,
		"new": true, "in": true, "instanceof": true, "throw": true, "case": true,
		"yield": true, "await": true,
	}
	pacGlobalReceivers = map[string]bool{
		"this": true, "globalThis": true, "window": true, "self": true,
	}
	pacStmtHeaderKW = map[string]bool{
		"if": true, "while": true, "for": true, "with": true,
	}
)

func hasTopLevelFindProxyForURL(src string) bool {
	n, depth, p1, p2, p3, p4, p5, canRegex := len(src), 0, "", "", "", "", "", true
	var parenStack []bool
	var tplDepth []int
	scanTemplate := func(pos int) (int, bool, bool) {
		for pos < n {
			if src[pos] == '\\' && pos+1 < n {
				pos += 2
				continue
			}
			if src[pos] == '`' {
				return pos + 1, false, true
			}
			if src[pos] == '$' && pos+1 < n && src[pos+1] == '{' {
				return pos + 2, true, true
			}
			pos++
		}
		return pos, false, false
	}
	for i := 0; i < n; {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v':
			i++
		case c >= 0x80:
			r, size := utf8.DecodeRuneInString(src[i:])
			if r == '\u2028' || r == '\u2029' || r == '\uFEFF' || unicode.IsSpace(r) {
				i += size
				continue
			}
			s := i
			for i < n {
				if src[i] < 0x80 {
					if !isIDCont(src[i]) {
						break
					}
					i++
				} else {
					r2, sz2 := utf8.DecodeRuneInString(src[i:])
					if r2 == '\u2028' || r2 == '\u2029' || r2 == '\uFEFF' || unicode.IsSpace(r2) {
						break
					}
					i += sz2
				}
			}
			p5, p4, p3, p2, p1, canRegex = p4, p3, p2, p1, src[s:i], false
		case c == '/' && i+1 < n && src[i+1] == '/':
			for i += 2; i < n && !isLT(src, i); i++ {
			}
		case c == '/' && i+1 < n && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return false
			}
			i += end + 4
		case c == '"' || c == '\'':
			strStart := i + 1
			for i++; i < n && src[i] != c && !isLT(src, i); i++ {
				if src[i] == '\\' && i+1 < n {
					if src[i+1] == '\r' && i+2 < n && src[i+2] == '\n' {
						i += 2
					} else if isUnicodeLT(src, i+1) {
						i += 3
					} else {
						i++
					}
				}
			}
			tok := ""
			if i < n && src[i] == c {
				if src[strStart:i] == "FindProxyForURL" {
					tok = "\"FindProxyForURL\""
				}
				i++
			}
			p5, p4, p3, p2, p1, canRegex = p4, p3, p2, p1, tok, false
		case c == '`':
			nextPos, interp, ok := scanTemplate(i + 1)
			if !ok {
				return false
			}
			i = nextPos
			if interp {
				tplDepth = append(tplDepth, depth)
				depth++
				p5, p4, p3, p2, p1, canRegex = p4, p3, p2, p1, "{", true
			} else {
				p5, p4, p3, p2, p1, canRegex = p4, p3, p2, p1, "", false
			}
		case c == '/' && canRegex:
			inClass := false
			for i++; i < n && !isLT(src, i); i++ {
				if src[i] == '\\' && i+1 < n {
					i++
				} else if src[i] == '[' || src[i] == ']' {
					inClass = src[i] == '['
				} else if src[i] == '/' && !inClass {
					for i++; i < n && isIDCont(src[i]); i++ {
					}
					break
				}
			}
			p5, p4, p3, p2, p1, canRegex = p4, p3, p2, p1, "", false
		case c == '{' || c == '}':
			if c == '{' {
				depth++
				p5, p4, p3, p2, p1, canRegex, i = p4, p3, p2, p1, "{", true, i+1
			} else {
				if depth > 0 {
					depth--
				}
				if len(tplDepth) > 0 && depth == tplDepth[len(tplDepth)-1] {
					tplDepth = tplDepth[:len(tplDepth)-1]
					nextPos, interp, ok := scanTemplate(i + 1)
					if !ok {
						return false
					}
					i = nextPos
					if interp {
						tplDepth = append(tplDepth, depth)
						depth++
						p5, p4, p3, p2, p1, canRegex = p4, p3, p2, p1, "{", true
					} else {
						p5, p4, p3, p2, p1, canRegex = p4, p3, p2, p1, "", false
					}
					continue
				}
				p5, p4, p3, p2, p1, canRegex, i = p4, p3, p2, p1, "}", true, i+1
			}
		case isIDStart(c):
			s := i
			for i < n {
				if src[i] < 0x80 {
					if !isIDCont(src[i]) {
						break
					}
					i++
				} else {
					r2, sz2 := utf8.DecodeRuneInString(src[i:])
					if r2 == '\u2028' || r2 == '\u2029' || r2 == '\uFEFF' || unicode.IsSpace(r2) {
						break
					}
					i += sz2
				}
			}
			w := src[s:i]
			p5, p4, p3, p2, p1, canRegex = p4, p3, p2, p1, w, pacRegexKeywords[w]
		default:
			if depth == 0 {
				if c == '(' && p2 == "function" && p1 == "FindProxyForURL" && !pacFnExprPrefix[p3] && !(p3 == "async" && pacFnExprPrefix[p4]) {
					return true
				}
				if c == '=' && (i+1 >= n || (src[i+1] != '=' && src[i+1] != '>')) {
					if p1 == "FindProxyForURL" && (p2 != "." || (pacGlobalReceivers[p3] && p4 != ".")) {
						return true
					}
					if p1 == "]" && p2 == "\"FindProxyForURL\"" && p3 == "[" && pacGlobalReceivers[p4] && p5 != "." {
						return true
					}
				}
			}
			if c == '(' {
				parenStack = append(parenStack, pacStmtHeaderKW[p1])
				canRegex = true
			} else if c == ')' {
				stmtClose := false
				if len(parenStack) > 0 {
					stmtClose = parenStack[len(parenStack)-1]
					parenStack = parenStack[:len(parenStack)-1]
				}
				canRegex = stmtClose
			} else {
				canRegex = c != ']' && !(c >= '0' && c <= '9')
			}
			p5, p4, p3, p2, p1, i = p4, p3, p2, p1, string(c), i+1
		}
	}
	return false
}

func newPACServeHandler(options PACServeOptions) (http.Handler, error) {
	logw := options.LogWriter
	if logw == nil {
		logw = io.Discard
	}
	upstreamURL := strings.TrimSpace(options.UpstreamURL)
	if options.UpstreamURLFile != "" {
		if upstreamURL != "" || options.File != "" {
			return nil, errors.New("pac: upstream-url-file cannot be combined with --upstream-url or --file")
		}
		rawURL, err := readPACScript(options.UpstreamURLFile)
		if err != nil {
			return nil, err
		}
		upstreamURL = strings.TrimSpace(string(rawURL))
	}
	if err := (openconnectcfg.PACConfig{URL: upstreamURL, File: options.File}).Validate(); err != nil {
		return nil, err
	}
	var rewrites []openconnectcfg.PACRewriteRule
	if options.RewritesFile != "" {
		body, err := readPACScript(options.RewritesFile)
		if err != nil {
			return nil, err
		}
		decoder := json.NewDecoder(strings.NewReader(string(body)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&rewrites); err != nil {
			return nil, errors.New("pac: invalid rewrites file")
		}
		var extra any
		if decoder.Decode(&extra) != io.EOF {
			return nil, errors.New("pac: trailing rewrites data")
		}
	}
	if err := (openconnectcfg.PACConfig{Rewrites: rewrites}).Validate(); err != nil {
		return nil, err
	}
	var fastPath *PACFastPathConfig
	if options.FastPathFile != "" {
		body, err := readPACScript(options.FastPathFile)
		if err != nil {
			return nil, err
		}
		fastPath, err = ParsePACFastPathConfigJSON(body)
		if err != nil {
			return nil, err
		}
	}
	var local []byte
	if options.File != "" {
		var err error
		local, err = readPACScript(options.File)
		if err != nil {
			return nil, err
		}
	}
	if upstreamURL == "" {
		if fastPath != nil && len(local) > 0 {
			script, analysis, err := WrapPACWithFastPath(string(local), rewrites, fastPath)
			if err != nil && analysis.Reason == pacReasonWrappedOversized {
				script, err = RewritePACScript(string(local), rewrites)
			}
			if err != nil {
				return nil, err
			}
			logFastPathDecision(logw, analysis)
			local = []byte(script)
		} else if len(rewrites) > 0 || len(local) == 0 {
			script, err := RewritePACScript(string(local), rewrites)
			if err != nil {
				return nil, err
			}
			local = []byte(script)
		}
		return pacHandler(local), nil
	}
	// A dedicated standard transport retains certificate verification even if
	// another package customizes http.DefaultTransport. Redirects cannot escape
	// HTTP(S), and the client timeout also bounds body reads.
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
			return errors.New("pac: invalid upstream redirect")
		}
		return nil
	}}
	fallback, err := RewritePACScript("", rewrites)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	cached := []byte(fallback)
	var nextFetch time.Time
	var lastLogStatus string
	now := options.cacheNow
	if now == nil {
		now = time.Now
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/proxy.pac" && r.URL.Path != "/wpad.pac" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			pacHandler(nil).ServeHTTP(w, r)
			return
		}
		mu.Lock()
		if now().After(nextFetch) {
			fetchCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			req, reqErr := http.NewRequestWithContext(fetchCtx, http.MethodGet, upstreamURL, nil)
			fetchedOK := false
			if reqErr == nil {
				resp, fetchErr := client.Do(req)
				if fetchErr == nil {
					body, readErr := io.ReadAll(io.LimitReader(resp.Body, pacMaxScriptBytes+1))
					_ = resp.Body.Close()
					if readErr == nil && resp.StatusCode == http.StatusOK && len(body) <= pacMaxScriptBytes && strings.TrimSpace(string(body)) != "" {
						if rejectReason := validateUpstreamPACCacheBody(string(body)); rejectReason != "" {
							status := "upstream_rejected:" + rejectReason
							if status != lastLogStatus {
								fmt.Fprintf(logw, "vpnc_wrapper_pac: upstream_rejected reason=%s\n", rejectReason)
								lastLogStatus = status
							}
						} else {
							script, analysis, wrapErr := WrapPACWithFastPath(string(body), rewrites, fastPath)
							if wrapErr != nil && analysis.Reason == pacReasonWrappedOversized {
								script, wrapErr = RewritePACScript(string(body), rewrites)
							}
							if wrapErr != nil {
								status := "upstream_rejected:rendered_script_oversized"
								if status != lastLogStatus {
									fmt.Fprintf(logw, "vpnc_wrapper_pac: upstream_rejected reason=rendered_script_oversized\n")
									lastLogStatus = status
								}
							} else {
								cached = []byte(script)
								fetchedOK = true
								if fastPath != nil {
									status := fastPathStatusKey(analysis)
									if status != lastLogStatus {
										logFastPathDecision(logw, analysis)
										lastLogStatus = status
									}
								}
							}
						}
					}
				}
			}
			cancel()
			if fetchedOK {
				nextFetch = now().Add(60 * time.Second)
			} else {
				nextFetch = now().Add(5 * time.Second)
			}
		}
		body := cached
		mu.Unlock()
		pacHandler(body).ServeHTTP(w, r)
	}), nil
}

func fastPathStatusKey(analysis PACFastPathAnalysis) string {
	if analysis.Safe {
		return fmt.Sprintf("enabled:%d:%d:%d:%d:%d:%t:%t:%t", len(analysis.ExactHosts), len(analysis.DomainSuffixes), len(analysis.RawSuffixes), len(analysis.Wildcards), len(analysis.Subnets), analysis.AdmitPlainHosts, analysis.AdmitZeroDot, analysis.UsesPrivateDNSAssumption)
	}
	return "disabled:" + analysis.Reason
}

func logFastPathDecision(logw io.Writer, analysis PACFastPathAnalysis) {
	if analysis.Safe {
		fmt.Fprintf(logw, "vpnc_wrapper_pac: fast_path_enabled exact=%d suffixes=%d raw_suffixes=%d wildcards=%d subnets=%d plain=%t zero_dot=%t private_ip_assumption=%t\n",
			len(analysis.ExactHosts), len(analysis.DomainSuffixes), len(analysis.RawSuffixes), len(analysis.Wildcards), len(analysis.Subnets), analysis.AdmitPlainHosts, analysis.AdmitZeroDot, analysis.UsesPrivateDNSAssumption)
		return
	}
	fmt.Fprintf(logw, "vpnc_wrapper_pac: fast_path_disabled reason=%s\n", analysis.Reason)
}

func dropPrivilegesToNobody() error {
	account, err := user.Lookup("nobody")
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return err
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	if err := syscall.Setuid(uid); err != nil {
		return err
	}
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return errors.New("still root after setuid")
	}
	return nil
}

// RedactPACURL strips userinfo, query parameters, and fragment from a PAC URL
// so credentials and query tokens never enter logs, CLI output, or session files.
func RedactPACURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<redacted-pac-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func redactPACURL(raw string) string { return RedactPACURL(raw) }

func pacDescription(spec *pacProxySpec) string {
	switch {
	case spec == nil:
		return ""
	case spec.URL != "":
		return redactPACURL(spec.URL)
	case spec.UpstreamURL != "":
		safeURL := redactPACURL(spec.UpstreamURL)
		switch {
		case len(spec.Rewrites) > 0 && spec.FastPath != nil:
			return safeURL + " (rewritten + split fast-path on loopback)"
		case spec.FastPath != nil:
			return safeURL + " (split fast-path on loopback)"
		case len(spec.Rewrites) > 0:
			return safeURL + " (rewritten on loopback)"
		default:
			return safeURL + " (proxied on loopback)"
		}
	default:
		return "local script served on loopback"
	}
}
