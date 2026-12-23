package openconnectcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	neturl "net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type Config struct {
	CacheDir       string                  `json:"cache_dir,omitempty"`
	Default        DefaultSelection        `json:"default,omitempty"`
	DefaultServer  string                  `json:"default_server,omitempty"`
	DefaultProfile string                  `json:"default_profile,omitempty"`
	DefaultMode    string                  `json:"default_mode,omitempty"`
	SplitInclude   *SplitIncludeConfig     `json:"split_include,omitempty"`
	PAC            *PACConfig              `json:"pac,omitempty"`
	Profiles       map[string]VPNConfig    `json:"profiles,omitempty"`
	Servers        map[string]ServerConfig `json:"servers,omitempty"`
	Auth           AuthConfig              `json:"auth,omitempty"`
}

type SetupOptions struct {
	ServerURL string
	Profile   string
	Force     bool
	Auth      AuthConfig
}

type SelectionOptions struct {
	ServerURL string
	Profile   string
}

type RuntimeSelection struct {
	ServerKey  string
	ServerURL  string
	ProfileKey string
	Profile    string
}

type DefaultSelection struct {
	ServerURL string `json:"server_url,omitempty"`
	Profile   string `json:"profile,omitempty"`
}

type SplitIncludeConfig struct {
	Routes         []string `json:"routes,omitempty"`
	VPNDomains     []string `json:"vpn_domains,omitempty"`
	BypassSuffixes []string `json:"bypass_suffixes,omitempty"`
	Nameservers    []string `json:"nameservers,omitempty"`
}

type VPNConfig struct {
	SplitInclude *SplitIncludeConfig `json:"split_include,omitempty"`
	PAC          *PACConfig          `json:"pac,omitempty"`
}

// PACConfig selects a proxy auto-config (PAC) script that openconnect-tun sets
// as the system auto-proxy URL while the tunnel is up and removes on disconnect.
// At most one source may be set:
// - URL: an http(s) URL of a PAC file, used as is (typically served inside the VPN);
// - File: a PAC file on disk; a relative path is resolved against the config file directory;
// - Script: the PAC JavaScript body inline in the config.
// File and Script are served to the system from a loopback HTTP listener.
// An empty object (or no "pac" key) leaves the system proxy settings untouched.
type PACConfig struct {
	URL           string           `json:"url,omitempty"`
	File          string           `json:"file,omitempty"`
	Script        string           `json:"script,omitempty"`
	Rewrites      []PACRewriteRule `json:"rewrites,omitempty"`
	SplitFastPath *bool            `json:"split_fast_path,omitempty"`
}

type PACRewriteRule struct {
	Host         string `json:"host,omitempty"`
	DomainSuffix string `json:"domain_suffix,omitempty"`
	Return       string `json:"return"`
}

var pacDNSName = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)

// Validate uses the PAC directive grammar rather than JavaScript escaping as
// the admission boundary. Semicolons are permitted only between directives.
func (r PACRewriteRule) Validate() error {
	if (r.Host == "") == (r.DomainSuffix == "") {
		return errors.New("pac rewrite: set exactly one of host or domain_suffix")
	}
	name := r.Host
	if name == "" {
		name = r.DomainSuffix
	}
	if !pacDNSName.MatchString(name) || strings.Trim(name, ".-") == "" {
		return errors.New("pac rewrite: invalid DNS host")
	}
	for _, directive := range strings.Split(r.Return, ";") {
		directive = strings.Trim(directive, " ")
		if directive == "DIRECT" {
			continue
		}
		kind, address, ok := strings.Cut(directive, " ")
		if !ok || (kind != "PROXY" && kind != "HTTPS" && kind != "SOCKS" && kind != "SOCKS5") {
			return errors.New("pac rewrite: invalid return directive")
		}
		host, port, err := net.SplitHostPort(address)
		n, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port || (!pacDNSName.MatchString(host) && net.ParseIP(host) == nil) {
			return errors.New("pac rewrite: invalid proxy address")
		}
	}
	return nil
}

const (
	ProtocolAnyConnect = "anyconnect"
	ProtocolGP         = "gp"
	ProtocolPulse      = "pulse"
	ProtocolNC         = "nc"
	ProtocolFortinet   = "fortinet"
	ProtocolF5         = "f5"
	ProtocolArray      = "array"

	CSDModeAuto     = "auto"
	CSDModeDisabled = "disabled"
	CSDModeWrapper  = "wrapper"

	AuthDriverModeSSOBrowser  = "sso_browser"
	AuthDriverModeFullSession = "full_session"

	DefaultAuthDriverTimeout = 5 * time.Minute
	MinAuthDriverTimeout     = 5 * time.Second
	MaxAuthDriverTimeout     = 15 * time.Minute
)

var AllowedProtocols = []string{
	ProtocolAnyConnect,
	ProtocolGP,
	ProtocolPulse,
	ProtocolNC,
	ProtocolFortinet,
	ProtocolF5,
	ProtocolArray,
}

func NormalizeProtocol(raw string) string {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	if normalized == "" {
		return ProtocolAnyConnect
	}
	return normalized
}

func ValidateProtocol(raw string) error {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return nil
	}
	for _, allowed := range AllowedProtocols {
		if trimmed == allowed {
			return nil
		}
	}
	return fmt.Errorf("openconnect.protocol %q must be one of: %s", raw, strings.Join(AllowedProtocols, ", "))
}

type CSDConfig struct {
	Mode    string `json:"mode,omitempty"`
	Wrapper string `json:"wrapper,omitempty"`
}

func (c CSDConfig) EffectiveMode() string {
	mode := strings.ToLower(strings.TrimSpace(c.Mode))
	if mode == "" {
		return CSDModeAuto
	}
	return mode
}

func (c CSDConfig) Validate() error {
	if strings.ContainsFunc(c.Mode, unicode.IsControl) || strings.ContainsFunc(c.Wrapper, unicode.IsControl) {
		return errors.New("openconnect.csd fields must not contain control characters")
	}
	switch c.EffectiveMode() {
	case CSDModeAuto, CSDModeDisabled:
		return nil
	case CSDModeWrapper:
		if strings.TrimSpace(c.Wrapper) == "" {
			return errors.New("openconnect.csd.wrapper is required when csd.mode is wrapper")
		}
		return nil
	default:
		return fmt.Errorf("openconnect.csd.mode %q must be one of: auto, disabled, wrapper", c.Mode)
	}
}

type AuthDriverConfig struct {
	Name    string         `json:"name,omitempty"`
	Command string         `json:"command,omitempty"`
	Args    []string       `json:"args,omitempty"`
	Mode    string         `json:"mode,omitempty"`
	Timeout string         `json:"timeout,omitempty"`
	Config  map[string]any `json:"config,omitempty"`
}

func (d AuthDriverConfig) EffectiveMode() string {
	mode := strings.ToLower(strings.TrimSpace(d.Mode))
	if mode == "" {
		return AuthDriverModeSSOBrowser
	}
	return mode
}

func (d AuthDriverConfig) EffectiveTimeout() (time.Duration, error) {
	raw := strings.TrimSpace(d.Timeout)
	if raw == "" {
		return DefaultAuthDriverTimeout, nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("openconnect.auth.driver.timeout %q is invalid: %w", d.Timeout, err)
	}
	if parsed < MinAuthDriverTimeout || parsed > MaxAuthDriverTimeout {
		return 0, fmt.Errorf("openconnect.auth.driver.timeout must be between %s and %s, got %s", MinAuthDriverTimeout, MaxAuthDriverTimeout, parsed)
	}
	return parsed, nil
}

func (d AuthDriverConfig) Validate() error {
	for _, value := range []string{d.Name, d.Command, d.Mode, d.Timeout} {
		if strings.ContainsFunc(value, unicode.IsControl) {
			return errors.New("openconnect.auth.driver fields must not contain control characters")
		}
	}
	for _, arg := range d.Args {
		if strings.ContainsRune(arg, '\x00') {
			return errors.New("openconnect.auth.driver.args must not contain NUL bytes")
		}
	}
	switch d.EffectiveMode() {
	case AuthDriverModeSSOBrowser, AuthDriverModeFullSession:
	default:
		return fmt.Errorf("openconnect.auth.driver.mode %q must be one of: %s, %s", d.Mode, AuthDriverModeSSOBrowser, AuthDriverModeFullSession)
	}
	if _, err := d.EffectiveTimeout(); err != nil {
		return err
	}
	return nil
}

type ServerConfig struct {
	ServerURL       string                   `json:"server_url,omitempty"`
	URL             string                   `json:"url,omitempty"`
	Protocol        string                   `json:"protocol,omitempty"`
	CSD             *CSDConfig               `json:"csd,omitempty"`
	ProfileScanDirs []string                 `json:"profile_scan_dirs,omitempty"`
	Auth            *AuthConfig              `json:"auth,omitempty"`
	ClientMimicry   *ClientMimicryConfig     `json:"client_mimicry,omitempty"`
	SplitInclude    *SplitIncludeConfig      `json:"split_include,omitempty"`
	PAC             *PACConfig               `json:"pac,omitempty"`
	Profiles        map[string]ProfileConfig `json:"profiles,omitempty"`
}

type ProfileConfig struct {
	Name         string              `json:"name,omitempty"`
	Profile      string              `json:"profile,omitempty"`
	Mode         string              `json:"mode,omitempty"`
	SplitInclude *SplitIncludeConfig `json:"split_include,omitempty"`
	PAC          *PACConfig          `json:"pac,omitempty"`
}

type ClientMimicryConfig struct {
	UserAgent     string            `json:"user_agent,omitempty"`
	Version       string            `json:"version,omitempty"`
	OS            string            `json:"os,omitempty"`
	DeviceID      string            `json:"device_id,omitempty"`
	LocalHostname string            `json:"local_hostname,omitempty"`
	AuthMethods   []string          `json:"auth_methods,omitempty"`
	HTTPHeaders   map[string]string `json:"http_headers,omitempty"`
}

// Second factor modes:
// - manual_otp: keep the WebView open and let the user enter SMS/manual OTP.
// - totp_auto: read the configured TOTP secret and auto-submit authenticator codes.
const (
	SecondFactorModeManualOTP = "manual_otp"
	SecondFactorModeTOTPAuto  = "totp_auto"
)

type SecondFactorConfig struct {
	Mode                string `json:"mode,omitempty"`
	TOTPKeychainAccount string `json:"totp_secret_keychain_account,omitempty"`
}

type AuthConfig struct {
	UsernameKeychainAccount string              `json:"username_keychain_account,omitempty"`
	Username                string              `json:"username,omitempty"`
	PasswordKeychainAccount string              `json:"password_keychain_account,omitempty"`
	TOTPKeychainAccount     string              `json:"totp_secret_keychain_account,omitempty"`
	SecondFactor            *SecondFactorConfig `json:"second_factor,omitempty"`
	FallbackServers         []string            `json:"fallback_servers,omitempty"`
	Driver                  *AuthDriverConfig   `json:"driver,omitempty"`
}

func DefaultPath() string {
	if dir := userConfigRoot(); dir != "" {
		return filepath.Join(dir, "openconnect-tun", "config.json")
	}
	return filepath.Join("configs", "openconnect-tun.local.json")
}

func ResolveInitPath(path string) string {
	if strings.TrimSpace(path) != "" {
		return absOrOriginal(path)
	}
	return DefaultPath()
}

func DefaultForPath(path string) Config {
	cfg := Config{
		CacheDir: ".cache/openconnect-tun",
	}

	if absPath := absOrOriginal(path); absPath == DefaultPath() {
		if cacheRoot := userCacheRoot(); cacheRoot != "" {
			cfg.CacheDir = filepath.Join(cacheRoot, "openconnect-tun")
		}
	}

	return cfg
}

func Init(path string, options SetupOptions) (Config, string, error) {
	resolved := ResolveInitPath(path)
	if !options.Force {
		if _, err := os.Stat(resolved); err == nil {
			return Config{}, resolved, errors.New("config already exists")
		} else if !errors.Is(err, os.ErrNotExist) {
			return Config{}, resolved, err
		}
	}

	serverURL := strings.TrimSpace(options.ServerURL)
	profile := strings.TrimSpace(options.Profile)
	if serverURL == "" {
		return Config{}, resolved, errors.New("server_url is required")
	}
	if profile == "" {
		return Config{}, resolved, errors.New("profile is required")
	}

	cfg := DefaultForPath(resolved)
	cfg.Default = DefaultSelection{
		ServerURL: serverURL,
		Profile:   profile,
	}
	cfg.Servers = map[string]ServerConfig{
		serverURL: {
			Auth: &options.Auth,
			Profiles: map[string]ProfileConfig{
				profile: {
					Mode: "full",
				},
			},
		},
	}

	if err := os.MkdirAll(filepath.Dir(resolved), 0o755); err != nil {
		return Config{}, resolved, err
	}
	if err := writeJSON(resolved, cfg); err != nil {
		return Config{}, resolved, err
	}
	return cfg, resolved, nil
}

func ResolveLoadPath(path string) string {
	if strings.TrimSpace(path) != "" {
		return absOrOriginal(path)
	}
	if envPath := os.Getenv("OPENCONNECT_TUN_CONFIG"); envPath != "" {
		return absOrOriginal(envPath)
	}
	return DefaultPath()
}

func LoadOptional(path string) (Config, string, error) {
	resolved := ResolveLoadPath(path)
	raw, err := os.ReadFile(resolved)
	if errors.Is(err, os.ErrNotExist) {
		return Config{}, resolved, nil
	}
	if err != nil {
		return Config{}, resolved, err
	}

	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, resolved, err
	}
	cfg.resolveRelativePaths(filepath.Dir(resolved))
	return cfg, resolved, nil
}

func SetCurrent(path string, options SelectionOptions) (Config, DefaultSelection, string, error) {
	cfg, resolved, err := loadForUpdate(path)
	if err != nil {
		return Config{}, DefaultSelection{}, resolved, err
	}

	selection, err := cfg.ResolveRuntimeSelection(options)
	if err != nil {
		return Config{}, DefaultSelection{}, resolved, err
	}

	cfg.Default = DefaultSelection{
		ServerURL: selection.ServerURL,
		Profile:   selection.ProfileKey,
	}
	cfg.DefaultServer = ""
	cfg.DefaultProfile = ""
	if err := writeJSON(resolved, cfg); err != nil {
		return Config{}, DefaultSelection{}, resolved, err
	}
	return cfg, cfg.Default, resolved, nil
}

func loadForUpdate(path string) (Config, string, error) {
	resolved := ResolveLoadPath(path)
	raw, err := os.ReadFile(resolved)
	if err != nil {
		return Config{}, resolved, err
	}

	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, resolved, err
	}
	return cfg, resolved, nil
}

func (c Config) CacheDirOrDefault() string {
	if strings.TrimSpace(c.CacheDir) != "" {
		return c.CacheDir
	}
	return ""
}

func (c Config) DefaultSelection() DefaultSelection {
	return DefaultSelection{
		ServerURL: firstNonEmpty(strings.TrimSpace(c.Default.ServerURL), strings.TrimSpace(c.DefaultServer)),
		Profile:   firstNonEmpty(strings.TrimSpace(c.Default.Profile), strings.TrimSpace(c.DefaultProfile)),
	}
}

func (c Config) ResolveConfiguredSelection(options SelectionOptions) (DefaultSelection, error) {
	selection, err := c.ResolveRuntimeSelection(options)
	if err != nil {
		return DefaultSelection{}, err
	}
	return DefaultSelection{
		ServerURL: selection.ServerURL,
		Profile:   selection.ProfileKey,
	}, nil
}

func (c Config) ResolveRuntimeSelection(options SelectionOptions) (RuntimeSelection, error) {
	serverSelector := strings.TrimSpace(options.ServerURL)
	if serverSelector == "" {
		return RuntimeSelection{}, errors.New("server_url is required")
	}

	serverKey, serverCfg, serverURL, ok, err := c.resolveServerConfig(serverSelector)
	if err != nil {
		return RuntimeSelection{}, err
	}
	if !ok {
		return RuntimeSelection{}, fmt.Errorf("server %q is not configured", serverSelector)
	}

	profile := strings.TrimSpace(options.Profile)
	if profile == "" {
		defaultSelection := c.DefaultSelection()
		defaultServerKey, _, _, defaultServerOK, defaultServerErr := c.resolveServerConfig(defaultSelection.ServerURL)
		if defaultServerErr != nil {
			return RuntimeSelection{}, defaultServerErr
		}
		if defaultServerOK && defaultServerKey == serverKey && serverHasProfile(serverCfg, defaultSelection.Profile) {
			profile = defaultSelection.Profile
		} else {
			profileNames := sortedServerProfileNames(serverCfg)
			switch len(profileNames) {
			case 0:
				return RuntimeSelection{}, fmt.Errorf("server %q has no configured profiles", serverSelector)
			case 1:
				profile = profileNames[0]
			default:
				return RuntimeSelection{}, fmt.Errorf("profile is required when selected openconnect server has multiple profiles and no default profile")
			}
		}
	}

	profileKey, _, profileName, ok, err := resolveProfileConfig(serverCfg, profile)
	if err != nil {
		return RuntimeSelection{}, err
	}
	if !ok {
		return RuntimeSelection{}, fmt.Errorf("profile %q is not configured for server %q", profile, serverSelector)
	}

	return RuntimeSelection{
		ServerKey:  serverKey,
		ServerURL:  serverURL,
		ProfileKey: profileKey,
		Profile:    profileName,
	}, nil
}

func (c Config) EffectiveMode(server string, profile string) string {
	server = strings.TrimSpace(server)
	profile = strings.TrimSpace(profile)
	if server != "" && profile != "" {
		if _, serverCfg, _, ok, _ := c.resolveServerConfig(server); ok {
			if _, profileCfg, _, ok, _ := resolveProfileConfig(serverCfg, profile); ok {
				if mode := strings.TrimSpace(profileCfg.Mode); mode != "" {
					return mode
				}
			}
		}
	}
	return strings.TrimSpace(c.DefaultMode)
}

func (c Config) EffectiveSplitInclude(server string, profile string) SplitIncludeConfig {
	result := mergeSplitIncludeOverride(SplitIncludeConfig{}, c.SplitInclude)
	server = strings.TrimSpace(server)
	profile = strings.TrimSpace(profile)
	matchedKey, resolvedName := "", ""
	if _, override, _, ok, _ := c.resolveServerConfig(server); ok {
		result = mergeSplitIncludeOverride(result, override.SplitInclude)
		if key, profileOverride, name, ok, _ := resolveProfileConfig(override, profile); ok {
			matchedKey, resolvedName = key, name
			result = mergeSplitIncludeOverride(result, profileOverride.SplitInclude)
		}
	}
	for _, candidate := range []string{matchedKey, resolvedName, profile} {
		if candidate == "" {
			continue
		}
		if override, ok := c.Profiles[candidate]; ok {
			result = mergeSplitIncludeOverride(result, override.SplitInclude)
			break
		}
	}
	return result
}

// EffectivePAC returns the PAC selection for a server/profile pair. The most
// specific "pac" object wins as a whole (top level, then server, then the server's
// profile, then the top-level profile entry), so a profile can switch sources or
// disable PAC with an empty object.
func (c Config) EffectivePAC(server string, profile string) PACConfig {
	result := PACConfig{}
	pick := func(value *PACConfig) {
		if value != nil {
			result = *value
		}
	}
	pick(c.PAC)
	server = strings.TrimSpace(server)
	profile = strings.TrimSpace(profile)
	matchedKey, resolvedName := "", ""
	if _, override, _, ok, _ := c.resolveServerConfig(server); ok {
		pick(override.PAC)
		if key, profileOverride, name, ok, _ := resolveProfileConfig(override, profile); ok {
			matchedKey, resolvedName = key, name
			pick(profileOverride.PAC)
		}
	}
	// Resolve top-level profile overrides deterministically across alias key,
	// native profile name, and caller selector so CLI and stack paths agree.
	for _, candidate := range []string{matchedKey, resolvedName, profile} {
		if candidate == "" {
			continue
		}
		if override, ok := c.Profiles[candidate]; ok {
			pick(override.PAC)
			break
		}
	}
	return result
}

// Enabled reports whether any PAC source is set.
func (p PACConfig) Enabled() bool {
	return strings.TrimSpace(p.URL) != "" || strings.TrimSpace(p.File) != "" || strings.TrimSpace(p.Script) != "" || len(p.Rewrites) > 0
}

// Validate rejects ambiguous or unusable PAC selections.
func (p PACConfig) Validate() error {
	for i, rule := range p.Rewrites {
		if err := rule.Validate(); err != nil {
			return fmt.Errorf("pac.rewrites[%d]: %w", i, err)
		}
	}
	set := 0
	for _, value := range []string{p.URL, p.File, p.Script} {
		if strings.TrimSpace(value) != "" {
			set++
		}
	}
	if set > 1 {
		return errors.New("pac: set only one of url, file or script")
	}
	if url := strings.TrimSpace(p.URL); url != "" {
		parsed, err := neturl.Parse(url)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return errors.New("pac: url must be an absolute http or https URL")
		}
		if strings.ContainsAny(url, "\n\r\t") {
			return errors.New("pac: url must not contain control characters")
		}
	}
	if strings.TrimSpace(p.File) != "" && !filepath.IsAbs(p.File) {
		return fmt.Errorf("pac: file path %q is not absolute after config resolution", p.File)
	}
	return nil
}

func (c Config) EffectiveAuth(server string) AuthConfig {
	result := c.Auth
	server = strings.TrimSpace(server)
	if server == "" {
		return result
	}
	if _, override, _, ok, _ := c.resolveServerConfig(server); ok {
		result = mergeAuthConfigOverride(result, override.Auth)
	}
	return result
}

func (c Config) EffectiveClientMimicry(server string) ClientMimicryConfig {
	server = strings.TrimSpace(server)
	if server == "" {
		return ClientMimicryConfig{}
	}
	if _, override, _, ok, _ := c.resolveServerConfig(server); ok {
		return cloneClientMimicryConfig(override.ClientMimicry)
	}
	return ClientMimicryConfig{}
}

func (c Config) EffectiveProtocol(server string) string {
	server = strings.TrimSpace(server)
	if server != "" {
		if _, override, _, ok, _ := c.resolveServerConfig(server); ok && strings.TrimSpace(override.Protocol) != "" {
			return NormalizeProtocol(override.Protocol)
		}
	}
	return ProtocolAnyConnect
}

func (c Config) EffectiveCSD(server string) CSDConfig {
	server = strings.TrimSpace(server)
	if server != "" {
		if _, override, _, ok, _ := c.resolveServerConfig(server); ok && override.CSD != nil {
			return *override.CSD
		}
	}
	return CSDConfig{Mode: CSDModeAuto}
}

func (c Config) EffectiveProfileScanDirs(server string) []string {
	server = strings.TrimSpace(server)
	if server != "" {
		if _, override, _, ok, _ := c.resolveServerConfig(server); ok && len(override.ProfileScanDirs) > 0 {
			return cloneStrings(override.ProfileScanDirs)
		}
	}
	return nil
}

func (c Config) EffectiveAuthFallbackServers(server string) []string {
	server = strings.TrimSpace(server)
	if server == "" {
		return nil
	}
	if _, override, _, ok, _ := c.resolveServerConfig(server); ok && override.Auth != nil {
		return cloneStrings(override.Auth.FallbackServers)
	}
	return nil
}

func (c Config) HasConfiguredServerProfiles(server string) bool {
	_, serverCfg, _, ok, err := c.resolveServerConfig(server)
	if err != nil || !ok {
		return false
	}
	return len(serverCfg.Profiles) > 0
}

func (c Config) resolveServerConfig(selector string) (string, ServerConfig, string, bool, error) {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return "", ServerConfig{}, "", false, nil
	}
	if serverCfg, ok := c.Servers[selector]; ok {
		return selector, serverCfg, resolvedServerURL(selector, serverCfg), true, nil
	}

	matches := make([]string, 0, 1)
	for key, serverCfg := range c.Servers {
		if resolvedServerURL(key, serverCfg) == selector {
			matches = append(matches, key)
		}
	}
	sort.Strings(matches)

	switch len(matches) {
	case 0:
		return "", ServerConfig{}, "", false, nil
	case 1:
		key := matches[0]
		serverCfg := c.Servers[key]
		return key, serverCfg, resolvedServerURL(key, serverCfg), true, nil
	default:
		return "", ServerConfig{}, "", false, fmt.Errorf("server %q matched multiple configured aliases: %s", selector, strings.Join(matches, ", "))
	}
}

func resolvedServerURL(key string, serverCfg ServerConfig) string {
	return firstNonEmpty(serverCfg.ServerURL, serverCfg.URL, key)
}

func serverHasProfile(serverCfg ServerConfig, profile string) bool {
	_, _, _, ok, _ := resolveProfileConfig(serverCfg, profile)
	return ok
}

func resolveProfileConfig(serverCfg ServerConfig, selector string) (string, ProfileConfig, string, bool, error) {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return "", ProfileConfig{}, "", false, nil
	}
	if profileCfg, ok := serverCfg.Profiles[selector]; ok {
		return selector, profileCfg, resolvedProfileName(selector, profileCfg), true, nil
	}

	matches := make([]string, 0, 1)
	for key, profileCfg := range serverCfg.Profiles {
		if resolvedProfileName(key, profileCfg) == selector {
			matches = append(matches, key)
		}
	}
	sort.Strings(matches)

	switch len(matches) {
	case 0:
		return "", ProfileConfig{}, "", false, nil
	case 1:
		key := matches[0]
		profileCfg := serverCfg.Profiles[key]
		return key, profileCfg, resolvedProfileName(key, profileCfg), true, nil
	default:
		return "", ProfileConfig{}, "", false, fmt.Errorf("profile %q matched multiple configured aliases: %s", selector, strings.Join(matches, ", "))
	}
}

func resolvedProfileName(key string, profileCfg ProfileConfig) string {
	return firstNonEmpty(profileCfg.Name, profileCfg.Profile, key)
}

func sortedServerProfileNames(serverCfg ServerConfig) []string {
	if len(serverCfg.Profiles) == 0 {
		return nil
	}
	names := make([]string, 0, len(serverCfg.Profiles))
	for name := range serverCfg.Profiles {
		if strings.TrimSpace(name) == "" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (c Config) ResolveServerURLForProfile(profile string) (string, bool, error) {
	profile = strings.TrimSpace(profile)
	if profile == "" {
		return "", false, nil
	}

	matches := make([]string, 0, 1)
	for serverKey, serverCfg := range c.Servers {
		if _, _, _, ok, err := resolveProfileConfig(serverCfg, profile); err != nil {
			return "", false, err
		} else if ok {
			matches = append(matches, resolvedServerURL(serverKey, serverCfg))
		}
	}
	matches = uniqueSortedStrings(matches)

	switch len(matches) {
	case 0:
		return "", false, nil
	case 1:
		return matches[0], true, nil
	default:
		return "", false, fmt.Errorf("profile %q matched multiple configured servers: %s", profile, strings.Join(matches, ", "))
	}
}

func uniqueSortedStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	sort.Strings(values)
	result := values[:0]
	var last string
	for _, value := range values {
		if value == "" || value == last {
			continue
		}
		result = append(result, value)
		last = value
	}
	return result
}

func (c *Config) resolveRelativePaths(baseDir string) {
	if c.CacheDir != "" && !filepath.IsAbs(c.CacheDir) {
		c.CacheDir = filepath.Join(baseDir, c.CacheDir)
	}
	c.PAC = resolvePACFilePath(c.PAC, baseDir)
	for key, profile := range c.Profiles {
		profile.PAC = resolvePACFilePath(profile.PAC, baseDir)
		c.Profiles[key] = profile
	}
	for key, server := range c.Servers {
		server.PAC = resolvePACFilePath(server.PAC, baseDir)
		server.CSD = ResolveCSDPaths(server.CSD, baseDir)
		server.ProfileScanDirs = ResolveScanDirs(server.ProfileScanDirs, baseDir)
		if server.Auth != nil && server.Auth.Driver != nil {
			authCopy := *server.Auth
			authCopy.Driver = ResolveAuthDriverPaths(server.Auth.Driver, baseDir)
			server.Auth = &authCopy
		}
		for profileKey, profile := range server.Profiles {
			profile.PAC = resolvePACFilePath(profile.PAC, baseDir)
			server.Profiles[profileKey] = profile
		}
		c.Servers[key] = server
	}
}

func ResolveCSDPaths(value *CSDConfig, baseDir string) *CSDConfig {
	if value == nil {
		return nil
	}
	resolved := *value
	wrapper := strings.TrimSpace(resolved.Wrapper)
	if wrapper != "" {
		resolved.Wrapper = resolvePathRelative(wrapper, baseDir)
	}
	return &resolved
}

func ResolveScanDirs(dirs []string, baseDir string) []string {
	if len(dirs) == 0 {
		return dirs
	}
	resolved := make([]string, len(dirs))
	for i, dir := range dirs {
		trimmed := strings.TrimSpace(dir)
		if trimmed == "" {
			resolved[i] = dir
			continue
		}
		resolved[i] = resolvePathRelative(trimmed, baseDir)
	}
	return resolved
}

func ResolveAuthDriverPaths(value *AuthDriverConfig, baseDir string) *AuthDriverConfig {
	if value == nil {
		return nil
	}
	resolved := CloneAuthDriverConfig(value)
	cmd := strings.TrimSpace(resolved.Command)
	if cmd != "" && (strings.HasPrefix(cmd, "~/") || strings.ContainsRune(cmd, filepath.Separator)) {
		resolved.Command = resolvePathRelative(cmd, baseDir)
	}
	return resolved
}

func resolvePathRelative(value string, baseDir string) string {
	if strings.HasPrefix(value, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, strings.TrimPrefix(value, "~/"))
		}
		return value
	}
	if !filepath.IsAbs(value) && baseDir != "" {
		return filepath.Join(baseDir, value)
	}
	return value
}

func CloneCSDConfig(value *CSDConfig) *CSDConfig {
	if value == nil {
		return nil
	}
	cp := *value
	return &cp
}

func CloneAuthDriverConfig(value *AuthDriverConfig) *AuthDriverConfig {
	if value == nil {
		return nil
	}
	cp := *value
	cp.Args = cloneStrings(value.Args)
	if value.Config != nil {
		raw, err := json.Marshal(value.Config)
		if err == nil {
			var cloned map[string]any
			if json.Unmarshal(raw, &cloned) == nil {
				cp.Config = cloned
			}
		}
		if cp.Config == nil {
			cp.Config = make(map[string]any, len(value.Config))
			for k, v := range value.Config {
				cp.Config[k] = v
			}
		}
	}
	return &cp
}

func resolvePACFilePath(value *PACConfig, baseDir string) *PACConfig {
	if value == nil {
		return nil
	}
	resolved := *value
	file := strings.TrimSpace(resolved.File)
	if file != "" && !filepath.IsAbs(file) {
		resolved.File = filepath.Join(baseDir, file)
	}
	return &resolved
}

func userConfigRoot() string {
	if value := os.Getenv("XDG_CONFIG_HOME"); value != "" {
		return value
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config")
	}
	return ""
}

func userCacheRoot() string {
	if value := os.Getenv("XDG_CACHE_HOME"); value != "" {
		return value
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".cache")
	}
	return ""
}

func absOrOriginal(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

func cloneSplitIncludeConfig(value SplitIncludeConfig) SplitIncludeConfig {
	return SplitIncludeConfig{
		Routes:         cloneStrings(value.Routes),
		VPNDomains:     cloneStrings(value.VPNDomains),
		BypassSuffixes: cloneStrings(value.BypassSuffixes),
		Nameservers:    cloneStrings(value.Nameservers),
	}
}

func mergeSplitIncludeOverride(base SplitIncludeConfig, override *SplitIncludeConfig) SplitIncludeConfig {
	if override == nil {
		return base
	}
	result := cloneSplitIncludeConfig(base)
	if override.Routes != nil {
		result.Routes = cloneStrings(override.Routes)
	}
	if override.VPNDomains != nil {
		result.VPNDomains = cloneStrings(override.VPNDomains)
	}
	if override.BypassSuffixes != nil {
		result.BypassSuffixes = cloneStrings(override.BypassSuffixes)
	}
	if override.Nameservers != nil {
		result.Nameservers = cloneStrings(override.Nameservers)
	}
	return result
}

func cloneStrings(values []string) []string {
	if values == nil {
		return nil
	}
	return append([]string(nil), values...)
}

func cloneClientMimicryConfig(value *ClientMimicryConfig) ClientMimicryConfig {
	if value == nil {
		return ClientMimicryConfig{}
	}
	result := *value
	result.AuthMethods = cloneStrings(value.AuthMethods)
	if value.HTTPHeaders != nil {
		result.HTTPHeaders = make(map[string]string, len(value.HTTPHeaders))
		for key, headerValue := range value.HTTPHeaders {
			result.HTTPHeaders[key] = headerValue
		}
	}
	return result
}

func cloneSecondFactorConfig(value *SecondFactorConfig) *SecondFactorConfig {
	if value == nil {
		return nil
	}
	result := *value
	return &result
}

func mergeSecondFactorOverride(base *SecondFactorConfig, override *SecondFactorConfig) *SecondFactorConfig {
	if override == nil {
		return cloneSecondFactorConfig(base)
	}
	result := SecondFactorConfig{}
	if base != nil {
		result = *base
	}
	if strings.TrimSpace(override.Mode) != "" {
		result.Mode = override.Mode
	}
	if strings.TrimSpace(override.TOTPKeychainAccount) != "" {
		result.TOTPKeychainAccount = override.TOTPKeychainAccount
	}
	return &result
}

func mergeAuthConfigOverride(base AuthConfig, override *AuthConfig) AuthConfig {
	if override == nil {
		return base
	}
	result := base
	result.SecondFactor = cloneSecondFactorConfig(base.SecondFactor)
	if strings.TrimSpace(override.UsernameKeychainAccount) != "" {
		result.UsernameKeychainAccount = override.UsernameKeychainAccount
	}
	if strings.TrimSpace(override.Username) != "" {
		result.Username = override.Username
	}
	if strings.TrimSpace(override.PasswordKeychainAccount) != "" {
		result.PasswordKeychainAccount = override.PasswordKeychainAccount
	}
	if strings.TrimSpace(override.TOTPKeychainAccount) != "" {
		result.TOTPKeychainAccount = override.TOTPKeychainAccount
	}
	if override.SecondFactor != nil {
		result.SecondFactor = mergeSecondFactorOverride(result.SecondFactor, override.SecondFactor)
	}
	if override.FallbackServers != nil {
		result.FallbackServers = cloneStrings(override.FallbackServers)
	}
	result.Driver = CloneAuthDriverConfig(base.Driver)
	if override.Driver != nil {
		result.Driver = CloneAuthDriverConfig(override.Driver)
	}
	return result
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}
