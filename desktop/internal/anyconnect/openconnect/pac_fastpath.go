package openconnect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
)

const (
	pacFastPathMaxConfigBytes = 256 * 1024

	pacReasonEmptyScript, pacReasonOversizedScript, pacReasonHTMLOrXMLBody       = "empty_script", "oversized_script", "html_or_xml_body"
	pacReasonInvalidUTF8, pacReasonMissingEntryPoint, pacReasonUnsupportedSyntax = "invalid_utf8", "missing_FindProxyForURL", "unsupported_syntax"
	pacReasonUnsupportedTopLevel                                                 = "unsupported_top_level"
	pacReasonBadSignature, pacReasonDuplicateOrShadowedName                      = "unexpected_FindProxyForURL_signature", "duplicate_or_shadowed_name"
	pacReasonTooManyBindings, pacReasonBudgetExceeded                            = "too_many_bindings", "analysis_budget_exceeded"
	pacReasonUnsupportedStatement, pacReasonUnsupportedElse                      = "unsupported_statement", "unsupported_else"
	pacReasonUnsupportedGuard, pacReasonUnsafeWildcard                           = "unsupported_guard", "unsafe_wildcard"
	pacReasonPublicIPRequiresDNS, pacReasonIPOutsideIncludeCIDRs                 = "public_ip_isInNet_requires_dns", "ip_isInNet_outside_include_cidrs"
	pacReasonMissingDirectFallback, pacReasonWrappedOversized                    = "missing_direct_default_fallback", "wrapped_script_oversized"
)

// PACFastPathConfig carries the session's split-include DNS domains and VPN
// CIDRs used by the zero-DNS split-PAC fast-path guard.
type PACFastPathConfig struct {
	VPNDomains   []string `json:"vpn_domains,omitempty"`
	IncludeCIDRs []string `json:"include_cidrs,omitempty"`
}

// PACFastPathAnalysis is the static safety and pattern-extraction result for an
// upstream PAC script. When Safe is false, the loopback PAC server disables
// fast-path short-circuiting and wraps the upstream PAC via TW-NET-005.
type PACFastPathAnalysis struct {
	Safe                     bool
	Reason                   string
	ExactHosts               []string
	DomainSuffixes           []string
	RawSuffixes              []string
	Wildcards                []string
	Subnets                  []netip.Prefix
	AdmitPlainHosts          bool
	AdmitZeroDot             bool
	AdmitLocalhost           bool
	UsesPrivateDNSAssumption bool
}

// Validate checks that every configured VPN domain and include CIDR is valid.
func (c PACFastPathConfig) Validate() error {
	for i, raw := range c.VPNDomains {
		norm := normalizePACDomain(raw)
		if norm == "" || !isValidPACHostLiteral(norm) {
			return fmt.Errorf("pac fast-path: invalid vpn_domains[%d] %q", i, raw)
		}
	}
	for i, raw := range c.IncludeCIDRs {
		if _, err := parsePACPrefixOrAddr(raw); err != nil {
			return fmt.Errorf("pac fast-path: invalid include_cidrs[%d] %q: %w", i, raw, err)
		}
	}
	return nil
}

// Normalize returns a canonical, deduplicated, sorted copy of c.
func (c PACFastPathConfig) Normalize() (PACFastPathConfig, error) {
	if err := c.Validate(); err != nil {
		return PACFastPathConfig{}, err
	}
	domains := make([]string, 0, len(c.VPNDomains))
	seenDomains := make(map[string]struct{}, len(c.VPNDomains))
	for _, raw := range c.VPNDomains {
		norm := normalizePACDomain(raw)
		if _, dup := seenDomains[norm]; dup {
			continue
		}
		seenDomains[norm] = struct{}{}
		domains = append(domains, norm)
	}
	slices.Sort(domains)

	cidrs := make([]string, 0, len(c.IncludeCIDRs))
	seenCIDRs := make(map[string]struct{}, len(c.IncludeCIDRs))
	for _, raw := range c.IncludeCIDRs {
		pfx, _ := parsePACPrefixOrAddr(raw)
		norm := pfx.String()
		if _, dup := seenCIDRs[norm]; dup {
			continue
		}
		seenCIDRs[norm] = struct{}{}
		cidrs = append(cidrs, norm)
	}
	slices.Sort(cidrs)
	return PACFastPathConfig{VPNDomains: domains, IncludeCIDRs: cidrs}, nil
}

// ParsePACFastPathConfigJSON decodes a strict JSON PACFastPathConfig object,
// rejecting null documents, duplicate top-level keys, unknown fields, and
// trailing tokens.
func ParsePACFastPathConfigJSON(data []byte) (*PACFastPathConfig, error) {
	if len(data) > pacFastPathMaxConfigBytes {
		return nil, fmt.Errorf("pac fast-path: config exceeds %d bytes", pacFastPathMaxConfigBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("pac fast-path: config must be a JSON object")
	}
	if err := rejectDuplicateTopLevelJSONKeys(trimmed); err != nil {
		return nil, err
	}
	var cfg PACFastPathConfig
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("pac fast-path: invalid config json: %w", err)
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil, errors.New("pac fast-path: trailing config data")
	}
	norm, err := cfg.Normalize()
	if err != nil {
		return nil, err
	}
	return &norm, nil
}

func rejectDuplicateTopLevelJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("pac fast-path: invalid config json: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("pac fast-path: config must be a JSON object")
	}
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("pac fast-path: invalid config json: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("pac fast-path: expected object key")
		}
		if key != "vpn_domains" && key != "include_cidrs" {
			return fmt.Errorf("pac fast-path: unsupported or non-canonical JSON key %q", key)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("pac fast-path: duplicate JSON key %q", key)
		}
		seen[key] = struct{}{}
		var discard json.RawMessage
		if err := dec.Decode(&discard); err != nil {
			return fmt.Errorf("pac fast-path: invalid value for %q: %w", key, err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("pac fast-path: invalid config json: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("pac fast-path: trailing config data")
	}
	return nil
}

func pacFastPathForConnect(options ConnectOptions) (*PACFastPathConfig, error) {
	if options.PACSplitFastPath != nil && !*options.PACSplitFastPath {
		return nil, nil
	}
	mode := strings.TrimSpace(options.Mode)
	if mode == "" {
		mode = ConnectModeFull
	}
	// Collect effective supplemental VPN DNS domains regardless of mode so
	// both auto-activated split-include and explicit full-mode opt-in never
	// omit overlay domains that resolve to private addresses.
	var suppDomains []string
	if supp := supplementalResolverSpecForConnect(mode, options.Server, options); supp != nil {
		suppDomains = append(suppDomains, supp.Domains...)
		if strings.TrimSpace(supp.SearchDomain) != "" {
			suppDomains = append(suppDomains, supp.SearchDomain)
		}
	} else if serverSpec := supplementalResolverSpecForServer(options.Server); serverSpec != nil {
		suppDomains = append(suppDomains, serverSpec.Domains...)
		if strings.TrimSpace(serverSpec.SearchDomain) != "" {
			suppDomains = append(suppDomains, serverSpec.SearchDomain)
		}
	}

	explicitEnable := options.PACSplitFastPath != nil && *options.PACSplitFastPath
	autoEnable := options.PACSplitFastPath == nil &&
		strings.EqualFold(mode, ConnectModeSplitInclude) &&
		(len(options.VPNDomains) > 0 || len(options.IncludeRoutes) > 0 || len(suppDomains) > 0)
	if !explicitEnable && !autoEnable {
		return nil, nil
	}
	var domains []string
	var cidrs []string
	unusable := false
	for _, d := range options.VPNDomains {
		trimmed := strings.TrimSpace(d)
		if trimmed == "" {
			continue
		}
		norm := normalizePACDomain(trimmed)
		if norm == "" || !isValidPACHostLiteral(norm) {
			unusable = true
			continue
		}
		domains = append(domains, norm)
	}
	for _, d := range suppDomains {
		trimmed := strings.TrimSpace(d)
		if trimmed == "" {
			continue
		}
		if norm := normalizePACDomain(trimmed); norm != "" && isValidPACHostLiteral(norm) {
			domains = append(domains, norm)
		}
	}
	for _, route := range options.IncludeRoutes {
		trimmed := strings.TrimSpace(route)
		if trimmed == "" {
			continue
		}
		if pfx, err := parsePACPrefixOrAddr(trimmed); err == nil {
			cidrs = append(cidrs, pfx.String())
			continue
		}
		// IncludeRoutes may also carry hostnames/aliases in openconnect configs.
		if norm := normalizePACDomain(trimmed); norm != "" && isValidPACHostLiteral(norm) {
			domains = append(domains, norm)
			continue
		}
		unusable = true
	}
	// Do not auto-enable fast-path if configured split inputs were invalid or empty.
	if !explicitEnable && (unusable || (len(domains) == 0 && len(cidrs) == 0)) {
		return nil, nil
	}
	if explicitEnable && unusable {
		return nil, errors.New("pac fast-path: split_include contains unrepresentable domain or route entries")
	}
	norm, err := (PACFastPathConfig{VPNDomains: domains, IncludeCIDRs: cidrs}).Normalize()
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(&norm)
	if err != nil {
		return nil, err
	}
	if len(encoded) > pacFastPathMaxConfigBytes {
		if explicitEnable {
			return nil, fmt.Errorf("pac fast-path: serialized config is %d bytes, limit is %d", len(encoded), pacFastPathMaxConfigBytes)
		}
		return nil, nil
	}
	return &norm, nil
}

func normalizePACDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.Trim(s, ".")
	return s
}

func parsePACPrefixOrAddr(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, errors.New("empty cidr")
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if pfx.Bits() == 0 {
			return netip.Prefix{}, errors.New("zero-length prefix is not allowed")
		}
		addr := pfx.Addr().Unmap()
		if addr.Is4() && pfx.Addr().Is4In6() {
			bits := pfx.Bits() - 96
			if bits <= 0 {
				return netip.Prefix{}, errors.New("invalid ipv4-mapped prefix")
			}
			return netip.PrefixFrom(addr, bits).Masked(), nil
		}
		return pfx.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, errors.New("invalid ip or cidr")
	}
	unmapped := addr.Unmap()
	return netip.PrefixFrom(unmapped, unmapped.BitLen()), nil
}

func isValidPACHostLiteral(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func isSafeHostWildcard(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	hasAlphaNum := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			hasAlphaNum = true
		case c == '.' || c == '-' || c == '_' || c == '*' || c == '?':
		default:
			return false
		}
	}
	return hasAlphaNum
}

func isSafeRawSuffix(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	hasAlphaNum := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			hasAlphaNum = true
		case c == '.' || c == '-' || c == '_':
		default:
			return false
		}
	}
	return hasAlphaNum
}

func parseIPv4Netmask(ipStr, maskStr string) (netip.Prefix, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || !ip.Is4() {
		return netip.Prefix{}, false
	}
	mask, err := netip.ParseAddr(strings.TrimSpace(maskStr))
	if err != nil || !mask.Is4() {
		return netip.Prefix{}, false
	}
	mb := mask.As4()
	m := uint32(mb[0])<<24 | uint32(mb[1])<<16 | uint32(mb[2])<<8 | uint32(mb[3])
	if m == 0 {
		return netip.Prefix{}, false
	}
	inv := ^m
	if (inv & (inv + 1)) != 0 {
		return netip.Prefix{}, false
	}
	bits := 0
	for b := uint32(1 << 31); b != 0 && (m&b) != 0; b >>= 1 {
		bits++
	}
	return netip.PrefixFrom(ip, bits).Masked(), true
}

// privatePACPrefixes lists strictly private / CGNAT / ULA address ranges
// (RFC 1918, RFC 6598 CGNAT, RFC 4193 ULA). Under split-horizon VPN DNS,
// public internet domains do not resolve into private VPN subnets; only
// split-DNS domains, literal private IPs, and corporate short names do.
// Public, link-local (mDNS *.local -> 169.254/16, fe80::/10), and loopback
// (RFC 6761 *.localhost -> 127/8, ::1) ranges are NEVER admitted under this
// assumption because non-VPN local/mDNS hostnames can resolve into them.
var privatePACPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

func isStrictlyPrivatePrefix(pfx netip.Prefix) bool {
	if !pfx.IsValid() || pfx.Bits() == 0 {
		return false
	}
	for _, priv := range privatePACPrefixes {
		if priv.Contains(pfx.Addr()) && pfx.Bits() >= priv.Bits() {
			return true
		}
	}
	return false
}

// pacCIDRMatcher indexes configured IncludeCIDRs by prefix length (<= 32 IPv4
// lengths, <= 128 IPv6 lengths) with per-prefix memoization so containment
// checks stay strictly bounded and O(1)-amortized regardless of CIDR list size.
type pacCIDRMatcher struct {
	set   map[netip.Prefix]struct{}
	v4Len []int
	v6Len []int
	cache map[netip.Prefix]bool
}

func newPACCIDRMatcher(cfg *PACFastPathConfig) *pacCIDRMatcher {
	if cfg == nil || len(cfg.IncludeCIDRs) == 0 {
		return nil
	}
	m := &pacCIDRMatcher{
		set:   make(map[netip.Prefix]struct{}, len(cfg.IncludeCIDRs)),
		cache: make(map[netip.Prefix]bool),
	}
	var seenV4 [33]bool
	var seenV6 [129]bool
	for _, item := range cfg.IncludeCIDRs {
		pfx, err := parsePACPrefixOrAddr(item)
		if err != nil || !pfx.IsValid() || pfx.Bits() <= 0 {
			continue
		}
		m.set[pfx] = struct{}{}
		if pfx.Addr().Is4() {
			if !seenV4[pfx.Bits()] {
				seenV4[pfx.Bits()] = true
				m.v4Len = append(m.v4Len, pfx.Bits())
			}
		} else if !seenV6[pfx.Bits()] {
			seenV6[pfx.Bits()] = true
			m.v6Len = append(m.v6Len, pfx.Bits())
		}
	}
	if len(m.set) == 0 {
		return nil
	}
	return m
}

func (m *pacCIDRMatcher) contains(pfx netip.Prefix) (bool, int) {
	if m == nil || !pfx.IsValid() || pfx.Bits() == 0 {
		return false, 1
	}
	if hit, ok := m.cache[pfx]; ok {
		return hit, 1
	}
	lens := m.v6Len
	if pfx.Addr().Is4() {
		lens = m.v4Len
	}
	ops, matched := 0, false
	for _, bits := range lens {
		if bits > pfx.Bits() {
			continue
		}
		ops++
		if _, ok := m.set[netip.PrefixFrom(pfx.Addr(), bits).Masked()]; ok {
			matched = true
			break
		}
	}
	if ops == 0 {
		ops = 1
	}
	m.cache[pfx] = matched
	return matched, ops
}

func stripUTF8BOM(s string) string {
	return strings.TrimPrefix(s, "\uFEFF")
}
