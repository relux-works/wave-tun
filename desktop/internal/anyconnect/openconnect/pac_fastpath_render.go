package openconnect

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnectcfg"
)

// writePACRewriteRules emits exact-host rules ahead of domain-suffix rules
// (preserving relative input order within each group) to satisfy SPEC-003
// TW-NET-005 exact-host precedence deterministically across all PAC renderers.
func writePACRewriteRules(out *strings.Builder, rewrites []openconnectcfg.PACRewriteRule) {
	for _, rule := range rewrites {
		if rule.Host == "" {
			continue
		}
		value, _ := json.Marshal(rule.Return)
		host, _ := json.Marshal(strings.ToLower(rule.Host))
		fmt.Fprintf(out, "  if (host.toLowerCase() === %s) return %s;\n", host, value)
	}
	for _, rule := range rewrites {
		if rule.Host != "" {
			continue
		}
		value, _ := json.Marshal(rule.Return)
		suffix := strings.ToLower(strings.TrimPrefix(rule.DomainSuffix, "."))
		name, _ := json.Marshal(suffix)
		dotted, _ := json.Marshal("." + suffix)
		fmt.Fprintf(out, "  if (dnsDomainIs(host.toLowerCase(), %s) || host.toLowerCase() === %s) return %s;\n", dotted, name, value)
	}
}

// WrapPACWithFastPath wraps upstreamScript with optional explicit PAC rewrites
// and, when fastPath is non-nil and static analysis proves the upstream PAC
// safe, a zero-DNS host/CIDR fast-path guard that immediately returns "DIRECT"
// for external hosts without invoking upstream FindProxyForURL or dnsResolve.
//
// When fastPath is non-nil but the upstream PAC cannot be proven safe for
// fast-pathing, fast-path bypass is disabled cleanly and the unmodified (or
// rewritten, if rewrites are configured) upstream PAC is returned alongside the
// analysis reason.
func WrapPACWithFastPath(upstreamScript string, rewrites []openconnectcfg.PACRewriteRule, fastPath *PACFastPathConfig) (string, PACFastPathAnalysis, error) {
	if err := (openconnectcfg.PACConfig{Rewrites: rewrites}).Validate(); err != nil {
		return "", PACFastPathAnalysis{}, err
	}
	if len(upstreamScript) > pacMaxScriptBytes {
		return "", PACFastPathAnalysis{}, errors.New("pac: upstream script exceeds 1 MiB")
	}
	cleanUpstream := stripUTF8BOM(upstreamScript)
	if fastPath == nil {
		if len(rewrites) == 0 && strings.TrimSpace(cleanUpstream) != "" {
			return upstreamScript, PACFastPathAnalysis{Safe: false, Reason: "disabled"}, nil
		}
		rewritten, err := RewritePACScript(upstreamScript, rewrites)
		return rewritten, PACFastPathAnalysis{Safe: false, Reason: "disabled"}, err
	}
	normFastPath, err := fastPath.Normalize()
	if err != nil {
		return "", PACFastPathAnalysis{}, err
	}
	analysis := AnalyzePACForFastPath(upstreamScript, &normFastPath)
	if !analysis.Safe {
		// TW-NET-005: when fast-path is ineligible and no explicit rewrites are
		// configured, serve the exact validated upstream bytes verbatim (incl. BOM).
		if len(rewrites) == 0 && strings.TrimSpace(cleanUpstream) != "" {
			return upstreamScript, analysis, nil
		}
		rewritten, rwErr := RewritePACScript(upstreamScript, rewrites)
		return rewritten, analysis, rwErr
	}

	// Prefix all dictionary keys with "$" so special property names such as
	// "__proto__", "constructor", or "toString" are stored as ordinary own
	// properties without triggering Object.prototype.__proto__ setter semantics.
	exactMap := make(map[string]int, len(analysis.ExactHosts))
	for _, h := range analysis.ExactHosts {
		exactMap["$"+h] = 1
	}
	suffixMap := make(map[string]int, len(normFastPath.VPNDomains)+len(analysis.DomainSuffixes))
	for _, d := range normFastPath.VPNDomains {
		suffixMap["$"+d] = 1
	}
	for _, d := range analysis.DomainSuffixes {
		suffixMap["$"+d] = 1
	}
	rawSuffixes := append([]string(nil), analysis.RawSuffixes...)
	wildcards := append([]string(nil), analysis.Wildcards...)

	subnetSet := make(map[netip.Prefix]struct{}, len(normFastPath.IncludeCIDRs)+len(analysis.Subnets))
	for _, raw := range normFastPath.IncludeCIDRs {
		if pfx, perr := parsePACPrefixOrAddr(raw); perr == nil {
			subnetSet[pfx] = struct{}{}
		}
	}
	for _, pfx := range analysis.Subnets {
		subnetSet[pfx] = struct{}{}
	}
	subnets := make([]netip.Prefix, 0, len(subnetSet))
	for pfx := range subnetSet {
		subnets = append(subnets, pfx)
	}
	slices.SortFunc(subnets, func(x, y netip.Prefix) int {
		return strings.Compare(x.String(), y.String())
	})

	type v4Net [2]uint32
	type v6Net struct {
		Words [8]uint16
		Bits  int
	}
	var v4Nets []v4Net
	var v6Nets []v6Net
	for _, pfx := range subnets {
		addr := pfx.Addr().Unmap()
		if addr.Is4() {
			b := addr.As4()
			ip := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
			var mask uint32
			if pfx.Bits() == 32 {
				mask = 0xFFFFFFFF
			} else if pfx.Bits() > 0 {
				mask = ^uint32(0) << uint(32-pfx.Bits())
			}
			v4Nets = append(v4Nets, v4Net{ip & mask, mask})
		} else {
			b := addr.As16()
			var words [8]uint16
			for i := 0; i < 8; i++ {
				words[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
			}
			v6Nets = append(v6Nets, v6Net{Words: words, Bits: pfx.Bits()})
		}
	}

	exactJSON, err := json.Marshal(exactMap)
	if err != nil {
		return "", analysis, err
	}
	suffixJSON, err := json.Marshal(suffixMap)
	if err != nil {
		return "", analysis, err
	}
	if rawSuffixes == nil {
		rawSuffixes = []string{}
	}
	rawSuffixJSON, err := json.Marshal(rawSuffixes)
	if err != nil {
		return "", analysis, err
	}
	if wildcards == nil {
		wildcards = []string{}
	}
	wildcardJSON, err := json.Marshal(wildcards)
	if err != nil {
		return "", analysis, err
	}
	if v4Nets == nil {
		v4Nets = []v4Net{}
	}
	v4JSON, err := json.Marshal(v4Nets)
	if err != nil {
		return "", analysis, err
	}
	v6Wire := make([][]any, 0, len(v6Nets))
	for _, n := range v6Nets {
		row := make([]any, 9)
		for i := 0; i < 8; i++ {
			row[i] = n.Words[i]
		}
		row[8] = n.Bits
		v6Wire = append(v6Wire, row)
	}
	v6JSON, err := json.Marshal(v6Wire)
	if err != nil {
		return "", analysis, err
	}

	mergedAnalysis := PACFastPathAnalysis{
		Safe:                     true,
		ExactHosts:               analysis.ExactHosts,
		RawSuffixes:              rawSuffixes,
		Wildcards:                wildcards,
		Subnets:                  subnets,
		AdmitPlainHosts:          analysis.AdmitPlainHosts,
		AdmitZeroDot:             analysis.AdmitZeroDot,
		AdmitLocalhost:           analysis.AdmitLocalhost,
		UsesPrivateDNSAssumption: analysis.UsesPrivateDNSAssumption,
	}
	for k := range suffixMap {
		mergedAnalysis.DomainSuffixes = append(mergedAnalysis.DomainSuffixes, strings.TrimPrefix(k, "$"))
	}
	slices.Sort(mergedAnalysis.DomainSuffixes)

	var fpJS strings.Builder
	fmt.Fprintf(&fpJS, `  var __wave_tun_fastpath_delegate = (function() {
  var hasOwn = Object.prototype.hasOwnProperty;
  var exactMap = %s;
  var suffixMap = %s;
  var rawSuffixes = %s;
  var wildcards = %s;
  var v4Nets = %s;
  var v6Nets = %s;
  var admitPlain = %t;
  var admitZeroDot = %t;
  var admitLocalhost = %t;

  function matchGlob(str, pat) {
    var si = 0, pi = 0, starIdx = -1, matchIdx = 0;
    while (si < str.length) {
      if (pi < pat.length && (pat.charAt(pi) === "?" || pat.charAt(pi) === str.charAt(si))) {
        si++; pi++;
      } else if (pi < pat.length && pat.charAt(pi) === "*") {
        starIdx = pi; matchIdx = si; pi++;
      } else if (starIdx !== -1) {
        pi = starIdx + 1; matchIdx++; si = matchIdx;
      } else {
        return false;
      }
    }
    while (pi < pat.length && pat.charAt(pi) === "*") pi++;
    return pi === pat.length;
  }

  function parseIPv4(s) {
    var parts = s.split(".");
    if (parts.length !== 4) return -1;
    var ip = 0;
    for (var i = 0; i < 4; i++) {
      var p = parts[i];
      if (p.length === 0 || p.length > 3) return -1;
      if (p.length > 1 && p.charAt(0) === "0") return -1;
      var val = 0;
      for (var j = 0; j < p.length; j++) {
        var code = p.charCodeAt(j);
        if (code < 48 || code > 57) return -1;
        val = val * 10 + (code - 48);
      }
      if (val > 255) return -1;
      ip = ((ip << 8) | val) >>> 0;
    }
    return ip;
  }

  function matchIPv4(ip) {
    for (var i = 0; i < v4Nets.length; i++) {
      if (((ip & v4Nets[i][1]) >>> 0) === v4Nets[i][0]) return true;
    }
    return false;
  }

  function parseHexGroup(s) {
    if (s.length === 0 || s.length > 4) return -1;
    var v = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 48 && c <= 57) v = (v << 4) | (c - 48);
      else if (c >= 97 && c <= 102) v = (v << 4) | (c - 87);
      else return -1;
    }
    return v;
  }

  function parseIPv6(s) {
    var halves = s.split("::");
    if (halves.length > 2) return null;
    var left = halves[0] === "" ? [] : halves[0].split(":");
    var right = halves.length === 2 && halves[1] !== "" ? halves[1].split(":") : [];
    var tailV4 = -1;
    if (right.length > 0 && right[right.length - 1].indexOf(".") !== -1) {
      tailV4 = parseIPv4(right.pop());
      if (tailV4 < 0) return null;
    } else if (halves.length === 1 && left.length > 0 && left[left.length - 1].indexOf(".") !== -1) {
      tailV4 = parseIPv4(left.pop());
      if (tailV4 < 0) return null;
    }
    var need = tailV4 >= 0 ? 6 : 8;
    var words = [];
    for (var i = 0; i < left.length; i++) {
      var g = parseHexGroup(left[i]);
      if (g < 0) return null;
      words.push(g);
    }
    if (halves.length === 2) {
      var missing = need - left.length - right.length;
      if (missing < 1) return null;
      for (var z = 0; z < missing; z++) words.push(0);
    } else if (left.length !== need) {
      return null;
    }
    for (var j = 0; j < right.length; j++) {
      var rg = parseHexGroup(right[j]);
      if (rg < 0) return null;
      words.push(rg);
    }
    if (tailV4 >= 0) {
      words.push((tailV4 >>> 16) & 0xffff);
      words.push(tailV4 & 0xffff);
    }
    return words.length === 8 ? words : null;
  }

  function matchIPv6(words) {
    if (words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0xffff) {
      var mapped = (((words[6] << 16) | words[7]) >>> 0);
      if (matchIPv4(mapped)) return true;
    }
    for (var i = 0; i < v6Nets.length; i++) {
      var net = v6Nets[i];
      var bits = net[8];
      var full = bits >> 4;
      var rem = bits & 15;
      var ok = true;
      for (var w = 0; w < full; w++) {
        if (words[w] !== net[w]) { ok = false; break; }
      }
      if (ok && rem > 0) {
        var mask = (0xffff << (16 - rem)) & 0xffff;
        if ((words[full] & mask) !== (net[full] & mask)) ok = false;
      }
      if (ok) return true;
    }
    return false;
  }

  function matchHostStrings(h) {
    if (hasOwn.call(exactMap, "$" + h)) return true;
    var cur = h;
    while (true) {
      if (hasOwn.call(suffixMap, "$" + cur)) return true;
      var dot = cur.indexOf(".");
      if (dot === -1) break;
      cur = cur.substring(dot + 1);
    }
    for (var i = 0; i < rawSuffixes.length; i++) {
      var rs = rawSuffixes[i];
      if (h.length >= rs.length && h.substring(h.length - rs.length) === rs) return true;
    }
    for (var j = 0; j < wildcards.length; j++) {
      if (matchGlob(h, wildcards[j])) return true;
    }
    return false;
  }

  function isAmbiguousNumericHost(h) {
    if (/^[0-9]+$/.test(h) || /^0x[0-9a-f]+$/.test(h)) return true;
    if (/^[0-9.xabcdef]+$/.test(h) && h.indexOf(".") !== -1) {
      var parts = h.split(".");
      var allNum = true;
      for (var i = 0; i < parts.length; i++) {
        if (!/^(?:[0-9]+|0x[0-9a-f]+)$/.test(parts[i])) { allNum = false; break; }
      }
      if (allNum) return true;
    }
    return false;
  }

  return function(rawHost) {
    if (typeof rawHost !== "string") return true;
    var rawLower = rawHost.toLowerCase();
    // Apply zero-dot delegation (from isPlainHostName / dnsDomainLevels===0)
    // before IPv6 early returns because IPv6 literals contain no dots.
    if (admitZeroDot && rawLower.indexOf(".") === -1) return true;
    var h = rawLower;
    if (h.length >= 2 && h.charAt(0) === "[" && h.charAt(h.length - 1) === "]") {
      h = h.substring(1, h.length - 1);
    }
    while (h.length > 0 && h.charAt(h.length - 1) === ".") {
      h = h.substring(0, h.length - 1);
    }
    var pct = h.indexOf("%%");
    if (pct !== -1) h = h.substring(0, pct);
    if (h.length === 0) return false;
    if (h === "local" || (h.length > 6 && h.substring(h.length - 6) === ".local")) return true;

    if (h.indexOf(":") !== -1) {
      var v6 = parseIPv6(h);
      if (v6 === null) return true;
      if (matchIPv6(v6)) return true;
      if (matchHostStrings(h)) return true;
      if (rawLower !== h && matchHostStrings(rawLower)) return true;
      return false;
    }
    var v4 = parseIPv4(h);
    if (v4 >= 0) {
      if (matchIPv4(v4)) return true;
      if (matchHostStrings(h)) return true;
      if (rawLower !== h && matchHostStrings(rawLower)) return true;
      return false;
    }
    if (isAmbiguousNumericHost(h)) return true;
    if (matchHostStrings(h)) return true;
    if (rawLower !== h && matchHostStrings(rawLower)) return true;
    if (admitPlain && h.indexOf(".") === -1) {
      if (h !== "localhost" || admitLocalhost) return true;
    }
    return false;
  };
})();
`, exactJSON, suffixJSON, rawSuffixJSON, wildcardJSON, v4JSON, v6JSON, mergedAnalysis.AdmitPlainHosts, mergedAnalysis.AdmitZeroDot, mergedAnalysis.AdmitLocalhost)

	rendered, err := renderWrappedPACScript(cleanUpstream, rewrites, fpJS.String())
	if err != nil {
		return "", PACFastPathAnalysis{Safe: false, Reason: pacReasonWrappedOversized}, err
	}
	return rendered, mergedAnalysis, nil
}
