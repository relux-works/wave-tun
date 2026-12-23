package openconnect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnectcfg"
)

// All test fixtures use RFC 2606 reserved documentation domains (.example,
// .example.org, .example.net), RFC 5737 TEST-NET addresses (198.51.100.0/24,
// 203.0.113.0/24), RFC 3849 IPv6 documentation prefix (2001:db8::/32), and
// explicitly isolated RFC 1918 (10.73.220.0/28, 10.0.2.0/28) / RFC 4193 ULA
// (fd00:db8::/32) private-range classification fixtures.
func buildRealisticSplitVPNPAC() string {
	var sb strings.Builder
	sb.WriteString("// Anonymized 425-rule split-VPN wpad.pac fixture\n")
	sb.WriteString("var corpProxy = \"PROXY 192.0.2.1:8080\";\n")
	sb.WriteString("var direct = \"DIRECT\";\n")
	sb.WriteString("function FindProxyForURL(url, host) {\n")
	sb.WriteString("  // Eager DNS lookup on every URL (root cause of browser freeze)\n")
	sb.WriteString("  var resolvedhost = dnsResolve(host);\n")
	sb.WriteString("  if (host == \"gitlab\") return corpProxy;\n")
	sb.WriteString("  if (isInNetEx(host, \"fd00:db8::/32\")) return corpProxy;\n")
	sb.WriteString("  if (isPlainHostName(host) || shExpMatch(host, \"*.local\")) {\n")
	sb.WriteString("    return direct;\n")
	sb.WriteString("  }\n")
	for i := 0; i < 425; i++ {
		fmt.Fprintf(&sb, "  if (dnsDomainIs(host, \".svc-%03d.corp.example\")) return corpProxy;\n", i)
	}
	sb.WriteString("  if (dnsDomainIs(host, \".corp.example\") || host == \"corp.example\") return corpProxy;\n")
	sb.WriteString("  if (host == \"partner.example.net\") return corpProxy;\n")
	sb.WriteString("  if (shExpMatch(host, \"git-*.internal.example\")) return corpProxy;\n")
	sb.WriteString("  if (dnsDomainIs(host, \"corp-suffix.example\")) return corpProxy;\n")
	sb.WriteString("  if (localHostOrDomainIs(host, \"wiki.example.org\")) return corpProxy;\n")
	sb.WriteString("  if (isInNet(resolvedhost, \"10.73.220.0\", \"255.255.255.240\")) return corpProxy;\n")
	sb.WriteString("  return \"DIRECT\";\n")
	sb.WriteString("}\n")
	return sb.String()
}

type jsEvalCase struct {
	URL  string `json:"url"`
	Host string `json:"host"`
}

type jsEvalOutcome struct {
	Result          string `json:"result"`
	DNSResolveCalls int    `json:"dns_resolve_calls"`
}

func evalPACInNode(t *testing.T, pacScript string, dnsMap map[string]string, cases []jsEvalCase) []jsEvalOutcome {
	t.Helper()
	return evalPACInNodeWithOpts(t, pacScript, dnsMap, cases, false, false)
}

func evalPACInNodeWithOpts(t *testing.T, pacScript string, dnsMap map[string]string, cases []jsEvalCase, detached bool, nonConfigurable bool) []jsEvalOutcome {
	t.Helper()
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed in PATH")
	}
	harness := `
const fs = require("fs");
const vm = require("vm");
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
let dnsCalls = 0;

function shExpMatch(str, shexp) {
  let re = "^";
  for (let i = 0; i < shexp.length; i++) {
    const c = shexp[i];
    if (c === "*") re += ".*";
    else if (c === "?") re += ".";
    else if ("\\^$+?.()|[]{}".includes(c)) re += "\\" + c;
    else re += c;
  }
  re += "$";
  return new RegExp(re).test(str);
}
function dnsDomainIs(host, domain) {
  return host.length >= domain.length && host.substring(host.length - domain.length) === domain;
}
function localHostOrDomainIs(host, hostdom) {
  return host === hostdom || hostdom.lastIndexOf(host + ".", 0) === 0;
}
function isPlainHostName(host) {
  return host.indexOf(".") === -1;
}
function dnsDomainLevels(host) {
  return host.split(".").length - 1;
}
function dnsResolve(host) {
  dnsCalls++;
  if (payload.dns && Object.prototype.hasOwnProperty.call(payload.dns, host)) return payload.dns[host];
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return host;
  return null;
}
function ipv4ToInt(ip) {
  const parts = String(ip || "").split(".");
  if (parts.length !== 4) return null;
  let v = 0;
  for (const p of parts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    v = ((v << 8) | n) >>> 0;
  }
  return v;
}
function isInNet(ipaddr, pattern, maskstr) {
  let ip = ipv4ToInt(ipaddr);
  if (ip === null) {
    const r = dnsResolve(ipaddr);
    ip = ipv4ToInt(r);
  }
  const net = ipv4ToInt(pattern);
  const mask = ipv4ToInt(maskstr);
  if (ip === null || net === null || mask === null) return false;
  return ((ip & mask) >>> 0) === ((net & mask) >>> 0);
}
function isInNetEx(ipaddr, prefix) {
  const clean = String(ipaddr || "").replace(/^\[|\]$/g, "").toLowerCase();
  const p = String(prefix || "").toLowerCase();
  if (p === "fd00:db8::/32") return clean.startsWith("fd00:db8:");
  return false;
}
function myIpAddress() { return "192.0.2.10"; }
function isResolvable(host) { return dnsResolve(host) !== null; }

const sandbox = {
  shExpMatch, dnsDomainIs, localHostOrDomainIs, isPlainHostName,
  dnsDomainLevels, dnsResolve, dnsResolveEx: dnsResolve,
  isInNet, isInNetEx, myIpAddress, myIpAddressEx: myIpAddress, isResolvable
};
if (payload.nonConfigurable) {
  Object.defineProperty(sandbox, "FindProxyForURL", {
    value: undefined, writable: true, enumerable: true, configurable: false
  });
}
vm.createContext(sandbox);
vm.runInContext(payload.script, sandbox);

const out = [];
for (const tc of payload.cases) {
  dnsCalls = 0;
  const result = payload.detached
    ? (0, sandbox.FindProxyForURL)(tc.url, tc.host)
    : sandbox.FindProxyForURL(tc.url, tc.host);
  out.push({ result: String(result), dns_resolve_calls: dnsCalls });
}
process.stdout.write(JSON.stringify(out));
`
	inBytes, err := json.Marshal(map[string]any{
		"script":          pacScript,
		"dns":             dnsMap,
		"cases":           cases,
		"detached":        detached,
		"nonConfigurable": nonConfigurable,
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(nodeBin, "-e", harness)
	cmd.Stdin = bytes.NewReader(inBytes)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node eval failed: %v\noutput: %s", err, string(out))
	}
	var results []jsEvalOutcome
	if err := json.Unmarshal(out, &results); err != nil {
		t.Fatalf("decode node output: %v\nraw: %s", err, string(out))
	}
	return results
}

func assertDifferentialParityInNode(t *testing.T, upstream, wrapped string, dnsMap map[string]string, cases []jsEvalCase) []jsEvalOutcome {
	t.Helper()
	want := evalPACInNode(t, upstream, dnsMap, cases)
	got := evalPACInNode(t, wrapped, dnsMap, cases)
	for i := range cases {
		if got[i].Result != want[i].Result {
			t.Fatalf("differential mismatch on %+v: wrapped=%q upstream=%q", cases[i], got[i].Result, want[i].Result)
		}
	}
	return got
}

func TestSplitPACFastPathZeroDNSAndParityInNode(t *testing.T) {
	upstream := buildRealisticSplitVPNPAC()
	fp := &PACFastPathConfig{
		VPNDomains:   []string{"corp.example", ".extra-vpn.example"},
		IncludeCIDRs: []string{"10.73.220.0/28", "fd00:db8::/32"},
	}
	rewrites := []openconnectcfg.PACRewriteRule{
		{Host: "bypass.corp.example", Return: "DIRECT"},
	}

	wrapped, analysis, err := WrapPACWithFastPath(upstream, rewrites, fp)
	if err != nil {
		t.Fatalf("WrapPACWithFastPath error: %v", err)
	}
	if !analysis.Safe || !analysis.UsesPrivateDNSAssumption {
		t.Fatalf("expected Safe=true UsesPrivateDNSAssumption=true, got %+v", analysis)
	}
	if len(analysis.DomainSuffixes) < 425 {
		t.Fatalf("expected >=425 extracted domain suffixes, got %d", len(analysis.DomainSuffixes))
	}
	// Determinism check
	again, _, err := WrapPACWithFastPath(upstream, rewrites, fp)
	if err != nil || wrapped != again {
		t.Fatalf("WrapPACWithFastPath is not deterministic: err=%v", err)
	}

	dnsMap := map[string]string{
		"cdn.public.example.org":   "203.0.113.34",
		"app.corp.example":         "10.73.220.5",
		"api.svc-424.corp.example": "10.73.220.6",
		"corp.example":             "10.73.220.6",
		"sub.extra-vpn.example":    "10.73.220.7",
		"partner.example.net":      "198.51.100.44",
		"git-eu.internal.example":  "10.73.220.8",
		"mycorp-suffix.example":    "10.73.220.9",
		"gitlab":                   "10.73.220.10",
		"wiki.example":             "10.73.220.11",
		"10.73.220.5":              "10.73.220.5",
		"[::ffff:10.73.220.5]":     "10.73.220.5",
		"::ffff:10.73.220.5":       "10.73.220.5",
	}

	testCases := []struct {
		name           string
		url            string
		host           string
		wantResult     string
		wantZeroDNS    bool
		wantMinDNSCall int
	}{
		{"public domain zero DNS", "https://cdn.public.example.org/app.js", "cdn.public.example.org", "DIRECT", true, 0},
		{"public domain uppercase trailing dot zero DNS", "https://CDN.PUBLIC.EXAMPLE.ORG./x", "CDN.PUBLIC.EXAMPLE.ORG.", "DIRECT", true, 0},
		{"public literal IPv4 zero DNS", "https://203.0.113.34/", "203.0.113.34", "DIRECT", true, 0},
		{"public literal IPv6 zero DNS", "https://[2001:db8:99::1]/", "[2001:db8:99::1]", "DIRECT", true, 0},
		{"localhost zero DNS", "http://localhost:8080/", "localhost", "DIRECT", true, 0},
		{"prototype key label constructor zero DNS", "https://constructor.example.org/", "constructor.example.org", "DIRECT", true, 0},
		{"prototype key label __proto__ zero DNS", "https://__proto__.example.org/", "__proto__.example.org", "DIRECT", true, 0},
		{"prototype key label toString zero DNS", "https://toString.example.org/", "toString.example.org", "DIRECT", true, 0},
		{"dot-local mDNS always delegates per TW-NET-008", "http://printer.local/", "printer.local", "DIRECT", false, 1},
		{"rewrite override wins with zero DNS", "https://bypass.corp.example/", "bypass.corp.example", "DIRECT", true, 0},
		{"configured split-DNS subdomain", "https://app.corp.example/", "app.corp.example", "PROXY 192.0.2.1:8080", false, 1},
		{"425th PAC rule domain", "https://api.svc-424.corp.example/", "api.svc-424.corp.example", "PROXY 192.0.2.1:8080", false, 1},
		{"configured split-DNS apex", "https://corp.example/", "corp.example", "PROXY 192.0.2.1:8080", false, 1},
		{"configured split-DNS resolves to private /28", "https://sub.extra-vpn.example/", "sub.extra-vpn.example", "PROXY 192.0.2.1:8080", false, 1},
		{"extra literal domain only in upstream PAC", "https://partner.example.net/", "partner.example.net", "PROXY 192.0.2.1:8080", false, 1},
		{"extra wildcard domain only in upstream PAC", "https://git-eu.internal.example/", "git-eu.internal.example", "PROXY 192.0.2.1:8080", false, 1},
		{"non-leading-dot dnsDomainIs parity", "https://mycorp-suffix.example/", "mycorp-suffix.example", "PROXY 192.0.2.1:8080", false, 1},
		{"localHostOrDomainIs dotted prefix parity", "https://wiki.example/", "wiki.example", "PROXY 192.0.2.1:8080", false, 1},
		{"literal IPv4 inside private /28", "http://10.73.220.5/", "10.73.220.5", "PROXY 192.0.2.1:8080", false, 1},
		{"IPv4-mapped IPv6 inside private /28 delegates", "http://[::ffff:10.73.220.5]/", "[::ffff:10.73.220.5]", "PROXY 192.0.2.1:8080", false, 1},
		{"literal IPv6 inside VPN CIDR", "http://[fd00:db8::5]/", "[fd00:db8::5]", "PROXY 192.0.2.1:8080", false, 1},
		{"single-label corporate short host delegates", "http://gitlab/", "gitlab", "PROXY 192.0.2.1:8080", false, 1},
		{"non-canonical octal IP fail-safe delegates", "http://012.000.002.005/", "012.000.002.005", "DIRECT", false, 1},
		{"short numeric IP fail-safe delegates", "http://10.2.5/", "10.2.5", "DIRECT", false, 1},
	}

	jsCases := make([]jsEvalCase, len(testCases))
	for i, tc := range testCases {
		jsCases[i] = jsEvalCase{URL: tc.url, Host: tc.host}
	}
	results := evalPACInNode(t, wrapped, dnsMap, jsCases)
	for i, tc := range testCases {
		got := results[i]
		if got.Result != tc.wantResult {
			t.Errorf("%s (%s): result = %q, want %q", tc.name, tc.host, got.Result, tc.wantResult)
		}
		if tc.wantZeroDNS && got.DNSResolveCalls != 0 {
			t.Errorf("%s (%s): dnsResolveCalls = %d, want 0", tc.name, tc.host, got.DNSResolveCalls)
		}
		if tc.wantMinDNSCall > 0 && got.DNSResolveCalls < tc.wantMinDNSCall {
			t.Errorf("%s (%s): dnsResolveCalls = %d, want >= %d", tc.name, tc.host, got.DNSResolveCalls, tc.wantMinDNSCall)
		}
	}
}

func TestSplitPACFastPathUnsafeGuardrailsDifferentialParity(t *testing.T) {
	fp := &PACFastPathConfig{
		VPNDomains:   []string{"corp.example"},
		IncludeCIDRs: []string{"10.0.2.0/28", "198.51.100.0/24"},
	}

	unsafeCases := []struct {
		name       string
		script     string
		wantReason string
		probes     []jsEvalCase
	}{
		{
			name:   "R2_P0_1 implicit new RegExp constructor call mutating global",
			script: `var r = "DIRECT"; function RegExp() { r = "PROXY 192.0.2.1:8080"; } function FindProxyForURL(u, h) { var x = new RegExp; return r; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "R2_P0_2 exact coercive String(true && this) invoking toString preserves differential parity",
			script: `var r = "DIRECT"; function toString() { r = "PROXY 192.0.2.1:8080"; return "ok"; } function FindProxyForURL(u, h) { var x = String(true && this); return r; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "R2_P0_2a coercive String(true && obj) invoking toString preserves parity",
			script: `var r = "DIRECT"; var obj = { toString: function() { r = "PROXY 192.0.2.1:8080"; return "ok"; } }; function FindProxyForURL(u, h) { var x = String(true && obj); return r; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "R2_P1_2a valid ES5 sparse array accepted by cache gate, ineligible for fast-path",
			script: `var a = [,"PROXY 192.0.2.1:8080"]; function FindProxyForURL(u, h) { return a[1]; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "R2_P1_2b valid ES5 Unicode combining mark identifier accepted by cache gate, ineligible for fast-path",
			script: "var cafe\u0301 = \"PROXY 192.0.2.1:8080\"; function FindProxyForURL(u, h) { return cafe\u0301; }",
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "R2_P1_3 top-level alias chain rejected",
			script: `var a = "PROXY 192.0.2.1:8080"; var b = a; function FindProxyForURL(u, h) { return b; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "R2_P1_4a inequality resolved-IP check rejected",
			script: `function FindProxyForURL(u, h) { if (dnsResolve(h) != "198.51.100.1") return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
			probes: []jsEvalCase{{URL: "https://public-routed.example.org/", Host: "public-routed.example.org"}},
		},
		{
			name:   "R2_P1_4b String(dnsResolve(h)) coerced public IP isInNet rejected",
			script: `function FindProxyForURL(u, h) { if (h === "a.example" && isInNet(String(dnsResolve(h)), "198.51.100.0", "255.255.255.0")) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
			probes: []jsEvalCase{{URL: "https://public-routed.example.org/", Host: "public-routed.example.org"}},
		},
		{
			name:       "R1_P0_6 public IP isInNet inside conjunction rejected unconditionally",
			script:     `function FindProxyForURL(url, host) { if (host === "a.example" && isInNet(host, "198.51.100.0", "255.255.255.0")) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
			wantReason: pacReasonPublicIPRequiresDNS,
			probes:     []jsEvalCase{{URL: "https://a.example/", Host: "a.example"}, {URL: "https://cdn.example.org/", Host: "cdn.example.org"}},
		},
		{
			name:       "P0_2 public IP isInNet rejected even when in IncludeCIDRs",
			script:     `function FindProxyForURL(url, host) { var ip = dnsResolve(host); if (isInNet(ip, "198.51.100.0", "255.255.255.0")) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
			wantReason: pacReasonPublicIPRequiresDNS,
			probes:     []jsEvalCase{{URL: "https://public-routed.example.org/", Host: "public-routed.example.org"}, {URL: "https://cdn.example.org/", Host: "cdn.example.org"}},
		},
		{
			name:   "P0_1 negated host with else PROXY",
			script: `function FindProxyForURL(url, host) { if (!(host === "a.example")) return "DIRECT"; else return "PROXY 192.0.2.1:8080"; }`,
			probes: []jsEvalCase{{URL: "https://a.example/", Host: "a.example"}, {URL: "https://b.example/", Host: "b.example"}},
		},
		{
			name:   "P1_1 empty matching branch with else rejected fail-closed",
			script: `function FindProxyForURL(url, host) { var r = "PROXY 192.0.2.1:8080"; if (host === "a.example") {} else r = "DIRECT"; return r; }`,
			probes: []jsEvalCase{{URL: "https://a.example/", Host: "a.example"}, {URL: "https://b.example/", Host: "b.example"}},
		},
		{
			name:   "P1_2 hoisted shadowed dnsDomainIs builtin",
			script: `function FindProxyForURL(url, host) { if (dnsDomainIs(host, ".corp.example")) return "PROXY 192.0.2.1:8080"; return "DIRECT"; } function dnsDomainIs(h, d) { return true; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "P1_3 stateful global mutation across calls in one PAC context",
			script: `var r = "DIRECT"; function FindProxyForURL(url, host) { if (host === "a.example") r = "PROXY 192.0.2.1:8080"; return r; }`,
			probes: []jsEvalCase{{URL: "https://a.example/", Host: "a.example"}, {URL: "https://b.example/", Host: "b.example"}},
		},
		{
			name:   "P1_4 block-scoped let shadowing var",
			script: `function FindProxyForURL(url, host) { var r = "PROXY 192.0.2.1:8080"; { let r = "DIRECT"; } return r; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "P1_5 unknown method call flip.call mutating global",
			script: `var r = "DIRECT"; function flip() { r = "PROXY 192.0.2.1:8080"; } function FindProxyForURL(url, host) { var x = flip.call(null); return r; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "P1_6a U+2028 line separator terminates line comment exposing PROXY",
			script: "function FindProxyForURL(url, host) { // comment\u2028return \"PROXY 192.0.2.1:8080\";\nreturn \"DIRECT\"; }",
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "P1_6b legacy octal escape string rejected from fast-path",
			script: `function FindProxyForURL(url, host) { if (host === "\141.example") return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
			probes: []jsEvalCase{{URL: "https://a.example/", Host: "a.example"}, {URL: "https://b.example/", Host: "b.example"}},
		},
		{
			name:   "catch-all non-DIRECT default",
			script: `function FindProxyForURL(url, host) { if (dnsDomainIs(host, ".bypass.example")) return "DIRECT"; return "PROXY 192.0.2.1:8080"; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:       "else branch returns PROXY",
			script:     `function FindProxyForURL(url, host) { if (dnsDomainIs(host, ".bypass.example")) { return "DIRECT"; } else { return "PROXY 192.0.2.1:8080"; } }`,
			wantReason: pacReasonUnsupportedElse,
			probes:     []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "url-only proxy rule",
			script: `function FindProxyForURL(url, host) { if (shExpMatch(url, "https://*/admin/*")) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/admin/login", Host: "public.example.org"}},
		},
		{
			name:   "host OR url disjunction",
			script: `function FindProxyForURL(url, host) { if (dnsDomainIs(host, ".corp.example") || shExpMatch(url, "https://*/admin/*")) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/admin/panel", Host: "public.example.org"}},
		},
		{
			name:       "catch-all star and dot-star wildcards",
			script:     `function FindProxyForURL(url, host) { if (shExpMatch(host, "*.*")) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
			wantReason: pacReasonUnsafeWildcard,
			probes:     []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "for loop over array",
			script: `function FindProxyForURL(url, host) { var list = ["a.example"]; for (var i = 0; i < list.length; i++) { if (host == list[i]) return "PROXY 192.0.2.1:8080"; } return "DIRECT"; }`,
			probes: []jsEvalCase{{URL: "https://a.example/", Host: "a.example"}},
		},
		{
			name:   "unknown helper function call",
			script: `function matchCorp(h) { return h == "hidden.example"; } function FindProxyForURL(url, host) { if (matchCorp(host)) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
			probes: []jsEvalCase{{URL: "https://hidden.example/", Host: "hidden.example"}},
		},
		{
			name:   "dynamic eval rejected",
			script: `function FindProxyForURL(url, host) { if (eval("host === 'dyn.example'")) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
			probes: []jsEvalCase{{URL: "https://dyn.example/", Host: "dyn.example"}},
		},
		{
			name:       "missing explicit DIRECT fallback",
			script:     `function FindProxyForURL(url, host) { if (dnsDomainIs(host, ".corp.example")) return "PROXY 192.0.2.1:8080"; }`,
			wantReason: pacReasonMissingDirectFallback,
			probes:     []jsEvalCase{{URL: "https://app.corp.example/", Host: "app.corp.example"}},
		},
		{
			name:   "R1_P0_2 delegated helper call mutating global rejected",
			script: `var r = "DIRECT"; function flip() { r = "PROXY 192.0.2.1:8080"; return r; } function FindProxyForURL(url, host) { if (host === "a.example") return flip(); return r; }`,
			probes: []jsEvalCase{{URL: "https://a.example/", Host: "a.example"}, {URL: "https://b.example/", Host: "b.example"}},
		},
		{
			name:   "R1_P0_3 coercive String({toString:flip}) callback rejected",
			script: `var r = "DIRECT"; function flip() { r = "PROXY 192.0.2.1:8080"; return "x"; } function FindProxyForURL(url, host) { var s = String({toString: flip}); return r; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "valid ES5 trailing comma array accepted by cache gate, ineligible for fast-path",
			script: `function FindProxyForURL(url, host) { var a = ["x",]; return "PROXY 192.0.2.1:8080"; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "valid ES5 Unicode identifier accepted by cache gate, ineligible for fast-path",
			script: `function FindProxyForURL(url, host) { var café = "PROXY 192.0.2.1:8080"; return café; }`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
		{
			name:   "valid ES5 indirect var FindProxyForURL = choose accepted by cache gate, ineligible for fast-path",
			script: `function choose(u, h) { return "PROXY 192.0.2.1:8080"; } var FindProxyForURL = choose;`,
			probes: []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}},
		},
	}

	dnsMap := map[string]string{
		"public-routed.example.org": "198.51.100.25",
		"cdn.example.org":           "203.0.113.34",
	}

	for _, tc := range unsafeCases {
		t.Run(tc.name, func(t *testing.T) {
			if reject := validateUpstreamPACCacheBody(tc.script); reject != "" {
				t.Fatalf("valid ES5 script unexpectedly rejected by cache gate: %s", reject)
			}
			wrapped, analysis, err := WrapPACWithFastPath(tc.script, nil, fp)
			if err != nil {
				t.Fatalf("WrapPACWithFastPath error: %v", err)
			}
			if analysis.Safe {
				t.Fatalf("expected Safe=false for %s, got Safe=true (%+v)", tc.name, analysis)
			}
			if tc.wantReason != "" && analysis.Reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q", analysis.Reason, tc.wantReason)
			}
			// TW-NET-005: when fast-path is ineligible and no explicit rewrites are
			// configured, serve the exact raw validated upstream PAC bytes verbatim (incl. BOM).
			if wrapped != tc.script {
				t.Fatalf("TW-NET-005 expected raw verbatim pass-through when Safe=false and rewrites empty")
			}
			if strings.Contains(wrapped, "__wave_tun_fastpath_delegate") {
				t.Fatalf("fast-path guard must NOT be injected when Safe=false")
			}
			assertDifferentialParityInNode(t, tc.script, wrapped, dnsMap, tc.probes)
		})
	}
}

func TestSplitPACFastPathGate2RegressionParity(t *testing.T) {
	t.Run("P1_8a trailing-dot shExpMatch matches raw host before dot-stripping", func(t *testing.T) {
		script := `function FindProxyForURL(url, host) {
  var _ = dnsResolve(host);
  if (shExpMatch(host, "*.corp.example.")) return "PROXY 192.0.2.1:8080";
  return "DIRECT";
}`
		wrapped, analysis, err := WrapPACWithFastPath(script, nil, &PACFastPathConfig{})
		if err != nil || !analysis.Safe {
			t.Fatalf("expected Safe=true, got err=%v analysis=%+v", err, analysis)
		}
		got := assertDifferentialParityInNode(t, script, wrapped, nil, []jsEvalCase{
			{URL: "https://a.corp.example./", Host: "a.corp.example."},
			{URL: "https://a.example.org/", Host: "a.example.org"},
		})
		if got[0].Result != "PROXY 192.0.2.1:8080" || got[1].Result != "DIRECT" || got[1].DNSResolveCalls != 0 {
			t.Fatalf("unexpected outcomes: %+v", got)
		}
	})

	t.Run("P1_8b dnsDomainLevels===0 delegates IPv6 literals without skipping admitZeroDot", func(t *testing.T) {
		script := `function FindProxyForURL(url, host) {
  var _ = dnsResolve(host);
  if (dnsDomainLevels(host) === 0) return "PROXY 192.0.2.1:8080";
  return "DIRECT";
}`
		wrapped, analysis, err := WrapPACWithFastPath(script, nil, &PACFastPathConfig{})
		if err != nil || !analysis.Safe || !analysis.AdmitZeroDot {
			t.Fatalf("expected Safe=true AdmitZeroDot=true, got err=%v analysis=%+v", err, analysis)
		}
		got := assertDifferentialParityInNode(t, script, wrapped, nil, []jsEvalCase{
			{URL: "http://[2001:db8::1]/", Host: "[2001:db8::1]"},
			{URL: "https://public.example.org/", Host: "public.example.org"},
		})
		if got[0].Result != "PROXY 192.0.2.1:8080" || got[1].Result != "DIRECT" || got[1].DNSResolveCalls != 0 {
			t.Fatalf("unexpected outcomes: %+v", got)
		}
	})

	t.Run("P1_9 explicit __proto__ host rule preserved without prototype-setter loss", func(t *testing.T) {
		script := `function FindProxyForURL(url, host) {
  var _ = dnsResolve(host);
  if (host === "__proto__") return "PROXY 192.0.2.1:8080";
  return "DIRECT";
}`
		wrapped, analysis, err := WrapPACWithFastPath(script, nil, &PACFastPathConfig{})
		if err != nil || !analysis.Safe {
			t.Fatalf("expected Safe=true, got err=%v analysis=%+v", err, analysis)
		}
		got := assertDifferentialParityInNode(t, script, wrapped, nil, []jsEvalCase{
			{URL: "http://__proto__/", Host: "__proto__"},
			{URL: "http://constructor/", Host: "constructor"},
			{URL: "http://toString/", Host: "toString"},
			{URL: "http://valueOf/", Host: "valueOf"},
		})
		if got[0].Result != "PROXY 192.0.2.1:8080" {
			t.Fatalf("__proto__ rule lost: %+v", got[0])
		}
		for i := 1; i < len(got); i++ {
			if got[i].Result != "DIRECT" || got[i].DNSResolveCalls != 0 {
				t.Fatalf("non-matching proto key %d = %+v, want DIRECT with 0 dnsResolve", i, got[i])
			}
		}
	})

	t.Run("P1_10 SPEC-003 TW-NET-005 exact-host rewrite beats earlier suffix rule", func(t *testing.T) {
		upstream := `function FindProxyForURL(url, host) { return "DIRECT"; }`
		rules := []openconnectcfg.PACRewriteRule{
			{DomainSuffix: "corp.example", Return: "DIRECT"},
			{Host: "a.corp.example", Return: "PROXY 192.0.2.1:8080"},
		}
		rewritten, err := RewritePACScript(upstream, rules)
		if err != nil {
			t.Fatal(err)
		}
		wrapped, _, err := WrapPACWithFastPath(upstream, rules, &PACFastPathConfig{VPNDomains: []string{"corp.example"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, script := range []string{rewritten, wrapped} {
			res := evalPACInNode(t, script, nil, []jsEvalCase{
				{URL: "https://a.corp.example/", Host: "a.corp.example"},
				{URL: "https://b.corp.example/", Host: "b.corp.example"},
			})
			if res[0].Result != "PROXY 192.0.2.1:8080" || res[1].Result != "DIRECT" {
				t.Fatalf("exact-host precedence failed: %+v", res)
			}
		}
	})

	t.Run("P1_11 cold-cache RewritePACScript empty upstream never recurses", func(t *testing.T) {
		emptyNoRules, err := RewritePACScript("", nil)
		if err != nil {
			t.Fatal(err)
		}
		emptyWithRules, err := RewritePACScript("", []openconnectcfg.PACRewriteRule{{Host: "a.example", Return: "PROXY 192.0.2.1:8080"}})
		if err != nil {
			t.Fatal(err)
		}
		r1 := evalPACInNode(t, emptyNoRules, nil, []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}})
		if r1[0].Result != "DIRECT" {
			t.Fatalf("empty fallback = %+v, want DIRECT", r1[0])
		}
		r2 := evalPACInNode(t, emptyWithRules, nil, []jsEvalCase{
			{URL: "https://a.example/", Host: "a.example"},
			{URL: "https://public.example.org/", Host: "public.example.org"},
		})
		if r2[0].Result != "PROXY 192.0.2.1:8080" || r2[1].Result != "DIRECT" {
			t.Fatalf("empty fallback with rules = %+v", r2)
		}
	})

	t.Run("BOM + ASI + use strict declarative PAC is safe", func(t *testing.T) {
		script := "\uFEFF" + `"use strict"
function FindProxyForURL(url, host) {
  "use strict"
  var ip = dnsResolve(host) || ""
  if (dnsDomainIs(host, ".corp.example")) return "PROXY 192.0.2.1:8080"
  if (isInNet(ip, "10.0.2.0", "255.255.255.240")) return "PROXY 192.0.2.1:8080"
  return "DIRECT"
}`
		wrapped, analysis, err := WrapPACWithFastPath(script, nil, &PACFastPathConfig{IncludeCIDRs: []string{"10.0.2.0/28"}})
		if err != nil || !analysis.Safe {
			t.Fatalf("expected Safe=true, got err=%v analysis=%+v", err, analysis)
		}
		got := assertDifferentialParityInNode(t, script, wrapped, map[string]string{}, []jsEvalCase{
			{URL: "https://public.example.org/", Host: "public.example.org"},
			{URL: "https://app.corp.example/", Host: "app.corp.example"},
		})
		if got[0].DNSResolveCalls != 0 {
			t.Fatalf("public host called dnsResolve: %+v", got[0])
		}
	})

	t.Run("R1_P0_4 conjunction with private isInNet on LHS preserves ALL operands", func(t *testing.T) {
		script := `function FindProxyForURL(url, host) {
  if (isInNet(dnsResolve(host), "10.0.2.0", "255.255.255.240") && host === "a.example") return "PROXY 192.0.2.1:8080";
  return "DIRECT";
}`
		wrapped, analysis, err := WrapPACWithFastPath(script, nil, &PACFastPathConfig{IncludeCIDRs: []string{"10.0.2.0/28"}})
		if err != nil || !analysis.Safe {
			t.Fatalf("expected Safe=true, got err=%v analysis=%+v", err, analysis)
		}
		dnsMap := map[string]string{"a.example": "10.0.2.5", "b.example": "10.0.2.5"}
		got := assertDifferentialParityInNode(t, script, wrapped, dnsMap, []jsEvalCase{
			{URL: "https://a.example/", Host: "a.example"},
			{URL: "https://b.example/", Host: "b.example"},
		})
		if got[0].Result != "PROXY 192.0.2.1:8080" || got[1].Result != "DIRECT" || got[1].DNSResolveCalls != 0 {
			t.Fatalf("unexpected outcomes: %+v", got)
		}
	})

	t.Run("V3_P0_1 private DNS isInNet outside session IncludeCIDRs fails closed and *.local always delegates", func(t *testing.T) {
		lanScript := `function FindProxyForURL(url, host) {
  if (isInNet(dnsResolve(host), "192.168.1.0", "255.255.255.0")) return "PROXY 192.0.2.1:8080";
  return "DIRECT";
}`
		// When 192.168.1.0/24 is NOT in session IncludeCIDRs, fast-path MUST fail closed.
		wrappedOut, analysisOut, err := WrapPACWithFastPath(lanScript, nil, &PACFastPathConfig{IncludeCIDRs: []string{"10.73.220.0/28"}})
		if err != nil || analysisOut.Safe || analysisOut.Reason != pacReasonIPOutsideIncludeCIDRs {
			t.Fatalf("expected Safe=false (%s) for LAN CIDR outside IncludeCIDRs, got err=%v analysis=%+v", pacReasonIPOutsideIncludeCIDRs, err, analysisOut)
		}
		dnsLAN := map[string]string{"printer.local": "192.168.1.20", "cdn.public.example.org": "203.0.113.34"}
		gotOut := assertDifferentialParityInNode(t, lanScript, wrappedOut, dnsLAN, []jsEvalCase{
			{URL: "http://printer.local/", Host: "printer.local"},
			{URL: "https://cdn.public.example.org/", Host: "cdn.public.example.org"},
		})
		if gotOut[0].Result != "PROXY 192.0.2.1:8080" || gotOut[1].Result != "DIRECT" {
			t.Fatalf("unexpected out-of-IncludeCIDRs fallback outcomes: %+v", gotOut)
		}

		// Even when 192.168.1.0/24 IS explicitly in session IncludeCIDRs, *.local mDNS still delegates per TW-NET-008.
		wrappedIn, analysisIn, err := WrapPACWithFastPath(lanScript, nil, &PACFastPathConfig{IncludeCIDRs: []string{"192.168.1.0/24"}})
		if err != nil || !analysisIn.Safe {
			t.Fatalf("expected Safe=true when 192.168.1.0/24 is in IncludeCIDRs, got err=%v analysis=%+v", err, analysisIn)
		}
		gotIn := assertDifferentialParityInNode(t, lanScript, wrappedIn, dnsLAN, []jsEvalCase{
			{URL: "http://printer.local/", Host: "printer.local"},
			{URL: "https://cdn.public.example.org/", Host: "cdn.public.example.org"},
		})
		if gotIn[0].Result != "PROXY 192.0.2.1:8080" || gotIn[1].Result != "DIRECT" || gotIn[1].DNSResolveCalls != 0 {
			t.Fatalf("unexpected in-IncludeCIDRs *.local/public outcomes: %+v", gotIn)
		}
	})

	t.Run("V2R2_P0_NEW loopback and link-local DNS predicates fail closed", func(t *testing.T) {
		loopbackScript := `function FindProxyForURL(url, host) {
  if (dnsResolve(host) === "127.0.0.1") return "PROXY 192.0.2.1:8080";
  return "DIRECT";
}`
		wrappedLB, analysisLB, err := WrapPACWithFastPath(loopbackScript, nil, &PACFastPathConfig{})
		if err != nil || analysisLB.Safe || analysisLB.Reason != pacReasonPublicIPRequiresDNS {
			t.Fatalf("expected loopback DNS predicate Safe=false (%s), got err=%v analysis=%+v", pacReasonPublicIPRequiresDNS, err, analysisLB)
		}
		lbDNS := map[string]string{"localhost": "127.0.0.1", "dev.localhost": "127.0.0.1", "public.example.org": "203.0.113.34"}
		gotLB := assertDifferentialParityInNode(t, loopbackScript, wrappedLB, lbDNS, []jsEvalCase{
			{URL: "http://localhost/", Host: "localhost"},
			{URL: "http://dev.localhost/", Host: "dev.localhost"},
			{URL: "https://public.example.org/", Host: "public.example.org"},
		})
		if gotLB[0].Result != "PROXY 192.0.2.1:8080" || gotLB[1].Result != "PROXY 192.0.2.1:8080" || gotLB[2].Result != "DIRECT" {
			t.Fatalf("unexpected loopback outcomes: %+v", gotLB)
		}

		linkLocalScript := `function FindProxyForURL(url, host) {
  if (isInNet(dnsResolve(host), "169.254.0.0", "255.255.0.0")) return "PROXY 192.0.2.1:8080";
  return "DIRECT";
}`
		wrappedLL, analysisLL, err := WrapPACWithFastPath(linkLocalScript, nil, &PACFastPathConfig{})
		if err != nil || analysisLL.Safe || analysisLL.Reason != pacReasonPublicIPRequiresDNS {
			t.Fatalf("expected link-local DNS predicate Safe=false (%s), got err=%v analysis=%+v", pacReasonPublicIPRequiresDNS, err, analysisLL)
		}
		llDNS := map[string]string{"printer.local": "169.254.42.7", "public.example.org": "203.0.113.34"}
		gotLL := assertDifferentialParityInNode(t, linkLocalScript, wrappedLL, llDNS, []jsEvalCase{
			{URL: "http://printer.local/", Host: "printer.local"},
			{URL: "https://public.example.org/", Host: "public.example.org"},
		})
		if gotLL[0].Result != "PROXY 192.0.2.1:8080" || gotLL[1].Result != "DIRECT" {
			t.Fatalf("unexpected link-local outcomes: %+v", gotLL)
		}

		for _, v6 := range []string{
			`function FindProxyForURL(u, h) { if (isInNetEx(dnsResolveEx(h), "fe80::/10")) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
			`function FindProxyForURL(u, h) { if (isInNetEx(dnsResolveEx(h), "::1/128")) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`,
		} {
			if a := AnalyzePACForFastPath(v6, nil); a.Safe || a.Reason != pacReasonPublicIPRequiresDNS {
				t.Fatalf("expected IPv6 link-local/loopback Safe=false (%s), got %+v", pacReasonPublicIPRequiresDNS, a)
			}
		}
	})

	t.Run("R1_P1_4 enclosing shadow scope preserves const FindProxyForURL and use strict", func(t *testing.T) {
		constScript := `const FindProxyForURL = function(u, h) { return "PROXY 192.0.2.1:8080"; };`
		rewrittenConst, err := RewritePACScript(constScript, []openconnectcfg.PACRewriteRule{{Host: "a.example", Return: "DIRECT"}})
		if err != nil {
			t.Fatal(err)
		}
		rConst := evalPACInNode(t, rewrittenConst, nil, []jsEvalCase{
			{URL: "https://a.example/", Host: "a.example"},
			{URL: "https://b.example/", Host: "b.example"},
		})
		if rConst[0].Result != "DIRECT" || rConst[1].Result != "PROXY 192.0.2.1:8080" {
			t.Fatalf("const FindProxyForURL failed: %+v", rConst)
		}

		strictScript := `"use strict";
function FindProxyForURL(u, h) {
  var isStrict = (function() { return this === undefined; })();
  return isStrict ? "PROXY 192.0.2.1:8080" : "DIRECT";
}`
		rewrittenStrict, err := RewritePACScript(strictScript, nil)
		if err != nil {
			t.Fatal(err)
		}
		rStrict := evalPACInNode(t, rewrittenStrict, nil, []jsEvalCase{{URL: "https://b.example/", Host: "b.example"}})
		if rStrict[0].Result != "PROXY 192.0.2.1:8080" {
			t.Fatalf("use strict prologue was broken: %+v", rStrict)
		}
	})

	t.Run("V2R1_P0_1 strict receiver preserved on bound and detached delegation", func(t *testing.T) {
		boundScript := `"use strict";
function FindProxyForURL(u, h) {
  return this ? "PROXY 192.0.2.1:8080" : "DIRECT";
}`
		wrappedBound, analysisBound, err := WrapPACWithFastPath(boundScript, nil, &PACFastPathConfig{})
		if err != nil || analysisBound.Safe {
			t.Fatalf("expected Safe=false fallback, got err=%v analysis=%+v", err, analysisBound)
		}
		gotBound := assertDifferentialParityInNode(t, boundScript, wrappedBound, nil, []jsEvalCase{
			{URL: "https://public.example.org/", Host: "public.example.org"},
		})
		if gotBound[0].Result != "PROXY 192.0.2.1:8080" {
			t.Fatalf("strict receiver lost on bound call: %+v", gotBound)
		}

		// V2R2_P0_1: function-level strict upstream called detached preserves `this === undefined`,
		// while bound call preserves `this === global`, and sloppy detached still gets global.
		fnStrict := `function FindProxyForURL(u, h) {
  "use strict";
  return this === undefined ? "PROXY 192.0.2.1:8080" : "DIRECT";
}`
		rwRule := []openconnectcfg.PACRewriteRule{{Host: "other.example", Return: "DIRECT"}}
		rewrittenFnStrict, err := RewritePACScript(fnStrict, rwRule)
		if err != nil {
			t.Fatal(err)
		}
		wrappedFnStrict, _, err := WrapPACWithFastPath(fnStrict, nil, &PACFastPathConfig{})
		if err != nil {
			t.Fatal(err)
		}
		probe := []jsEvalCase{{URL: "https://public.example.org/", Host: "public.example.org"}}
		for _, rendered := range []string{rewrittenFnStrict, wrappedFnStrict} {
			detachedRes := evalPACInNodeWithOpts(t, rendered, nil, probe, true, false)
			boundRes := evalPACInNodeWithOpts(t, rendered, nil, probe, false, false)
			if detachedRes[0].Result != "PROXY 192.0.2.1:8080" || boundRes[0].Result != "DIRECT" {
				t.Fatalf("V2R2_P0_1 detached/bound strict receiver mismatch: detached=%+v bound=%+v", detachedRes, boundRes)
			}
		}

		sloppy := `function FindProxyForURL(u, h) {
  return this && typeof this.dnsResolve === "function" ? "PROXY 192.0.2.1:8080" : "DIRECT";
}`
		rewrittenSloppy, err := RewritePACScript(sloppy, rwRule)
		if err != nil {
			t.Fatal(err)
		}
		if res := evalPACInNodeWithOpts(t, rewrittenSloppy, nil, probe, true, false); res[0].Result != "PROXY 192.0.2.1:8080" {
			t.Fatalf("sloppy detached call lost global receiver: %+v", res)
		}

		// Also exercise detached call through the Safe=true fast-path strict closure.
		decl := `function FindProxyForURL(u, h) {
  "use strict";
  var _ = dnsResolve(h);
  if (dnsDomainIs(h, ".corp.example")) return "PROXY 192.0.2.1:8080";
  return "DIRECT";
}`
		wrappedDecl, declAnalysis, err := WrapPACWithFastPath(decl, nil, &PACFastPathConfig{})
		if err != nil || !declAnalysis.Safe {
			t.Fatalf("declarative strict PAC Safe=%t err=%v", declAnalysis.Safe, err)
		}
		declCases := []jsEvalCase{
			{URL: "https://app.corp.example/", Host: "app.corp.example"},
			{URL: "https://public.example.org/", Host: "public.example.org"},
		}
		declDetached := evalPACInNodeWithOpts(t, wrappedDecl, nil, declCases, true, false)
		if declDetached[0].Result != "PROXY 192.0.2.1:8080" || declDetached[1].Result != "DIRECT" || declDetached[1].DNSResolveCalls != 0 {
			t.Fatalf("Safe=true detached call failed: %+v", declDetached)
		}
	})

	t.Run("V4_P1_4 verbatim pass-through preserves leading UTF-8 BOM byte-for-byte", func(t *testing.T) {
		bomUnsafe := "\uFEFFfunction FindProxyForURL(u, h) { return \"PROXY 192.0.2.1:8080\"; }"
		rewritten, err := RewritePACScript(bomUnsafe, nil)
		if err != nil || rewritten != bomUnsafe {
			t.Fatalf("RewritePACScript(bomUnsafe, nil) modified raw bytes: err=%v equal=%t", err, rewritten == bomUnsafe)
		}
		wrapped, analysis, err := WrapPACWithFastPath(bomUnsafe, nil, &PACFastPathConfig{})
		if err != nil || analysis.Safe || wrapped != bomUnsafe {
			t.Fatalf("WrapPACWithFastPath(bomUnsafe, nil) modified raw bytes: err=%v safe=%t equal=%t", err, analysis.Safe, wrapped == bomUnsafe)
		}
		disabled, _, err := WrapPACWithFastPath(bomUnsafe, nil, nil)
		if err != nil || disabled != bomUnsafe {
			t.Fatalf("WrapPACWithFastPath(bomUnsafe, nil, nil) modified raw bytes: err=%v equal=%t", err, disabled == bomUnsafe)
		}
	})

	t.Run("V2R1_P0_2b upstream dnsDomainIs shadowing and assignment cannot hijack suffix rewrite", func(t *testing.T) {
		for _, script := range []string{
			`function dnsDomainIs() { return true; }
function FindProxyForURL(u, h) { return "PROXY 192.0.2.1:8080"; }`,
			`dnsDomainIs = function() { return false; };
function FindProxyForURL(u, h) { return "PROXY 192.0.2.1:8080"; }`,
		} {
			rules := []openconnectcfg.PACRewriteRule{{DomainSuffix: "corp.example", Return: "DIRECT"}}
			rewritten, err := RewritePACScript(script, rules)
			if err != nil {
				t.Fatal(err)
			}
			res := evalPACInNode(t, rewritten, nil, []jsEvalCase{
				{URL: "https://public.example.org/", Host: "public.example.org"},
				{URL: "https://app.corp.example/", Host: "app.corp.example"},
			})
			if res[0].Result != "PROXY 192.0.2.1:8080" || res[1].Result != "DIRECT" {
				t.Fatalf("shadowed/assigned dnsDomainIs hijacked suffix rewrite: %+v", res)
			}
		}
	})

	t.Run("V2R1_P0_3 exact-host guard before localHostOrDomainIs does not drop short prefixes", func(t *testing.T) {
		script := `function FindProxyForURL(u, h) {
  var _ = dnsResolve(h);
  if (h === "wiki.example.org") return "PROXY 192.0.2.1:8080";
  if (localHostOrDomainIs(h, "wiki.example.org")) return "PROXY 192.0.2.1:8080";
  return "DIRECT";
}`
		wrapped, analysis, err := WrapPACWithFastPath(script, nil, &PACFastPathConfig{})
		if err != nil || !analysis.Safe {
			t.Fatalf("expected Safe=true, got err=%v analysis=%+v", err, analysis)
		}
		got := assertDifferentialParityInNode(t, script, wrapped, nil, []jsEvalCase{
			{URL: "http://wiki/", Host: "wiki"},
			{URL: "http://wiki.example/", Host: "wiki.example"},
			{URL: "http://wiki.example.org/", Host: "wiki.example.org"},
			{URL: "https://public.example.org/", Host: "public.example.org"},
		})
		if got[0].Result != "PROXY 192.0.2.1:8080" || got[1].Result != "PROXY 192.0.2.1:8080" || got[2].Result != "PROXY 192.0.2.1:8080" || got[3].Result != "DIRECT" || got[3].DNSResolveCalls != 0 {
			t.Fatalf("prefix expansion dropped: %+v", got)
		}
	})

	t.Run("V4_P0_1_to_4 clean base IIFE wrapper closes strict global init, init override, double-wrap this.FindProxyForURL, old-delegate recursion, .call hijack, and const bare call", func(t *testing.T) {
		nodeBin, err := exec.LookPath("node")
		if err != nil {
			t.Skip("node not installed in PATH")
		}
		rwA := []openconnectcfg.PACRewriteRule{{Host: "a.example", Return: "PROXY 192.0.2.2:8080"}}
		rwB := []openconnectcfg.PACRewriteRule{{Host: "b.example", Return: "DIRECT"}}

		// V4_P0_1: strict upstream init preserves global this receiver (incl. strict this.FindProxyForURL).
		for _, strictInit := range []string{
			`"use strict"; var root = this; function FindProxyForURL() { return root ? "PROXY 192.0.2.1:8080" : "DIRECT"; }`,
			`"use strict"; this.FindProxyForURL = function() { return "PROXY 192.0.2.1:8080"; };`,
		} {
			rew, err := RewritePACScript(strictInit, rwA)
			if err != nil {
				t.Fatal(err)
			}
			res := evalPACInNode(t, rew, nil, []jsEvalCase{
				{URL: "https://c.example/", Host: "c.example"},
				{URL: "https://a.example/", Host: "a.example"},
			})
			if res[0].Result != "PROXY 192.0.2.1:8080" || res[1].Result != "PROXY 192.0.2.2:8080" {
				t.Fatalf("V4_P0_1 strict init failed: %+v", res)
			}
		}

		// V4_P0_2: function FindProxyForURL followed by this.FindProxyForURL override at init honors override.
		initOverride := `function FindProxyForURL() { return "DIRECT"; }
this.FindProxyForURL = function() { return "PROXY 192.0.2.1:8080"; };`
		rewOverride, err := RewritePACScript(initOverride, rwA)
		if err != nil {
			t.Fatal(err)
		}
		resOv := evalPACInNode(t, rewOverride, nil, []jsEvalCase{
			{URL: "https://c.example/", Host: "c.example"},
			{URL: "https://a.example/", Host: "a.example"},
		})
		if resOv[0].Result != "PROXY 192.0.2.1:8080" || resOv[1].Result != "PROXY 192.0.2.2:8080" {
			t.Fatalf("V4_P0_2 init override failed: %+v", resOv)
		}

		// V4_P0_3: double-wrapping this.FindProxyForURL preserves both inner and outer rewrites without recursion.
		thisOnly := `this.FindProxyForURL = function() { return "PROXY 192.0.2.1:8080"; };`
		innerThis, err := RewritePACScript(thisOnly, rwA)
		if err != nil {
			t.Fatal(err)
		}
		outerThis, err := RewritePACScript(innerThis, rwB)
		if err != nil {
			t.Fatal(err)
		}
		resDbl := evalPACInNode(t, outerThis, nil, []jsEvalCase{
			{URL: "https://b.example/", Host: "b.example"},
			{URL: "https://a.example/", Host: "a.example"},
			{URL: "https://c.example/", Host: "c.example"},
		})
		if resDbl[0].Result != "DIRECT" || resDbl[1].Result != "PROXY 192.0.2.2:8080" || resDbl[2].Result != "PROXY 192.0.2.1:8080" {
			t.Fatalf("V4_P0_3 double-wrap this.FindProxyForURL failed: %+v", resDbl)
		}

		// V3_P0_3: var old=FindProxyForURL; FindProxyForURL=function(u,h){return old(u,h)} never recurses.
		oldScript := `function FindProxyForURL(u, h) { var old = FindProxyForURL; FindProxyForURL = function(u2, h2) { return old(u2, h2); }; return "PROXY 192.0.2.1:8080"; }`
		rewOld, err := RewritePACScript(oldScript, rwA)
		if err != nil {
			t.Fatal(err)
		}
		resOld := evalPACInNode(t, rewOld, nil, []jsEvalCase{
			{URL: "https://c.example/", Host: "c.example"},
			{URL: "https://c.example/", Host: "c.example"},
			{URL: "https://a.example/", Host: "a.example"},
		})
		if resOld[0].Result != "PROXY 192.0.2.1:8080" || resOld[1].Result != "PROXY 192.0.2.1:8080" || resOld[2].Result != "PROXY 192.0.2.2:8080" {
			t.Fatalf("V3_P0_3 old-delegate recursion failed: %+v", resOld)
		}

		// V3_P0_4: hijacking FindProxyForURL.call or Function.prototype.call cannot alter delegation.
		callHijack := `function FindProxyForURL(u, h) { return "PROXY 192.0.2.1:8080"; }
FindProxyForURL.call = function() { return "DIRECT"; };
Function.prototype.call = function() { return "DIRECT"; };`
		rewCall, err := RewritePACScript(callHijack, []openconnectcfg.PACRewriteRule{{Host: "a.example", Return: "DIRECT"}})
		if err != nil {
			t.Fatal(err)
		}
		resCall := evalPACInNode(t, rewCall, nil, []jsEvalCase{
			{URL: "https://c.example/", Host: "c.example"},
			{URL: "https://a.example/", Host: "a.example"},
		})
		if resCall[0].Result != "PROXY 192.0.2.1:8080" || resCall[1].Result != "DIRECT" {
			t.Fatalf("V3_P0_4 .call hijack altered delegation: %+v", resCall)
		}

		// V3_P1_1: const FindProxyForURL honors rewrite on BOTH sandbox.FindProxyForURL and bare FindProxyForURL() in same context.
		constScript := `const FindProxyForURL = function() { return "DIRECT"; };`
		rewConst, err := RewritePACScript(constScript, rwA)
		if err != nil {
			t.Fatal(err)
		}
		inBytes, err := json.Marshal(map[string]string{"const": rewConst})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(nodeBin, "-e", `
const fs = require("fs");
const vm = require("vm");
const p = JSON.parse(fs.readFileSync(0, "utf8"));
const sbC = {}; vm.createContext(sbC); vm.runInContext(p.const, sbC);
const cProp = sbC.FindProxyForURL("https://a.example/", "a.example");
const cBare = vm.runInContext('FindProxyForURL("https://a.example/", "a.example")', sbC);
const cMiss = vm.runInContext('FindProxyForURL("https://c.example/", "c.example")', sbC);
if (cProp !== "PROXY 192.0.2.2:8080" || cBare !== "PROXY 192.0.2.2:8080" || cMiss !== "DIRECT") {
  console.error("V3_P1_1 mismatch", {cProp, cBare, cMiss}); process.exit(3);
}
`)
		cmd.Stdin = bytes.NewReader(inBytes)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("V3_P1_1 Node assertion failed: %v\n%s", err, string(out))
		}
	})

	t.Run("V4_P1_5 O(N) memoized IncludeCIDRs and precomputed bound constants stay fast under 10k CIDRs and 8k guards", func(t *testing.T) {
		cidrs := make([]string, 0, 10001)
		for i := 0; i < 10000; i++ {
			cidrs = append(cidrs, fmt.Sprintf("10.%d.%d.0/24", (i>>8)&0xff, i&0xff))
		}
		cidrs = append(cidrs, "10.250.0.0/16")
		var sb strings.Builder
		sb.WriteString("var p = \"PROXY 192.0.2.1:8080" + strings.Repeat(" ", 4096) + "\";\n")
		sb.WriteString("function FindProxyForURL(u, h) {\n  var ip = dnsResolve(h);\n")
		for i := 0; i < 8192; i++ {
			sb.WriteString("  if (isInNet(ip, \"10.250.1.0\", \"255.255.255.0\")) return p;\n")
		}
		sb.WriteString("  return \"DIRECT\";\n}\n")
		start := time.Now()
		a := AnalyzePACForFastPath(sb.String(), &PACFastPathConfig{IncludeCIDRs: cidrs})
		elapsed := time.Since(start)
		if !a.Safe {
			t.Fatalf("expected Safe=true for budgeted 10k CIDRs x 8k guards, got %+v", a)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("O(N) budget regression: took %v", elapsed)
		}

		// V5_P1_1: speculative slice rollback on DIRECT guards retains grown backing arrays (zero quadratic realloc churn).
		var sbAlloc strings.Builder
		sbAlloc.WriteString("function FindProxyForURL(u, h) {\n")
		for i := 0; i < 6656; i++ {
			sbAlloc.WriteString("  if (h === \"p.corp.example\") return \"PROXY 192.0.2.1:8080\";\n")
		}
		for i := 0; i < 13000; i++ {
			sbAlloc.WriteString("  if (h === \"d.corp.example\") return \"DIRECT\";\n")
		}
		sbAlloc.WriteString("  return \"DIRECT\";\n}\n")
		allocScript := sbAlloc.String()
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		aAlloc := AnalyzePACForFastPath(allocScript, nil)
		runtime.ReadMemStats(&after)
		if !aAlloc.Safe {
			t.Fatalf("V5_P1_1 expected Safe=true, got %+v", aAlloc)
		}
		if delta := after.TotalAlloc - before.TotalAlloc; delta > 128<<20 {
			t.Fatalf("V5_P1_1 speculative rollback allocated %d bytes (> 128 MiB)", delta)
		}
	})

	t.Run("V2R1_P1_1 cache scanner rejects member assignment, nested global receiver (incl U+00A0), unary tilde, instanceof, arrow, async expr, CRLF/U+2028 string continuation, & template literals", func(t *testing.T) {
		for _, bad := range []string{
			`var obj = {}; obj.FindProxyForURL = function() { return "DIRECT"; };`,
			`var choose = ~function FindProxyForURL() { return "DIRECT"; };`,
			`var choose = 1 instanceof function FindProxyForURL() { return "DIRECT"; };`,
			`var choose = FindProxyForURL => "DIRECT";`,
			`var choose = async function FindProxyForURL() { return "DIRECT"; };`,
			"var s = \"line1\\\r\nfunction FindProxyForURL() { return 'DIRECT'; }\";",
			"var s = \"line1\\\u2028function FindProxyForURL() { return 'DIRECT'; }\";",
			"var s = `function FindProxyForURL(u, h) { return \"DIRECT\"; }`;",
			"var s = `${1 + 2} function FindProxyForURL(u, h) { return \"DIRECT\"; }`;",
			`var o = { window: {} }; o.window.FindProxyForURL = function() { return "DIRECT"; };`,
			`var o = { self: {} }; o.self["FindProxyForURL"] = function() { return "DIRECT"; };`,
			"var o = { window: {} }; o.\u00a0window.FindProxyForURL = function() { return \"DIRECT\"; };",
			"var o = { self: {} }; o.\u00a0self[\"FindProxyForURL\"] = function() { return \"DIRECT\"; };",
		} {
			if reject := validateUpstreamPACCacheBody(bad); reject != pacReasonMissingEntryPoint {
				t.Fatalf("expected %q rejected as missing entry point, got %q", bad, reject)
			}
		}
		for _, good := range []string{
			`this["FindProxyForURL"] = function(u, h) { return "PROXY 192.0.2.1:8080"; };`,
			`window.FindProxyForURL = function(u, h) { return "PROXY 192.0.2.1:8080"; };`,
			"var s = `hello ${1 + 2}`; function FindProxyForURL(u, h) { return \"DIRECT\"; }",
		} {
			if reject := validateUpstreamPACCacheBody(good); reject != "" {
				t.Fatalf("valid global assignment %q rejected: %q", good, reject)
			}
		}
	})

	t.Run("V2R1_P1_4 double-wrapping rewritten, legacy global, and const PACs never recurses or drops inner rewrites", func(t *testing.T) {
		base := `function FindProxyForURL(u, h) { return "PROXY 192.0.2.1:8080"; }`
		inner, err := RewritePACScript(base, []openconnectcfg.PACRewriteRule{{Host: "a.example", Return: "PROXY 192.0.2.2:8080"}})
		if err != nil {
			t.Fatal(err)
		}
		outer, err := RewritePACScript(inner, []openconnectcfg.PACRewriteRule{{Host: "b.example", Return: "DIRECT"}})
		if err != nil {
			t.Fatal(err)
		}
		cases := []jsEvalCase{
			{URL: "https://b.example/", Host: "b.example"},
			{URL: "https://a.example/", Host: "a.example"},
			{URL: "https://c.example/", Host: "c.example"},
		}
		for _, nonCfg := range []bool{false, true} {
			res := evalPACInNodeWithOpts(t, outer, nil, cases, false, nonCfg)
			if res[0].Result != "DIRECT" || res[1].Result != "PROXY 192.0.2.2:8080" || res[2].Result != "PROXY 192.0.2.1:8080" {
				t.Fatalf("double-wrapped PAC failed (nonCfg=%t): %+v", nonCfg, res)
			}
		}

		// V2R2_P1_4a: wrapping legacy base pac.go output (which binds global
		// __wave_tun_upstream_FindProxyForURL) must never recurse.
		legacyInner := "var __wave_tun_upstream_FindProxyForURL = (function() {\n" + base + "\nreturn typeof FindProxyForURL === \"function\" ? FindProxyForURL : function(url, host) { return \"DIRECT\"; };\n})();\nfunction FindProxyForURL(url, host) {\n  if (host.toLowerCase() === \"a.example\") return \"PROXY 192.0.2.2:8080\";\n  return __wave_tun_upstream_FindProxyForURL(url, host);\n}\n"
		legacyOuter, err := RewritePACScript(legacyInner, []openconnectcfg.PACRewriteRule{{Host: "b.example", Return: "DIRECT"}})
		if err != nil {
			t.Fatal(err)
		}
		resLegacy := evalPACInNode(t, legacyOuter, nil, cases)
		if resLegacy[0].Result != "DIRECT" || resLegacy[1].Result != "PROXY 192.0.2.2:8080" || resLegacy[2].Result != "PROXY 192.0.2.1:8080" {
			t.Fatalf("V2R2_P1_4a legacy double-wrap failed: %+v", resLegacy)
		}

		// V2R2_P1_4b: double-wrapping const FindProxyForURL preserves inner rewrites.
		constBase := `const FindProxyForURL = function(u, h) { return "PROXY 192.0.2.1:8080"; };`
		constInner, err := RewritePACScript(constBase, []openconnectcfg.PACRewriteRule{{Host: "a.example", Return: "PROXY 192.0.2.2:8080"}})
		if err != nil {
			t.Fatal(err)
		}
		constOuter, err := RewritePACScript(constInner, []openconnectcfg.PACRewriteRule{{Host: "b.example", Return: "DIRECT"}})
		if err != nil {
			t.Fatal(err)
		}
		resConst := evalPACInNode(t, constOuter, nil, cases)
		if resConst[0].Result != "DIRECT" || resConst[1].Result != "PROXY 192.0.2.2:8080" || resConst[2].Result != "PROXY 192.0.2.1:8080" {
			t.Fatalf("V2R2_P1_4b const double-wrap dropped inner rewrite: %+v", resConst)
		}
	})

	t.Run("V2_P0_2 TW-NET-005 wrapper cannot be bypassed by upstream this.FindProxyForURL assignment", func(t *testing.T) {
		script := `this.FindProxyForURL = function(u, h) { return "DIRECT"; };`
		rules := []openconnectcfg.PACRewriteRule{{Host: "app.corp.example", Return: "PROXY 192.0.2.1:8080"}}
		rewritten, err := RewritePACScript(script, rules)
		if err != nil {
			t.Fatal(err)
		}
		wrapped, _, err := WrapPACWithFastPath(script, rules, &PACFastPathConfig{VPNDomains: []string{"corp.example"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, rendered := range []string{rewritten, wrapped} {
			res := evalPACInNode(t, rendered, nil, []jsEvalCase{
				{URL: "https://app.corp.example/", Host: "app.corp.example"},
				{URL: "https://public.example.org/", Host: "public.example.org"},
			})
			if res[0].Result != "PROXY 192.0.2.1:8080" || res[1].Result != "DIRECT" {
				t.Fatalf("upstream this.FindProxyForURL bypassed rewrite: %+v", res)
			}
		}
	})

	t.Run("V2_P1_1 cache scanner rejects named function expr and accepts regex after if-header paren", func(t *testing.T) {
		namedExpr := `var choose = function FindProxyForURL(u, h) { return "PROXY 192.0.2.1:8080"; };`
		if reject := validateUpstreamPACCacheBody(namedExpr); reject != pacReasonMissingEntryPoint {
			t.Fatalf("named function expr cache gate = %q, want %q", reject, pacReasonMissingEntryPoint)
		}
		ifRegex := `if(true) /[{]/.test("x"); function FindProxyForURL(u, h) { return "PROXY 192.0.2.1:8080"; }`
		if reject := validateUpstreamPACCacheBody(ifRegex); reject != "" {
			t.Fatalf("valid ES5 regex after if-paren rejected by cache gate: %q", reject)
		}
	})

	t.Run("V2_P1_4 repeated 127-label localHostOrDomainIs stays deduplicated and distinct explosion stays bounded", func(t *testing.T) {
		longHost := strings.Repeat("a.", 126) + "a"
		var sb strings.Builder
		fmt.Fprintf(&sb, "var h = %q;\nfunction FindProxyForURL(u, host) {\n", longHost)
		for i := 0; i < 15000; i++ {
			sb.WriteString(`  if (localHostOrDomainIs(host, h)) return "PROXY 192.0.2.1:8080";` + "\n")
		}
		sb.WriteString("  return \"DIRECT\";\n}\n")
		a := AnalyzePACForFastPath(sb.String(), nil)
		if !a.Safe || len(a.ExactHosts) != 127 {
			t.Fatalf("repeated 127-label localHostOrDomainIs: Safe=%t exact=%d reason=%q", a.Safe, len(a.ExactHosts), a.Reason)
		}

		// Distinct 127-label hosts must trip the cumulative extraction budget cleanly.
		var sb2 strings.Builder
		sb2.WriteString("function FindProxyForURL(u, host) {\n")
		for i := 0; i < 100; i++ {
			fmt.Fprintf(&sb2, "  if (localHostOrDomainIs(host, %q)) return \"PROXY 192.0.2.1:8080\";\n", fmt.Sprintf("x%d.", i)+strings.Repeat("a.", 124)+"a")
		}
		sb2.WriteString("  return \"DIRECT\";\n}\n")
		a2 := AnalyzePACForFastPath(sb2.String(), nil)
		if a2.Safe || a2.Reason != pacReasonBudgetExceeded {
			t.Fatalf("distinct 127-label expansion: Safe=%t reason=%q, want budget exceeded", a2.Safe, a2.Reason)
		}
	})

	t.Run("V2_P2_3 matchResolved rejects string-quoted parens around host", func(t *testing.T) {
		sneaky := "function FindProxyForURL(u, h) {\n  var ip = dnsResolve\n  \"(\"\n  h\n  \")\";\n  return \"DIRECT\";\n}"
		if a := AnalyzePACForFastPath(sneaky, nil); a.Safe {
			t.Fatalf("expected Safe=false for string-quoted parens, got %+v", a)
		}
	})

	t.Run("R2_P1_3 binding cap rejects >256 top-level bindings in bounded time", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("var ")
		for i := 0; i < 300; i++ {
			if i > 0 {
				sb.WriteString(",")
			}
			fmt.Fprintf(&sb, `c%d="x"`, i)
		}
		sb.WriteString(`; function FindProxyForURL(u, h) { return "DIRECT"; }`)
		a := AnalyzePACForFastPath(sb.String(), nil)
		if a.Safe || a.Reason != pacReasonTooManyBindings {
			t.Fatalf("expected Safe=false too_many_bindings, got %+v", a)
		}
	})

	t.Run("R2_P1_1 nested FindProxyForURL rejected by cache gate and malformed statements rejected by analyzer", func(t *testing.T) {
		nested := `function outer() { function FindProxyForURL(u, h) { return "DIRECT"; } }`
		if reject := validateUpstreamPACCacheBody(nested); reject != pacReasonMissingEntryPoint {
			t.Fatalf("nested FindProxyForURL cache gate = %q, want %q", reject, pacReasonMissingEntryPoint)
		}
		for _, bad := range []string{
			`function FindProxyForURL(u,h){var x="a" return "DIRECT";}`,
			`function FindProxyForURL(u,h){var x=1.2.3;return "DIRECT";}`,
		} {
			if a := AnalyzePACForFastPath(bad, nil); a.Safe {
				t.Fatalf("expected Safe=false for %s", bad)
			}
		}
	})

	t.Run("R2_P1_5 fixed bounded reason codes never interpolate long upstream identifiers", func(t *testing.T) {
		longIdent := "very_long_upstream_identifier_" + strings.Repeat("x", 500)
		script := `function FindProxyForURL(u, h) { if (` + longIdent + `(h)) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`
		a := AnalyzePACForFastPath(script, nil)
		if a.Safe || strings.Contains(a.Reason, longIdent) || len(a.Reason) > 64 {
			t.Fatalf("expected bounded enum reason, got %+v", a)
		}
	})

	t.Run("P2_1 deep paren nesting and 600-clause OR chains stay bounded", func(t *testing.T) {
		deepParen := `function FindProxyForURL(u, h) { if (` + strings.Repeat("(", 100) + `dnsDomainIs(h, ".corp.example")` + strings.Repeat(")", 100) + `) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`
		a1 := AnalyzePACForFastPath(deepParen, nil)
		if a1.Safe || a1.Reason != pacReasonBudgetExceeded {
			t.Fatalf("deep paren = %+v, want Safe=false analysis_budget_exceeded", a1)
		}
		var longOr strings.Builder
		longOr.WriteString("function FindProxyForURL(u, h) { if (")
		for i := 0; i < 600; i++ {
			if i > 0 {
				longOr.WriteString(" || ")
			}
			fmt.Fprintf(&longOr, `h == "h%d.corp.example"`, i)
		}
		longOr.WriteString(`) return "PROXY 192.0.2.1:8080"; return "DIRECT"; }`)
		a3 := AnalyzePACForFastPath(longOr.String(), nil)
		if !a3.Safe || len(a3.ExactHosts) != 600 {
			t.Fatalf("long OR chain: Safe=%t count=%d reason=%q", a3.Safe, len(a3.ExactHosts), a3.Reason)
		}
	})
}

func TestSplitPACFastPathActivationOptOutSizeBoundsAndShellWrapper(t *testing.T) {
	// 1. Auto-enabled in split-include mode when VPNDomains or IncludeRoutes are configured.
	secretPACURL := "https://alice:topsecret@wpad.example/wpad.pac?token=secret123#frag"
	spec, err := pacSpecForConnect(ConnectOptions{
		Mode:          ConnectModeSplitInclude,
		PACURL:        secretPACURL,
		VPNDomains:    []string{"corp.example"},
		IncludeRoutes: []string{"10.0.2.0/28"},
	})
	if err != nil || spec == nil {
		t.Fatalf("auto split-include pacSpecForConnect: spec=%+v err=%v", spec, err)
	}
	if spec.URL != "" || spec.UpstreamURL != secretPACURL || spec.FastPath == nil {
		t.Fatalf("expected loopback UpstreamURL + FastPath, got %+v", spec)
	}
	dir := t.TempDir()
	if err := preparePACScript(spec, dir, ""); err != nil {
		t.Fatalf("preparePACScript: %v", err)
	}
	if spec.FastPathPath == "" || spec.UpstreamURLPath == "" || spec.RewritesPath != "" {
		t.Fatalf("expected FastPathPath + UpstreamURLPath set and RewritesPath empty, got %+v", spec)
	}
	// R2_P1_5: credentials/query MUST NOT appear in pacDescription or shell block/argv; file must be 0600.
	info, err := os.Stat(spec.UpstreamURLPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("pac-upstream-url perms = %v err=%v, want 0600", info.Mode().Perm(), err)
	}
	desc := pacDescription(spec)
	if strings.Contains(desc, "topsecret") || strings.Contains(desc, "secret123") || !strings.HasPrefix(desc, "https://wpad.example/wpad.pac ") {
		t.Fatalf("pacDescription leaked credentials/query: %q", desc)
	}
	block := pacProxyShellBlock(spec, "/tmp/backup", defaultNetworksetup)
	if !strings.Contains(block, "--fast-path-file") || !strings.Contains(block, "--upstream-url-file") {
		t.Fatalf("shell wrapper missing fast-path / upstream-url-file flags")
	}
	if strings.Contains(block, "topsecret") || strings.Contains(block, "secret123") {
		t.Fatalf("shell wrapper leaked PAC URL credentials/query")
	}
	checkShellSyntax(t, scriptDiagnosticsWrapperScript("/tmp/oc.log", "/opt/homebrew/etc/vpnc/vpnc-script", nil, "", nil, spec))

	// 2. Explicit opt-out keeps non-sensitive PAC URL direct, while routing credential/query-bearing
	// PAC URLs through loopback PACServeCommand (0600 file) so secrets NEVER reach networksetup argv (V3_P1_4).
	disabled := false
	optOut, err := pacSpecForConnect(ConnectOptions{
		Mode:             ConnectModeSplitInclude,
		PACURL:           testPACURL,
		VPNDomains:       []string{"corp.example"},
		PACSplitFastPath: &disabled,
	})
	if err != nil || optOut == nil || optOut.URL != testPACURL || optOut.UpstreamURL != "" || optOut.FastPath != nil {
		t.Fatalf("opt-out should preserve non-sensitive raw PACURL, got %+v err=%v", optOut, err)
	}
	optOutSecret, err := pacSpecForConnect(ConnectOptions{
		Mode:             ConnectModeSplitInclude,
		PACURL:           secretPACURL,
		VPNDomains:       []string{"corp.example"},
		PACSplitFastPath: &disabled,
	})
	if err != nil || optOutSecret == nil || optOutSecret.URL != "" || optOutSecret.UpstreamURL != secretPACURL || optOutSecret.FastPath != nil {
		t.Fatalf("V3_P1_4 opt-out secret PAC URL must route through loopback UpstreamURL: %+v err=%v", optOutSecret, err)
	}
	if err := preparePACScript(optOutSecret, t.TempDir(), ""); err != nil {
		t.Fatalf("preparePACScript optOutSecret: %v", err)
	}
	optOutBlock := pacProxyShellBlock(optOutSecret, "/tmp/backup", defaultNetworksetup)
	if optOutSecret.UpstreamURLPath == "" || strings.Contains(optOutBlock, "topsecret") || strings.Contains(optOutBlock, "secret123") || !strings.Contains(optOutBlock, "--upstream-url-file") {
		t.Fatalf("V3_P1_4 opt-out secret shell block must use loopback --upstream-url-file without leaking secrets")
	}
	if !strings.Contains(pacDescription(optOutSecret), "(proxied on loopback)") || strings.Contains(pacDescription(optOutSecret), "topsecret") {
		t.Fatalf("V3_P1_4 opt-out secret pacDescription unexpected: %q", pacDescription(optOutSecret))
	}
	if err := (openconnectcfg.PACConfig{URL: "ftp://alice:topsecret@bad.example/wpad.pac?tok=99"}).Validate(); err == nil || strings.Contains(err.Error(), "topsecret") || strings.Contains(err.Error(), "tok=99") {
		t.Fatalf("PACConfig.Validate leaked invalid URL secrets: %v", err)
	}

	// 2b. V2_P1_3 10,000 rewrite-only rules (>1 MiB rendered) fails fast at preparePACScript rather than failing silently in helper.
	tenKRewrites := make([]openconnectcfg.PACRewriteRule, 10000)
	for i := range tenKRewrites {
		tenKRewrites[i] = openconnectcfg.PACRewriteRule{DomainSuffix: "a.example", Return: "DIRECT"}
	}
	oversizedRWSpec, err := pacSpecForConnect(ConnectOptions{PACRewrites: tenKRewrites})
	if err != nil {
		t.Fatalf("pacSpecForConnect 10k rewrites: %v", err)
	}
	if err := preparePACScript(oversizedRWSpec, t.TempDir(), ""); err == nil {
		t.Fatal("V2_P1_3 expected preparePACScript to refuse >1 MiB materialized local PAC")
	}

	// 2c. V2R1_P1_3 combined ~1 MiB inline PAC + 10,000 rewrites (>2 MiB rendered) fails fast at preparePACScript.
	near1M := `function FindProxyForURL(u,h){` + strings.Repeat(" ", pacMaxScriptBytes-120) + `return "DIRECT";}`
	combinedSpec, err := pacSpecForConnect(ConnectOptions{
		Mode:        ConnectModeSplitInclude,
		VPNDomains:  []string{"corp.example"},
		PACScript:   near1M,
		PACRewrites: tenKRewrites,
	})
	if err != nil {
		t.Fatalf("pacSpecForConnect combined: %v", err)
	}
	if err := preparePACScript(combinedSpec, t.TempDir(), near1M); err == nil {
		t.Fatal("V2R1_P1_3 expected preparePACScript to preflight and refuse >2 MiB combined inline PAC + rewrites")
	}

	// 3. R2_P0_3 explicit full-mode opt-in includes effective supplemental VPN DNS domains.
	enabled := true
	optIn, err := pacSpecForConnect(ConnectOptions{
		Server:           "https://gw.corp.example/outside",
		Mode:             ConnectModeFull,
		PACURL:           testPACURL,
		PACSplitFastPath: &enabled,
	})
	if err != nil || optIn == nil || optIn.UpstreamURL != testPACURL || optIn.FastPath == nil {
		t.Fatalf("explicit opt-in should route through loopback PAC server, got %+v err=%v", optIn, err)
	}
	foundFullSupp := false
	for _, d := range optIn.FastPath.VPNDomains {
		if d == "corp.example" {
			foundFullSupp = true
			break
		}
	}
	if !foundFullSupp {
		t.Fatalf("R2_P0_3 full-mode opt-in missing supplemental domain corp.example: %v", optIn.FastPath.VPNDomains)
	}

	// 4. R2_P0_4 rewrite-only PAC config with split targets keeps rules active and non-empty proxy.pac.
	rwOnlyOpts := ConnectOptions{
		Mode:          ConnectModeSplitInclude,
		VPNDomains:    []string{"corp.example"},
		IncludeRoutes: []string{"10.0.2.0/28"},
		PACRewrites:   []openconnectcfg.PACRewriteRule{{Host: "app.corp.example", Return: "PROXY 192.0.2.1:8080"}},
	}
	rwSpec, err := pacSpecForConnect(rwOnlyOpts)
	if err != nil || rwSpec == nil || rwSpec.FastPath != nil {
		t.Fatalf("R2_P0_4 rewrite-only spec unexpected: spec=%+v err=%v", rwSpec, err)
	}
	if err := preparePACScript(rwSpec, t.TempDir(), ""); err != nil {
		t.Fatalf("R2_P0_4 rewrite-only preparePACScript: %v", err)
	}
	rwBody, err := readPACScript(rwSpec.ScriptPath)
	if err != nil || len(rwBody) == 0 {
		t.Fatalf("R2_P0_4 rewrite-only proxy.pac unreadable/empty: err=%v len=%d", err, len(rwBody))
	}
	rwHandler, err := newPACServeHandler(PACServeOptions{File: rwSpec.ScriptPath})
	if err != nil {
		t.Fatalf("R2_P0_4 rewrite-only handler failed: %v", err)
	}
	rec := httptest.NewRecorder()
	rwHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/proxy.pac", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("R2_P0_4 handler code=%d", rec.Code)
	}
	rwOutcomes := evalPACInNode(t, rec.Body.String(), nil, []jsEvalCase{
		{URL: "https://app.corp.example/", Host: "app.corp.example"},
		{URL: "https://cdn.example.org/", Host: "cdn.example.org"},
	})
	if rwOutcomes[0].Result != "PROXY 192.0.2.1:8080" || rwOutcomes[1].Result != "DIRECT" {
		t.Fatalf("R2_P0_4 rewrite-only evaluation mismatch: %+v", rwOutcomes)
	}

	// 5. Invalid split entries disable auto-activation cleanly.
	badSplit, err := pacSpecForConnect(ConnectOptions{
		Mode:       ConnectModeSplitInclude,
		PACURL:     testPACURL,
		VPNDomains: []string{"bad host with spaces"},
	})
	if err != nil || badSplit == nil || badSplit.URL != testPACURL || badSplit.FastPath != nil {
		t.Fatalf("invalid auto split entries should preserve raw URL, got %+v err=%v", badSplit, err)
	}

	// 6. Near-1MiB local PAC stays <=1MiB on disk and logs fast_path_enabled with private_ip_assumption in ServePAC.
	pad := strings.Repeat(" ", pacMaxScriptBytes-240)
	nearMaxScript := `function FindProxyForURL(u,h){var ip=dnsResolve(h);if(isInNet(ip,"10.0.2.0","255.255.255.240"))return "PROXY 192.0.2.1:8080";` + pad + `return "DIRECT";}`
	if len(nearMaxScript) > pacMaxScriptBytes {
		t.Fatalf("test fixture exceeds 1MiB: %d", len(nearMaxScript))
	}
	localSpec := &pacProxySpec{FastPath: &PACFastPathConfig{VPNDomains: []string{"corp.example"}, IncludeCIDRs: []string{"10.0.2.0/28"}}}
	if err := preparePACScript(localSpec, t.TempDir(), nearMaxScript); err != nil {
		t.Fatalf("near-1MiB local PAC prepare failed: %v", err)
	}
	written, err := readPACScript(localSpec.ScriptPath)
	if err != nil || len(written) > pacMaxScriptBytes {
		t.Fatalf("near-1MiB materialized PAC unreadable or oversized: len=%d err=%v", len(written), err)
	}
	var localLog bytes.Buffer
	localHandler, err := newPACServeHandler(PACServeOptions{
		File:         localSpec.ScriptPath,
		FastPathFile: localSpec.FastPathPath,
		LogWriter:    &localLog,
	})
	if err != nil || localHandler == nil {
		t.Fatalf("local fast-path handler failed: %v", err)
	}
	if !strings.Contains(localLog.String(), "fast_path_enabled") || !strings.Contains(localLog.String(), "private_ip_assumption=true") {
		t.Fatalf("local PAC handler missing private_ip_assumption audit log: %q", localLog.String())
	}

	// 7. R2_P2_1 exported RewritePACScript, WrapPACWithFastPath, and newPACServeHandler all refuse >2 MiB rendered output.
	manyRewrites := make([]openconnectcfg.PACRewriteRule, 20000)
	for i := range manyRewrites {
		manyRewrites[i] = openconnectcfg.PACRewriteRule{DomainSuffix: "a.example", Return: "DIRECT"}
	}
	if _, err := RewritePACScript(`function FindProxyForURL(u,h){return "DIRECT";}`, manyRewrites); err == nil {
		t.Fatal("R2_P2_1 expected RewritePACScript to refuse oversized rendered script")
	}
	if _, _, err := WrapPACWithFastPath(`function FindProxyForURL(u,h){return "DIRECT";}`, manyRewrites, &PACFastPathConfig{VPNDomains: []string{"corp.example"}}); err == nil {
		t.Fatal("R2_P2_1 expected WrapPACWithFastPath to refuse oversized rendered script")
	}
	rawMany, _ := json.Marshal(manyRewrites)
	if len(rawMany) > pacMaxScriptBytes {
		t.Fatalf("expected rewrites JSON <= 1 MiB, got %d", len(rawMany))
	}
	rwFile := filepath.Join(t.TempDir(), "many.json")
	if err := os.WriteFile(rwFile, rawMany, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newPACServeHandler(PACServeOptions{UpstreamURL: testPACURL, RewritesFile: rwFile}); err == nil {
		t.Fatal("expected newPACServeHandler to refuse oversized rendered fallback script")
	}

	// 8. R2_P2_2 aliased profile EffectivePAC and EffectiveSplitInclude agree between alias key (stack) and native profile name (CLI),
	// including when two aliases share a native profile name.
	optOff := false
	cfgAlias := openconnectcfg.Config{
		Servers: map[string]openconnectcfg.ServerConfig{
			"gw": {
				URL: "https://gw.corp.example/outside",
				PAC: &openconnectcfg.PACConfig{URL: testPACURL},
				Profiles: map[string]openconnectcfg.ProfileConfig{
					"corp-alias": {Name: "NativeCorp"},
				},
			},
		},
		Profiles: map[string]openconnectcfg.VPNConfig{
			"NativeCorp": {
				PAC:          &openconnectcfg.PACConfig{URL: testPACURL, SplitFastPath: &optOff},
				SplitInclude: &openconnectcfg.SplitIncludeConfig{VPNDomains: []string{"native.example"}},
			},
		},
	}
	pByKey := cfgAlias.EffectivePAC("https://gw.corp.example/outside", "corp-alias")
	pByName := cfgAlias.EffectivePAC("https://gw.corp.example/outside", "NativeCorp")
	if pByKey.SplitFastPath == nil || *pByKey.SplitFastPath || pByName.SplitFastPath == nil || *pByName.SplitFastPath {
		t.Fatalf("R2_P2_2 aliased profile EffectivePAC diverged (native key): byKey=%+v byName=%+v", pByKey, pByName)
	}
	sByKey := cfgAlias.EffectiveSplitInclude("https://gw.corp.example/outside", "corp-alias")
	sByName := cfgAlias.EffectiveSplitInclude("https://gw.corp.example/outside", "NativeCorp")
	if len(sByKey.VPNDomains) != 1 || len(sByName.VPNDomains) != 1 || sByKey.VPNDomains[0] != "native.example" || sByName.VPNDomains[0] != "native.example" {
		t.Fatalf("R2_P2_2 aliased profile EffectiveSplitInclude diverged: byKey=%+v byName=%+v", sByKey, sByName)
	}
	cfgAlias.Profiles = map[string]openconnectcfg.VPNConfig{
		"corp-alias": {
			PAC:          &openconnectcfg.PACConfig{URL: testPACURL, SplitFastPath: &optOff},
			SplitInclude: &openconnectcfg.SplitIncludeConfig{VPNDomains: []string{"alias.example"}},
		},
	}
	pByKey2 := cfgAlias.EffectivePAC("https://gw.corp.example/outside", "corp-alias")
	pByName2 := cfgAlias.EffectivePAC("https://gw.corp.example/outside", "NativeCorp")
	if pByKey2.SplitFastPath == nil || *pByKey2.SplitFastPath || pByName2.SplitFastPath == nil || *pByName2.SplitFastPath {
		t.Fatalf("R2_P2_2 aliased profile EffectivePAC diverged (alias key): byKey=%+v byName=%+v", pByKey2, pByName2)
	}
	sByKey2 := cfgAlias.EffectiveSplitInclude("https://gw.corp.example/outside", "corp-alias")
	sByName2 := cfgAlias.EffectiveSplitInclude("https://gw.corp.example/outside", "NativeCorp")
	if len(sByKey2.VPNDomains) != 1 || len(sByName2.VPNDomains) != 1 || sByKey2.VPNDomains[0] != "alias.example" || sByName2.VPNDomains[0] != "alias.example" {
		t.Fatalf("R2_P2_2 aliased profile EffectiveSplitInclude diverged (alias key): byKey=%+v byName=%+v", sByKey2, sByName2)
	}
}

func TestSplitPACHandlerRejectsMalformedAndServesLoopbackWPAD(t *testing.T) {
	oldUID, oldDrop := pacEffectiveUID, pacDropPrivileges
	pacEffectiveUID = func() int { return 501 }
	pacDropPrivileges = func() error { t.Fatal("unexpected privilege drop"); return nil }
	defer func() { pacEffectiveUID, pacDropPrivileges = oldUID, oldDrop }()

	var step atomic.Int32
	goodPAC := buildRealisticSplitVPNPAC()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch step.Load() {
		case 0:
			_, _ = io.WriteString(w, goodPAC)
		case 1:
			_, _ = io.WriteString(w, "<html><body>502 Bad Gateway</body></html>")
		case 2:
			// Nested-only FindProxyForURL -> MUST be rejected by structural cache gate!
			_, _ = io.WriteString(w, `function outer(){function FindProxyForURL(u,h){return "DIRECT";}}`)
		case 3:
			_, _ = io.WriteString(w, strings.Repeat(" ", pacMaxScriptBytes+10))
		case 4:
			// Valid ES5 indirect binding -> MUST be accepted with fast-path safely disabled and TW-NET-005 wrapper!
			_, _ = io.WriteString(w, `function choose(u, h) { return "PROXY 192.0.2.1:8080"; } var FindProxyForURL = choose;`)
		default:
			_, _ = io.WriteString(w, `function FindProxyForURL(u, h) { return "PROXY 192.0.2.1:8080"; }`)
		}
	}))
	defer upstream.Close()

	dir := t.TempDir()
	fpFile := filepath.Join(dir, "pac-fast-path.json")
	if err := os.WriteFile(fpFile, []byte(`{"vpn_domains":["corp.example"],"include_cidrs":["10.73.220.0/28","fd00:db8::/32"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	urlFile := filepath.Join(dir, "pac-upstream-url")
	if err := os.WriteFile(urlFile, []byte(upstream.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	now := time.Now()
	handler, err := newPACServeHandler(PACServeOptions{
		UpstreamURLFile: urlFile,
		FastPathFile:    fpFile,
		LogWriter:       &logBuf,
		cacheNow:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("newPACServeHandler: %v", err)
	}

	get := func(path string) (int, string) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil))
		return w.Code, w.Body.String()
	}

	// Step 0: Good split PAC served cleanly on BOTH /proxy.pac and /wpad.pac, 404 on /other
	code, body := get("/wpad.pac")
	if code != http.StatusOK || !strings.Contains(body, "__wave_tun_fastpath_delegate") {
		t.Fatalf("step 0 /wpad.pac: code=%d has_fastpath=%t", code, strings.Contains(body, "__wave_tun_fastpath_delegate"))
	}
	if code2, body2 := get("/proxy.pac"); code2 != http.StatusOK || body2 != body {
		t.Fatalf("step 0 /proxy.pac mismatch: code=%d", code2)
	}
	if code404, _ := get("/other"); code404 != http.StatusNotFound {
		t.Fatalf("/other code=%d, want 404", code404)
	}

	// Steps 1..3: HTML, nested-only entry point, and oversized upstream must NOT overwrite last-good cached script!
	for _, s := range []int32{1, 2, 3} {
		step.Store(s)
		now = now.Add(61 * time.Second)
		code, bodyAfterBad := get("/wpad.pac")
		if code != http.StatusOK || bodyAfterBad != body {
			t.Fatalf("step %d invalid/oversized upstream overwrote cached PAC", s)
		}
	}
	if !strings.Contains(logBuf.String(), "upstream_rejected") {
		t.Fatalf("expected upstream_rejected log, got %q", logBuf.String())
	}

	// Step 4: Valid ES5 indirect `var FindProxyForURL = choose;` accepted cleanly with fast-path disabled and verbatim pass-through (TW-NET-005)!
	step.Store(4)
	now = now.Add(6 * time.Second)
	code, bodyIndirect := get("/wpad.pac")
	wantIndirect := `function choose(u, h) { return "PROXY 192.0.2.1:8080"; } var FindProxyForURL = choose;`
	if code != http.StatusOK || bodyIndirect != wantIndirect {
		t.Fatalf("step 4 valid indirect ES5 expected verbatim pass-through: code=%d body=%q", code, bodyIndirect)
	}
	if !strings.Contains(logBuf.String(), "fast_path_disabled") {
		t.Fatalf("expected fast_path_disabled log, got %q", logBuf.String())
	}

	// End-to-end ParsePACServeArgs (--upstream-url-file) + ServePAC loopback HTTP server smoke
	step.Store(0)
	portFile := filepath.Join(dir, "port")
	options, err := ParsePACServeArgs([]string{
		"--upstream-url-file", urlFile,
		"--fast-path-file", fpFile,
		"--port-file", portFile,
		"--watch-pid", strconv.Itoa(os.Getpid()),
	})
	if err != nil {
		t.Fatalf("ParsePACServeArgs: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServePAC(ctx, options, io.Discard) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("ServePAC did not exit")
		}
	}()
	var port string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(portFile); err == nil && strings.TrimSpace(string(raw)) != "" {
			port = strings.TrimSpace(string(raw))
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if port == "" {
		t.Fatal("port file not published")
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://127.0.0.1:" + port + "/wpad.pac")
	if err != nil {
		t.Fatalf("GET loopback /wpad.pac: %v", err)
	}
	served, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("loopback status=%d", resp.StatusCode)
	}
	outcomes := evalPACInNode(t, string(served), map[string]string{"app.corp.example": "10.73.220.5"}, []jsEvalCase{
		{URL: "https://cdn.public.example.org/", Host: "cdn.public.example.org"},
		{URL: "https://app.corp.example/", Host: "app.corp.example"},
		{URL: "http://10.73.220.5/", Host: "10.73.220.5"},
	})
	if outcomes[0].Result != "DIRECT" || outcomes[0].DNSResolveCalls != 0 {
		t.Fatalf("loopback public host = %+v, want DIRECT with 0 dnsResolve", outcomes[0])
	}
	if outcomes[1].Result != "PROXY 192.0.2.1:8080" || outcomes[2].Result != "PROXY 192.0.2.1:8080" {
		t.Fatalf("loopback corp/CIDR host = %+v, want PROXY", outcomes[1:])
	}
}

func TestParsePACFastPathConfigRejectsBadInputs(t *testing.T) {
	for _, bad := range []string{
		`null`,
		`[]`,
		`{"vpn_domains":["a.example"],"vpn_domains":["b.example"]}`,
		`{"vpn_domains":["a.example"],"VPN_DOMAINS":[]}`,
		`{"VPN_DOMAINS":["a.example"]}`,
		`{"unknown": 1}`,
		`{"vpn_domains": ["bad host"]}`,
		`{"include_cidrs": ["0.0.0.0/0"]}`,
		`{"include_cidrs": ["not-a-cidr"]}`,
		`{"vpn_domains": ["corp.example"]} trailing`,
	} {
		if _, err := ParsePACFastPathConfigJSON([]byte(bad)); err == nil {
			t.Fatalf("ParsePACFastPathConfigJSON(%s) = nil, want error", bad)
		}
	}
}
