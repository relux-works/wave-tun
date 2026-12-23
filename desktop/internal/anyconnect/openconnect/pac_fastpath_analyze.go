package openconnect

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const pacMaxStrictTokens, pacMaxAnalysisSteps, pacMaxParseDepth, pacMaxTrackedBindings, pacMaxExtractedPatterns = 200000, 100000, 64, 256, 8192

// Token kinds: 'E' EOF, 'I' ident, 'S' string, '0' zero, 'P' punct.
type (
	pacToken struct {
		kind byte
		val  string
		line int
	}
	pacFail string
)

var (
	pacEscapes = map[byte]byte{'\\': '\\', '\'': '\'', '"': '"', 'n': '\n', 'r': '\r', 't': '\t'}
	pacHexLen  = map[byte]int{'x': 2, 'u': 4}
	pacForbid  = func() map[string]bool {
		m := map[string]bool{}
		for _, w := range strings.Fields("if else return var let const function for while do switch case default break continue try catch finally throw new delete typeof void in instanceof with this class extends super import export yield await debugger true false null undefined eval arguments Function Object Array String Number Boolean RegExp Proxy Reflect globalThis window self FindProxyForURL dnsResolve dnsResolveEx dnsDomainIs shExpMatch localHostOrDomainIs isPlainHostName dnsDomainLevels isInNet isInNetEx isResolvable isResolvableEx myIpAddress myIpAddressEx sortIpAddressList weekdayRange dateRange timeRange alert") {
			m[w] = true
		}
		return m
	}()
)

func isUnicodeLT(s string, i int) bool {
	return s[i] == 0xe2 && i+2 < len(s) && s[i+1] == 0x80 && (s[i+2] == 0xa8 || s[i+2] == 0xa9)
}
func isLT(s string, i int) bool { return s[i] == '\n' || s[i] == '\r' || isUnicodeLT(s, i) }
func isIDStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'
}
func isIDCont(c byte) bool { return isIDStart(c) || (c >= '0' && c <= '9') }
func pacReq(ok bool, r string) {
	if !ok {
		panic(pacFail(r))
	}
}

func lexStrictPAC(src string) []pacToken {
	tokens, n, line := make([]pacToken, 0, 256), len(src), 1
	for i := 0; i < n; {
		pacReq(len(tokens) < pacMaxStrictTokens, pacReasonBudgetExceeded)
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\f' || c == '\v':
			i++
		case isLT(src, i):
			if c == '\r' && i+1 < n && src[i+1] == '\n' {
				i++
			} else if isUnicodeLT(src, i) {
				i += 2
			}
			line, i = line+1, i+1
		case c == '/' && i+1 < n && src[i+1] == '/':
			for i += 2; i < n && !isLT(src, i); i++ {
			}
		case c == '/' && i+1 < n && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			pacReq(end >= 0, pacReasonUnsupportedSyntax)
			b := src[i+2 : i+2+end]
			line += strings.Count(b, "\n") + strings.Count(b, "\r") - strings.Count(b, "\r\n") + strings.Count(b, "\u2028") + strings.Count(b, "\u2029")
			i += end + 4
		case c == '"' || c == '\'':
			var sb strings.Builder
			j := i + 1
			for ; j < n && src[j] != c; j++ {
				pacReq(!isLT(src, j), pacReasonUnsupportedSyntax)
				if src[j] != '\\' {
					sb.WriteByte(src[j])
					continue
				}
				j++
				pacReq(j < n, pacReasonUnsupportedSyntax)
				if b := pacEscapes[src[j]]; b != 0 {
					sb.WriteByte(b)
				} else if w := pacHexLen[src[j]]; w != 0 && j+w < n {
					v, err := strconv.ParseUint(src[j+1:j+1+w], 16, 16)
					pacReq(err == nil, pacReasonUnsupportedSyntax)
					sb.WriteRune(rune(v))
					j += w
				} else {
					pacReq(false, pacReasonUnsupportedSyntax)
				}
			}
			pacReq(j < n, pacReasonUnsupportedSyntax)
			tokens, i = append(tokens, pacToken{'S', sb.String(), line}), j+1
		case isIDStart(c):
			s := i
			for i < n && isIDCont(src[i]) {
				i++
			}
			tokens = append(tokens, pacToken{'I', src[s:i], line})
		case c == '0' && (i+1 >= n || (!isIDCont(src[i+1]) && src[i+1] != '.')):
			tokens, i = append(tokens, pacToken{'0', "0", line}), i+1
		case i+2 < n && src[i:i+3] == "===":
			tokens, i = append(tokens, pacToken{'P', "===", line}), i+3
		case i+1 < n && (src[i:i+2] == "==" || src[i:i+2] == "&&" || src[i:i+2] == "||"):
			tokens, i = append(tokens, pacToken{'P', src[i : i+2], line}), i+2
		case strings.IndexByte("(){},;=", c) >= 0:
			tokens, i = append(tokens, pacToken{'P', string(c), line}), i+1
		default:
			pacReq(false, pacReasonUnsupportedSyntax)
		}
	}
	return append(tokens, pacToken{kind: 'E', line: line})
}

// AnalyzePACForFastPath recognizes a strict, single-pass, pure declarative
// split-VPN PAC subset. Any construct outside this subset fails closed with a
// fixed bounded enum reason code so the wrapper safely disables fast-pathing.
func AnalyzePACForFastPath(script string, cfg *PACFastPathConfig) (res PACFastPathAnalysis) {
	if reason := validateUpstreamPACCacheBody(script); reason != "" {
		return PACFastPathAnalysis{Reason: reason}
	}
	defer func() {
		if r := recover(); r != nil {
			f, ok := r.(pacFail)
			if !ok {
				panic(r)
			}
			res = PACFastPathAnalysis{Reason: string(f)}
		}
	}()
	p := &pacParser{tokens: lexStrictPAC(stripUTF8BOM(script)), cidrs: newPACCIDRMatcher(cfg), consts: map[string]string{}, constDirect: map[string]bool{}, declared: map[string]bool{}, resolved: map[string]bool{}, seenExact: map[string]bool{}, seenExpanded: map[string]bool{}}
	p.parseTopLevel()
	out := p.out
	out.Safe = true
	for _, sp := range []*[]string{&out.ExactHosts, &out.DomainSuffixes, &out.RawSuffixes, &out.Wildcards} {
		slices.Sort(*sp)
		*sp = slices.Compact(*sp)
	}
	slices.SortFunc(out.Subnets, func(x, y netip.Prefix) int { return strings.Compare(x.String(), y.String()) })
	out.Subnets = slices.Compact(out.Subnets)
	return out
}

type pacParser struct {
	tokens                                                   []pacToken
	cidrs                                                    *pacCIDRMatcher
	pos, steps, depth                                        int
	hostParam                                                string
	consts                                                   map[string]string
	constDirect, declared, resolved, seenExact, seenExpanded map[string]bool
	pendingExpanded                                          []string
	out                                                      PACFastPathAnalysis
}

func (p *pacParser) step() { p.stepN(1) }
func (p *pacParser) stepN(n int) {
	p.steps += n
	pacReq(p.steps <= pacMaxAnalysisSteps, pacReasonBudgetExceeded)
}
func (p *pacParser) next() pacToken {
	t := p.tokens[p.pos]
	if t.kind != 'E' {
		p.pos++
	}
	return t
}
func (p *pacParser) punct(v string) bool {
	if t := p.tokens[p.pos]; t.kind == 'P' && t.val == v {
		p.pos++
		return true
	}
	return false
}
func (p *pacParser) eq() bool { return p.punct("==") || p.punct("===") }
func (p *pacParser) ident(want, r string) string {
	t := p.next()
	pacReq(t.kind == 'I' && (want == "" || t.val == want), r)
	return t.val
}
func (p *pacParser) term(r string) {
	nxt := p.tokens[p.pos]
	pacReq(p.punct(";") || nxt.kind == 'E' || (nxt.kind == 'P' && nxt.val == "}") || nxt.line > p.tokens[p.pos-1].line, r)
}
func (p *pacParser) strConst() (string, bool) {
	if t := p.tokens[p.pos]; t.kind == 'S' {
		p.pos++
		p.stepN(len(t.val) >> 8)
		return t.val, true
	} else if s, ok := p.consts[t.val]; t.kind == 'I' && ok {
		p.pos++
		p.stepN(len(s) >> 8)
		return s, true
	}
	return "", false
}
func (p *pacParser) mustStr(r string) string { s, ok := p.strConst(); pacReq(ok, r); return s }
func (p *pacParser) matchHost() bool {
	if t := p.tokens[p.pos]; t.kind == 'I' && t.val == p.hostParam {
		p.pos++
		return true
	}
	return false
}
func (p *pacParser) matchResolved(allowVar bool) bool {
	if p.pos+3 < len(p.tokens) {
		a, b, c, d := p.tokens[p.pos], p.tokens[p.pos+1], p.tokens[p.pos+2], p.tokens[p.pos+3]
		if a.kind == 'I' && (a.val == "dnsResolve" || a.val == "dnsResolveEx") && b.kind == 'P' && b.val == "(" && c.kind == 'I' && c.val == p.hostParam && d.kind == 'P' && d.val == ")" {
			p.pos += 4
			return true
		}
	}
	if allowVar && p.tokens[p.pos].kind == 'I' && p.resolved[p.tokens[p.pos].val] {
		p.pos++
		return true
	}
	return false
}
func (p *pacParser) skipPrologue(r string) {
	for ; ; p.term(r) {
		for p.punct(";") {
		}
		if t := p.tokens[p.pos]; t.kind != 'S' || t.val != "use strict" {
			return
		}
		p.pos++
	}
}
func (p *pacParser) parseTopLevel() {
	p.skipPrologue(pacReasonUnsupportedTopLevel)
	sawEntry := false
	for p.tokens[p.pos].kind != 'E' {
		if p.step(); p.punct(";") {
			continue
		}
		if t := p.tokens[p.pos]; t.kind == 'I' && t.val == "var" {
			p.parseVars(false, pacReasonUnsupportedTopLevel)
		} else {
			pacReq(t.kind == 'I' && t.val == "function" && !sawEntry, pacReasonUnsupportedTopLevel)
			sawEntry = true
			p.parseEntry()
		}
	}
	pacReq(sawEntry, pacReasonMissingEntryPoint)
}
func (p *pacParser) parseVars(allowDNS bool, failCode string) {
	for p.pos++; ; {
		name := p.ident("", pacReasonDuplicateOrShadowedName)
		pacReq(!pacForbid[name] && !p.declared[name], pacReasonDuplicateOrShadowedName)
		pacReq(len(p.consts)+len(p.resolved) < pacMaxTrackedBindings, pacReasonTooManyBindings)
		pacReq(p.punct("="), failCode)
		if p.tokens[p.pos].kind == 'S' {
			v := p.next().val
			p.consts[name], p.constDirect[name] = v, strings.TrimSpace(v) == "DIRECT"
		} else if allowDNS && p.matchResolved(false) {
			pacReq(!p.punct("||") || (p.tokens[p.pos].kind == 'S' && p.next().val == ""), failCode)
			p.resolved[name] = true
		} else {
			pacReq(false, failCode)
		}
		p.declared[name] = true
		if !p.punct(",") {
			p.term(failCode)
			return
		}
	}
}
func (p *pacParser) parseEntry() {
	p.pos++
	pacReq(p.ident("FindProxyForURL", pacReasonUnsupportedTopLevel) == "FindProxyForURL" && p.punct("("), pacReasonBadSignature)
	u := p.ident("", pacReasonBadSignature)
	pacReq(p.punct(","), pacReasonBadSignature)
	h := p.ident("", pacReasonBadSignature)
	pacReq(p.punct(")") && p.punct("{") && u != h && !pacForbid[u] && !pacForbid[h] && !p.declared[u] && !p.declared[h], pacReasonBadSignature)
	p.hostParam, p.declared[u], p.declared[h] = h, true, true
	p.skipPrologue(pacReasonUnsupportedStatement)
	sawDirect := false
	for p.tokens[p.pos].kind != 'E' && !(p.tokens[p.pos].kind == 'P' && p.tokens[p.pos].val == "}") {
		if p.step(); p.punct(";") {
			continue
		}
		pacReq(!sawDirect, pacReasonUnsupportedStatement)
		if t := p.tokens[p.pos]; t.kind == 'I' && t.val == "var" {
			p.parseVars(true, pacReasonUnsupportedStatement)
		} else if t.kind == 'I' && t.val == "if" {
			p.parseIf()
		} else {
			pacReq(p.parseRetDirect(), pacReasonMissingDirectFallback)
			sawDirect = true
		}
	}
	pacReq(p.punct("}") && sawDirect, pacReasonMissingDirectFallback)
}
func (p *pacParser) parseIf() {
	p.pos++
	pacReq(p.punct("("), pacReasonUnsupportedStatement)
	nE, nD, nR, nW, nS := len(p.out.ExactHosts), len(p.out.DomainSuffixes), len(p.out.RawSuffixes), len(p.out.Wildcards), len(p.out.Subnets)
	bP, bZ, bL, bU := p.out.AdmitPlainHosts, p.out.AdmitZeroDot, p.out.AdmitLocalhost, p.out.UsesPrivateDNSAssumption
	p.pendingExpanded = p.pendingExpanded[:0]
	p.parseGuard()
	pacReq(p.punct(")"), pacReasonUnsupportedGuard)
	braced := p.punct("{")
	for braced && p.punct(";") {
	}
	isDirect := p.parseRetDirect()
	for braced && p.punct(";") {
	}
	pacReq((!braced || p.punct("}")) && !(p.tokens[p.pos].kind == 'I' && p.tokens[p.pos].val == "else"), pacReasonUnsupportedElse)
	if isDirect {
		p.out.ExactHosts, p.out.DomainSuffixes, p.out.RawSuffixes, p.out.Wildcards, p.out.Subnets = p.out.ExactHosts[:nE], p.out.DomainSuffixes[:nD], p.out.RawSuffixes[:nR], p.out.Wildcards[:nW], p.out.Subnets[:nS]
		p.out.AdmitPlainHosts, p.out.AdmitZeroDot, p.out.AdmitLocalhost, p.out.UsesPrivateDNSAssumption = bP, bZ, bL, bU
		return
	}
	for _, h := range p.out.ExactHosts[nE:] {
		p.seenExact[h] = true
	}
	for _, e := range p.pendingExpanded {
		p.seenExpanded[e] = true
	}
	pacReq(len(p.out.ExactHosts)+len(p.out.DomainSuffixes)+len(p.out.RawSuffixes)+len(p.out.Wildcards)+len(p.out.Subnets) <= pacMaxExtractedPatterns, pacReasonBudgetExceeded)
}
func (p *pacParser) parseRetDirect() bool {
	ret := p.next()
	pacReq(ret.kind == 'I' && ret.val == "return" && p.tokens[p.pos].line == ret.line, pacReasonUnsupportedStatement)
	t, direct := p.tokens[p.pos], false
	if t.kind == 'S' {
		p.pos, direct = p.pos+1, strings.TrimSpace(t.val) == "DIRECT"
	} else if d, ok := p.constDirect[t.val]; t.kind == 'I' && ok {
		p.pos, direct = p.pos+1, d
	} else {
		pacReq(false, pacReasonUnsupportedStatement)
	}
	p.term(pacReasonUnsupportedStatement)
	return direct
}
func (p *pacParser) parseGuard() {
	for p.step(); ; p.step() {
		p.parseAtom()
		if !p.punct("||") && !p.punct("&&") {
			return
		}
	}
}
func (p *pacParser) parseAtom() {
	if p.punct("(") {
		p.depth++
		pacReq(p.depth <= pacMaxParseDepth, pacReasonBudgetExceeded)
		p.parseGuard()
		p.depth--
		pacReq(p.punct(")"), pacReasonUnsupportedGuard)
	} else if p.tokens[p.pos].kind == '0' {
		p.pos++
		pacReq(p.eq() && p.ident("dnsDomainLevels", pacReasonUnsupportedGuard) == "dnsDomainLevels" && p.punct("(") && p.matchHost() && p.punct(")"), pacReasonUnsupportedGuard)
		p.out.AdmitPlainHosts, p.out.AdmitZeroDot, p.out.AdmitLocalhost = true, true, true
	} else if s, ok := p.strConst(); ok {
		pacReq(p.eq(), pacReasonUnsupportedGuard)
		isHost := p.matchHost()
		pacReq(isHost || p.matchResolved(true), pacReasonUnsupportedGuard)
		p.addEq(s, !isHost)
	} else if isHost := p.matchHost(); isHost || p.matchResolved(true) {
		pacReq(p.eq(), pacReasonUnsupportedGuard)
		p.addEq(p.mustStr(pacReasonUnsupportedGuard), !isHost)
	} else {
		name := p.ident("", pacReasonUnsupportedGuard)
		pacReq(p.punct("("), pacReasonUnsupportedGuard)
		switch name {
		case "isPlainHostName", "dnsDomainLevels":
			pacReq(p.matchHost() && p.punct(")") && (name != "dnsDomainLevels" || (p.eq() && p.next().kind == '0')), pacReasonUnsupportedGuard)
			p.out.AdmitPlainHosts, p.out.AdmitZeroDot, p.out.AdmitLocalhost = true, true, true
		case "dnsDomainIs", "localHostOrDomainIs", "shExpMatch":
			pacReq(p.matchHost() && p.punct(","), pacReasonUnsupportedGuard)
			s := p.mustStr(pacReasonUnsupportedGuard)
			pacReq(p.punct(")"), pacReasonUnsupportedGuard)
			if name == "shExpMatch" {
				pat := strings.ToLower(strings.TrimSpace(s))
				pacReq(isSafeHostWildcard(pat), pacReasonUnsafeWildcard)
				p.out.Wildcards = append(p.out.Wildcards, pat)
			} else {
				p.addDomainMatch(name, s)
			}
		case "isInNet", "isInNetEx":
			pacReq((p.matchHost() || p.matchResolved(true)) && p.punct(","), pacReasonUnsupportedGuard)
			a := p.mustStr(pacReasonUnsupportedGuard)
			if name == "isInNetEx" {
				pfx, err := parsePACPrefixOrAddr(a)
				pacReq(p.punct(")") && err == nil, pacReasonUnsupportedGuard)
				p.addIP(pfx, true)
			} else {
				pacReq(p.punct(","), pacReasonUnsupportedGuard)
				pfx, ok := parseIPv4Netmask(a, p.mustStr(pacReasonUnsupportedGuard))
				pacReq(ok && p.punct(")"), pacReasonUnsupportedGuard)
				p.addIP(pfx, true)
			}
		default:
			pacReq(false, pacReasonUnsupportedGuard)
		}
	}
}
func (p *pacParser) addEq(raw string, resolved bool) {
	if resolved {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		pacReq(err == nil && addr.Zone() == "", pacReasonUnsupportedGuard)
		u := addr.Unmap()
		p.addIP(netip.PrefixFrom(u, u.BitLen()), true)
	} else if norm := normalizePACDomain(raw); norm == "" {
		pacReq(false, pacReasonUnsupportedGuard)
	} else if pfx, err := parsePACPrefixOrAddr(norm); err == nil {
		p.addIP(pfx, false)
	} else {
		pacReq(isValidPACHostLiteral(norm), pacReasonUnsupportedGuard)
		p.out.ExactHosts, p.out.AdmitLocalhost = append(p.out.ExactHosts, norm), p.out.AdmitLocalhost || norm == "localhost"
	}
}
func (p *pacParser) addIP(pfx netip.Prefix, privateDNS bool) {
	pacReq(isStrictlyPrivatePrefix(pfx), pacReasonPublicIPRequiresDNS)
	if privateDNS {
		ok, ops := p.cidrs.contains(pfx)
		p.stepN(ops)
		pacReq(ok, pacReasonIPOutsideIncludeCIDRs)
	}
	p.out.Subnets, p.out.AdmitPlainHosts, p.out.UsesPrivateDNSAssumption = append(p.out.Subnets, pfx), p.out.AdmitPlainHosts || privateDNS, p.out.UsesPrivateDNSAssumption || privateDNS
}
func (p *pacParser) addDomainMatch(fn, raw string) {
	if fn == "localHostOrDomainIs" {
		norm := normalizePACDomain(raw)
		pacReq(norm != "" && isValidPACHostLiteral(norm), pacReasonUnsupportedGuard)
		if p.seenExpanded[norm] {
			return
		}
		p.pendingExpanded = append(p.pendingExpanded, norm)
		for i, parts := 0, strings.Split(norm, "."); i < len(parts); i++ {
			p.step()
			if pfx := strings.Join(parts[:i+1], "."); !p.seenExact[pfx] {
				p.out.ExactHosts = append(p.out.ExactHosts, pfx)
				pacReq(len(p.out.ExactHosts) <= pacMaxExtractedPatterns, pacReasonBudgetExceeded)
			}
			p.out.AdmitLocalhost = p.out.AdmitLocalhost || (i == 0 && parts[0] == "localhost")
		}
	} else if s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), "."); strings.HasPrefix(s, ".") {
		trimmed := strings.TrimPrefix(s, ".")
		pacReq(trimmed != "" && isValidPACHostLiteral(trimmed), pacReasonUnsupportedGuard)
		p.out.DomainSuffixes = append(p.out.DomainSuffixes, trimmed)
	} else {
		pacReq(s != "" && isSafeRawSuffix(s), pacReasonUnsupportedGuard)
		p.out.RawSuffixes = append(p.out.RawSuffixes, s)
	}
}
