package vpncore

import (
	"strings"
	"unicode"
)

const (
	openConnectDNSShimMarker      = "# Added by openconnect-tun DNS shim"
	openConnectPublicBypassMarker = "# Added by openconnect-tun public bypass"
)

// IsOpenConnectResolverMarker reports whether a resolver's first line matches
// the exact openconnect-tun ownership marker grammar:
//   - "# Added by openconnect-tun public bypass"
//   - "# Added by openconnect-tun DNS shim"
//   - "# Added by openconnect-tun DNS shim (<printable-non-ctrl>)"
func IsOpenConnectResolverMarker(firstLine string) bool {
	line := strings.TrimRight(firstLine, "\r\n")
	if line == openConnectPublicBypassMarker || line == openConnectDNSShimMarker {
		return true
	}
	if !strings.HasPrefix(line, openConnectDNSShimMarker+" (") || !strings.HasSuffix(line, ")") {
		return false
	}
	label := line[len(openConnectDNSShimMarker)+2 : len(line)-1]
	if label == "" {
		return false
	}
	for _, r := range label {
		if !unicode.IsPrint(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
