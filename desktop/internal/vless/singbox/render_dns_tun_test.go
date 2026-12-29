package singbox

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
)

func TestRenderDeclarativeDirectDNSProxyDNSTUNAndProcesses(t *testing.T) {
	t.Parallel()

	profile := model.Profile{
		ID:       "egress-us",
		Name:     "Egress US",
		Protocol: "vless",
		UUID:     "00000000-0000-0000-0000-000000000001",
		Host:     "203.0.113.10",
		Port:     443,
		Network:  "tcp",
		Security: "tls",
	}

	var renderedForSingBoxCheck [][]byte

	t.Run("custom TCP IPv4 direct_resolver, custom subnet exclude, custom MTU, custom excludes, custom processes, explicit strategy", func(t *testing.T) {
		cfg := config.Default()
		cfg.DNS.Strategy = "ipv4_only"
		cfg.DNS.DirectResolver = config.DirectDNSConfig{
			Type:             "tcp",
			Address:          "198.51.100.53",
			Port:             5353,
			RouteExcludeCIDR: "198.51.100.0/24",
		}
		cfg.DNS.ProxyResolver = config.ProxyDNSConfig{
			Type:    "udp",
			Address: "9.9.9.9",
			Port:    53,
		}
		cfg.Network.TUN.MTU = 1360
		// Include unmasked host bits in routing.routes to verify canonical dedup with network.tun.route_exclude_address
		cfg.Routing.Routes = []string{"192.0.2.5/24"}
		cfg.Network.TUN.RouteExcludeAddress = []string{"192.0.2.0/24"}
		cfg.Routing.DirectProcessNames = []string{"corp-sync", "openconnect", "corp-sync"}

		data, err := RenderWithOptions(cfg, profile, RenderOptions{})
		if err != nil {
			t.Fatalf("RenderWithOptions() error: %v", err)
		}
		if err := vpncore.ValidateSingBoxConfig(data); err != nil {
			t.Fatalf("ValidateSingBoxConfig() refused config: %v", err)
		}
		if err := ValidateDirectDNSContract(data, cfg.DirectResolver()); err != nil {
			t.Fatalf("ValidateDirectDNSContract() failed: %v", err)
		}
		renderedForSingBoxCheck = append(renderedForSingBoxCheck, data)

		var root map[string]any
		if err := json.Unmarshal(data, &root); err != nil {
			t.Fatal(err)
		}

		// Verify dns.strategy & dns-proxy
		dnsObj := root["dns"].(map[string]any)
		if dnsObj["strategy"] != "ipv4_only" {
			t.Fatalf("dns.strategy = %v, want ipv4_only", dnsObj["strategy"])
		}
		foundProxy := false
		for _, raw := range dnsObj["servers"].([]any) {
			srv := raw.(map[string]any)
			if srv["tag"] == "dns-proxy" {
				foundProxy = true
				if srv["type"] != "udp" || srv["server"] != "9.9.9.9" || srv["server_port"] != float64(53) || srv["detour"] != "proxy" {
					t.Fatalf("unexpected dns-proxy server: %v", srv)
				}
				if _, hasTLS := srv["tls"]; hasTLS {
					t.Fatalf("udp dns-proxy should not include tls block: %v", srv)
				}
			}
		}
		if !foundProxy {
			t.Fatal("dns-proxy server missing")
		}

		// Verify TUN MTU and canonical deduplicated route_exclude_address
		tun := root["inbounds"].([]any)[0].(map[string]any)
		if tun["mtu"] != float64(1360) {
			t.Fatalf("tun.mtu = %v, want 1360", tun["mtu"])
		}
		excludes := tun["route_exclude_address"].([]any)
		count192 := 0
		for _, raw := range excludes {
			if raw == "192.0.2.0/24" {
				count192++
			}
		}
		if count192 != 1 {
			t.Fatalf("expected 192.0.2.0/24 once after canonical dedup, got %d in %v", count192, excludes)
		}
		for _, wantCIDR := range []string{"203.0.113.10/32", "192.0.2.0/24", "198.51.100.0/24"} {
			if !slices.Contains(excludes, any(wantCIDR)) {
				t.Fatalf("tun.route_exclude_address = %v, missing %s", excludes, wantCIDR)
			}
		}

		// Verify deduplicated direct process_name rule
		firstRule := root["route"].(map[string]any)["rules"].([]any)[0].(map[string]any)
		procNames := firstRule["process_name"].([]any)
		if !slices.Equal(procNames, []any{"openconnect", "corp-sync"}) {
			t.Fatalf("direct process_name = %v, want [openconnect corp-sync]", procNames)
		}
	})

	t.Run("IPv6 direct_resolver auto-derives /128 exclude and custom TUN fallback triggers on prefix overlap", func(t *testing.T) {
		cfg := config.Default()
		cfg.DNS.DirectResolver = config.DirectDNSConfig{
			Type:    "udp",
			Address: "2001:db8::53",
		}
		// Give TUN a /24 and exclude a /32 inside that /24 to test p.Overlaps(ex) relocation.
		cfg.Network.TUN.Addresses = []string{"172.19.0.1/24", "fdfe:dcba:9876::1/126"}
		cfg.Network.TUN.RouteExcludeAddress = []string{"172.19.0.53/32"}
		cfg.Network.TUN.FallbackAddress = "198.18.42.1/30"

		data, err := RenderWithOptions(cfg, profile, RenderOptions{})
		if err != nil {
			t.Fatalf("RenderWithOptions() error: %v", err)
		}
		if err := vpncore.ValidateSingBoxConfig(data); err != nil {
			t.Fatalf("ValidateSingBoxConfig() refused config: %v", err)
		}
		if err := ValidateDirectDNSContract(data, cfg.DirectResolver()); err != nil {
			t.Fatalf("ValidateDirectDNSContract() failed: %v", err)
		}
		renderedForSingBoxCheck = append(renderedForSingBoxCheck, data)

		var root map[string]any
		if err := json.Unmarshal(data, &root); err != nil {
			t.Fatal(err)
		}
		tun := root["inbounds"].([]any)[0].(map[string]any)
		addrs := tun["address"].([]any)
		if !slices.Contains(addrs, any("198.18.42.1/30")) {
			t.Fatalf("expected overlapped TUN address to relocate to 198.18.42.1/30, got %v", addrs)
		}
		if slices.Contains(addrs, any("172.19.0.1/24")) {
			t.Fatalf("overlapped TUN address 172.19.0.1/24 should have been replaced, got %v", addrs)
		}
	})

	t.Run("AWG explicit proxy_resolver.type=tls overrides default AWG tcp:53 remap", func(t *testing.T) {
		cfg := config.Default()
		cfg.Engine = &config.EngineConfig{Type: config.EngineAWG}
		cfg.DNS.Strategy = "prefer_ipv4"
		cfg.DNS.ProxyResolver = config.ProxyDNSConfig{
			Type:          "tls",
			Address:       "1.1.1.1",
			Port:          853,
			TLSServerName: "cloudflare-dns.com",
		}
		data, err := RenderAWGFrontendWithOptions(cfg, model.Profile{Host: "192.0.2.42", Port: 51820}, RenderOptions{})
		if err != nil {
			t.Fatalf("RenderAWGFrontendWithOptions() error: %v", err)
		}
		if err := vpncore.ValidateSingBoxConfig(data); err != nil {
			t.Fatalf("ValidateSingBoxConfig() refused AWG config: %v", err)
		}
		if err := ValidateDirectDNSContract(data, cfg.DirectResolver()); err != nil {
			t.Fatalf("ValidateDirectDNSContract(AWG) failed: %v", err)
		}
		renderedForSingBoxCheck = append(renderedForSingBoxCheck, data)

		var root map[string]any
		if err := json.Unmarshal(data, &root); err != nil {
			t.Fatal(err)
		}
		dnsObj := root["dns"].(map[string]any)
		if dnsObj["strategy"] != "prefer_ipv4" {
			t.Fatalf("AWG explicit dns.strategy = %v, want prefer_ipv4", dnsObj["strategy"])
		}
		for _, raw := range dnsObj["servers"].([]any) {
			srv := raw.(map[string]any)
			if srv["tag"] == "dns-proxy" {
				if srv["type"] != "tls" || srv["server"] != "1.1.1.1" || srv["server_port"] != float64(853) {
					t.Fatalf("AWG explicit tls dns-proxy = %v", srv)
				}
			}
		}
	})

	t.Run("DoH (type=https) and dns.cache_capacity render cleanly across Xray, VLESS, and AWG backends", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			port         int
			wantPort     float64
			path         string
			wantPath     string
			cacheCap     int
			strategy     string
			wantStrategy string
			xray         bool
		}{
			{"xray transport-only DoH default 443 and /dns-query preserving prefer_ipv4 and default cache", 0, 443, "", "/dns-query", 0, "", "prefer_ipv4", true},
			{"xray default 443 and /dns-query with cache_capacity 4096", 0, 443, "", "/dns-query", 4096, "prefer_ipv4", "prefer_ipv4", true},
			{"vless custom 8443 and /resolve with omitted cache_capacity", 8443, 8443, "/resolve", "/resolve", 0, "ipv4_only", "ipv4_only", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := config.Default()
				cfg.DNS.Strategy = tc.strategy
				cfg.DNS.CacheCapacity = tc.cacheCap
				cfg.DNS.ProxyResolver = config.ProxyDNSConfig{
					Type:          "https",
					Address:       "8.8.4.4",
					Port:          tc.port,
					TLSServerName: "dns.google",
					Path:          tc.path,
				}
				var (
					data []byte
					err  error
				)
				if tc.xray {
					cfg.Engine = &config.EngineConfig{Type: config.EngineXray}
					data, err = RenderXrayFrontendWithOptions(cfg, profile, RenderOptions{})
				} else {
					data, err = RenderWithOptions(cfg, profile, RenderOptions{})
				}
				if err != nil {
					t.Fatalf("render error: %v", err)
				}
				if err := vpncore.ValidateSingBoxConfig(data); err != nil {
					t.Fatalf("ValidateSingBoxConfig() refused DoH config: %v", err)
				}
				if err := ValidateDirectDNSContract(data, cfg.DirectResolver()); err != nil {
					t.Fatalf("ValidateDirectDNSContract() failed: %v", err)
				}
				renderedForSingBoxCheck = append(renderedForSingBoxCheck, data)

				var root map[string]any
				if err := json.Unmarshal(data, &root); err != nil {
					t.Fatal(err)
				}
				dnsObj := root["dns"].(map[string]any)
				if dnsObj["strategy"] != tc.wantStrategy {
					t.Fatalf("dns.strategy = %v, want %s", dnsObj["strategy"], tc.wantStrategy)
				}
				if tc.cacheCap > 0 {
					if dnsObj["cache_capacity"] != float64(tc.cacheCap) {
						t.Fatalf("dns.cache_capacity = %v, want %d", dnsObj["cache_capacity"], tc.cacheCap)
					}
				} else if _, present := dnsObj["cache_capacity"]; present {
					t.Fatalf("dns.cache_capacity should be omitted when 0, got %v", dnsObj["cache_capacity"])
				}
				var proxySrv map[string]any
				for _, raw := range dnsObj["servers"].([]any) {
					srv := raw.(map[string]any)
					if srv["tag"] == "dns-proxy" {
						proxySrv = srv
					}
				}
				if proxySrv == nil {
					t.Fatal("dns-proxy server missing")
				}
				if proxySrv["type"] != "https" || proxySrv["server"] != "8.8.4.4" || proxySrv["server_port"] != tc.wantPort || proxySrv["path"] != tc.wantPath || proxySrv["detour"] != "proxy" {
					t.Fatalf("unexpected DoH dns-proxy server: %v", proxySrv)
				}
				tlsObj, ok := proxySrv["tls"].(map[string]any)
				if !ok || tlsObj["enabled"] != true || tlsObj["server_name"] != "dns.google" {
					t.Fatalf("unexpected DoH tls block: %v", proxySrv["tls"])
				}
			})
		}
	})

	t.Run("renderer enforces loop-free direct-DNS and DoH/cache_capacity invariants even on unvalidated configs", func(t *testing.T) {
		badLocal := config.Default()
		badLocal.DNS.DirectResolver.Type = "local"
		if _, err := RenderWithOptions(badLocal, profile, RenderOptions{}); err == nil {
			t.Fatal("expected RenderWithOptions to refuse direct_resolver.type=local")
		}

		badHost := config.Default()
		badHost.DNS.DirectResolver.Address = "dns.example.invalid"
		if _, err := RenderWithOptions(badHost, profile, RenderOptions{}); err == nil {
			t.Fatal("expected RenderWithOptions to refuse hostname direct_resolver.address")
		}

		badDoHHost := config.Default()
		badDoHHost.DNS.ProxyResolver = config.ProxyDNSConfig{Type: "https", Address: "dns.google", TLSServerName: "dns.google"}
		if _, err := RenderWithOptions(badDoHHost, profile, RenderOptions{}); err == nil {
			t.Fatal("expected RenderWithOptions to refuse bare hostname in https proxy_resolver.address")
		}
		if _, err := RenderXrayFrontendWithOptions(badDoHHost, profile, RenderOptions{}); err == nil {
			t.Fatal("expected RenderXrayFrontendWithOptions to refuse bare hostname in https proxy_resolver.address")
		}

		badDoHLoopback := config.Default()
		badDoHLoopback.DNS.ProxyResolver = config.ProxyDNSConfig{Type: "https", Address: "127.0.0.1", TLSServerName: "dns.google"}
		if _, err := RenderWithOptions(badDoHLoopback, profile, RenderOptions{}); err == nil {
			t.Fatal("expected RenderWithOptions to refuse loopback in https proxy_resolver.address")
		}

		badDoHSNI := config.Default()
		badDoHSNI.DNS.ProxyResolver = config.ProxyDNSConfig{Type: "https", Address: "8.8.4.4"}
		if _, err := RenderWithOptions(badDoHSNI, profile, RenderOptions{}); err == nil {
			t.Fatal("expected RenderWithOptions to refuse https proxy_resolver without tls_server_name")
		}

		badDoHPath := config.Default()
		badDoHPath.DNS.ProxyResolver = config.ProxyDNSConfig{Type: "https", Address: "1.1.1.1", Path: "no-leading-slash"}
		if _, err := RenderWithOptions(badDoHPath, profile, RenderOptions{}); err == nil {
			t.Fatal("expected RenderWithOptions to refuse invalid https path")
		}

		badCacheCap := config.Default()
		badCacheCap.DNS.CacheCapacity = config.MaxDNSCacheCapacity + 1
		if _, err := RenderWithOptions(badCacheCap, profile, RenderOptions{}); err == nil {
			t.Fatal("expected RenderWithOptions to refuse out-of-range dns.cache_capacity")
		}
	})

	if sbBin, lookErr := exec.LookPath("sing-box"); lookErr == nil {
		dir := t.TempDir()
		for i, data := range renderedForSingBoxCheck {
			p := filepath.Join(dir, fmt.Sprintf("cfg-%d.json", i))
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			out, cerr := exec.Command(sbBin, "check", "-c", p).CombinedOutput()
			if cerr != nil {
				t.Fatalf("sing-box check cfg-%d failed: %v\noutput: %s\nconfig:\n%s", i, cerr, string(out), string(data))
			}
		}
	}
}

func findSingBoxBinaryForBehaviorTest() (string, error) {
	if p, err := exec.LookPath("sing-box"); err == nil {
		return p, nil
	}
	for _, candidate := range []string{
		"/opt/homebrew/bin/sing-box",
		"/usr/local/bin/sing-box",
		"/Library/PrivilegedHelperTools/works.relux.vpn-core/bin/sing-box",
	} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", errors.New("sing-box binary not found on PATH or standard install locations")
}

func generateTestDoHCert(t *testing.T, dnsName, ipLiteral string) (caPEM []byte, leaf tls.Certificate) {
	t.Helper()
	now := time.Now().Add(-time.Hour)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "wave-tun-test-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP(ipLiteral)},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})
	cert, err := tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, cert
}

func encodeDNSQueryA(id uint16, name string) []byte {
	var buf bytes.Buffer
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	hdr[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf.Write(hdr)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	buf.Write([]byte{0x00, 0x01, 0x00, 0x01}) // QTYPE=A, QCLASS=IN
	return buf.Bytes()
}

func buildDNSWireResponse(req []byte, ip [4]byte) ([]byte, error) {
	if len(req) < 12 {
		return nil, errors.New("short dns query")
	}
	pos := 12
	for pos < len(req) {
		l := int(req[pos])
		pos++
		if l == 0 {
			break
		}
		if pos+l > len(req) {
			return nil, errors.New("truncated dns qname")
		}
		pos += l
	}
	if pos+4 > len(req) {
		return nil, errors.New("truncated dns question")
	}
	qtype := binary.BigEndian.Uint16(req[pos : pos+2])
	qclass := binary.BigEndian.Uint16(req[pos+2 : pos+4])
	qEnd := pos + 4

	var resp bytes.Buffer
	hdr := make([]byte, 12)
	copy(hdr[0:2], req[0:2])
	hdr[2] = 0x80 | (req[2] & 0x01) // QR=1, preserve RD
	hdr[3] = 0x80                   // RA=1, NOERROR
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	if qtype == 1 && qclass == 1 {
		binary.BigEndian.PutUint16(hdr[6:8], 1)
	}
	resp.Write(hdr)
	resp.Write(req[12:qEnd])
	if qtype == 1 && qclass == 1 {
		resp.Write([]byte{
			0xc0, 0x0c, // pointer to QNAME at offset 12
			0x00, 0x01, // TYPE A
			0x00, 0x01, // CLASS IN
			0x00, 0x00, 0x00, 0x3c, // TTL 60
			0x00, 0x04, // RDLENGTH 4
			ip[0], ip[1], ip[2], ip[3],
		})
	}
	return resp.Bytes(), nil
}

func sendLoopbackDNSQuery(addr string, id uint16, name string, timeout time.Duration) error {
	conn, err := net.DialTimeout("udp4", addr, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := encodeDNSQueryA(id, name)
	if _, err := conn.Write(req); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if n < 12 || binary.BigEndian.Uint16(buf[0:2]) != id {
		return fmt.Errorf("unexpected DNS reply length=%d id=%d want=%d", n, binary.BigEndian.Uint16(buf[0:2]), id)
	}
	if rcode := buf[3] & 0x0f; rcode != 0 {
		return fmt.Errorf("unexpected DNS rcode=%d for %s", rcode, name)
	}
	if ancount := binary.BigEndian.Uint16(buf[6:8]); ancount < 1 {
		return fmt.Errorf("expected at least 1 A answer for %s, got 0", name)
	}
	return nil
}

func TestSingBoxLoopbackDoHHTTP2MultiplexingAndStallRecovery(t *testing.T) {
	sbBin, err := findSingBoxBinaryForBehaviorTest()
	if err != nil {
		if os.Getenv("WAVE_TUN_REQUIRE_SINGBOX_BEHAVIOR") == "1" {
			t.Fatalf("WAVE_TUN_REQUIRE_SINGBOX_BEHAVIOR=1 set but %v", err)
		}
		t.Skipf("skipping real sing-box loopback DoH behavioral test: %v", err)
	}

	const (
		dohIP   = "192.0.2.53"
		dohHost = "doh.example.test"
		dohPort = 443
	)
	caPEM, leafCert := generateTestDoHCert(t, dohHost, dohIP)
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Start local loopback TLS HTTP/2 DoH server tracking per-connection overlapping streams.
	type connIDKey struct{}
	var (
		nextConnID         atomic.Uint64
		connMu             sync.Mutex
		inflightByConn     = map[uint64]int{}
		maxInflightPerConn atomic.Int64
		nonH2Seen          atomic.Int64
		totalDoHReqs       atomic.Int64
		handlerDelayMs     atomic.Int64
	)
	handlerDelayMs.Store(45)

	dohLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dohLn.Close()

	dohServer := &http.Server{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{leafCert},
			NextProtos:   []string{"h2"},
		},
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, connIDKey{}, nextConnID.Add(1))
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/dns-query" {
				http.NotFound(w, r)
				return
			}
			if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.NegotiatedProtocol != "h2" {
				nonH2Seen.Add(1)
			}
			cid, _ := r.Context().Value(connIDKey{}).(uint64)
			connMu.Lock()
			inflightByConn[cid]++
			cur := int64(inflightByConn[cid])
			connMu.Unlock()
			for {
				prev := maxInflightPerConn.Load()
				if cur <= prev || maxInflightPerConn.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer func() {
				connMu.Lock()
				inflightByConn[cid]--
				connMu.Unlock()
			}()

			var reqWire []byte
			var readErr error
			switch r.Method {
			case http.MethodPost:
				reqWire, readErr = io.ReadAll(io.LimitReader(r.Body, 4096))
			case http.MethodGet:
				reqWire, readErr = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
			default:
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if readErr != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if d := handlerDelayMs.Load(); d > 0 {
				time.Sleep(time.Duration(d) * time.Millisecond)
			}
			idx := byte(totalDoHReqs.Add(1)%250) + 1
			respWire, rerr := buildDNSWireResponse(reqWire, [4]byte{198, 51, 100, idx})
			if rerr != nil {
				http.Error(w, "bad dns", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(respWire)
		}),
	}
	go func() { _ = dohServer.ServeTLS(dohLn, "", "") }()
	defer dohServer.Close()

	// Start fake SOCKS5 proxy strictly allowing ONLY 192.0.2.53:443 -> local dohLn.
	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	var (
		socksDials  atomic.Int64
		badTarget   atomic.Int64
		activeMu    sync.Mutex
		activeConns = map[net.Conn]struct{}{}
		socksStopCh = make(chan struct{})
	)
	trackConn := func(c net.Conn) {
		activeMu.Lock()
		activeConns[c] = struct{}{}
		activeMu.Unlock()
	}
	untrackConn := func(c net.Conn) {
		activeMu.Lock()
		delete(activeConns, c)
		activeMu.Unlock()
	}
	dropAllSocksConns := func() {
		activeMu.Lock()
		for c := range activeConns {
			_ = c.Close()
			delete(activeConns, c)
		}
		activeMu.Unlock()
	}
	go func() {
		for {
			clientConn, aerr := socksLn.Accept()
			if aerr != nil {
				select {
				case <-socksStopCh:
					return
				default:
					return
				}
			}
			go func(c net.Conn) {
				trackConn(c)
				defer func() {
					untrackConn(c)
					_ = c.Close()
				}()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 || req[1] != 0x01 || req[3] != 0x01 {
					badTarget.Add(1)
					return
				}
				addrPort := make([]byte, 6)
				if _, err := io.ReadFull(c, addrPort); err != nil {
					return
				}
				dstIP := net.IP(addrPort[:4]).String()
				dstPort := int(binary.BigEndian.Uint16(addrPort[4:6]))
				if dstIP != dohIP || dstPort != dohPort {
					badTarget.Add(1)
					_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				socksDials.Add(1)
				up, derr := net.DialTimeout("tcp4", dohLn.Addr().String(), 2*time.Second)
				if derr != nil {
					_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				trackConn(up)
				defer func() {
					untrackConn(up)
					_ = up.Close()
				}()
				if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, c)
					_ = up.Close()
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(c, up)
					_ = c.Close()
				}()
				wg.Wait()
			}(clientConn)
		}
	}()
	defer func() {
		close(socksStopCh)
		_ = socksLn.Close()
		dropAllSocksConns()
	}()

	// Render a production Xray frontend config with RFC 5737 DoH proxy_resolver and validate it.
	socksPort := socksLn.Addr().(*net.TCPAddr).Port
	cfg := config.Default()
	cfg.Engine = &config.EngineConfig{
		Type: config.EngineXray,
		Xray: &config.XrayEngineConfig{
			SocksListen: "127.0.0.1",
			SocksPort:   socksPort,
		},
	}
	cfg.DNS.CacheCapacity = 4096
	cfg.DNS.ProxyResolver = config.ProxyDNSConfig{
		Type:          "https",
		Address:       dohIP,
		Port:          dohPort,
		TLSServerName: dohHost,
		Path:          "/dns-query",
	}
	profile := model.Profile{
		ID:       "doh-behavior",
		Name:     "DoH Behavior",
		Protocol: "vless",
		UUID:     "00000000-0000-0000-0000-000000000002",
		Host:     "203.0.113.77",
		Port:     443,
		Network:  "tcp",
		Security: "tls",
	}
	rendered, err := RenderXrayFrontendWithOptions(cfg, profile, RenderOptions{})
	if err != nil {
		t.Fatalf("RenderXrayFrontendWithOptions() error: %v", err)
	}
	if err := vpncore.ValidateSingBoxConfig(rendered); err != nil {
		t.Fatalf("ValidateSingBoxConfig() error: %v", err)
	}
	if err := ValidateDirectDNSContract(rendered, cfg.DirectResolver()); err != nil {
		t.Fatalf("ValidateDirectDNSContract() error: %v", err)
	}

	// Extract rendered dns + outbounds into a rootless loopback UDP harness with test CA.
	var root map[string]any
	if err := json.Unmarshal(rendered, &root); err != nil {
		t.Fatal(err)
	}
	dnsObj := root["dns"].(map[string]any)
	for _, raw := range dnsObj["servers"].([]any) {
		srv := raw.(map[string]any)
		if srv["tag"] == "dns-proxy" {
			tlsObj := srv["tls"].(map[string]any)
			tlsObj["certificate_path"] = caPath
		}
	}

	udpProbe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpPort := udpProbe.LocalAddr().(*net.UDPAddr).Port
	_ = udpProbe.Close()

	routeObj := map[string]any{
		"rules": []any{
			map[string]any{"inbound": []any{"dns-in"}, "action": "hijack-dns"},
		},
		"final":                   "direct",
		"default_domain_resolver": map[string]any{"server": "dns-direct"},
	}
	if origRoute, ok := root["route"].(map[string]any); ok {
		if rs, hasRS := origRoute["rule_set"]; hasRS {
			routeObj["rule_set"] = rs
		}
	}
	harness := map[string]any{
		"log": map[string]any{"level": "warn"},
		"dns": dnsObj,
		"inbounds": []any{
			map[string]any{
				"type":             "direct",
				"tag":              "dns-in",
				"listen":           "127.0.0.1",
				"listen_port":      udpPort,
				"override_address": dohIP,
				"override_port":    53,
			},
		},
		"outbounds": root["outbounds"],
		"route":     routeObj,
	}
	harnessBytes, err := json.MarshalIndent(harness, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	harnessPath := filepath.Join(dir, "singbox-doh-harness.json")
	if err := os.WriteFile(harnessPath, harnessBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sbBin, "run", "-c", harnessPath)
	var sbOutMu sync.Mutex
	var sbOutBuf bytes.Buffer
	sbOutWriter := lockedWriter{mu: &sbOutMu, buf: &sbOutBuf}
	sbOutStr := func() string {
		sbOutMu.Lock()
		defer sbOutMu.Unlock()
		return sbOutBuf.String()
	}
	cmd.Stdout = sbOutWriter
	cmd.Stderr = sbOutWriter
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start sing-box: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	dnsAddr := fmt.Sprintf("127.0.0.1:%d", udpPort)
	ready := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if err := sendLoopbackDNSQuery(dnsAddr, 1, "ready.burst.example.test", 250*time.Millisecond); err == nil {
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("sing-box loopback DoH harness did not become ready; output:\n%s", sbOutStr())
	}

	// Phase 1: 40 concurrent distinct uncached queries -> single H2 connection multiplexing.
	const burstN = 40
	errCh := make(chan error, burstN)
	var burstWG sync.WaitGroup
	for i := 0; i < burstN; i++ {
		burstWG.Add(1)
		go func(idx int) {
			defer burstWG.Done()
			name := fmt.Sprintf("q%02d.burst.example.test", idx)
			errCh <- sendLoopbackDNSQuery(dnsAddr, uint16(100+idx), name, 5*time.Second)
		}(i)
	}
	burstWG.Wait()
	close(errCh)
	for qerr := range errCh {
		if qerr != nil {
			t.Fatalf("DoH burst query failed: %v\nsing-box output:\n%s", qerr, sbOutStr())
		}
	}
	burstDials := socksDials.Load()
	if badTarget.Load() != 0 {
		t.Fatalf("unexpected non-RFC5737 SOCKS5 target attempts: %d", badTarget.Load())
	}
	if nonH2Seen.Load() != 0 {
		t.Fatalf("expected strictly HTTP/2 (ALPN h2) on all DoH requests, saw %d non-h2", nonH2Seen.Load())
	}
	if peak := maxInflightPerConn.Load(); peak < 4 {
		t.Fatalf("expected per-connection HTTP/2 stream multiplexing >= 4, got peak=%d (dials=%d)", peak, burstDials)
	}
	if burstDials > 2 {
		t.Fatalf("expected DoH burst to multiplex over <= 2 TCP/TLS dials, got %d", burstDials)
	}

	// Phase 2: Abruptly drop active upstream SOCKS5 connections -> verify bounded recovery.
	handlerDelayMs.Store(5)
	dialsBeforeRecovery := socksDials.Load()
	dropAllSocksConns()
	time.Sleep(50 * time.Millisecond)

	const recoverN = 10
	recErrCh := make(chan error, recoverN)
	var recWG sync.WaitGroup
	for i := 0; i < recoverN; i++ {
		recWG.Add(1)
		go func(idx int) {
			defer recWG.Done()
			name := fmt.Sprintf("r%02d.recover.example.test", idx)
			// Retry once if the first packet races the abrupt TCP RST.
			err := sendLoopbackDNSQuery(dnsAddr, uint16(200+idx), name, 3*time.Second)
			if err != nil {
				err = sendLoopbackDNSQuery(dnsAddr, uint16(300+idx), name, 3*time.Second)
			}
			recErrCh <- err
		}(i)
	}
	recWG.Wait()
	close(recErrCh)
	for qerr := range recErrCh {
		if qerr != nil {
			t.Fatalf("DoH post-stall recovery query failed: %v\nsing-box output:\n%s", qerr, sbOutStr())
		}
	}
	recoveryDials := socksDials.Load() - dialsBeforeRecovery
	if recoveryDials > 2 {
		t.Fatalf("expected bounded post-stall recovery dials <= 2, got %d", recoveryDials)
	}
	t.Logf("loopback sing-box H2 DoH verified: burst=%d/%d alpn=h2 peak_streams_per_conn=%d burst_dials=%d recovery=%d/%d recovery_dials=%d",
		burstN, burstN, maxInflightPerConn.Load(), burstDials, recoverN, recoverN, recoveryDials)
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
