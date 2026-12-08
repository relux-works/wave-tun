package xray

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
)

func TestRenderPreservesVLESSPQEncryptionAndRealityOptions(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.Engine = &config.EngineConfig{
		Type: config.EngineXray,
		Xray: &config.XrayEngineConfig{
			SocksListen: "127.0.0.1",
			SocksPort:   21808,
		},
	}
	profile := model.Profile{
		UUID:        "00000000-0000-0000-0000-000000000000",
		Host:        "sneakypeaky.fyi",
		Port:        443,
		Network:     "tcp",
		Security:    "reality",
		SNI:         "www.apple.com",
		Fingerprint: "chrome",
		PublicKey:   "pubkey",
		ShortID:     "abcd",
		Encryption:  "mlkem768x25519plus.native.0rtt.example",
		SpiderX:     "/TK5",
		Flow:        "xtls-rprx-vision-udp443",
	}

	data, err := Render(cfg, profile)
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}

	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	inbounds := root["inbounds"].([]any)
	socks := inbounds[0].(map[string]any)
	if got, want := socks["protocol"], "socks"; got != want {
		t.Fatalf("inbound.protocol = %#v, want %#v", got, want)
	}
	if got, want := socks["port"], float64(21808); got != want {
		t.Fatalf("inbound.port = %#v, want %#v", got, want)
	}

	outbounds := root["outbounds"].([]any)
	proxy := outbounds[0].(map[string]any)
	settings := proxy["settings"].(map[string]any)
	vnext := settings["vnext"].([]any)[0].(map[string]any)
	users := vnext["users"].([]any)
	user := users[0].(map[string]any)
	if got, want := user["encryption"], "mlkem768x25519plus.native.0rtt.example"; got != want {
		t.Fatalf("user.encryption = %#v, want %#v", got, want)
	}
	// This proves sing-box compatibility normalization does not alter the
	// Xray-specific client flow emitted by the Xray renderer.
	if got, want := user["flow"], "xtls-rprx-vision-udp443"; got != want {
		t.Fatalf("user.flow = %#v, want %#v", got, want)
	}

	stream := proxy["streamSettings"].(map[string]any)
	if got, want := stream["security"], "reality"; got != want {
		t.Fatalf("stream.security = %#v, want %#v", got, want)
	}
	reality := stream["realitySettings"].(map[string]any)
	if got, want := reality["serverName"], "www.apple.com"; got != want {
		t.Fatalf("reality.serverName = %#v, want %#v", got, want)
	}
	if got, want := reality["publicKey"], "pubkey"; got != want {
		t.Fatalf("reality.publicKey = %#v, want %#v", got, want)
	}
	if got, want := reality["shortId"], "abcd"; got != want {
		t.Fatalf("reality.shortId = %#v, want %#v", got, want)
	}
	if got, want := reality["spiderX"], "/TK5"; got != want {
		t.Fatalf("reality.spiderX = %#v, want %#v", got, want)
	}
}

func TestRenderXHTTPWithRealityTLSAndNone(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.Engine = &config.EngineConfig{
		Type: config.EngineXray,
		Xray: &config.XrayEngineConfig{
			SocksListen: "127.0.0.1",
			SocksPort:   21808,
		},
	}

	t.Run("reality_full_xhttp_extra", func(t *testing.T) {
		t.Parallel()
		profile := model.Profile{
			UUID:        "11111111-1111-1111-1111-111111111111",
			Host:        "203.0.113.77",
			Port:        443,
			Network:     "xhttp",
			Security:    "reality",
			SNI:         "example.com",
			Fingerprint: "chrome",
			PublicKey:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			ShortID:     "0123456789abcdef",
			SpiderX:     "/",
			XHTTPHost:   "cdn.example.com",
			XHTTPPath:   "/xhttp-api",
			XHTTPMode:   "auto",
			XHTTPExtra:  `{"headers":{"accept-encoding":"gzip, deflate, br","accept-language":"en-US,en;q=0.9","cache-control":"no-cache"},"mode":"auto","xPaddingBytes":"100-1000"}`,
		}
		data, err := Render(cfg, profile)
		if err != nil {
			t.Fatalf("Render(xhttp+reality) error = %v", err)
		}
		var root map[string]any
		if err := json.Unmarshal(data, &root); err != nil {
			t.Fatalf("json.Unmarshal() error = %v", err)
		}
		proxy := root["outbounds"].([]any)[0].(map[string]any)
		stream := proxy["streamSettings"].(map[string]any)
		if got, want := stream["network"], "xhttp"; got != want {
			t.Fatalf("stream.network = %#v, want %q", got, want)
		}
		xhttp := stream["xhttpSettings"].(map[string]any)
		if got, want := xhttp["host"], "cdn.example.com"; got != want {
			t.Fatalf("xhttp.host = %#v, want %q", got, want)
		}
		if got, want := xhttp["path"], "/xhttp-api"; got != want {
			t.Fatalf("xhttp.path = %#v, want %q", got, want)
		}
		if got, want := xhttp["mode"], "auto"; got != want {
			t.Fatalf("xhttp.mode = %#v, want %q", got, want)
		}
		extra := xhttp["extra"].(map[string]any)
		if got, want := extra["xPaddingBytes"], "100-1000"; got != want {
			t.Fatalf("xhttp.extra.xPaddingBytes = %#v, want %q", got, want)
		}
		headers := extra["headers"].(map[string]any)
		if got, want := headers["cache-control"], "no-cache"; got != want {
			t.Fatalf("xhttp.extra.headers.cache-control = %#v, want %q", got, want)
		}
		if got, want := stream["security"], "reality"; got != want {
			t.Fatalf("stream.security = %#v, want %q", got, want)
		}
		reality := stream["realitySettings"].(map[string]any)
		if got, want := reality["serverName"], "example.com"; got != want {
			t.Fatalf("reality.serverName = %#v, want %q", got, want)
		}
		if got, want := reality["spiderX"], "/"; got != want {
			t.Fatalf("reality.spiderX = %#v, want %q", got, want)
		}
	})

	t.Run("tls_and_none_and_query_fallback", func(t *testing.T) {
		t.Parallel()
		tlsProfile := model.Profile{
			UUID:        "11111111-1111-1111-1111-111111111111",
			Host:        "example.com",
			Port:        443,
			Network:     "XHTTP",
			Security:    "tls",
			SNI:         "example.com",
			Fingerprint: "firefox",
			Query: map[string]string{
				"host": "edge.example.com",
				"path": "/stream",
				"mode": "packet-up",
			},
		}
		data, err := Render(cfg, tlsProfile)
		if err != nil {
			t.Fatalf("Render(xhttp+tls) error = %v", err)
		}
		var root map[string]any
		if err := json.Unmarshal(data, &root); err != nil {
			t.Fatalf("json.Unmarshal() error = %v", err)
		}
		stream := root["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)
		if got, want := stream["network"], "xhttp"; got != want {
			t.Fatalf("stream.network = %#v, want %q", got, want)
		}
		if got, want := stream["security"], "tls"; got != want {
			t.Fatalf("stream.security = %#v, want %q", got, want)
		}
		xhttp := stream["xhttpSettings"].(map[string]any)
		if got, want := xhttp["host"], "edge.example.com"; got != want {
			t.Fatalf("xhttp.host fallback = %#v, want %q", got, want)
		}
		if _, hasExtra := xhttp["extra"]; hasExtra {
			t.Fatalf("xhttp.extra unexpectedly set when empty: %#v", xhttp["extra"])
		}

		noneProfile := model.Profile{
			UUID:      "11111111-1111-1111-1111-111111111111",
			Host:      "203.0.113.77",
			Port:      80,
			Network:   "xhttp",
			Security:  "none",
			XHTTPPath: "/plain",
		}
		noneData, err := Render(cfg, noneProfile)
		if err != nil {
			t.Fatalf("Render(xhttp+none) error = %v", err)
		}
		var noneRoot map[string]any
		if err := json.Unmarshal(noneData, &noneRoot); err != nil {
			t.Fatalf("json.Unmarshal() error = %v", err)
		}
		noneStream := noneRoot["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)
		if _, hasSec := noneStream["security"]; hasSec {
			t.Fatalf("stream.security unexpectedly set for none: %#v", noneStream["security"])
		}
	})
}

func TestRenderXHTTPRejectsMalformedExtraJSONAndUnsupportedNetwork(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.Engine = &config.EngineConfig{
		Type: config.EngineXray,
		Xray: &config.XrayEngineConfig{SocksListen: "127.0.0.1", SocksPort: 21808},
	}

	for _, badExtra := range []string{`{broken`, `["not-object"]`, `"scalar"`, `null`, `{}{}`} {
		profile := model.Profile{
			UUID:       "11111111-1111-1111-1111-111111111111",
			Host:       "203.0.113.77",
			Port:       443,
			Network:    "xhttp",
			Security:   "reality",
			XHTTPExtra: badExtra,
		}
		if _, err := Render(cfg, profile); err == nil || !strings.Contains(err.Error(), "xhttp extra") {
			t.Fatalf("Render(extra=%q) error = %v, want xhttp extra error", badExtra, err)
		}
	}

	if _, err := Render(cfg, model.Profile{
		UUID:    "11111111-1111-1111-1111-111111111111",
		Host:    "203.0.113.77",
		Port:    443,
		Network: "ws",
	}); err == nil {
		t.Fatal("Render(network=ws) = nil error, want unsupported network error")
	}
}
