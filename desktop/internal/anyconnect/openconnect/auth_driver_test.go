package openconnect

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnectcfg"
)

func referencePythonDriverPath(t *testing.T) string {
	t.Helper()
	path := filepath.Join("..", "..", "..", "..", "examples", "auth-drivers", "custom-auth-example.py")
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatalf("Abs(%q) error = %v", path, err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("reference driver missing at %s: %v", abs, err)
	}
	return abs
}

func TestAuthDriverV1ReferenceExampleSSOBrowserAndFullSession(t *testing.T) {
	t.Parallel()
	driverPath := referencePythonDriverPath(t)

	t.Run("sso_browser", func(t *testing.T) {
		t.Parallel()
		var stderrLog bytes.Buffer
		resp, err := RunAuthDriver(context.Background(), openconnectcfg.AuthDriverConfig{
			Command: driverPath,
			Mode:    openconnectcfg.AuthDriverModeSSOBrowser,
			Timeout: "15s",
			Config: map[string]any{
				"static_token": "sso-token-synthetic-123",
			},
		}, AuthDriverRequest{
			Mode:         openconnectcfg.AuthDriverModeSSOBrowser,
			ServerURL:    "https://vpn.example.com/outside",
			ProtocolName: openconnectcfg.ProtocolAnyConnect,
			SSOLoginURL:  "https://idp.example.com/saml/login?req=1",
			ClientMimicry: AuthDriverClientMimicry{
				UserAgent: "CustomClient/2.0",
				OS:        "mac-intel",
			},
			Credentials: AuthDriverCredentials{
				Username:   "operator@example.com",
				Password:   "super-secret-password",
				TOTPSecret: "JBSWY3DPEHPK3PXP",
			},
		}, &stderrLog, nil)
		if err != nil {
			t.Fatalf("RunAuthDriver(sso_browser) error = %v", err)
		}
		if resp.Protocol != AuthDriverProtocolV1 || !resp.OK || resp.Kind != AuthDriverKindSSOToken || resp.Token != "sso-token-synthetic-123" {
			t.Fatalf("unexpected sso_browser response: %+v", resp)
		}
		if strings.Contains(stderrLog.String(), "super-secret-password") || strings.Contains(stderrLog.String(), "JBSWY3DPEHPK3PXP") {
			t.Fatalf("secrets leaked to log output: %s", stderrLog.String())
		}
	})

	t.Run("full_session_with_protocol_and_server_cert", func(t *testing.T) {
		t.Parallel()
		auth, err := authenticate("vpn.example.com/portal", ConnectOptions{
			Protocol: openconnectcfg.ProtocolGP,
			ClientMimicry: ClientMimicry{
				UserAgent:     "GlobalProtect/6.0",
				OS:            "mac-intel",
				LocalHostname: "workstation-1",
			},
			AuthDriver: openconnectcfg.AuthDriverConfig{
				Command: driverPath,
				Mode:    openconnectcfg.AuthDriverModeFullSession,
				Timeout: "15s",
				Config: map[string]any{
					"static_cookie":      "gp-cookie-synthetic-456",
					"static_host":        "gw.example.com",
					"static_server_cert": "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				},
			},
		}, "/opt/homebrew/bin/openconnect", nil, nil)
		if err != nil {
			t.Fatalf("authenticate(full_session) error = %v", err)
		}
		if auth.Cookie != "gp-cookie-synthetic-456" || auth.Host != "gw.example.com" || auth.Protocol != "gp" {
			t.Fatalf("unexpected authResult: %+v", auth)
		}
		if auth.Fingerprint != "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
			t.Fatalf("Fingerprint = %q, want pin-sha256", auth.Fingerprint)
		}
		typedReq := typedOpenConnectStartRequest(auth, "/tmp/vpnc-script", "/tmp/oc.pid", ClientMimicry{UserAgent: "GlobalProtect/6.0"})
		if typedReq.Protocol != "gp" || typedReq.UserAgent != "GlobalProtect/6.0" || typedReq.ServerCert != auth.Fingerprint {
			t.Fatalf("typedOpenConnectStartRequest = %+v", typedReq)
		}
	})
}

func TestAuthDriverV1ZeroSecretsInArgvAndEnv(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	driverPath := filepath.Join(dir, "audit-driver.py")
	script := `#!/usr/bin/env python3
import json, os, sys
raw = sys.stdin.read()
req = json.loads(raw)
secrets = [
    req["credentials"]["password"],
    req["credentials"]["totp_secret"],
    req["preset_cookies"][0]["value"],
]
joined_argv = " ".join(sys.argv)
joined_env = " ".join(f"{k}={v}" for k, v in os.environ.items())
for s in secrets:
    if s in joined_argv:
        sys.stderr.write("LEAK_IN_ARGV\n")
        raise SystemExit(9)
    if s in joined_env:
        sys.stderr.write("LEAK_IN_ENV\n")
        raise SystemExit(10)
if req["client_mimicry"]["user_agent"] != "CustomMimic/9.9":
    raise SystemExit(11)
if req["driver_config"]["selectors"]["username"] != ["#custom-user"]:
    raise SystemExit(12)
print(json.dumps({
    "protocol": "wave-tun-auth-provider/v1",
    "ok": True,
    "kind": "sso_token",
    "token": "clean-sso-token",
    "cookie_name": "acSamlv2Token",
    "host": "vpn.example.com",
}))
`
	if err := os.WriteFile(driverPath, []byte(script), 0o755); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	resp, err := RunAuthDriver(context.Background(), openconnectcfg.AuthDriverConfig{
		Command: driverPath,
		Args:    []string{"--static-flag", "non-secret"},
		Mode:    openconnectcfg.AuthDriverModeSSOBrowser,
		Timeout: "15s",
		Config: map[string]any{
			"selectors": map[string]any{"username": []string{"#custom-user"}},
		},
	}, AuthDriverRequest{
		Mode:          openconnectcfg.AuthDriverModeSSOBrowser,
		ServerURL:     "https://vpn.example.com/outside",
		ProtocolName:  openconnectcfg.ProtocolAnyConnect,
		SSOLoginURL:   "https://idp.example.com/saml",
		ClientMimicry: AuthDriverClientMimicry{UserAgent: "CustomMimic/9.9"},
		Credentials: AuthDriverCredentials{
			Username:   "operator@example.com",
			Password:   "TOP_SECRET_PASSWORD_9876",
			TOTPSecret: "TOP_SECRET_TOTP_BASE32_XYZ",
		},
		PresetCookies: []vpnAuthCookie{
			{Name: "sdesktop", Value: "TOP_SECRET_PRESET_COOKIE_4321", Domain: "vpn.example.com", Path: "/"},
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("RunAuthDriver(zero-argv-env-audit) error = %v", err)
	}
	if resp.Token != "clean-sso-token" {
		t.Fatalf("Token = %q, want clean-sso-token", resp.Token)
	}
}

func TestAuthDriverV1RefusalMatrix(t *testing.T) {
	t.Parallel()
	driverPath := referencePythonDriverPath(t)

	t.Run("not_found", func(t *testing.T) {
		t.Parallel()
		_, err := RunAuthDriver(context.Background(), openconnectcfg.AuthDriverConfig{
			Command: filepath.Join(t.TempDir(), "does-not-exist"),
		}, AuthDriverRequest{ServerURL: "https://vpn.example.com", SSOLoginURL: "https://idp.example.com"}, nil, nil)
		if !IsAuthDriverRefusal(err, CodeAuthDriverNotFound) {
			t.Fatalf("err = %v, want %s", err, CodeAuthDriverNotFound)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_, err := RunAuthDriver(ctx, openconnectcfg.AuthDriverConfig{
			Command: driverPath,
			Timeout: "5s",
			Config:  map[string]any{"simulate": "sleep", "sleep_seconds": 5},
		}, AuthDriverRequest{
			Mode:        openconnectcfg.AuthDriverModeSSOBrowser,
			ServerURL:   "https://vpn.example.com",
			SSOLoginURL: "https://idp.example.com",
		}, nil, nil)
		if !IsAuthDriverRefusal(err, CodeAuthDriverTimeout) {
			t.Fatalf("err = %v, want %s", err, CodeAuthDriverTimeout)
		}
	})

	for _, tc := range []struct {
		name     string
		simulate string
		wantCode string
	}{
		{"malformed_json", "malformed_json", CodeAuthDriverInvalidResponse},
		{"oversized_stdout", "oversized", CodeAuthDriverInvalidResponse},
		{"wrong_kind", "wrong_kind", CodeAuthDriverInvalidResponse},
		{"unsupported_protocol", "bad_protocol", CodeAuthDriverUnsupportedProtocol},
		{"driver_failed", "fail", CodeAuthDriverFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := RunAuthDriver(context.Background(), openconnectcfg.AuthDriverConfig{
				Command: driverPath,
				Timeout: "15s",
				Config:  map[string]any{"simulate": tc.simulate},
			}, AuthDriverRequest{
				Mode:        openconnectcfg.AuthDriverModeSSOBrowser,
				ServerURL:   "https://vpn.example.com",
				SSOLoginURL: "https://idp.example.com",
			}, nil, nil)
			if !IsAuthDriverRefusal(err, tc.wantCode) {
				t.Fatalf("simulate=%s err = %v, want %s", tc.simulate, err, tc.wantCode)
			}
		})
	}
}

func TestOpenConnectConfigDrivenProtocolCSDAndProfileScanDirs(t *testing.T) {
	t.Parallel()

	// Closed protocol allowlist + preview propagation.
	for _, proto := range openconnectcfg.AllowedProtocols {
		if err := openconnectcfg.ValidateProtocol(proto); err != nil {
			t.Fatalf("ValidateProtocol(%q) error = %v", proto, err)
		}
		preview := buildOpenConnectCommandPreviewWithProtocol(
			"/opt/homebrew/bin/openconnect",
			"vpn.example.com/outside",
			proto,
			"/tmp/script",
			"/tmp/oc.pid",
			PrivilegedModeHelper,
			ClientMimicry{UserAgent: "CustomAgent/1.0", OS: "mac-intel"},
		)
		if !slices.Contains(preview, "--protocol="+proto) {
			t.Fatalf("preview missing --protocol=%s: %v", proto, preview)
		}
		if !slices.Contains(preview, "--useragent=CustomAgent/1.0") {
			t.Fatalf("preview missing custom user-agent: %v", preview)
		}
	}
	if err := openconnectcfg.ValidateProtocol("invalid-proto"); err == nil {
		t.Fatal("ValidateProtocol(invalid-proto) = nil, want error")
	}

	// DefaultProfileSearchPaths must NOT include ~/Downloads/cisco-anyconnect-profiles/profiles.
	defaults := DefaultProfileSearchPaths("/Users/operator")
	for _, p := range defaults {
		if strings.Contains(p, "Downloads") {
			t.Fatalf("DefaultProfileSearchPaths leaked Downloads path: %v", defaults)
		}
	}
	custom := ProfileSearchPaths("/Users/operator", []string{"~/custom-profiles"})
	if !slices.Contains(custom, "/Users/operator/custom-profiles") {
		t.Fatalf("ProfileSearchPaths missing configured dir: %v", custom)
	}

	// CSD mode disabled vs wrapper.
	if err := (openconnectcfg.CSDConfig{Mode: openconnectcfg.CSDModeWrapper}).Validate(); err == nil {
		t.Fatal("CSD wrapper mode without wrapper path accepted")
	}
	helperSpecDisabled, err := prepareOpenConnectAuthHelpers("/nonexistent/openconnect", "vpn.example.com", ConnectOptions{
		Auth: "password",
		CSD:  openconnectcfg.CSDConfig{Mode: openconnectcfg.CSDModeDisabled},
	}, nil)
	if err != nil {
		t.Fatalf("prepareOpenConnectAuthHelpers(disabled) error = %v", err)
	}
	if slices.Contains(helperSpecDisabled.Args, "--csd-wrapper") {
		t.Fatalf("disabled CSD still attached --csd-wrapper: %v", helperSpecDisabled.Args)
	}

	wrapperPath := filepath.Join(t.TempDir(), "custom-csd.sh")
	helperSpecWrapper, err := prepareOpenConnectAuthHelpers("/nonexistent/openconnect", "vpn.example.com", ConnectOptions{
		Auth: "password",
		CSD:  openconnectcfg.CSDConfig{Mode: openconnectcfg.CSDModeWrapper, Wrapper: wrapperPath},
	}, nil)
	if err != nil {
		t.Fatalf("prepareOpenConnectAuthHelpers(wrapper) error = %v", err)
	}
	if helperSpecWrapper.Cleanup != nil {
		defer helperSpecWrapper.Cleanup()
	}
	if !slices.Contains(helperSpecWrapper.Args, "--csd-wrapper") || !slices.Contains(helperSpecWrapper.Args, wrapperPath) {
		t.Fatalf("wrapper CSD missing configured wrapper %s: %v", wrapperPath, helperSpecWrapper.Args)
	}
}
