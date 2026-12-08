package openconnect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnectcfg"
)

const (
	AuthDriverProtocolV1      = "wave-tun-auth-provider/v1"
	AuthDriverMaxPayloadBytes = 256 * 1024

	AuthDriverKindSSOToken          = "sso_token"
	AuthDriverKindOpenConnectCookie = "openconnect_cookie"

	CodeAuthDriverNotFound            = "AUTH_DRIVER_NOT_FOUND"
	CodeAuthDriverTimeout             = "AUTH_DRIVER_TIMEOUT"
	CodeAuthDriverInvalidResponse     = "AUTH_DRIVER_INVALID_RESPONSE"
	CodeAuthDriverFailed              = "AUTH_DRIVER_FAILED"
	CodeAuthDriverUnsupportedProtocol = "AUTH_DRIVER_UNSUPPORTED_PROTOCOL"
)

// AuthDriverError carries a closed SPEC-008 refusal code without leaking secrets.
type AuthDriverError struct {
	Code       string
	DriverCode string
	Message    string
	Cause      error
}

func (e *AuthDriverError) Error() string {
	if e == nil {
		return ""
	}
	if e.DriverCode != "" && e.Message != "" {
		return fmt.Sprintf("%s (%s): %s", e.Code, e.DriverCode, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", e.Code, e.Cause)
	}
	return e.Code
}

func (e *AuthDriverError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func IsAuthDriverRefusal(err error, code string) bool {
	var target *AuthDriverError
	return errors.As(err, &target) && target.Code == code
}

type AuthDriverClientMimicry struct {
	UserAgent     string            `json:"user_agent,omitempty"`
	Version       string            `json:"version,omitempty"`
	OS            string            `json:"os,omitempty"`
	DeviceID      string            `json:"device_id,omitempty"`
	LocalHostname string            `json:"local_hostname,omitempty"`
	AuthMethods   []string          `json:"auth_methods,omitempty"`
	HTTPHeaders   map[string]string `json:"http_headers,omitempty"`
}

type AuthDriverCredentials struct {
	Username       string `json:"username,omitempty"`
	Password       string `json:"password,omitempty"`
	TOTPSecret     string `json:"totp_secret,omitempty"`
	ManualOTPStdin bool   `json:"manual_otp_stdin,omitempty"`
}

type AuthDriverRequest struct {
	Protocol      string                  `json:"protocol"`
	Mode          string                  `json:"mode"`
	ServerURL     string                  `json:"server_url"`
	ProtocolName  string                  `json:"protocol_name"`
	SSOLoginURL   string                  `json:"sso_login_url,omitempty"`
	ClientMimicry AuthDriverClientMimicry `json:"client_mimicry"`
	Credentials   AuthDriverCredentials   `json:"credentials"`
	PresetCookies []vpnAuthCookie         `json:"preset_cookies,omitempty"`
	DriverConfig  map[string]any          `json:"driver_config,omitempty"`
}

type AuthDriverResponse struct {
	Protocol   string          `json:"protocol"`
	OK         bool            `json:"ok"`
	Kind       string          `json:"kind,omitempty"`
	Token      string          `json:"token,omitempty"`
	Cookie     string          `json:"cookie,omitempty"`
	CookieName string          `json:"cookie_name,omitempty"`
	Host       string          `json:"host,omitempty"`
	ServerCert string          `json:"server_cert,omitempty"`
	Cookies    []vpnAuthCookie `json:"cookies,omitempty"`
	ErrorCode  string          `json:"error_code,omitempty"`
	Error      string          `json:"error,omitempty"`
}

// ResolveAuthDriver resolves the executable path and static non-secret argv
// for the configured auth driver. When no custom command is specified and name
// is empty or "vpn-auth", it resolves the bundled vpn-auth helper with
// --protocol-stdin.
func ResolveAuthDriver(driver openconnectcfg.AuthDriverConfig) (string, []string, error) {
	if err := driver.Validate(); err != nil {
		return "", nil, &AuthDriverError{Code: CodeAuthDriverFailed, Message: err.Error(), Cause: err}
	}
	cmd := strings.TrimSpace(driver.Command)
	name := strings.TrimSpace(driver.Name)
	if cmd == "" {
		if name != "" && !strings.EqualFold(name, "vpn-auth") {
			return "", nil, &AuthDriverError{
				Code:    CodeAuthDriverNotFound,
				Message: fmt.Sprintf("auth driver %q requires auth.driver.command", name),
			}
		}
		bin, err := ResolveVPNAuthBinary()
		if err != nil {
			return "", nil, &AuthDriverError{Code: CodeAuthDriverNotFound, Message: err.Error(), Cause: err}
		}
		args := []string{"--protocol-stdin"}
		args = append(args, driver.Args...)
		return bin, args, nil
	}

	resolved, err := resolveDriverCommandBinary(cmd)
	if err != nil {
		return "", nil, &AuthDriverError{Code: CodeAuthDriverNotFound, Message: err.Error(), Cause: err}
	}
	return resolved, append([]string(nil), driver.Args...), nil
}

func resolveDriverCommandBinary(command string) (string, error) {
	if strings.HasPrefix(command, "~/") {
		if home, err := toolUserHomeDirOpenConnect(); err == nil && strings.TrimSpace(home) != "" {
			command = filepath.Join(home, strings.TrimPrefix(command, "~/"))
		}
	}
	if strings.ContainsRune(command, filepath.Separator) {
		info, err := os.Stat(command)
		if err != nil {
			return "", fmt.Errorf("auth driver %q not found: %w", command, err)
		}
		if info.IsDir() || info.Mode()&0o111 == 0 {
			return "", fmt.Errorf("auth driver %q is not an executable file", command)
		}
		return command, nil
	}
	return ResolveToolBinary(command)
}

func authDriverClientMimicry(m ClientMimicry) AuthDriverClientMimicry {
	cloned := cloneClientMimicry(m)
	return AuthDriverClientMimicry{
		UserAgent:     cloned.UserAgent,
		Version:       cloned.Version,
		OS:            cloned.OS,
		DeviceID:      cloned.DeviceID,
		LocalHostname: cloned.LocalHostname,
		AuthMethods:   cloned.AuthMethods,
		HTTPHeaders:   cloned.HTTPHeaders,
	}
}

type limitedCaptureBuffer struct {
	limit    int
	buf      bytes.Buffer
	exceeded bool
}

func (b *limitedCaptureBuffer) Write(p []byte) (int, error) {
	if b.buf.Len() < b.limit {
		remaining := b.limit - b.buf.Len()
		if len(p) <= remaining {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:remaining])
			b.exceeded = true
		}
	} else if len(p) > 0 {
		b.exceeded = true
	}
	return len(p), nil
}

// RunAuthDriver executes a one-shot direct-exec wave-tun-auth-provider/v1
// subprocess. Zero credentials are ever passed in argv or environment
// variables; request JSON travels solely over stdin and is bounded to 256 KiB.
func RunAuthDriver(ctx context.Context, driver openconnectcfg.AuthDriverConfig, req AuthDriverRequest, logWriter io.Writer, progressWriter io.Writer) (*AuthDriverResponse, error) {
	bin, args, err := ResolveAuthDriver(driver)
	if err != nil {
		return nil, err
	}
	timeout, err := driver.EffectiveTimeout()
	if err != nil {
		return nil, &AuthDriverError{Code: CodeAuthDriverFailed, Message: err.Error(), Cause: err}
	}
	req.Protocol = AuthDriverProtocolV1
	if strings.TrimSpace(req.Mode) == "" {
		req.Mode = driver.EffectiveMode()
	}
	if strings.TrimSpace(req.ProtocolName) == "" {
		req.ProtocolName = openconnectcfg.ProtocolAnyConnect
	}
	if req.DriverConfig == nil && driver.Config != nil {
		req.DriverConfig = driver.Config
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return nil, &AuthDriverError{Code: CodeAuthDriverFailed, Message: fmt.Sprintf("marshal auth driver request: %v", err), Cause: err}
	}
	if len(payload) > AuthDriverMaxPayloadBytes {
		return nil, &AuthDriverError{
			Code:    CodeAuthDriverFailed,
			Message: fmt.Sprintf("auth driver request exceeds %d bytes", AuthDriverMaxPayloadBytes),
		}
	}
	stdinBytes := append(payload, '\n')

	writeLogf(logWriter, "auth_driver_command: %s %s mode=%s", bin, strings.Join(args, " "), req.Mode)
	writeProgressf(progressWriter, "auth_stage: vpn_auth")

	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stageWriter := newAuthStageWriter(logWriter, progressWriter, req.Credentials.TOTPSecret != "")
	defer stageWriter.Flush()

	var stdout limitedCaptureBuffer
	stdout.limit = AuthDriverMaxPayloadBytes

	cmd := execCommandContext(runCtx, bin, args...)
	cmd.Stdin = bytes.NewReader(stdinBytes)
	cmd.Stdout = &stdout
	cmd.Stderr = stageWriter

	runErr := cmd.Run()
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return nil, &AuthDriverError{
			Code:    CodeAuthDriverTimeout,
			Message: fmt.Sprintf("auth driver timed out after %s", timeout),
			Cause:   runCtx.Err(),
		}
	}
	if stdout.exceeded {
		return nil, &AuthDriverError{
			Code:    CodeAuthDriverInvalidResponse,
			Message: fmt.Sprintf("auth driver stdout exceeded %d bytes", AuthDriverMaxPayloadBytes),
		}
	}

	rawOut := bytes.TrimSpace(stdout.buf.Bytes())
	if len(rawOut) == 0 {
		if runErr != nil {
			return nil, &AuthDriverError{
				Code:    CodeAuthDriverFailed,
				Message: fmt.Sprintf("auth driver exited with error and empty stdout: %v", runErr),
				Cause:   runErr,
			}
		}
		return nil, &AuthDriverError{
			Code:    CodeAuthDriverInvalidResponse,
			Message: "auth driver returned empty stdout",
		}
	}

	resp, parseErr := decodeAuthDriverResponse(rawOut)
	if parseErr != nil {
		return nil, parseErr
	}

	if !resp.OK {
		msg := strings.TrimSpace(resp.Error)
		if msg == "" {
			msg = "authentication failed"
		}
		return nil, &AuthDriverError{
			Code:       CodeAuthDriverFailed,
			DriverCode: strings.TrimSpace(resp.ErrorCode),
			Message:    msg,
			Cause:      runErr,
		}
	}
	if runErr != nil {
		return nil, &AuthDriverError{
			Code:    CodeAuthDriverFailed,
			Message: fmt.Sprintf("auth driver exited non-zero despite ok=true: %v", runErr),
			Cause:   runErr,
		}
	}

	if err := validateAuthDriverSuccess(req.Mode, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func decodeAuthDriverResponse(raw []byte) (*AuthDriverResponse, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var resp AuthDriverResponse
	if err := dec.Decode(&resp); err != nil {
		return nil, &AuthDriverError{
			Code:    CodeAuthDriverInvalidResponse,
			Message: fmt.Sprintf("invalid JSON from auth driver: %v", err),
			Cause:   err,
		}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, &AuthDriverError{
			Code:    CodeAuthDriverInvalidResponse,
			Message: "unexpected trailing data on auth driver stdout",
		}
	}
	proto := strings.TrimSpace(resp.Protocol)
	if proto != AuthDriverProtocolV1 {
		return nil, &AuthDriverError{
			Code:    CodeAuthDriverUnsupportedProtocol,
			Message: fmt.Sprintf("unsupported auth driver protocol %q (want %q)", proto, AuthDriverProtocolV1),
		}
	}
	return &resp, nil
}

func validateAuthDriverSuccess(mode string, resp *AuthDriverResponse) error {
	resp.Kind = strings.TrimSpace(resp.Kind)
	resp.Token = strings.TrimSpace(resp.Token)
	resp.Cookie = strings.TrimSpace(resp.Cookie)
	resp.CookieName = strings.TrimSpace(resp.CookieName)
	resp.Host = strings.TrimSpace(resp.Host)
	resp.ServerCert = strings.TrimSpace(resp.ServerCert)

	for _, field := range []struct {
		name, val string
	}{
		{"token", resp.Token},
		{"cookie", resp.Cookie},
		{"host", resp.Host},
		{"server_cert", resp.ServerCert},
	} {
		if strings.ContainsAny(field.val, "\r\n\x00") {
			return &AuthDriverError{
				Code:    CodeAuthDriverInvalidResponse,
				Message: fmt.Sprintf("auth driver %s contains forbidden control characters", field.name),
			}
		}
	}

	switch mode {
	case openconnectcfg.AuthDriverModeSSOBrowser:
		if resp.Kind != AuthDriverKindSSOToken {
			return &AuthDriverError{
				Code:    CodeAuthDriverInvalidResponse,
				Message: fmt.Sprintf("expected kind=%q for mode=%q, got %q", AuthDriverKindSSOToken, mode, resp.Kind),
			}
		}
		if resp.Token == "" {
			return &AuthDriverError{
				Code:    CodeAuthDriverInvalidResponse,
				Message: "auth driver returned empty sso token",
			}
		}
	case openconnectcfg.AuthDriverModeFullSession:
		if resp.Kind != AuthDriverKindOpenConnectCookie {
			return &AuthDriverError{
				Code:    CodeAuthDriverInvalidResponse,
				Message: fmt.Sprintf("expected kind=%q for mode=%q, got %q", AuthDriverKindOpenConnectCookie, mode, resp.Kind),
			}
		}
		if resp.Cookie == "" {
			return &AuthDriverError{
				Code:    CodeAuthDriverInvalidResponse,
				Message: "auth driver returned empty openconnect cookie",
			}
		}
	default:
		return &AuthDriverError{
			Code:    CodeAuthDriverInvalidResponse,
			Message: fmt.Sprintf("unsupported auth driver mode %q", mode),
		}
	}
	return nil
}
