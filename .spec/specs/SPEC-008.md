<!-- axiloom-spec-sync: key=SPEC-008 type=spec state=accepted rev_no=1 rev_id=rev_ob33ahwa3o3v3o6lkc4tsijgte -->

> **Key:** `SPEC-008` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_ob33ahwa3o3v3o6lkc4tsijgte`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-008](./CONF-008.md)

# SPEC-008: Pluggable Auth Driver Protocol (wave-tun-auth-provider/v1) and Config-Driven OpenConnect Productization

## 1. Abstract, Scope & Non-Goals

This specification defines WaveTun's general-purpose, zero-hardcode OpenConnect configuration surface and its pluggable subprocess authentication driver protocol (`wave-tun-auth-provider/v1`). It enables any organization to configure OpenConnect protocol family, client identity mimicry, CSD/HostScan execution policy, XML profile discovery paths, and custom authentication providers purely through declarative JSON configuration without recompiling WaveTun or leaking credentials in process command lines.

**Scope:**
- Declarative `servers.<name>.openconnect` configuration extensions: `protocol`, `csd`, `profile_scan_dirs`, full end-to-end `client_mimicry` propagation, and `auth.driver`.
- Closed subprocess wire contract `wave-tun-auth-provider/v1` supporting both `sso_browser` (returning an SSO token for aggregate-auth exchange) and `full_session` (returning a ready OpenConnect session cookie, host, and optional server certificate fingerprint).
- Security boundary guaranteeing zero credentials (`password`, `totp_secret`, `cookie`, `token`) ever appear in process `argv` or environment variables.
- Upgrade of the bundled macOS `vpn-auth` helper to speak `wave-tun-auth-provider/v1` over `--protocol-stdin` with configurable `client_mimicry.user_agent` and `driver_config.selectors`, while preserving legacy CLI flags for standalone manual debugging.
- Public-by-default scrubbing of legacy provider names, private hostnames, and personal usernames from active code, tests, examples, and user-facing docs.

**Non-Goals & Out-of-Scope Subsystem Contracts:**
- **Identity Providers & SSO Portals (`IdPPort`, out of scope):** External SAML, OIDC, Kerberos, or custom WebAuthn portals (e.g., Keycloak, Okta, ADFS, Entra ID) are opaque external systems interacted with strictly through configured selectors or pluggable auth drivers.
- **OpenConnect VPN Binary & HostScan Engines (`OpenConnectBinaryPort`, out of scope):** The underlying `openconnect` data-plane executable and third-party vendor CSD/HostScan wrappers are external binaries invoked exclusively through validated allowlists and stdin cookie pipes.
- **OS Keychain Custody (`KeyCustodyPort`, out of scope):** Credential retrieval from platform secret stores is governed by `SPEC-005` and out of scope for the driver wire envelope beyond supplying resolved values over stdin.

## 2. Terminology & Numbered Rule Inventory

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "MAY", and "OPTIONAL" are interpreted per BCP 14 [RFC 2119] [RFC 8174].

- **TW-AUTH-001 (decided):** `servers.<name>.openconnect.protocol` MUST default to `"anyconnect"` when omitted and MUST be validated fail-closed against the closed allowlist `{"anyconnect", "gp", "pulse", "nc", "fortinet", "f5", "array"}` across config load, OpenConnect runtime, and `vpn-core` privileged `OpenConnectStartRequest`. Every OpenConnect invocation (`--authenticate`, `--cookie-on-stdin`, dry-run preview, and `vpn-core` spawn) MUST propagate `--protocol=<protocol>`.
- **TW-AUTH-002 (decided):** `servers.<name>.openconnect.csd` MUST accept `mode` in `{"", "auto", "disabled", "wrapper"}` (default `"auto"`). When `mode == "disabled"`, WaveTun MUST NOT execute HostScan or pass `--csd-wrapper`. When `mode == "wrapper"`, `csd.wrapper` MUST be non-empty, free of control characters, resolved relative to the config directory if relative, and executed instead of auto-detected vendor scripts.
- **TW-AUTH-003 (decided):** `DefaultProfileSearchPaths` MUST NOT hardcode user download paths such as `~/Downloads/cisco-anyconnect-profiles/profiles`. Additional profile XML search directories MUST be scanned ONLY when explicitly listed in `servers.<name>.openconnect.profile_scan_dirs`.
- **TW-AUTH-004 (decided):** `client_mimicry` (`user_agent`, `version`, `os`, `device_id`, `local_hostname`, `auth_methods`, `http_headers`) MUST propagate uniformly to aggregate-auth HTTP requests, `openconnect` CLI flags, `vpn-core` start requests, and `wave-tun-auth-provider/v1` driver requests. No downstream component (including `vpn-auth` WKWebView and `saml_flow.swift`) MAY override an explicit `client_mimicry.user_agent` with hardcoded `"AnyConnect"`.
- **TW-AUTH-005 (decided):** Pluggable auth drivers MUST be invoked as one-shot direct `exec` subprocesses with ZERO shell interpolation (`sh -c` is FORBIDDEN). Default `auth.driver` when omitted resolves to the bundled `vpn-auth` executable invoked with static argument `["--protocol-stdin"]`, `mode: "sso_browser"`, and `timeout: 5m`.
- **TW-AUTH-006 (decided):** Zero secrets (`password`, `totp_secret`, `cookie`, `token`) MAY EVER be passed in process `argv` or process environment variables (`os.Environ` / `cmd.Env`) when launching any auth driver or external-browser helper. All request credentials and preset cookies MUST travel solely over the subprocess stdin JSON stream (or `0600` ephemeral request file removed immediately for openconnect external-browser callbacks).
- **TW-AUTH-007 (decided):** Both stdin request and stdout response payloads for `wave-tun-auth-provider/v1` MUST be a single JSON object strictly bounded to `262144` bytes (`256 KiB`), decoded fail-closed with trailing-data rejection. `auth.driver.timeout` MUST be bounded to `[5s, 15m]` (default `5m`).
- **TW-AUTH-008 (decided):** In `mode: "sso_browser"`, a successful driver response MUST set `protocol == "wave-tun-auth-provider/v1"`, `ok == true`, `kind == "sso_token"`, and non-empty `token`. In `mode: "full_session"`, WaveTun MUST bypass built-in aggregate-auth and require `kind == "openconnect_cookie"` with non-empty `cookie` (plus optional `host` and `server_cert` forwarded to `openconnect --servercert` / `vpn-core`).
- **TW-AUTH-009 (decided):** Driver stderr lines MUST contain only redacted progress/diagnostics and MUST NOT emit raw passwords, TOTP secrets, cookies, or SSO tokens.
- **TW-AUTH-010 (decided):** Existing `~/.config/tun-wave/config.json` files omitting `protocol`, `csd`, `profile_scan_dirs`, or `auth.driver` MUST continue validating and operating identically (`anyconnect` + `csd.mode=auto` + bundled `vpn-auth` speaking v1).
- **TW-AUTH-011 (decided):** Bundled Swift `vpn-auth` MUST implement `--protocol-stdin` speaking `wave-tun-auth-provider/v1`, applying `client_mimicry.user_agent` to both `WKWebView.customUserAgent` and SAML HTTP requests, honoring optional `driver_config.selectors` (`username`, `password`, `otp`, `submit`) with safe JSON-encoded JS value injection, and retaining legacy CLI flags strictly for standalone manual debugging.
- **TW-AUTH-012 (decided):** Active repository code, tests, examples (`configs/local.example.json`), and documentation (`README.md`, `SPEC.md`, `docs/AUTH_DRIVER_PROTOCOL.md`) MUST contain zero real employer/provider names, real domains/IPs, or personal usernames, using RFC 2606 (`*.example`, `*.example.com`) and RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) placeholders exclusively.

## 3. State Machine, Verdicts & Data Model

### Auth Driver Execution State Machine
1. `validate_config`: validate `protocol` allowlist, `csd` mode/wrapper, `auth.driver.mode`, `auth.driver.timeout` (`5s..15m`), non-control `command`/`args`.
2. `resolve_driver`: locate configured `auth.driver.command` (or default `vpn-auth`); missing/non-executable -> `REFUSE(AUTH_DRIVER_NOT_FOUND)`.
3. `encode_request`: serialize single JSON request object (`<= 256 KiB`) with `protocol: "wave-tun-auth-provider/v1"`, `mode`, `server_url`, `protocol_name`, optional `sso_login_url`, `client_mimicry`, `credentials`, `preset_cookies`, `driver_config`.
4. `exec_oneshot`: direct `exec.CommandContext(ctx, bin, staticArgs...)`, write JSON to stdin and close stdin immediately, capture bounded stdout (`<= 256 KiB`) and stderr stream.
5. `decode_and_verify`:
   - Context deadline exceeded -> `REFUSE(AUTH_DRIVER_TIMEOUT)`.
   - Oversized/malformed/trailing stdout or empty stdout -> `REFUSE(AUTH_DRIVER_INVALID_RESPONSE)`.
   - `resp.protocol != "wave-tun-auth-provider/v1"` -> `REFUSE(AUTH_DRIVER_UNSUPPORTED_PROTOCOL)`.
   - `resp.ok == false` -> `REFUSE(AUTH_DRIVER_FAILED)`.
   - Mode/kind mismatch or empty required credential field (`token` / `cookie`) or forbidden `\r\n\x00` delimiters -> `REFUSE(AUTH_DRIVER_INVALID_RESPONSE)`.
   - Valid `sso_token` or `openconnect_cookie` -> `ADMIT`.

### Three-Valued Verdict Semantics
- **Admit:** Valid config + verified driver binary + bounded single-object v1 JSON response matching requested `mode` and carrying non-empty sanitized `token` or `cookie`.
- **Refuse:** Deterministic typed refusal code emitted with zero side effects and zero secret exposure in errors or logs.
- **Close:** Subprocess context cancellation kills runaway driver process and releases temporary `0600` directories deterministically.

## 4. Closed Wire / CLI / Config / Registry Contract & Refusal Codes

### Config Surface (`servers.<name>.openconnect`)
```json
{
  "protocol": "anyconnect",
  "csd": { "mode": "auto", "wrapper": "" },
  "profile_scan_dirs": [],
  "client_mimicry": {
    "user_agent": "AnyConnect",
    "version": "5.1.0",
    "os": "mac-intel",
    "device_id": "mac-intel",
    "local_hostname": "workstation-1",
    "auth_methods": ["single-sign-on-v2"],
    "http_headers": {}
  },
  "auth": {
    "driver": {
      "name": "vpn-auth",
      "command": "",
      "args": [],
      "mode": "sso_browser",
      "timeout": "5m",
      "config": {}
    }
  }
}
```

### Closed Protocol Allowlist
`anyconnect` | `gp` | `pulse` | `nc` | `fortinet` | `f5` | `array`

### Wire Envelope (`wave-tun-auth-provider/v1`)
- **Request (STDIN, `<= 256 KiB`):**
  `{"protocol":"wave-tun-auth-provider/v1","mode":"sso_browser"|"full_session","server_url":"...","protocol_name":"...","sso_login_url":"...","client_mimicry":{...},"credentials":{"username":"...","password":"...","totp_secret":"...","manual_otp_stdin":false},"preset_cookies":[...],"driver_config":{...}}`
- **Success Response (STDOUT, `<= 256 KiB`):**
  `{"protocol":"wave-tun-auth-provider/v1","ok":true,"kind":"sso_token"|"openconnect_cookie","token":"...","cookie":"...","cookie_name":"...","host":"...","server_cert":"...","cookies":[...]}`
- **Failure Response (STDOUT, `<= 256 KiB`):**
  `{"protocol":"wave-tun-auth-provider/v1","ok":false,"error_code":"...","error":"..."}`

### Closed Refusal Codes
1. `AUTH_DRIVER_NOT_FOUND` — configured or default driver binary does not exist or is not executable.
2. `AUTH_DRIVER_TIMEOUT` — driver did not complete within configured bounded timeout (`5s..15m`).
3. `AUTH_DRIVER_INVALID_RESPONSE` — stdout empty, > 256 KiB, malformed JSON, trailing data, mode/kind mismatch, missing `token`/`cookie`, or forbidden delimiter characters.
4. `AUTH_DRIVER_FAILED` — driver exited non-zero or returned `ok: false`.
5. `AUTH_DRIVER_UNSUPPORTED_PROTOCOL` — driver returned `protocol` other than `"wave-tun-auth-provider/v1"`.

## 5. Honest Threat Model, Security & Access Control Invariants

- **Threats:** Local same-host process table inspection (`ps aux`) harvesting `--password` / `--totp-secret` from `argv`; environment leakage to grandchildren; shell metacharacter injection via `auth.driver.command`/`args` or `csd.wrapper`; untrusted/runaway third-party auth driver exhausting memory (unbounded stdout) or hanging forever; arbitrary OpenConnect `--protocol` or `--servercert` flag injection across the root `vpn-core` privilege boundary; JavaScript string-breakout injection when passing credentials or custom CSS selectors into `WKWebView`.
- **Invariants:** Direct `exec` only (zero shell); zero secrets in `argv` or `env`; strict `256 KiB` stdin/stdout cap; bounded `5s..15m` context timeout; closed allowlist enforced independently at config validation, client runtime, and privileged `vpn-core` daemon boundary; Swift JS injection MUST JSON-encode values/selectors rather than naive single-quote string replacement.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Suite:** `CONF-008` (`desktop/internal/anyconnect/openconnect/auth_driver_test.go`, `desktop/internal/anyconnect/openconnectcfg/config_test.go`, `desktop/internal/core/vpncore/openconnect_start_test.go`, `desktop/internal/vless/config/config_test.go`, `desktop/internal/stack/openconnect_preflight_test.go`), executed by `TOOL-007` (`go test -race -count=1 ./...`) and `TOOL-010` (`examples/auth-drivers/custom-auth-example.py`).
- **Positive Vectors:** Every allowed `openconnect.protocol` (`anyconnect`, `gp`, `pulse`, `nc`, `fortinet`, `f5`, `array`) validates and propagates through runtime + `vpn-core`; `csd.mode` (`auto`, `disabled`, `wrapper`); `profile_scan_dirs` explicit opt-in; full `client_mimicry` propagation; `wave-tun-auth-provider/v1` `sso_browser` and `full_session` flows using executable `examples/auth-drivers/custom-auth-example.py`; zero-argv-secrets & zero-env-secrets assertion; backward compatibility for configs omitting new fields.
- **Negative Vectors (100% refusal coverage):** Disallowed `openconnect.protocol` refused in config + runtime + `vpn-core`; `csd.mode="wrapper"` with missing wrapper refused; `auth.driver.timeout` outside `5s..15m` refused; all 5 closed refusal codes (`AUTH_DRIVER_NOT_FOUND`, `AUTH_DRIVER_TIMEOUT`, `AUTH_DRIVER_INVALID_RESPONSE` including malformed JSON, oversized >256KiB, trailing tokens, wrong kind, `AUTH_DRIVER_FAILED`, `AUTH_DRIVER_UNSUPPORTED_PROTOCOL`).
- **Gates:** Offloaded on `work-mac`: `go vet ./...`, `go test -race -count=1 ./...`, `swift build -c release` (`desktop/cmd/vpn-auth`), shell conformance tests, arm64 ad-hoc codesign + SHA-256 parity, Real-Seam staged binary checks, and `axiloom validate --strict` (`0/0`).
