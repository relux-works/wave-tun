# WaveTun Auth Driver Protocol (`wave-tun-auth-provider/v1`)

WaveTun supports 100% config-driven OpenConnect profiles and pluggable external authentication drivers through the `wave-tun-auth-provider/v1` subprocess protocol (`SPEC-008`).

## 1. Config-Driven OpenConnect Surface

Under `servers.<name>.openconnect` in `~/.config/wave-tun/config.json`:

```json
{
  "server_url": "https://vpn.corp.example/outside",
  "protocol": "anyconnect",
  "mode": "split-include",
  "csd": {
    "mode": "auto",
    "wrapper": ""
  },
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
    "username_keychain_account": "corp/username",
    "password_keychain_account": "corp/password",
    "second_factor": {
      "mode": "totp_auto",
      "totp_secret_keychain_account": "corp/totp"
    },
    "driver": {
      "name": "vpn-auth",
      "command": "",
      "args": [],
      "mode": "sso_browser",
      "timeout": "5m",
      "config": {
        "selectors": {
          "username": ["#username"],
          "password": ["#password"],
          "otp": ["input[name='otp']"],
          "submit": ["button[type='submit']"]
        }
      }
    }
  }
}
```

### Field Reference
- **`protocol`**: Closed allowlist: `anyconnect` (default), `gp`, `pulse`, `nc`, `fortinet`, `f5`, `array`. Propagated to `openconnect --protocol=<value>` and validated at `vpn-core`.
- **`csd`**:
  - `mode: "auto"` (default): auto-detects native CSD or `csd-post.sh` when challenged.
  - `mode: "disabled"`: disables HostScan/CSD entirely (never runs HostScan or passes `--csd-wrapper`).
  - `mode: "wrapper"`: executes the configured `csd.wrapper` path directly (relative paths resolve against the config file directory).
- **`profile_scan_dirs`**: Optional directories scanned for AnyConnect XML profiles in addition to `/opt/cisco/secureclient/vpn/profile` and `/opt/cisco/anyconnect/profile`. WaveTun does **not** scan `~/Downloads` unless explicitly listed here.
- **`client_mimicry`**: Propagated end-to-end to aggregate-auth HTTP headers, `openconnect` CLI flags, `vpn-core`, and the auth driver (`WKWebView.customUserAgent` + SAML requests in `vpn-auth`).
- **`auth.driver`**:
  - Omitted / `name: "vpn-auth"` with empty `command`: runs bundled `vpn-auth --protocol-stdin`.
  - Custom `command` + static `args`: executed directly via `exec` (no shell).
  - `mode`: `"sso_browser"` (default) or `"full_session"`.
  - `timeout`: Go duration bounded to `5s..15m` (default `5m`).
  - `config`: Arbitrary driver-specific JSON object passed verbatim as `driver_config` (for bundled `vpn-auth`, supports `selectors.{username,password,otp,submit}`).

## 2. Wire Contract (`wave-tun-auth-provider/v1`)

Drivers are one-shot subprocesses invoked via direct `exec` (never `sh -c`).

### STDIN (single JSON object, max `256 KiB`, EOF immediately after write)
```json
{
  "protocol": "wave-tun-auth-provider/v1",
  "mode": "sso_browser",
  "server_url": "https://vpn.corp.example/outside",
  "protocol_name": "anyconnect",
  "sso_login_url": "https://idp.corp.example/auth/realms/main/protocol/saml?...",
  "client_mimicry": {
    "user_agent": "AnyConnect",
    "version": "5.1.0",
    "os": "mac-intel"
  },
  "credentials": {
    "username": "alice@corp.example",
    "password": "...",
    "totp_secret": "...",
    "manual_otp_stdin": false
  },
  "preset_cookies": [
    {"name": "sdesktop", "value": "...", "domain": "vpn.corp.example", "path": "/"}
  ],
  "driver_config": {}
}
```

### STDOUT (single JSON object, max `256 KiB`, no trailing data)

Success (`sso_browser` mode -> returns SSO token for WaveTun's aggregate-auth completion):
```json
{
  "protocol": "wave-tun-auth-provider/v1",
  "ok": true,
  "kind": "sso_token",
  "token": "...",
  "cookie_name": "acSamlv2Token",
  "host": "vpn.corp.example",
  "cookies": []
}
```

Success (`full_session` mode -> bypasses aggregate-auth and connects `openconnect` directly):
```json
{
  "protocol": "wave-tun-auth-provider/v1",
  "ok": true,
  "kind": "openconnect_cookie",
  "cookie": "...",
  "cookie_name": "webvpn",
  "host": "vpn.corp.example",
  "server_cert": "pin-sha256:..."
}
```

Failure (exit code non-zero):
```json
{
  "protocol": "wave-tun-auth-provider/v1",
  "ok": false,
  "error_code": "IDP_REJECTED",
  "error": "human-readable redacted diagnostic"
}
```

### STDERR
Redacted progress lines only (`info: ...` / `error: ...`). Drivers **MUST NEVER** write passwords, TOTP secrets, cookies, or SSO tokens to stderr or stdout logs.

## 3. Closed Refusal Codes

WaveTun maps every auth driver failure to one of five closed refusal codes (`SPEC-008`):

| Refusal Code | Cause |
| :--- | :--- |
| `AUTH_DRIVER_NOT_FOUND` | Configured `auth.driver.command` (or default `vpn-auth`) does not exist or is not executable. |
| `AUTH_DRIVER_TIMEOUT` | Subprocess did not finish within `auth.driver.timeout` (`5s..15m`, default `5m`). |
| `AUTH_DRIVER_INVALID_RESPONSE` | Empty stdout, payload `> 256 KiB`, invalid JSON, trailing tokens, wrong `kind` for `mode`, missing `token`/`cookie`, or forbidden `\r`/`\n`/`\x00` delimiters. |
| `AUTH_DRIVER_FAILED` | Driver returned `ok: false` or exited non-zero. |
| `AUTH_DRIVER_UNSUPPORTED_PROTOCOL` | Driver returned a `protocol` value other than `wave-tun-auth-provider/v1`. |

## 4. Authoring a Custom Driver

See the runnable stdlib-only Python reference driver at `examples/auth-drivers/custom-auth-example.py`.

1. Make your driver executable (`chmod +x /path/to/my-driver`) with a valid shebang or compiled binary.
2. Read stdin up to `256 KiB + 1` bytes, parse a single JSON object, and reject unknown `protocol` values fail-closed.
3. Inspect `mode`:
   - `sso_browser`: interact with `sso_login_url` (using `client_mimicry`, `credentials`, `preset_cookies`, `driver_config`) and emit `kind: "sso_token"` with `token`.
   - `full_session`: perform the complete gateway authentication exchange for `server_url` + `protocol_name` and emit `kind: "openconnect_cookie"` with `cookie` (plus optional `host` and `server_cert`).
4. Write all progress/error logs to **stderr** (strictly redacted) and write **only** the single JSON response object to **stdout**.
5. Configure it under `servers.<name>.openconnect.auth.driver`:

```json
{
  "auth": {
    "driver": {
      "name": "custom-idp",
      "command": "/path/to/my-driver",
      "args": ["--region", "eu"],
      "mode": "full_session",
      "timeout": "2m",
      "config": {
        "tenant": "corp-a"
      }
    }
  }
}
```

## 5. Security Invariants

- **Direct exec only:** WaveTun invokes `command` + `args` via `execve` without a shell. Never rely on shell expansion in `args`.
- **Zero secrets in `argv` or `env`:** Passwords, TOTP secrets, cookies, and tokens travel strictly over the stdin pipe (or `0600` ephemeral request template for `openconnect --external-browser`), never in command-line arguments or environment variables.
- **Bounded I/O and timeouts:** Both stdin and stdout are hard-capped at `256 KiB`; execution is bounded to `5s..15m`.
- **Privilege boundary:** Only validated `protocol` allowlist entries (`anyconnect`, `gp`, `pulse`, `nc`, `fortinet`, `f5`, `array`) and sanitized `server_cert` pins are forwarded to root `vpn-core`.

## 6. Troubleshooting

- **`AUTH_DRIVER_NOT_FOUND`**: Verify `chmod +x` on `auth.driver.command`, or run `./scripts/setup.sh` to reinstall bundled `~/.local/bin/vpn-auth`.
- **`AUTH_DRIVER_INVALID_RESPONSE`**: Ensure your driver writes **nothing** except the single JSON response object to stdout (move debug prints to stderr).
- **Custom IdP login page not auto-filling in `vpn-auth`**: Add CSS selectors under `auth.driver.config.selectors` (`username`, `password`, `otp`, `submit`) and inspect sanitized `unknown page snapshot` lines in the session log.
- **Smoke testing a driver manually**:
  ```bash
  printf '{"protocol":"wave-tun-auth-provider/v1","mode":"full_session","server_url":"https://vpn.example.com","protocol_name":"gp","client_mimicry":{"user_agent":"CustomClient/1.0"},"credentials":{},"driver_config":{"static_cookie":"test-cookie"}}\n' \
    | ./examples/auth-drivers/custom-auth-example.py
  ```
