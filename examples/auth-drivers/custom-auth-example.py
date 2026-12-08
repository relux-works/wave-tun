#!/usr/bin/env python3
"""Reference WaveTun pluggable auth driver speaking wave-tun-auth-provider/v1.

Pure Python standard library only. Reads a single JSON request object (<= 256 KiB)
from stdin, emits redacted progress lines to stderr, and writes a single JSON
response object (<= 256 KiB) to stdout.

Zero secrets are ever accepted or forwarded via command-line arguments or
environment variables.
"""

import json
import sys
import time
import urllib.parse

PROTOCOL = "wave-tun-auth-provider/v1"
MAX_PAYLOAD_BYTES = 256 * 1024


def log_info(msg: str) -> None:
    sys.stderr.write(f"info: {msg}\n")
    sys.stderr.flush()


def emit(payload: dict, exit_code: int = 0) -> None:
    raw = json.dumps(payload, separators=(",", ":"))
    sys.stdout.write(raw + "\n")
    sys.stdout.flush()
    raise SystemExit(exit_code)


def fail(error_code: str, message: str) -> None:
    emit(
        {
            "protocol": PROTOCOL,
            "ok": False,
            "error_code": error_code,
            "error": message,
        },
        exit_code=1,
    )


def sanitize_url(raw: str) -> str:
    parsed = urllib.parse.urlsplit(raw or "")
    if not parsed.scheme or not parsed.netloc:
        return "(invalid)"
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


def read_request() -> dict:
    raw = sys.stdin.buffer.read(MAX_PAYLOAD_BYTES + 1)
    if len(raw) > MAX_PAYLOAD_BYTES:
        fail("REQUEST_TOO_LARGE", f"stdin payload exceeded {MAX_PAYLOAD_BYTES} bytes")
    if not raw.strip():
        fail("EMPTY_REQUEST", "stdin JSON request is empty")
    try:
        req = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        fail("INVALID_JSON", f"failed to decode stdin JSON: {exc}")
    if not isinstance(req, dict):
        fail("INVALID_REQUEST", "stdin payload must be a JSON object")
    if req.get("protocol") != PROTOCOL:
        fail(
            "AUTH_DRIVER_UNSUPPORTED_PROTOCOL",
            f"unsupported protocol {req.get('protocol')!r}",
        )
    return req


def main() -> None:
    req = read_request()
    mode = (req.get("mode") or "sso_browser").strip()
    server_url = (req.get("server_url") or "").strip()
    protocol_name = (req.get("protocol_name") or "anyconnect").strip()
    sso_login_url = (req.get("sso_login_url") or "").strip()
    mimicry = req.get("client_mimicry") or {}
    creds = req.get("credentials") or {}
    driver_cfg = req.get("driver_config") or {}

    # Optional test-harness hooks driven via driver_config (never secrets).
    sim = (driver_cfg.get("simulate") or "").strip()
    if sim == "sleep":
        time.sleep(float(driver_cfg.get("sleep_seconds", 10)))
    elif sim == "malformed_json":
        sys.stdout.write("{not-valid-json\n")
        sys.stdout.flush()
        raise SystemExit(0)
    elif sim == "bad_protocol":
        emit({"protocol": "wave-tun-auth-provider/v999", "ok": True, "kind": "sso_token", "token": "x"}, 0)
    elif sim == "fail":
        fail(
            str(driver_cfg.get("error_code") or "IDP_REJECTED"),
            str(driver_cfg.get("error") or "simulated identity provider refusal"),
        )
    elif sim == "oversized":
        sys.stdout.write('{"protocol":"' + PROTOCOL + '","ok":true,"kind":"sso_token","token":"' + ("A" * (MAX_PAYLOAD_BYTES + 64)) + '"}\n')
        sys.stdout.flush()
        raise SystemExit(0)
    elif sim == "wrong_kind":
        wrong = "openconnect_cookie" if mode == "sso_browser" else "sso_token"
        emit({"protocol": PROTOCOL, "ok": True, "kind": wrong, "token": "t", "cookie": "c"}, 0)

    log_info(
        f"driver start mode={mode} protocol={protocol_name} "
        f"server={sanitize_url(server_url)} ua={mimicry.get('user_agent', '(default)')}"
    )

    if mode == "sso_browser":
        if not sso_login_url:
            fail("MISSING_SSO_URL", "sso_login_url is required in sso_browser mode")
        log_info(f"handling sso_browser target={sanitize_url(sso_login_url)}")
        # Replace this stub with your organization's SSO/WebAuthn/OIDC exchange.
        token = str(driver_cfg.get("static_token") or "synthetic-sso-token-v1")
        host = urllib.parse.urlsplit(sso_login_url).netloc or urllib.parse.urlsplit(server_url).netloc
        emit(
            {
                "protocol": PROTOCOL,
                "ok": True,
                "kind": "sso_token",
                "token": token,
                "cookie_name": "acSamlv2Token",
                "host": host,
            },
            exit_code=0,
        )

    if mode == "full_session":
        if not server_url:
            fail("MISSING_SERVER_URL", "server_url is required in full_session mode")
        log_info(
            f"handling full_session user_present={bool(creds.get('username'))} "
            f"totp_present={bool(creds.get('totp_secret'))}"
        )
        # Replace this stub with your full gateway auth exchange returning an
        # OpenConnect-ready cookie, resolved host, and optional server_cert pin.
        cookie = str(driver_cfg.get("static_cookie") or "synthetic-openconnect-cookie-v1")
        parsed = urllib.parse.urlsplit(server_url)
        host = str(driver_cfg.get("static_host") or parsed.netloc or "vpn.example.com")
        resp = {
            "protocol": PROTOCOL,
            "ok": True,
            "kind": "openconnect_cookie",
            "cookie": cookie,
            "cookie_name": "webvpn",
            "host": host,
        }
        server_cert = str(driver_cfg.get("static_server_cert") or "").strip()
        if server_cert:
            resp["server_cert"] = server_cert
        emit(resp, exit_code=0)

    fail("UNSUPPORTED_MODE", f"unsupported mode {mode!r}")


if __name__ == "__main__":
    main()
