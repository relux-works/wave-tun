<!-- axiloom-spec-sync: key=CONF-008 type=conformance state=accepted rev_no=1 rev_id=rev_qn4ktkoigqq2sdyxc5jfhscyza -->

> **Key:** `CONF-008` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_qn4ktkoigqq2sdyxc5jfhscyza`)
> **Grounded On:** [SPEC-008](./SPEC-008.md)

# CONF-008: Auth Driver Protocol v1, Config-Driven OpenConnect, CSD Mode, and Zero-Argv-Secret Conformance Suite

Governing Specification: `SPEC-008` (`TW-AUTH-001`..`TW-AUTH-012`).
Executing Harness: `TOOL-007` (`go test -race -count=1`) + `TOOL-010` (`examples/auth-drivers/custom-auth-example.py`).

## Vector Inventory
- **Positive Vectors:** Closed `openconnect.protocol` allowlist (`anyconnect`, `gp`, `pulse`, `nc`, `fortinet`, `f5`, `array`) propagated across config, runtime, and `vpn-core`; `csd.mode` (`auto`, `disabled`, `wrapper`); explicit `profile_scan_dirs` (no default `~/Downloads` scan); full `client_mimicry` propagation; `wave-tun-auth-provider/v1` subprocess runner executing `examples/auth-drivers/custom-auth-example.py` in both `sso_browser` and `full_session` modes; zero-secrets-in-argv and zero-secrets-in-env verification; backward compatibility for existing configs omitting DIR-103 fields.
- **Negative Vectors (100% refusal coverage):** Disallowed `openconnect.protocol` refused at config, runtime, and `vpn-core`; invalid `csd.mode` or missing `csd.wrapper`; out-of-range `auth.driver.timeout` (`< 5s`, `> 15m`); all 5 closed auth-driver refusal codes (`AUTH_DRIVER_NOT_FOUND`, `AUTH_DRIVER_TIMEOUT`, `AUTH_DRIVER_INVALID_RESPONSE` for malformed JSON / trailing data / oversized > 256 KiB / kind mismatch / empty token or cookie, `AUTH_DRIVER_FAILED`, `AUTH_DRIVER_UNSUPPORTED_PROTOCOL`).
- **Execution Command:** `go test -race -count=1 ./desktop/internal/anyconnect/openconnect ./desktop/internal/anyconnect/openconnectcfg ./desktop/internal/anyconnect/openconnectcli ./desktop/internal/core/vpncore ./desktop/internal/vless/config ./desktop/internal/stack`
