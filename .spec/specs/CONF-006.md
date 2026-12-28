<!-- axiloom-spec-sync: key=CONF-006 type=conformance state=accepted rev_no=3 rev_id=rev_qffzilnwxus2gbzzdchoecnygi -->

> **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_qffzilnwxus2gbzzdchoecnygi`)
> **Grounded On:** [SPEC-006](./SPEC-006.md)

# CONF-006: Unified Stack Coordinator, Sibling-Safe Auto-Reconnect, Tool Preflight, and Doctor/Trace Diagnostics Conformance Suite

Governing Specification: `SPEC-006` (`TW-UNIF-001`..`TW-UNIF-006`).
Executing Harness: `TOOL-007` (`go test -race -count=1`).

## Vector Inventory
- **Positive Vectors:** Overlay-before-egress startup ordering, reverse stop unwinding, bounded OpenConnect teardown with hung-helper escalation and stale tracked overlay convergence on first stop, partial-start rollback, `up`/`down` hot-toggle with sibling reconciliation, sibling-safe exponential-backoff auto-reconnect, `OpenConnectProvider.Prepare` tool preflight, read-only `doctor` `ToolHealth` & `CoexistenceHealth` (`NEFlowDivert` detection + PAC redaction), and multi-layer `trace` synthesis.
- **Negative Vectors (100% refusal coverage):** All 11 `StackError` codes (`STACK_EMPTY`, `STACK_INVALID_SELECTOR`, `STACK_MEMBER_UNKNOWN`, `STACK_DUPLICATE_SERVER`, `STACK_TUN_CONFLICT`, `PROVIDER_UNAVAILABLE`, `PROVIDER_PREPARE_FAILED`, `PROVIDER_START_FAILED`, `PROVIDER_STOP_FAILED`, `READINESS_FAILED`, `ROLLBACK_FAILED`), fail-closed OpenConnect fallback cleanup error, bounded probe timeout, broken `vpn-auth` symlink fail-fast before hostscan, repo-tree symlink flagged `self_contained=false`, manual-stop auto-reconnect suppression, and zero-`Deps` `doctor` zero-I/O check.
- **Execution Command:** `go test -race -count=1 ./desktop/internal/stack ./desktop/internal/diag ./desktop/internal/anyconnect/openconnect ./desktop/internal/vless/cli`
