//! Checks of the tool tables that need only the tool names.
//!
//! Checks against the registered tools need the MCP server, which links all of
//! them. They are in `stellar-agent-mcp/tests/mcp/toolsets_matrix_invariants.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in integration tests"
)]

use std::collections::HashSet;

use stellar_agent_toolsets_runtime::matrix::{ALL_MATRIX_ENTRIES, SIGNING_DENYLIST};

// ── Invariant 1 (pure names): matrix ∩ denylist = ∅ ─────────────────────────

#[test]
fn matrix_and_denylist_are_disjoint() {
    let denylist: HashSet<&str> = SIGNING_DENYLIST.iter().copied().collect();
    for (tool, cap) in ALL_MATRIX_ENTRIES {
        assert!(
            !denylist.contains(tool),
            "matrix tool '{tool}' (granting {cap:?}) appears in SIGNING_DENYLIST — \
             this violates the disjoint invariant"
        );
    }
}

// ── Signing tools are not in the matrix ──────────────────────────────────────

#[test]
fn signing_tools_not_in_matrix() {
    use stellar_agent_toolsets_runtime::matrix::resolve_action;
    for tool in SIGNING_DENYLIST {
        let result = resolve_action(tool);
        assert!(
            result.is_err(),
            "signing/denylist tool '{tool}' must NOT resolve via the matrix"
        );
    }
}
