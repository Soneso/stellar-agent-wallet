//! The tools that each capability reaches.
//!
//! There are two separate tables. The ungated table ([`ALL_MATRIX_ENTRIES`])
//! holds tools that neither sign nor submit. The gated table
//! ([`GATED_MATRIX_ENTRIES`]) holds tools that sign, which also need a
//! first-invoke grant. A tool in neither table is refused.
//!
//! # Changing the tables
//!
//! - A tool in the ungated table must not sign, submit or change a policy, and it
//!   must be registered with `destructive_hint == false`. If it gains such a step,
//!   remove it from the table in the same change.
//! - A gated tool must stay in [`SIGNING_DENYLIST`] and out of the ungated
//!   table, or a toolset could reach it without a grant.
//!
//! The `toolsets_matrix_invariants` tests of `stellar-agent-mcp` compare the
//! ungated table and the denylist with the registered tools, because only that
//! crate links all of them. The tests of this module check that each gated tool is
//! in the denylist.

use stellar_agent_toolsets::Capability;

/// Tools of [`Capability::ReadBalance`].
pub const READ_BALANCE_GRANTS: &[&str] = &["stellar_balances"];

/// Tools of [`Capability::ProposeTransaction`].
///
/// They build and simulate. The matching `*_commit` tools sign and submit, so
/// they must not be listed here.
pub const PROPOSE_TRANSACTION_GRANTS: &[&str] =
    &["stellar_pay", "stellar_claim", "stellar_rule_create"];

/// Tools of [`Capability::SuggestDestination`], which only read.
pub const SUGGEST_DESTINATION_GRANTS: &[&str] = &[
    "stellar_sep47_discover",
    "stellar_sep48_preview_invocation",
    "stellar_sep7_parse_uri",
];

/// Tools of [`Capability::ObserveEvent`].
///
/// The list is empty, so a toolset that declares only this capability can run
/// nothing.
pub const OBSERVE_EVENT_GRANTS: &[&str] = &[];

const READ_RULES_GRANTS: &[&str] = &["stellar_rules_list", "stellar_rules_get"];

const UNGATED_GRANTS: [(Capability, &[&str]); 5] = [
    (Capability::ReadBalance, READ_BALANCE_GRANTS),
    (Capability::ProposeTransaction, PROPOSE_TRANSACTION_GRANTS),
    (Capability::SuggestDestination, SUGGEST_DESTINATION_GRANTS),
    (Capability::ObserveEvent, OBSERVE_EVENT_GRANTS),
    (Capability::ReadRules, READ_RULES_GRANTS),
];

const UNGATED_ENTRY_COUNT: usize = READ_BALANCE_GRANTS.len()
    + PROPOSE_TRANSACTION_GRANTS.len()
    + SUGGEST_DESTINATION_GRANTS.len()
    + OBSERVE_EVENT_GRANTS.len()
    + READ_RULES_GRANTS.len();

const fn flatten_ungated_grants() -> [(&'static str, Capability); UNGATED_ENTRY_COUNT] {
    let mut entries = [("", Capability::ReadBalance); UNGATED_ENTRY_COUNT];
    let mut next = 0;
    let mut group = 0;
    while group < UNGATED_GRANTS.len() {
        let (capability, tools) = UNGATED_GRANTS[group];
        let mut tool = 0;
        while tool < tools.len() {
            entries[next] = (tools[tool], capability);
            next += 1;
            tool += 1;
        }
        group += 1;
    }
    entries
}

/// The ungated table as pairs of a tool and the capability that grants it.
pub const ALL_MATRIX_ENTRIES: &[(&str, Capability)] = &flatten_ungated_grants();

/// Gated tools of [`Capability::SignPayment`].
///
/// A tool that signs what it is given, such as the SEP-43 and SEP-53 tools, must
/// not be listed. The grant covers a destination, an asset and an amount, and such
/// a tool can sign something else.
const SIGN_PAYMENT_GATED_TOOLS: &[&str] = &["stellar_pay_commit"];

/// The asset that a `sign-rule-create` call passes to
/// [`resolve_toolset_gated`](crate::resolve_toolset_gated).
///
/// Grants are shaped for payments, and a rule has no asset. This fixed value
/// has the form of an asset, and its issuer is
/// [`SIMULATE_SENTINEL_G`](stellar_agent_core::constants::SIMULATE_SENTINEL_G),
/// the address of the all-zero key.
pub const SIGN_RULE_CREATE_ASSET_SENTINEL: &str =
    "RULECREATE:GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

/// The amount that a `sign-rule-create` call passes to
/// [`resolve_toolset_gated`](crate::resolve_toolset_gated).
///
/// The value is fixed and positive, so each rule grant has the same amount
/// range. A new prompt then depends on the smart account and not on the amount.
pub const SIGN_RULE_CREATE_AMOUNT_SENTINEL: i64 = 1;

/// Gated tools of [`Capability::SignRuleCreate`].
pub const SIGN_RULE_CREATE_GATED_TOOLS: &[&str] = &["stellar_rule_create_commit"];

/// The gated table: tools that sign and that need a first-invoke grant.
///
/// With a grant, a payment needs an approval of its own only when a policy asks for it.
pub const GATED_MATRIX_ENTRIES: &[(Capability, &[&str])] = &[
    (Capability::SignPayment, SIGN_PAYMENT_GATED_TOOLS),
    (Capability::SignRuleCreate, SIGN_RULE_CREATE_GATED_TOOLS),
];

/// Tools that the ungated table must never contain.
///
/// The list holds:
///
/// - each registered tool that is annotated as destructive
/// - each tool that returns a signature, such as the SEP-43 and SEP-53 tools
/// - the two dispatcher tools, so that a toolset cannot call the dispatcher
///
/// Resolution does not read this list: a tool is refused because it is in
/// neither table. The list lets the tests catch a signing tool that enters the
/// ungated table. Add each new destructive or signing tool here.
///
/// Tests find a missing tool that is annotated as destructive or is in the gated
/// table. No test finds any other missing tool that signs.
pub const SIGNING_DENYLIST: &[&str] = &[
    "stellar_sep43_sign_transaction",
    "stellar_sep43_sign_and_submit_transaction",
    "stellar_sep43_sign_auth_entry",
    "stellar_sep43_sign_message",
    "stellar_sep53_sign_message",
    "stellar_pay_commit",
    "stellar_create_account_commit",
    "stellar_claim_commit",
    "stellar_trustline_commit",
    "stellar_rule_create_commit",
    "stellar_mpp_charge_commit",
    "stellar_dex_trade",
    "stellar_defindex_vault_deposit",
    "stellar_defindex_vault_withdraw",
    "stellar_friendbot",
    "stellar_x402_create_payment",
    "stellar_x402_authenticated_payment",
    "stellar_toolset_list",
    "stellar_toolset_invoke",
];

/// Returns the ungated tools of a capability.
///
/// The result is empty for a gated capability and for one without tools.
#[must_use]
pub fn grants_for_capability(cap: Capability) -> &'static [&'static str] {
    // A capability without a row gets nothing, so a new variant is refused until
    // someone adds it.
    UNGATED_GRANTS
        .iter()
        .find(|(granting, _)| *granting == cap)
        .map_or(&[], |&(_, tools)| tools)
}

/// Looks up an action in the ungated table.
///
/// Returns the tool and the capability that grants it. Route the call by the
/// returned constant and not by the caller's text.
///
/// # Errors
///
/// - [`crate::ToolsetRuntimeError::UnknownToolsetAction`]: the action is not in
///   the ungated table. A gated action is refused here too.
pub fn resolve_action(
    action: &str,
) -> Result<(&'static str, Capability), crate::ToolsetRuntimeError> {
    for (tool, cap) in ALL_MATRIX_ENTRIES {
        if *tool == action {
            return Ok((tool, *cap));
        }
    }
    Err(crate::ToolsetRuntimeError::UnknownToolsetAction)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in unit tests"
)]
mod tests {
    use super::*;

    // ── Invariant 1 (pure names, no registry): matrix ∩ denylist = ∅ ─────────

    #[test]
    fn matrix_and_denylist_are_disjoint() {
        use std::collections::HashSet;
        let denylist: HashSet<&str> = SIGNING_DENYLIST.iter().copied().collect();
        for (tool, cap) in ALL_MATRIX_ENTRIES {
            assert!(
                !denylist.contains(tool),
                "matrix tool '{tool}' (granting {cap:?}) appears in SIGNING_DENYLIST — \
                 this violates the disjoint invariant"
            );
        }
    }

    // ── resolve_action: happy paths ───────────────────────────────────────────

    #[test]
    fn resolve_read_balance() {
        let (tool, cap) = resolve_action("stellar_balances").unwrap();
        assert_eq!(tool, "stellar_balances");
        assert_eq!(cap, Capability::ReadBalance);
    }

    #[test]
    fn resolve_stellar_pay() {
        let (tool, cap) = resolve_action("stellar_pay").unwrap();
        assert_eq!(tool, "stellar_pay");
        assert_eq!(cap, Capability::ProposeTransaction);
    }

    #[test]
    fn resolve_stellar_rule_create() {
        let (tool, cap) = resolve_action("stellar_rule_create").unwrap();
        assert_eq!(tool, "stellar_rule_create");
        assert_eq!(cap, Capability::ProposeTransaction);
    }

    #[test]
    fn resolve_suggest_destination_tools() {
        for tool in [
            "stellar_sep47_discover",
            "stellar_sep48_preview_invocation",
            "stellar_sep7_parse_uri",
        ] {
            let (resolved, cap) = resolve_action(tool).unwrap();
            assert_eq!(resolved, tool);
            assert_eq!(cap, Capability::SuggestDestination);
        }
    }

    #[test]
    fn resolve_read_rules_tools() {
        // Every per-capability grant survives flattening with its capability.
        let expected: Vec<_> = [
            (Capability::ReadBalance, READ_BALANCE_GRANTS),
            (Capability::ProposeTransaction, PROPOSE_TRANSACTION_GRANTS),
            (Capability::SuggestDestination, SUGGEST_DESTINATION_GRANTS),
            (Capability::ObserveEvent, OBSERVE_EVENT_GRANTS),
            (Capability::ReadRules, READ_RULES_GRANTS),
        ]
        .into_iter()
        .flat_map(|(capability, tools)| tools.iter().map(move |tool| (*tool, capability)))
        .collect();
        assert_eq!(ALL_MATRIX_ENTRIES, expected);
        for tool in ["stellar_rules_list", "stellar_rules_get"] {
            let (resolved, cap) = resolve_action(tool).unwrap();
            assert_eq!(resolved, tool);
            assert_eq!(cap, Capability::ReadRules);
        }
    }

    // ── resolve_action: signing tools not in matrix ───────────────────────────

    #[test]
    fn signing_tools_not_in_matrix() {
        for tool in SIGNING_DENYLIST {
            let result = resolve_action(tool);
            assert!(
                result.is_err(),
                "signing/denylist tool '{tool}' must NOT resolve via the matrix"
            );
        }
    }

    // ── ObserveEvent grant is empty ───────────────────────────────────────────

    #[test]
    fn observe_event_grant_is_empty() {
        assert!(
            OBSERVE_EVENT_GRANTS.is_empty(),
            "ObserveEvent grant must be empty (ObserveEvent grants no tool)"
        );
    }

    // ── grants_for_capability returns correct slices ──────────────────────────

    #[test]
    fn grants_for_read_balance() {
        let grants = grants_for_capability(Capability::ReadBalance);
        assert_eq!(grants, READ_BALANCE_GRANTS);
    }

    #[test]
    fn grants_for_propose_transaction() {
        let grants = grants_for_capability(Capability::ProposeTransaction);
        assert_eq!(grants, PROPOSE_TRANSACTION_GRANTS);
    }

    #[test]
    fn grants_for_suggest_destination() {
        let grants = grants_for_capability(Capability::SuggestDestination);
        assert_eq!(grants, SUGGEST_DESTINATION_GRANTS);
    }

    #[test]
    fn grants_for_observe_event() {
        let grants = grants_for_capability(Capability::ObserveEvent);
        assert!(grants.is_empty());
    }

    #[test]
    fn grants_for_read_rules() {
        let grants = grants_for_capability(Capability::ReadRules);
        assert_eq!(grants, READ_RULES_GRANTS);
        assert_eq!(grants, &["stellar_rules_list", "stellar_rules_get"]);
    }

    // ── grants_for_capability: SignPayment returns empty from ungated path ────

    #[test]
    fn grants_for_sign_payment_ungated_is_empty() {
        // SignPayment is gated: the ungated path MUST return empty.
        // Any non-empty result here would mean the gated tool is reachable ungated.
        let grants = grants_for_capability(Capability::SignPayment);
        assert!(
            grants.is_empty(),
            "SignPayment ungated grant must be empty (gated tier only)"
        );
    }

    // ── grants_for_capability: SignRuleCreate returns empty from ungated path ─

    #[test]
    fn grants_for_sign_rule_create_ungated_is_empty() {
        let grants = grants_for_capability(Capability::SignRuleCreate);
        assert!(
            grants.is_empty(),
            "SignRuleCreate ungated grant must be empty (gated tier only)"
        );
    }

    // ── Gated tier invariants ─────────────────────────────────────────────────
    //
    // All tests iterate the flattened GATED_MATRIX_ENTRIES (the routing source
    // of truth) rather than a separate hand-maintained name list. Adding a new
    // entry to GATED_MATRIX_ENTRIES automatically covers it in every invariant
    // check below.

    /// Collect all tool names from GATED_MATRIX_ENTRIES by flattening each
    /// entry's tool slice. This is the single source of truth for the gated
    /// tier; it matches exactly what resolve_gated_action iterates.
    fn flattened_gated_tools() -> Vec<&'static str> {
        GATED_MATRIX_ENTRIES
            .iter()
            .flat_map(|(_, tools)| tools.iter().copied())
            .collect()
    }

    // (i) Every gated tool is NOT in the ungated matrix (ALL_MATRIX_ENTRIES).
    #[test]
    fn gated_tool_not_in_ungated_matrix() {
        use std::collections::HashSet;
        let ungated: HashSet<&str> = ALL_MATRIX_ENTRIES.iter().map(|(t, _)| *t).collect();
        for tool in flattened_gated_tools() {
            assert!(
                !ungated.contains(tool),
                "gated tool '{tool}' must NOT appear in the ungated ALL_MATRIX_ENTRIES \
                 (would bypass the first-invoke gate)"
            );
        }
    }

    // (ii) Every gated tool IS in SIGNING_DENYLIST.
    //      This is the load-bearing structural proof: a tool in SIGNING_DENYLIST
    //      cannot be reached via the ungated resolve_action path (invariant 1
    //      ensures the ungated matrix and denylist are disjoint).
    #[test]
    fn gated_tool_is_in_signing_denylist() {
        use std::collections::HashSet;
        let denylist: HashSet<&str> = SIGNING_DENYLIST.iter().copied().collect();
        for tool in flattened_gated_tools() {
            assert!(
                denylist.contains(tool),
                "gated tool '{tool}' MUST be in SIGNING_DENYLIST — this is the structural \
                 proof that the ungated resolve_action path is permanently blocked"
            );
        }
    }

    // (ii-full) {flattened GATED_MATRIX_ENTRIES} ⊆ SIGNING_DENYLIST.
    //           Checks every gated entry against the denylist in one assertion
    //           so a new gated tool missing from SIGNING_DENYLIST fails here.
    #[test]
    fn gated_matrix_entries_subset_of_signing_denylist() {
        use std::collections::HashSet;
        let denylist: HashSet<&str> = SIGNING_DENYLIST.iter().copied().collect();
        for (cap, tools) in GATED_MATRIX_ENTRIES {
            assert!(
                matches!(cap, Capability::SignPayment | Capability::SignRuleCreate),
                "ungated capability {cap:?} must have no gated row"
            );
            for tool in *tools {
                assert!(
                    denylist.contains(tool),
                    "gated tool '{tool}' (capability {cap:?}) is in GATED_MATRIX_ENTRIES \
                     but NOT in SIGNING_DENYLIST — add it to SIGNING_DENYLIST so the \
                     ungated resolve_action path is permanently blocked"
                );
            }
        }
    }

    // (iii) SignPayment ∩ {bare-sign tools (sep43/sep53)} = ∅
    //       (The gated tool for SignPayment must route to stellar_pay_commit ONLY,
    //        never to any sep43/sep53 signing tool.)
    #[test]
    fn sign_payment_gated_tools_do_not_include_bare_sign_tools() {
        assert!(
            GATED_MATRIX_ENTRIES.contains(&(Capability::SignPayment, SIGN_PAYMENT_GATED_TOOLS))
        );
        let bare_sign_tools = [
            "stellar_sep43_sign_transaction",
            "stellar_sep43_sign_and_submit_transaction",
            "stellar_sep43_sign_auth_entry",
            "stellar_sep43_sign_message",
            "stellar_sep53_sign_message",
        ];
        for bare in &bare_sign_tools {
            assert!(
                !SIGN_PAYMENT_GATED_TOOLS.contains(bare),
                "SignPayment gated tools must NOT include bare-sign tool '{bare}'"
            );
        }
        // Also verify the positive invariant: stellar_pay_commit IS in the gated set.
        assert!(
            SIGN_PAYMENT_GATED_TOOLS.contains(&"stellar_pay_commit"),
            "stellar_pay_commit must be in SIGN_PAYMENT_GATED_TOOLS"
        );
    }

    // (iv) resolve_action does NOT resolve any gated tool (ungated path is blocked).
    #[test]
    fn resolve_action_does_not_resolve_gated_tools() {
        for tool in flattened_gated_tools() {
            let result = resolve_action(tool);
            assert!(
                result.is_err(),
                "gated tool '{tool}' must NOT resolve via the ungated resolve_action path \
                 (gated resolver is the sole admission)"
            );
        }
    }

    // ── SignRuleCreate gated-tier tests ───────────────────────────────────────
    // Mirror the SignPayment tests above exactly.

    #[test]
    fn sign_rule_create_gated_tools_do_not_include_bare_sign_tools() {
        assert!(
            GATED_MATRIX_ENTRIES
                .contains(&(Capability::SignRuleCreate, SIGN_RULE_CREATE_GATED_TOOLS))
        );
        let bare_sign_tools = [
            "stellar_sep43_sign_transaction",
            "stellar_sep43_sign_and_submit_transaction",
            "stellar_sep43_sign_auth_entry",
            "stellar_sep43_sign_message",
            "stellar_sep53_sign_message",
        ];
        for bare in &bare_sign_tools {
            assert!(
                !SIGN_RULE_CREATE_GATED_TOOLS.contains(bare),
                "SignRuleCreate gated tools must NOT include bare-sign tool '{bare}'"
            );
        }
        assert!(
            SIGN_RULE_CREATE_GATED_TOOLS.contains(&"stellar_rule_create_commit"),
            "stellar_rule_create_commit must be in SIGN_RULE_CREATE_GATED_TOOLS"
        );
    }

    #[test]
    fn resolve_action_does_not_resolve_stellar_rule_create_commit() {
        // The gated commit tool must NOT resolve via the ungated resolve_action
        // path; already covered generically by
        // `resolve_action_does_not_resolve_gated_tools` (which iterates
        // `flattened_gated_tools()`), but pinned here explicitly for this
        // specific tool name.
        assert!(resolve_action("stellar_rule_create_commit").is_err());
    }
}
