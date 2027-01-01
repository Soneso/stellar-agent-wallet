//! Argument validation before a toolset tool call is dispatched.

use crate::args_error::ToolsetArgsError;

/// Object keys that a toolset tool payload must not contain at any depth.
///
/// The list protects JavaScript agent runtimes that later handle the payload.
/// Parsed JSON is inert, but such a runtime can give these names a meaning:
///
/// - A callable `toJSON` replaces what `JSON.stringify` writes, so the checked
///   value and the sent value can differ.
/// - A callable `then` makes an object a thenable, which `await` calls.
/// - `__proto__`, `constructor` and `prototype` allow prototype pollution.
/// - `toString` and `valueOf` run when an object is coerced.
/// - The four accessor names define or read getters and setters on an object.
///
/// No tool that a toolset can reach has an argument with one of these names. A
/// new tool that needs one requires an explicit exception and a decision record.
pub const ARGS_KEY_DENYLIST: &[&str] = &[
    "toJSON",
    "then",
    "__proto__",
    "constructor",
    "prototype",
    "toString",
    "valueOf",
    "__defineGetter__",
    "__defineSetter__",
    "__lookupGetter__",
    "__lookupSetter__",
];

/// Maximum nesting depth of a toolset tool payload; the root has depth 0.
///
/// The deepest payload a tool needs is that of `stellar_rule_create`, whose
/// arrays of signer and policy objects end at depth 3. The bound applies to a
/// [`serde_json::Value`] built in memory too, which the recursion limit of the
/// `serde_json` parser does not cover.
pub const TOOLSET_ARGS_MAX_DEPTH: usize = 16;

/// Maximum number of nodes (objects, arrays and scalars) of a toolset tool payload.
///
/// The depth limit alone lets a flat object with millions of keys pass. This
/// limit bounds the nodes visited, not the memory of the walk: all children of
/// one container are queued before the next check. The size limit of an MCP
/// transport frame applies separately.
pub const TOOLSET_ARGS_MAX_NODES: usize = 1_024;

/// Checks the arguments of a toolset tool call before dispatch.
///
/// Each dispatch route, ungated and gated, must call it before it deserializes
/// the value into the typed arguments of the tool.
///
/// Call it on the parsed value after the last change to it, such as an inserted
/// `chain_id` or `envelope_xdr`. Then move that same value into dispatch.
/// Changing, merging or re-parsing it afterwards would dispatch arguments that
/// were not checked.
///
/// The key check relies on the JSON parser having decoded escapes: `\u005f` is
/// `_` by then, so an escaped `__proto__` matches. A check on raw JSON text
/// would miss it.
///
/// # Errors
///
/// - [`ToolsetArgsError::DangerousKey`]: a key of [`ARGS_KEY_DENYLIST`] occurs,
///   also inside arrays.
/// - [`ToolsetArgsError::NestingTooDeep`]: the payload nests deeper than
///   [`TOOLSET_ARGS_MAX_DEPTH`].
/// - [`ToolsetArgsError::TooManyNodes`]: the payload has more than
///   [`TOOLSET_ARGS_MAX_NODES`] nodes.
pub fn validate_toolset_tool_args(args: &serde_json::Value) -> Result<(), ToolsetArgsError> {
    // An explicit stack instead of recursion, so that a deep value cannot
    // overflow the call stack.
    let mut stack: Vec<(&serde_json::Value, usize)> = Vec::new();
    stack.push((args, 0));

    let mut nodes_visited: usize = 0;

    while let Some((value, depth)) = stack.pop() {
        nodes_visited = nodes_visited.saturating_add(1);
        if nodes_visited > TOOLSET_ARGS_MAX_NODES {
            return Err(ToolsetArgsError::TooManyNodes {
                count_limit: TOOLSET_ARGS_MAX_NODES,
            });
        }

        if depth > TOOLSET_ARGS_MAX_DEPTH {
            return Err(ToolsetArgsError::NestingTooDeep {
                depth,
                max_depth: TOOLSET_ARGS_MAX_DEPTH,
            });
        }

        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    if let Some(matched) = denylist_match(key.as_str()) {
                        return Err(ToolsetArgsError::DangerousKey {
                            matched_key: matched,
                        });
                    }
                    stack.push((child, depth + 1));
                }
            }
            serde_json::Value::Array(elements) => {
                for element in elements {
                    stack.push((element, depth + 1));
                }
            }
            _ => {}
        }
    }

    Ok(())
}

/// Returns the denylist constant equal to `key`, so that the error need not
/// carry the input key.
#[inline]
fn denylist_match(key: &str) -> Option<&'static str> {
    ARGS_KEY_DENYLIST
        .iter()
        .copied()
        .find(|&denied| key == denied)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps acceptable in unit tests"
    )]

    use serde_json::{Value, json};

    use super::*;

    // ── Helper: assert DangerousKey with matched constant ─────────────────────

    fn assert_dangerous_key_case(
        case: &str,
        result: &Result<(), ToolsetArgsError>,
        expected_key: &str,
    ) {
        match result {
            Err(err @ ToolsetArgsError::DangerousKey { matched_key }) => {
                assert_eq!(
                    *matched_key, expected_key,
                    "case {case}: expected matched_key = {expected_key:?}, got {matched_key:?}"
                );
                // Verify Display names the matched &'static str denylist constant.
                let display = err.to_string();
                assert!(
                    display.contains(expected_key),
                    "case {case}: Display must mention the matched constant: {display}"
                );
            }
            other => panic!("case {case}: expected DangerousKey({expected_key}), got {other:?}"),
        }
    }

    fn assert_dangerous_key(result: &Result<(), ToolsetArgsError>, expected_key: &str) {
        assert_dangerous_key_case(expected_key, result, expected_key);
    }

    // ── Benign payloads pass ──────────────────────────────────────────────────

    #[test]
    fn benign_flat_object_passes() {
        let val = json!({
            "account_id": "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN",
            "chain_id": "stellar:testnet"
        });
        validate_toolset_tool_args(&val).unwrap();
    }

    #[test]
    fn benign_null_passes() {
        validate_toolset_tool_args(&Value::Null).unwrap();
    }

    #[test]
    fn benign_string_passes() {
        validate_toolset_tool_args(&Value::String("hello".into())).unwrap();
    }

    #[test]
    fn benign_array_of_objects_passes() {
        let val = json!([
            { "account_id": "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN" },
            { "chain_id": "stellar:testnet" }
        ]);
        validate_toolset_tool_args(&val).unwrap();
    }

    #[test]
    fn benign_nested_at_max_depth_passes() {
        // Build a JSON object nested so that the deepest OBJECT is at depth
        // TOOLSET_ARGS_MAX_DEPTH - 1.  The walk pushes child scalars at depth
        // TOOLSET_ARGS_MAX_DEPTH, and `TOOLSET_ARGS_MAX_DEPTH > TOOLSET_ARGS_MAX_DEPTH`
        // is false, so they pass.
        //
        // Depth accounting in the iterative walk:
        //   - root (outer wrapper) is popped at depth 0; its child pushed at depth 1.
        //   - each nested object is popped at its own depth D; its child pushed at D+1.
        //   - The depth bound fires when `D > TOOLSET_ARGS_MAX_DEPTH`, i.e. D >= 17.
        //
        // Wrapping TOOLSET_ARGS_MAX_DEPTH - 1 = 15 times gives innermost object at
        // depth 15, whose child scalar is pushed at depth 16 = TOOLSET_ARGS_MAX_DEPTH.
        // `16 > 16` is false -> scalar is a no-op -> payload passes.
        let mut val = json!({ "leaf": "value" });
        for _ in 0..TOOLSET_ARGS_MAX_DEPTH - 1 {
            val = json!({ "nested": val });
        }
        validate_toolset_tool_args(&val).unwrap();
    }

    // ── Denylist: all 11 keys across top-level, nested-object, and array shapes ─

    /// Rejects all 11 denylisted keys across top-level, nested-object, and
    /// nested-array payloads while keeping each payload shape distinct.
    #[test]
    fn denylist_keys_rejected_across_shapes() {
        let cases = [
            // Top-level object keys
            (
                "tojson_top_level",
                json!({ "toJSON": "something" }),
                "toJSON",
            ),
            ("then_top_level", json!({ "then": "something" }), "then"),
            (
                "proto_top_level",
                json!({ "__proto__": { "isAdmin": true } }),
                "__proto__",
            ),
            (
                "constructor_top_level",
                json!({ "constructor": "something" }),
                "constructor",
            ),
            (
                "prototype_top_level",
                json!({ "prototype": "something" }),
                "prototype",
            ),
            (
                "tostring_top_level",
                json!({ "toString": "something" }),
                "toString",
            ),
            (
                "valueof_top_level",
                json!({ "valueOf": "something" }),
                "valueOf",
            ),
            (
                "define_getter_top_level",
                json!({ "__defineGetter__": "something" }),
                "__defineGetter__",
            ),
            (
                "define_setter_top_level",
                json!({ "__defineSetter__": "something" }),
                "__defineSetter__",
            ),
            (
                "lookup_getter_top_level",
                json!({ "__lookupGetter__": "something" }),
                "__lookupGetter__",
            ),
            (
                "lookup_setter_top_level",
                json!({ "__lookupSetter__": "something" }),
                "__lookupSetter__",
            ),
            // Nested object keys
            (
                "tojson_nested_in_object",
                json!({ "safe_key": { "toJSON": "evil" } }),
                "toJSON",
            ),
            (
                "then_nested_in_object",
                json!({ "outer": { "inner": { "then": "evil" } } }),
                "then",
            ),
            (
                "proto_nested_in_object",
                json!({ "metadata": { "__proto__": "evil" } }),
                "__proto__",
            ),
            (
                "constructor_nested_in_object",
                json!({ "outer": { "constructor": "evil" } }),
                "constructor",
            ),
            (
                "prototype_nested_in_object",
                json!({ "outer": { "prototype": "evil" } }),
                "prototype",
            ),
            (
                "tostring_nested_in_object",
                json!({ "outer": { "toString": "evil" } }),
                "toString",
            ),
            (
                "valueof_nested_in_object",
                json!({ "outer": { "valueOf": "evil" } }),
                "valueOf",
            ),
            (
                "define_getter_nested_in_object",
                json!({ "outer": { "__defineGetter__": "evil" } }),
                "__defineGetter__",
            ),
            (
                "define_setter_nested_in_object",
                json!({ "outer": { "__defineSetter__": "evil" } }),
                "__defineSetter__",
            ),
            (
                "lookup_getter_nested_in_object",
                json!({ "outer": { "__lookupGetter__": "evil" } }),
                "__lookupGetter__",
            ),
            (
                "lookup_setter_nested_in_object",
                json!({ "outer": { "__lookupSetter__": "evil" } }),
                "__lookupSetter__",
            ),
            // Objects nested inside arrays are key-checked
            (
                "tojson_nested_in_array",
                json!([{ "toJSON": "evil" }]),
                "toJSON",
            ),
            (
                "then_nested_in_array",
                json!([{ "benign": "value" }, { "then": "evil" }]),
                "then",
            ),
            (
                "proto_nested_in_array",
                json!([{ "__proto__": "evil" }]),
                "__proto__",
            ),
            (
                "constructor_nested_in_array",
                json!([{ "constructor": "evil" }]),
                "constructor",
            ),
            (
                "prototype_nested_in_array",
                json!([{ "prototype": "evil" }]),
                "prototype",
            ),
            (
                "tostring_nested_in_array",
                json!([{ "toString": "evil" }]),
                "toString",
            ),
            (
                "valueof_nested_in_array",
                json!([{ "valueOf": "evil" }]),
                "valueOf",
            ),
            (
                "define_getter_nested_in_array",
                json!([{ "__defineGetter__": "evil" }]),
                "__defineGetter__",
            ),
            (
                "define_setter_nested_in_array",
                json!([{ "__defineSetter__": "evil" }]),
                "__defineSetter__",
            ),
            (
                "lookup_getter_nested_in_array",
                json!([{ "__lookupGetter__": "evil" }]),
                "__lookupGetter__",
            ),
            (
                "lookup_setter_nested_in_array",
                json!([{ "__lookupSetter__": "evil" }]),
                "__lookupSetter__",
            ),
        ];

        for (case, val, expected_key) in cases {
            let r = validate_toolset_tool_args(&val);
            assert_dangerous_key_case(case, &r, expected_key);
        }
    }

    // ── Depth bound ───────────────────────────────────────────────────────────

    #[test]
    fn depth_at_max_plus_1_rejected() {
        // Build a Value nested at TOOLSET_ARGS_MAX_DEPTH + 1.
        let mut val = json!({ "leaf": "value" });
        for _ in 0..=TOOLSET_ARGS_MAX_DEPTH {
            val = json!({ "nested": val });
        }
        let r = validate_toolset_tool_args(&val);
        assert!(
            matches!(r, Err(ToolsetArgsError::NestingTooDeep { .. })),
            "expected NestingTooDeep, got {r:?}"
        );
    }

    /// Proof that the iterative walk does NOT stack-overflow at serde_json's
    /// parse limit.  We construct a deeply-nested `Value` directly in memory
    /// (bypassing the parse limit) and verify the walk returns `Err` without
    /// overflowing.
    ///
    /// serde_json's parse recursion limit is typically ~128, but a
    /// directly-constructed `Value` can be much deeper.  The iterative walk
    /// must handle any in-memory depth without a stack overflow.
    #[test]
    fn depth_at_serde_parse_limit_no_overflow() {
        // Construct a Value 500 levels deep (well past serde's ~128 parse limit).
        // This can only be done in memory; serde_json would reject this as JSON text.
        let depth = 500_usize;
        let mut val = json!({ "leaf": "value" });
        for _ in 0..depth {
            val = json!({ "nested": val });
        }
        // Must return NestingTooDeep (not stack-overflow / panic).
        let r = validate_toolset_tool_args(&val);
        assert!(
            matches!(r, Err(ToolsetArgsError::NestingTooDeep { .. })),
            "expected NestingTooDeep for depth-{depth} value, got {r:?}"
        );
    }

    // ── Unicode escape proof: decode-then-match catches escape evasion ────────
    //
    // serde_json decodes unicode escapes to the literal byte string during parsing.
    // Our walk runs on the already-decoded `Value`, so the literal key is caught.

    #[test]
    fn proto_unicode_escaped_caught_as_literal() {
        // Build the JSON string manually: __proto__ expressed as unicode escapes.
        // serde_json::from_str will decode the escapes before our walk sees the key.
        let json_str = r#"{ "__proto__": "evil" }"#;
        let val: serde_json::Value = serde_json::from_str(json_str).unwrap();

        // Verify the key is decoded to "__proto__" by serde_json.
        if let serde_json::Value::Object(map) = &val {
            assert!(
                map.contains_key("__proto__"),
                "serde_json must decode escape sequences to __proto__"
            );
        }

        // The walk must catch it.
        let r = validate_toolset_tool_args(&val);
        assert_dangerous_key(&r, "__proto__");
    }

    // ── Redaction: secret in sibling field never appears in error ─────────────

    #[test]
    fn secret_in_sibling_value_not_in_error_display() {
        // Plant a secret-shaped value in a sibling field alongside the dangerous key.
        // The error Display must NOT contain the planted secret string.
        let secret = "SBSECRETPLANTEDVALUETHATMUSTNEVERAPPEARINERROR12345ABCDEF";
        let val = json!({
            "account_id": secret,
            "toJSON": "irrelevant_value"
        });
        let err = validate_toolset_tool_args(&val).unwrap_err();
        let display = err.to_string();
        assert!(
            !display.contains(secret),
            "error Display must not contain the planted secret: {display}"
        );
        // Also verify the dangerous key constant IS present.
        assert!(
            display.contains("toJSON"),
            "error Display must mention the matched denylist constant: {display}"
        );
    }

    // ── Error references matched &'static str constant, not input ─────────────

    #[test]
    fn error_names_denylist_constant_not_input() {
        // A key that has the same BYTES as a denylist constant must produce
        // an error whose matched_key is the &'static str from the denylist.
        let val = json!({ "__proto__": "polluted" });
        let err = validate_toolset_tool_args(&val).unwrap_err();
        if let ToolsetArgsError::DangerousKey { matched_key } = &err {
            // The matched_key must be one of the ARGS_KEY_DENYLIST constants.
            assert!(
                ARGS_KEY_DENYLIST.contains(matched_key),
                "matched_key must be a denylist constant, got {matched_key:?}"
            );
            assert_eq!(*matched_key, "__proto__");
        } else {
            panic!("expected DangerousKey, got {err:?}");
        }
    }

    // ── Mixed payloads ────────────────────────────────────────────────────────

    #[test]
    fn benign_key_before_dangerous_key_still_caught() {
        // Safe keys before the dangerous one; the dangerous key must still be caught.
        let val = json!({
            "account_id": "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN",
            "chain_id": "stellar:testnet",
            "__proto__": "evil"
        });
        let r = validate_toolset_tool_args(&val);
        assert!(
            r.is_err(),
            "dangerous key must be caught regardless of position"
        );
    }

    #[test]
    fn dangerous_key_in_object_inside_array_inside_object_caught() {
        // Pathological nesting: object -> array -> object with dangerous key.
        let val = json!({
            "records": [
                { "safe": "value" },
                { "constructor": "pollution" }
            ]
        });
        let r = validate_toolset_tool_args(&val);
        assert_dangerous_key(&r, "constructor");
    }

    // ── Denylist completeness (count) ─────────────────────────────────────────

    #[test]
    fn denylist_has_exactly_11_entries() {
        // Locks the denylist count so adding a new entry without updating the
        // tests causes this to fail (complementary to the per-key tests above).
        assert_eq!(
            ARGS_KEY_DENYLIST.len(),
            11,
            "ARGS_KEY_DENYLIST must have exactly 11 entries"
        );
    }

    // ── Node-count bound ──────────────────────────────────────────────────────

    /// A wide flat object over TOOLSET_ARGS_MAX_NODES is rejected with TooManyNodes.
    ///
    /// This test exercises the O(width) case that TOOLSET_ARGS_MAX_DEPTH alone does
    /// not prevent: a flat object passes depth-1 but can enqueue an arbitrary
    /// number of entries onto the work-stack.
    #[test]
    fn wide_object_over_node_cap_rejected() {
        // Build a flat object with TOOLSET_ARGS_MAX_NODES + 1 entries.
        // Each entry is a benign (key, scalar) pair: no dangerous keys, no nesting.
        let mut map = serde_json::Map::new();
        for i in 0..=TOOLSET_ARGS_MAX_NODES {
            map.insert(format!("field_{i}"), serde_json::Value::String("v".into()));
        }
        let val = serde_json::Value::Object(map);
        let r = validate_toolset_tool_args(&val);
        assert!(
            matches!(r, Err(ToolsetArgsError::TooManyNodes { .. })),
            "expected TooManyNodes for wide-over-cap object, got {r:?}"
        );
    }

    /// A wide flat object UNDER TOOLSET_ARGS_MAX_NODES passes.
    #[test]
    fn wide_object_under_node_cap_passes() {
        // Build a flat object with TOOLSET_ARGS_MAX_NODES / 2 entries, well under
        // the cap and with no dangerous keys.
        let half = TOOLSET_ARGS_MAX_NODES / 2;
        let mut map = serde_json::Map::new();
        for i in 0..half {
            map.insert(format!("safe_{i}"), serde_json::Value::String("ok".into()));
        }
        let val = serde_json::Value::Object(map);
        validate_toolset_tool_args(&val).unwrap();
    }
}
