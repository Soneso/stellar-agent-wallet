//! The attribute macro that registers the MCP tools of an `impl` block.
//!
//! The emitted code names `inventory::submit!` and
//! `stellar_agent_core::policy::McpToolRegistration` by path, so the crate that
//! uses the macro depends on both. A proc-macro crate cannot export the type
//! itself.
//!
//! The code runs inside the compiler with the rights of the build. It must read no
//! environment variable, file or socket, and must have no `#[link]` attribute and no
//! `extern "C"` declaration.

#![forbid(unsafe_code)]

extern crate proc_macro;

use darling::{FromMeta, ast::NestedMeta};
use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::{ImplItem, ItemImpl, parse_macro_input};

mod args;

use args::McpToolItemArgs;

/// Registers each `#[mcp_tool_item(...)]` fn of an `impl` block in the tool registry.
///
/// Every fn with rmcp's `#[tool(...)]` needs exactly one `#[mcp_tool_item(...)]`,
/// and the reverse, so neither attribute stands alone on a fn of the block. The
/// macro strips the markers and emits one `inventory::submit!` item per marker. The
/// items follow the block, because they are valid at module scope and not inside an
/// `impl`.
///
/// ```rust,ignore
/// #[mcp_tool_router]
/// #[tool_router]
/// impl WalletServer {
///     #[mcp_tool_item(
///         name = "stellar_pay_commit",
///         destructive_hint = true,
///         read_only_hint = false,
///         chain_id_required = true,
///         value_kind = "moves_value"
///     )]
///     #[tool(name = "stellar_pay_commit", description = "...",
///            annotations(read_only_hint = false, destructive_hint = true))]
///     async fn stellar_pay_commit(&self, ...) -> Result<...> { ... }
/// }
/// ```
///
/// # Obligations of the caller
///
/// - Put the attribute above `#[tool_router]`. It then reads the `#[tool]`
///   attributes before another macro on the block can change them.
/// - Repeat the name and the hints of `#[tool]` exactly. The macro does not compare
///   them.
/// - Set `value_kind` to `"moves_value"` on a tool that moves value, and to
///   `"opaque_sign"` on a tool that signs supplied material whose value effect the
///   wallet cannot resolve. Without it the tool registers as `ReadOnly`, whatever its
///   hints say. That is right for a tool that signs a message.
/// - Put no `#[cfg]` on a tool fn. It is not copied to the registration, so the
///   registry would name a tool that is compiled out.
///
/// # Errors
///
/// The expansion is a compile error when:
/// - the attribute is not on an `impl` block
/// - a marker does not parse: a missing or unknown argument, or a value of the
///   wrong type
/// - a fn has more than one marker
/// - a fn has only one of `#[tool(...)]` and `#[mcp_tool_item(...)]`
/// - `value_kind` is none of `"read_only"`, `"moves_value"` and `"opaque_sign"`
#[proc_macro_attribute]
pub fn mcp_tool_router(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let mut impl_block = parse_macro_input!(item as ItemImpl);

    match expand_mcp_tool_router(&mut impl_block) {
        Ok(ts) => ts.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

fn expand_mcp_tool_router(impl_block: &mut ItemImpl) -> syn::Result<TokenStream2> {
    let mut submit_items: Vec<TokenStream2> = Vec::new();

    let last_segment_is = |attr: &syn::Attribute, name: &str| {
        attr.path()
            .segments
            .last()
            .is_some_and(|seg| seg.ident == name)
    };

    for item in &mut impl_block.items {
        if let ImplItem::Fn(fn_item) = item {
            // Every marker is parsed before the count is checked, so a malformed
            // marker reports its own parse error.
            let mut marker: Option<McpToolItemArgs> = None;
            let mut more_than_one_marker = false;
            let mut has_rmcp_tool_attr = false;

            for attr in &fn_item.attrs {
                has_rmcp_tool_attr |= last_segment_is(attr, "tool");
                if last_segment_is(attr, "mcp_tool_item") {
                    let attr_args =
                        NestedMeta::parse_meta_list(attr.meta.require_list()?.tokens.clone())?;
                    let args = McpToolItemArgs::from_list(&attr_args)?;
                    more_than_one_marker |= marker.replace(args).is_some();
                }
            }

            // With two markers, the values of one would silently replace those of
            // the other.
            if more_than_one_marker {
                return Err(syn::Error::new_spanned(
                    &fn_item.sig.ident,
                    "fn carries more than one #[mcp_tool_item(...)] attribute; \
                     expected at most one (each tool fn must have a single registration annotation)",
                ));
            }

            if has_rmcp_tool_attr && marker.is_none() {
                return Err(syn::Error::new_spanned(
                    &fn_item.sig.ident,
                    "fn carries #[tool(...)] but is missing #[mcp_tool_item(...)]; \
                     each rmcp tool fn must declare wallet registry metadata",
                ));
            }

            if !has_rmcp_tool_attr && marker.is_some() {
                return Err(syn::Error::new_spanned(
                    &fn_item.sig.ident,
                    "fn carries #[mcp_tool_item(...)] but is missing rmcp's #[tool(...)]; \
                     a registry entry must correspond to an actual MCP tool",
                ));
            }

            // rustc would refuse the marker as an unknown attribute.
            fn_item
                .attrs
                .retain(|attr| !last_segment_is(attr, "mcp_tool_item"));

            if let Some(args) = marker {
                let McpToolItemArgs {
                    name,
                    destructive_hint,
                    read_only_hint,
                    chain_id_required,
                    value_kind,
                } = args;

                // An unknown value is an error, so that a typo cannot register a
                // value-moving tool as `ReadOnly`.
                let value_kind_tokens = match value_kind.as_deref() {
                    None | Some("read_only") => {
                        quote! { ::stellar_agent_core::policy::ToolValueKind::ReadOnly }
                    }
                    Some("moves_value") => {
                        quote! { ::stellar_agent_core::policy::ToolValueKind::MovesValue }
                    }
                    Some("opaque_sign") => {
                        quote! { ::stellar_agent_core::policy::ToolValueKind::OpaqueSign }
                    }
                    Some(other) => {
                        return Err(syn::Error::new_spanned(
                            &fn_item.sig.ident,
                            format!(
                                "#[mcp_tool_item] value_kind = \"{other}\" is not recognised; \
                                 expected one of \"read_only\", \"moves_value\", \"opaque_sign\""
                            ),
                        ));
                    }
                };

                submit_items.push(quote! {
                    ::inventory::submit! {
                        ::stellar_agent_core::policy::McpToolRegistration {
                            name: #name,
                            destructive_hint: #destructive_hint,
                            read_only_hint: #read_only_hint,
                            chain_id_required: #chain_id_required,
                            value_kind: #value_kind_tokens,
                        }
                    }
                });
            }
        }
    }

    Ok(quote! {
        #impl_block
        #(#submit_items)*
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Unit tests for expand_mcp_tool_router
// ─────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use syn::parse_quote;

    // Helper: count the number of `::inventory::submit!` calls in the expanded
    // token stream.  Counts the literal token sequence `inventory :: submit !`
    // (with the spacing produced by `proc-macro2::TokenStream::to_string`),
    // which is unique to the macro invocation and cannot occur in any field or
    // method identifier (the `::` and `!` punctuation rules out collisions with
    // identifiers like `submit_handler`, `submit_items`, etc.).
    fn count_submit_items(ts: &TokenStream2) -> usize {
        ts.to_string().matches("inventory :: submit !").count()
    }

    /// (a) An impl block with no `#[mcp_tool_item]` annotations produces an `Ok`
    /// result with zero `inventory::submit!` items emitted.
    #[test]
    fn zero_mcp_tool_items_produces_empty_submit_list() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                fn not_a_tool(&self) {}
            }
        };
        let result = expand_mcp_tool_router(&mut impl_block);
        assert!(
            result.is_ok(),
            "expected Ok for impl block with no #[mcp_tool_item]"
        );
        assert_eq!(
            count_submit_items(&result.unwrap()),
            0,
            "expected zero inventory::submit! items when no fns carry #[mcp_tool_item]"
        );
    }

    /// (b) A single `#[mcp_tool_item]` annotation on one fn produces exactly one
    /// `inventory::submit!` item in the expanded output, and the annotation is
    /// stripped from the impl block.
    #[test]
    fn one_mcp_tool_item_produces_one_submit_item() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_balances",
                    destructive_hint = false,
                    read_only_hint = true,
                    chain_id_required = true
                )]
                #[tool(name = "stellar_balances")]
                fn stellar_balances(&self) {}
            }
        };
        let result = expand_mcp_tool_router(&mut impl_block);
        assert!(
            result.is_ok(),
            "expected Ok for a single valid #[mcp_tool_item]"
        );
        let expanded = result.unwrap();
        assert_eq!(
            count_submit_items(&expanded),
            1,
            "expected exactly one inventory::submit! item for one #[mcp_tool_item] fn"
        );
        // The stripped impl block must no longer contain `mcp_tool_item`.
        assert!(
            !expanded.to_string().contains("mcp_tool_item"),
            "expand_mcp_tool_router must strip #[mcp_tool_item] from the impl block"
        );
    }

    /// (c) Two `#[mcp_tool_item]` annotations on the same fn must produce an `Err`
    /// containing the expected message substring (binding-integrity guarantee).
    ///
    /// Fail-closed contract: silently using the last annotation would allow one
    /// annotation to shadow another with different `destructive_hint` values.
    #[test]
    fn two_mcp_tool_items_on_same_fn_returns_err() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = true,
                    read_only_hint = false,
                    chain_id_required = true
                )]
                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = false,
                    read_only_hint = false,
                    chain_id_required = false
                )]
                fn stellar_pay(&self) {}
            }
        };
        let result = expand_mcp_tool_router(&mut impl_block);
        assert!(
            result.is_err(),
            "expected Err when a fn carries more than one #[mcp_tool_item] attribute"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("more than one #[mcp_tool_item(...)]"),
            "error message must mention 'more than one #[mcp_tool_item(...)]'; got: {err_msg}"
        );
    }

    /// (d) A malformed `#[mcp_tool_item]` missing a required field produces an
    /// `Err` from darling's `FromMeta` parsing.
    ///
    /// The fixture carries the sibling `#[tool(...)]`, so the missing
    /// `chain_id_required` field is the fixture's single defect. The assertion
    /// requires the error message to name that field.
    #[test]
    fn malformed_mcp_tool_item_missing_field_returns_err() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                // Missing `chain_id_required`: darling must reject this.
                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = true,
                    read_only_hint = false
                )]
                #[tool(name = "stellar_pay")]
                fn stellar_pay(&self) {}
            }
        };
        let result = expand_mcp_tool_router(&mut impl_block);
        assert!(
            result.is_err(),
            "expected Err when #[mcp_tool_item] is missing required field chain_id_required"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Missing field") && err_msg.contains("chain_id_required"),
            "error message must name the missing field chain_id_required; got: {err_msg}"
        );

        // A malformed second marker reports its parse error, not the
        // more-than-one error: every marker is parsed before the count check.
        let mut doubled: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = true,
                    read_only_hint = false,
                    chain_id_required = true
                )]
                #[mcp_tool_item(name = "stellar_pay", destructive_hint = true, read_only_hint = false)]
                #[tool(name = "stellar_pay")]
                fn stellar_pay(&self) {}
            }
        };
        let err_msg = expand_mcp_tool_router(&mut doubled)
            .unwrap_err()
            .to_string();
        assert!(err_msg.contains("chain_id_required"), "got: {err_msg}");
    }

    /// (d2) Control for (d): the same fixture with `chain_id_required` present
    /// expands without error, so the rejection in (d) comes from that field alone.
    #[test]
    fn well_formed_mcp_tool_item_with_all_required_fields_expands_ok() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = true,
                    read_only_hint = false,
                    chain_id_required = true
                )]
                #[tool(name = "stellar_pay")]
                fn stellar_pay(&self) {}
            }
        };
        let result = expand_mcp_tool_router(&mut impl_block);
        assert!(
            result.is_ok(),
            "expected Ok when every required field is present; got: {:?}",
            result.err()
        );
        assert_eq!(
            count_submit_items(&result.unwrap()),
            1,
            "expected exactly one inventory::submit! item for the well-formed annotation"
        );
    }

    /// (e) Two separately-annotated fns each produce one submit! item (total: 2).
    #[test]
    fn two_annotated_fns_produce_two_submit_items() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_balances",
                    destructive_hint = false,
                    read_only_hint = true,
                    chain_id_required = true
                )]
                #[tool(name = "stellar_balances")]
                fn stellar_balances(&self) {}

                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = true,
                    read_only_hint = false,
                    chain_id_required = true
                )]
                #[tool(name = "stellar_pay")]
                fn stellar_pay(&self) {}
            }
        };
        let result = expand_mcp_tool_router(&mut impl_block);
        assert!(
            result.is_ok(),
            "expected Ok for two valid #[mcp_tool_item] fns"
        );
        assert_eq!(
            count_submit_items(&result.unwrap()),
            2,
            "expected exactly two inventory::submit! items for two annotated fns"
        );
    }

    /// (f) A fn carrying `#[tool(...)]` but missing `#[mcp_tool_item(...)]`
    /// produces an `Err` (binding-integrity check).
    #[test]
    fn tool_attr_without_mcp_tool_item_returns_err() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                #[tool(name = "stellar_pay")]
                fn stellar_pay(&self) {}
            }
        };
        let result = expand_mcp_tool_router(&mut impl_block);
        assert!(
            result.is_err(),
            "expected Err when #[tool] is present without #[mcp_tool_item]"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("missing #[mcp_tool_item"),
            "error message must mention missing #[mcp_tool_item]; got: {err_msg}"
        );
    }

    /// (g) The emitted submit! item contains the correct field values from the
    /// `#[mcp_tool_item(...)]` annotation.
    #[test]
    fn emitted_submit_item_contains_correct_field_values() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = true,
                    read_only_hint = false,
                    chain_id_required = true
                )]
                #[tool(name = "stellar_pay")]
                fn stellar_pay(&self) {}
            }
        };
        let expanded = expand_mcp_tool_router(&mut impl_block)
            .expect("expected Ok for a single valid #[mcp_tool_item]");
        let ts_str = expanded.to_string();
        // The emitted submit! must reference the correct name and bool values.
        // Match the registration field form `name : "stellar_pay"`, NOT the bare
        // identifier (the preserved impl block still contains `fn stellar_pay`),
        // so a wrong or omitted name in the submit! item is caught.
        assert!(
            ts_str.contains("name : \"stellar_pay\""),
            "emitted submit! item must contain name : \"stellar_pay\""
        );
        assert!(
            ts_str.contains("destructive_hint : true"),
            "emitted TokenStream must contain destructive_hint : true"
        );
        assert!(
            ts_str.contains("read_only_hint : false"),
            "emitted TokenStream must contain read_only_hint : false"
        );
        assert!(
            ts_str.contains("chain_id_required : true"),
            "emitted TokenStream must contain chain_id_required : true"
        );
        assert!(
            ts_str.contains("McpToolRegistration"),
            "emitted TokenStream must reference McpToolRegistration"
        );
    }

    /// (g2) An omitted `value_kind` emits the back-compatible `ReadOnly`
    /// default, and an explicit `value_kind = "moves_value"` emits `MovesValue`.
    #[test]
    fn value_kind_defaults_to_read_only_and_honours_explicit_value() {
        let mut omitted: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_balances",
                    destructive_hint = false,
                    read_only_hint = true,
                    chain_id_required = true
                )]
                #[tool(name = "stellar_balances")]
                fn stellar_balances(&self) {}
            }
        };
        let expanded = expand_mcp_tool_router(&mut omitted).expect("ok");
        assert!(
            expanded.to_string().contains(
                "value_kind : :: stellar_agent_core :: policy :: ToolValueKind :: ReadOnly"
            ),
            "omitted value_kind must emit the ReadOnly default: {}",
            expanded
        );

        let mut explicit: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = true,
                    read_only_hint = false,
                    chain_id_required = true,
                    value_kind = "moves_value"
                )]
                #[tool(name = "stellar_pay")]
                fn stellar_pay(&self) {}
            }
        };
        let expanded = expand_mcp_tool_router(&mut explicit).expect("ok");
        assert!(
            expanded.to_string().contains(
                "value_kind : :: stellar_agent_core :: policy :: ToolValueKind :: MovesValue"
            ),
            "explicit value_kind must emit MovesValue: {}",
            expanded
        );
    }

    /// (g3) An unrecognised `value_kind` string is a compile error so a typo
    /// cannot silently downgrade a value-moving tool to `ReadOnly`.
    #[test]
    fn unrecognised_value_kind_is_a_compile_error() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = true,
                    read_only_hint = false,
                    chain_id_required = true,
                    value_kind = "moves-value"
                )]
                #[tool(name = "stellar_pay")]
                fn stellar_pay(&self) {}
            }
        };
        let err = expand_mcp_tool_router(&mut impl_block).unwrap_err();
        assert!(
            err.to_string().contains("value_kind"),
            "error must mention value_kind: {}",
            err
        );
    }

    /// (g4) An explicit `value_kind = "read_only"` emits `ReadOnly`, the same
    /// variant the omitted default produces. The string shares the `None` arm
    /// of the mapping, so this test pins the string on its own.
    #[test]
    fn explicit_value_kind_read_only_emits_read_only_variant() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_balances",
                    destructive_hint = false,
                    read_only_hint = true,
                    chain_id_required = true,
                    value_kind = "read_only"
                )]
                #[tool(name = "stellar_balances")]
                fn stellar_balances(&self) {}
            }
        };
        let expanded = expand_mcp_tool_router(&mut impl_block).expect("ok");
        assert!(
            expanded.to_string().contains(
                "value_kind : :: stellar_agent_core :: policy :: ToolValueKind :: ReadOnly"
            ),
            "explicit value_kind = \"read_only\" must emit ReadOnly: {}",
            expanded
        );
    }

    /// (g5) An explicit `value_kind = "opaque_sign"` emits `OpaqueSign`. The
    /// policy dispatch gate derives the value class of a signature-only tool
    /// from this variant.
    #[test]
    fn explicit_value_kind_opaque_sign_emits_opaque_sign_variant() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = true,
                    read_only_hint = false,
                    chain_id_required = true,
                    value_kind = "opaque_sign"
                )]
                #[tool(name = "stellar_pay")]
                fn stellar_pay(&self) {}
            }
        };
        let expanded = expand_mcp_tool_router(&mut impl_block).expect("ok");
        assert!(
            expanded.to_string().contains(
                "value_kind : :: stellar_agent_core :: policy :: ToolValueKind :: OpaqueSign"
            ),
            "explicit value_kind = \"opaque_sign\" must emit OpaqueSign: {}",
            expanded
        );
    }

    /// (h) The strip removes ONLY `#[mcp_tool_item]` and preserves every other
    /// attribute on the fn, notably rmcp's `#[tool]` (which wires the router)
    /// and any `#[doc]`.  A strip that removed a sibling would silently break
    /// the rmcp wiring, so this asserts the exact surviving set.
    #[test]
    fn strip_preserves_sibling_attributes() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                // #[mcp_tool_item] sits between its siblings, so the strip
                // must keep the attributes on both sides of it.
                #[tool(name = "stellar_pay")]
                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = true,
                    read_only_hint = false,
                    chain_id_required = true
                )]
                #[doc = "keep me"]
                fn stellar_pay(&self) {}
            }
        };
        expand_mcp_tool_router(&mut impl_block)
            .expect("expected Ok for a fn carrying #[tool] + #[mcp_tool_item]");
        // expand_mcp_tool_router strips in place; inspect the mutated fn.
        let ImplItem::Fn(fn_item) = &impl_block.items[0] else {
            panic!("expected a fn item");
        };
        assert_eq!(
            fn_item.attrs.len(),
            2,
            "strip must remove only #[mcp_tool_item], leaving #[tool] and #[doc]"
        );
        assert!(
            fn_item.attrs.iter().any(|a| a.path().is_ident("tool")),
            "the sibling #[tool] attribute must survive the strip"
        );
        assert!(
            fn_item.attrs.iter().any(|a| a.path().is_ident("doc")),
            "the sibling #[doc] attribute must survive the strip"
        );
        assert!(
            !fn_item
                .attrs
                .iter()
                .any(|a| a.path().is_ident("mcp_tool_item")),
            "the #[mcp_tool_item] attribute must be stripped"
        );
    }

    /// (i) A fn carrying `#[mcp_tool_item(...)]` with no sibling `#[tool(...)]`
    /// produces an `Err`: a registry entry must correspond to a real MCP tool,
    /// so an orphan annotation can never emit a phantom registration.
    #[test]
    fn mcp_tool_item_without_tool_returns_err() {
        let mut impl_block: ItemImpl = parse_quote! {
            impl Dummy {
                #[mcp_tool_item(
                    name = "stellar_pay",
                    destructive_hint = true,
                    read_only_hint = false,
                    chain_id_required = true
                )]
                fn stellar_pay(&self) {}
            }
        };
        let result = expand_mcp_tool_router(&mut impl_block);
        assert!(
            result.is_err(),
            "expected Err when #[mcp_tool_item] is present without #[tool]"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("missing rmcp's #[tool"),
            "error message must mention the missing #[tool]; got: {err_msg}"
        );
    }
}
