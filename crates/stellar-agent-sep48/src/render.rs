//! SEP-48 typed-arg rendering.
//!
//! Given a parsed [`soroban_spec_tools::Spec`] and a decoded invocation
//! `(function_name, args: Vec<ScVal>)`, this module renders each argument as a
//! typed JSON value using the function's parameter spec.
//!
//! # Output shape
//!
//! The output is a deterministic JSON object:
//!
//! ```json
//! {
//!   "contract": "CBIELTK6...",
//!   "function": "approve",
//!   "args": {
//!     "from": "GABC...",
//!     "spender": "GABC...",
//!     "amount": "1000000",
//!     "live_until_ledger": 100
//!   }
//! }
//! ```
//!
//! JSON keys are alphabetically sorted (`serde_json::Map` uses `BTreeMap` by
//! default), giving deterministic JSON serialisation. The positional mapping
//! from `ScVal` args to parameter names follows spec declaration order
//! (`inputs` list of `ScSpecFunctionV0`). This mirrors the field-by-field
//! mapping in KMP Stellar SDK `contract/ContractSpec.kt`.
//!
//! # SEP-48 specification
//!
//! The SEP-48 specification: `ScSpecFunctionV0` carries an `inputs` list of
//! `ScSpecFunctionInputV0 { name: String, type_: SCSpecTypeDef }`. Each param
//! name and type is used to label and coerce the corresponding positional
//! `ScVal` arg.

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use soroban_spec_tools::Spec;
use stellar_agent_core::observability::redact::untrusted_display_bounded;
use stellar_xdr::{ScSpecEntry, ScSpecFunctionV0};

use crate::error::Sep48Error;

/// A fully typed preview of a contract function invocation.
///
/// Produced by [`render_typed_args`]. Serialises as a deterministic JSON
/// object with alphabetically sorted keys.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TypedPreview {
    /// The C-strkey of the invoked contract.
    pub contract: String,
    /// The name of the invoked function.
    pub function: String,
    /// Typed argument values, keyed by parameter name in alphabetical order.
    ///
    /// The underlying `serde_json::Map` uses `BTreeMap` (alphabetically sorted)
    /// which gives deterministic JSON serialisation. Keyed on parameter names
    /// from the SEP-48 spec (`ScSpecFunctionInputV0.name`).
    pub args: serde_json::Map<String, Value>,
    /// Human-readable function documentation from the spec, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

/// Renders a contract invocation as a [`TypedPreview`] by mapping each
/// positional `ScVal` argument to its declared name and type from the SEP-48
/// spec.
///
/// # Arguments
///
/// * `entries`: the parsed `ScSpecEntry` list from the contract's
///   `contractspecv0` custom section.
/// * `contract_strkey`: the C-strkey of the invoked contract (for the output
///   `contract` field).
/// * `function_name`: the name of the invoked function.
/// * `args`: the positional `ScVal` arguments from `InvokeContractArgs.args`.
///
/// # Output
///
/// Returns a [`TypedPreview`] with `args` keyed by parameter name. Keys are
/// in alphabetical order (BTreeMap, deterministic output). The positional
/// argument-to-parameter mapping uses spec declaration order.
///
/// # Errors
///
/// - [`Sep48Error::FunctionNotFound`]: the function is not in the spec.
/// - [`Sep48Error::DuplicateParameterName`]: the spec declares two parameters
///   of the function under one name, so the preview could not show both
///   arguments.
/// - [`Sep48Error::ArgCountMismatch`]: the number of supplied args does not
///   match the number of parameters declared in the spec. Fail-closed: a
///   surplus arg is refused instead of dropped, and a missing arg is refused
///   instead of leaving its parameter out of a partial preview.
/// - [`Sep48Error::UnsupportedArgType`]: an argument's `ScType` cannot be
///   rendered to JSON by `soroban_spec_tools::Spec::xdr_to_json`.
pub fn render_typed_args(
    entries: &[ScSpecEntry],
    contract_strkey: &str,
    function_name: &str,
    args: &[stellar_xdr::ScVal],
) -> Result<TypedPreview, Sep48Error> {
    // `Spec` looks a nested type up by the first entry of any kind with its
    // name, so it gets only the types: a function or an event of that name
    // would hide the type.
    let spec = Spec(Some(
        entries
            .iter()
            .filter(|entry| {
                matches!(
                    entry,
                    ScSpecEntry::UdtStructV0(_)
                        | ScSpecEntry::UdtUnionV0(_)
                        | ScSpecEntry::UdtEnumV0(_)
                        | ScSpecEntry::UdtErrorEnumV0(_)
                )
            })
            .cloned()
            .collect(),
    ));

    // The function is looked up among the functions for the same reason.
    let func: &ScSpecFunctionV0 = entries
        .iter()
        .find_map(|entry| match entry {
            ScSpecEntry::FunctionV0(func) if func.name.to_utf8_string_lossy() == function_name => {
                Some(func)
            }
            _ => None,
        })
        .ok_or(Sep48Error::FunctionNotFound)?;

    // The names are compared as the keys of the preview, after lossy decoding.
    let mut names = BTreeSet::new();
    for param in func.inputs.iter() {
        if !names.insert(param.name.to_utf8_string_lossy()) {
            return Err(Sep48Error::DuplicateParameterName {
                parameter: untrusted_display_bounded(param.name.as_slice()),
            });
        }
    }

    // ── Fail-closed arity check ───────────────────────────────────────────────
    //
    // A Soroban contract function has fixed arity defined by its SEP-48 spec.
    // Mismatch → hard error BEFORE rendering. The render loop zips the args
    // with the parameters, so without this check a surplus arg would be
    // dropped and a missing arg would leave its parameter out, both producing
    // a misleading partial preview.
    let expected = func.inputs.len();
    let actual = args.len();
    if actual != expected {
        return Err(Sep48Error::ArgCountMismatch { expected, actual });
    }

    let doc_str: Option<String> = {
        let s = func.doc.to_utf8_string_lossy();
        if s.is_empty() { None } else { Some(s) }
    };

    // Build the args map; `serde_json::Map` is a `BTreeMap`, so the keys are
    // in alphabetical order (deterministic output).
    //
    // `soroban_spec_tools::Spec::xdr_to_json` uses `todo!()` for unimplemented
    // type combinations (e.g. `ScVal::Error` vs `ScType::Error`, exotic map
    // keys, UDT/ContractInstance variants, ClaimableBalance/LiquidityPool
    // ScAddress). The `catch_unwind` boundary turns an argument that reaches
    // one of these `todo!()` paths into a refusal:
    //   - `(ScVal::Error(_), ScType::Error) => todo!()`
    //   - `(v, typed) => todo!("{v:#?} doesn't have a matching {typed:#?}")`
    //   - exotic map/bytes/ContractInstance paths
    let mut args_map = Map::new();
    for (i, (val, param)) in args.iter().zip(func.inputs.iter()).enumerate() {
        let param_type = &param.type_;
        // `AssertUnwindSafe` is sound here: the call only reads what it borrows, and a
        // panic returns an error without touching `args_map`.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            spec.xdr_to_json(val, param_type)
        }));
        let json_val = match result {
            Ok(Ok(v)) => v,
            Ok(Err(_)) => {
                return Err(Sep48Error::UnsupportedArgType {
                    arg_index: i,
                    type_hint: format!(
                        "{param_type:?}: the argument does not match this parameter type"
                    ),
                });
            }
            Err(_panic) => {
                return Err(Sep48Error::UnsupportedArgType {
                    arg_index: i,
                    type_hint: format!(
                        "{param_type:?}: unsupported (soroban_spec_tools todo! path)"
                    ),
                });
            }
        };
        args_map.insert(param.name.to_utf8_string_lossy(), json_val);
    }

    Ok(TypedPreview {
        contract: contract_strkey.to_owned(),
        function: function_name.to_owned(),
        args: args_map,
        doc: doc_str,
    })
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
    use stellar_xdr::{ScSpecEntry, ScSpecFunctionInputV0, ScSpecFunctionV0, StringM};

    /// Build a minimal in-memory spec for an `approve(from: Address, amount: i128)` function.
    fn make_approve_spec() -> Vec<ScSpecEntry> {
        use stellar_xdr::{ScSpecTypeDef, VecM};
        let inputs: Vec<ScSpecFunctionInputV0> = vec![
            ScSpecFunctionInputV0 {
                doc: StringM::default(),
                name: "from".try_into().unwrap(),
                type_: ScSpecTypeDef::Address,
            },
            ScSpecFunctionInputV0 {
                doc: StringM::default(),
                name: "amount".try_into().unwrap(),
                type_: ScSpecTypeDef::I128,
            },
        ];
        let func = ScSpecFunctionV0 {
            doc: StringM::default(),
            name: "approve".try_into().unwrap(),
            inputs: inputs.try_into().unwrap(),
            outputs: VecM::default(),
        };
        vec![ScSpecEntry::FunctionV0(func)]
    }

    #[test]
    fn function_not_found_returns_error() {
        let entries = make_approve_spec();
        let result = render_typed_args(&entries, "CTEST...", "nonexistent", &[]);
        assert!(
            matches!(result, Err(Sep48Error::FunctionNotFound)),
            "unknown function must return FunctionNotFound"
        );
    }

    #[test]
    fn function_not_found_holds_no_requested_name() {
        let entries = make_approve_spec();
        let Err(err) = render_typed_args(&entries, "CTEST...", "credmarker7", &[]) else {
            panic!("the function must be refused");
        };
        assert_eq!(
            err.to_string(),
            "function must name a function declared in the contract spec"
        );
        assert_eq!(format!("{err:?}"), "FunctionNotFound");
    }

    /// A value that fails its parameter type keeps the position and the type,
    /// with no rendering of the value or of the foreign error.
    #[test]
    fn mismatched_arg_holds_no_refused_value() {
        use stellar_xdr::{ScSymbol, ScVal, ScVec};
        let entries = make_approve_spec();
        let symbol = ScVal::Symbol(ScSymbol("credmarker7".try_into().unwrap()));
        let vec = ScVal::Vec(Some(ScVec(vec![symbol].try_into().unwrap())));
        let Err(err) =
            render_typed_args(&entries, "CTEST...", "approve", &[vec, ScVal::Bool(true)])
        else {
            panic!("the argument must be refused");
        };
        assert_eq!(
            err.to_string(),
            "unsupported arg type at position 0: Address: the argument does not match this \
             parameter type"
        );
        assert!(!format!("{err:?}").contains("credmarker7"), "{err:?}");
    }

    /// Two parameters of one name are refused before the argument count is
    /// compared, and the refusal escapes the name.
    #[test]
    fn a_repeated_parameter_name_is_refused_with_the_name_escaped() {
        use stellar_xdr::{ScSpecTypeDef, VecM};
        let param = || ScSpecFunctionInputV0 {
            doc: StringM::default(),
            name: "to\n\u{202E}".try_into().unwrap(),
            type_: ScSpecTypeDef::Bool,
        };
        let entries = [ScSpecEntry::FunctionV0(ScSpecFunctionV0 {
            doc: StringM::default(),
            name: "approve".try_into().unwrap(),
            inputs: vec![param(), param()].try_into().unwrap(),
            outputs: VecM::default(),
        })];
        for args in [vec![], vec![stellar_xdr::ScVal::Bool(true); 2]] {
            let err = render_typed_args(&entries, "CTEST...", "approve", &args).unwrap_err();
            assert!(
                matches!(&err, Sep48Error::DuplicateParameterName { .. }),
                "{err:?}"
            );
            assert_eq!(
                err.to_string(),
                r#"the contract spec declares the parameter "to\n\u{202e}" more than once"#
            );
        }
    }

    /// A type that carries the function's name and precedes it in the spec does
    /// not hide the function.
    #[test]
    fn a_type_of_the_same_name_does_not_hide_the_function() {
        use stellar_xdr::{Int128Parts, ScAddress, ScSpecUdtStructV0, ScVal};
        let mut entries = vec![ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
            name: "approve".try_into().unwrap(),
            ..Default::default()
        })];
        entries.extend(make_approve_spec());
        let args = [
            ScVal::Address(ScAddress::default()),
            ScVal::I128(Int128Parts { hi: 0, lo: 7 }),
        ];
        let preview = render_typed_args(&entries, "CTEST...", "approve", &args).unwrap();
        assert_eq!(preview.args["amount"], "7");
    }

    /// A function or an event that carries the name of an argument's struct and
    /// precedes it in the spec does not hide the struct.
    #[test]
    fn a_function_or_event_of_the_same_name_does_not_hide_a_struct() {
        use stellar_xdr::{
            ScMap, ScMapEntry, ScSpecEventV0, ScSpecTypeDef, ScSpecTypeUdt, ScSpecUdtStructFieldV0,
            ScSpecUdtStructV0, ScSymbol, ScVal,
        };
        let namesakes = [
            ScSpecEntry::FunctionV0(ScSpecFunctionV0 {
                name: "Order".try_into().unwrap(),
                ..Default::default()
            }),
            ScSpecEntry::EventV0(ScSpecEventV0 {
                name: "Order".try_into().unwrap(),
                ..Default::default()
            }),
        ];
        let order = ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
            name: "Order".try_into().unwrap(),
            fields: vec![ScSpecUdtStructFieldV0 {
                name: "size".try_into().unwrap(),
                type_: ScSpecTypeDef::U32,
                ..Default::default()
            }]
            .try_into()
            .unwrap(),
            ..Default::default()
        });
        let place = ScSpecEntry::FunctionV0(ScSpecFunctionV0 {
            name: "place".try_into().unwrap(),
            inputs: vec![ScSpecFunctionInputV0 {
                doc: StringM::default(),
                name: "order".try_into().unwrap(),
                type_: ScSpecTypeDef::Udt(ScSpecTypeUdt {
                    name: "Order".try_into().unwrap(),
                }),
            }]
            .try_into()
            .unwrap(),
            ..Default::default()
        });
        let value = ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: ScVal::Symbol(ScSymbol("size".try_into().unwrap())),
                val: ScVal::U32(7),
            }]
            .try_into()
            .unwrap(),
        )));
        for namesake in namesakes {
            let entries = [namesake, order.clone(), place.clone()];
            let preview =
                render_typed_args(&entries, "CTEST...", "place", std::slice::from_ref(&value))
                    .unwrap();
            assert_eq!(preview.args["order"], serde_json::json!({ "size": 7 }));
        }
    }

    /// Verifies that supplying fewer args than spec params (or zero args) returns
    /// `ArgCountMismatch` rather than silently rendering a partial preview.
    #[test]
    fn arg_count_mismatch_fails_closed() {
        let entries = make_approve_spec();
        // The spec has 2 params (from: Address, amount: i128).
        // Supplying 0 args must return ArgCountMismatch, not an empty map.
        let result = render_typed_args(&entries, "CTEST...", "approve", &[]);
        assert!(
            matches!(
                result,
                Err(Sep48Error::ArgCountMismatch {
                    expected: 2,
                    actual: 0,
                })
            ),
            "zero args for 2-param function must return ArgCountMismatch(expected=2, actual=0), got: {result:?}"
        );
    }

    /// Verifies that supplying MORE args than spec params returns `ArgCountMismatch`
    /// instead of dropping the surplus arg from the preview.
    #[test]
    fn surplus_claimable_balance_arg_returns_arg_count_mismatch_not_panic() {
        use stellar_xdr::{ClaimableBalanceId, Hash, ScAddress, ScVal};
        let entries = make_approve_spec();
        // The spec has 2 params (from: Address, amount: i128).
        // Construct a surplus ScVal::Address(ScAddress::ClaimableBalance(...)).
        // The arity check must fire BEFORE any rendering attempt.
        let fake_address = ScVal::Address(ScAddress::ClaimableBalance(
            ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0u8; 32])),
        ));
        // Passing 3 args for a 2-param function: any arity mismatch → ArgCountMismatch.
        let from = ScVal::Address(ScAddress::Account(stellar_xdr::AccountId(
            stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256([0u8; 32])),
        )));
        let amount = ScVal::I128(stellar_xdr::Int128Parts { hi: 0, lo: 100 });
        let args = vec![from, amount, fake_address];
        // Must return ArgCountMismatch, not a preview of the first two args.
        let result = render_typed_args(&entries, "CTEST...", "approve", &args);
        assert!(
            matches!(
                result,
                Err(Sep48Error::ArgCountMismatch {
                    expected: 2,
                    actual: 3,
                })
            ),
            "3 args for 2-param function must return ArgCountMismatch(expected=2, actual=3), got: {result:?}"
        );
    }

    /// Verifies that passing an I128 ScVal where an Address is expected returns
    /// `UnsupportedArgType` at index 0 via the `Err(_panic)` arm. The arity matches
    /// (2 args for 2-param function), so the render loop is entered.
    ///
    /// `xdr_to_json(ScVal::I128, ScType::Address)` hits the `(v, typed) => todo!()`
    /// catch-all in `soroban_spec_tools::Spec::xdr_to_json` which panics. The
    /// `catch_unwind` boundary converts this to the `Err(_panic)` arm.
    #[test]
    fn i128_for_address_param_returns_unsupported_via_panic_arm() {
        use stellar_xdr::{Int128Parts, ScVal};
        let entries = make_approve_spec();
        // Spec: approve(from: Address, amount: i128).
        // Pass (I128, I128): xdr_to_json(I128, Address) hits todo!() (panic arm).
        let mismatch_val = ScVal::I128(Int128Parts {
            hi: 0,
            lo: 1_000_000,
        });
        let amount_val = ScVal::I128(Int128Parts {
            hi: 0,
            lo: 1_000_000,
        });
        let args = vec![mismatch_val, amount_val];
        let result = render_typed_args(&entries, "CTEST...", "approve", &args);
        assert!(
            matches!(
                result,
                Err(super::Sep48Error::UnsupportedArgType { arg_index: 0, .. })
            ),
            "I128 for Address param must return UnsupportedArgType at index 0, got: {result:?}"
        );
    }

    /// Under the installed panic hook, an argument that reaches the spec tools'
    /// `todo!()` arm logs the fixed text and returns the clean refusal; the
    /// panic payload formats the argument and stays out of stderr.
    ///
    /// The hook is process-wide, so the conversion runs in a child process.
    #[test]
    fn installed_panic_hook_holds_no_argument() {
        const CHILD_SWITCH: &str = "STELLAR_AGENT_SEP48_PANIC_HOOK_CHILD";
        const NAME: &str = "render::tests::installed_panic_hook_holds_no_argument";
        use stellar_agent_core::observability::{SubscriberConfig, init_subscriber_with};
        use stellar_xdr::{Int128Parts, ScSymbol, ScVal};

        if std::env::var_os(CHILD_SWITCH).is_some() {
            init_subscriber_with(SubscriberConfig::default().with_install_panic_hook(true))
                .expect("the subscriber installs");
            let args = vec![
                ScVal::Symbol(ScSymbol("credmarker7".try_into().unwrap())),
                ScVal::I128(Int128Parts { hi: 0, lo: 1 }),
            ];
            let entries = make_approve_spec();
            let Err(Sep48Error::UnsupportedArgType {
                arg_index: 0,
                type_hint,
            }) = render_typed_args(&entries, "CTEST...", "approve", &args)
            else {
                panic!("the mismatch is refused at index 0");
            };
            assert_eq!(
                type_hint,
                "Address: unsupported (soroban_spec_tools todo! path)"
            );
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD_SWITCH, "1")
            .env("STELLAR_AGENT_LOG", "trace")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}{stderr}");
        assert!(stdout.contains("1 passed"), "{stdout}");
        assert!(
            stderr.contains("a contract argument does not match its spec type"),
            "{stderr}"
        );
        assert!(!stderr.contains("credmarker7"), "{stderr}");
        assert!(!stdout.contains("credmarker7"), "{stdout}");
    }

    /// Verifies that a CAP-85 `ScVal::ExecutableTag` argument for a typed
    /// parameter returns `UnsupportedArgType` through the `catch_unwind`
    /// boundary: `xdr_to_json(ScVal::ExecutableTag, ScType::Address)` reaches
    /// the `(v, typed) => todo!()` catch-all in
    /// `soroban_spec_tools::Spec::xdr_to_json`, which panics.
    #[test]
    fn executable_tag_for_address_param_returns_unsupported_via_panic_arm() {
        use stellar_xdr::{Int128Parts, ScString, ScVal};
        let entries = make_approve_spec();
        let tag = ScVal::ExecutableTag(ScString("pool-v2".try_into().unwrap()));
        let amount_val = ScVal::I128(Int128Parts { hi: 0, lo: 500 });
        let args = vec![tag, amount_val];
        let result = render_typed_args(&entries, "CTEST...", "approve", &args);
        let Err(Sep48Error::UnsupportedArgType {
            arg_index,
            type_hint,
        }) = result
        else {
            panic!(
                "ExecutableTag for Address param must return UnsupportedArgType, got: {result:?}"
            );
        };
        assert_eq!(arg_index, 0);
        assert!(
            type_hint.ends_with("unsupported (soroban_spec_tools todo! path)"),
            "the panic arm must fire: {type_hint}"
        );
    }

    /// Verifies that passing a `ScVal::Vec(Some(_))` where an `Address` is expected
    /// returns `UnsupportedArgType` via the `Ok(Err(e))` arm (NOT via panic).
    ///
    /// `xdr_to_json(ScVal::Vec(Some(_)), ScType::Address)` routes through
    /// `sc_object_to_json` which returns `Err(Error::InvalidPair(...))` at the
    /// catch-all arm; no `todo!()` is hit. `catch_unwind` returns `Ok(Err(e))`
    /// which is processed by the `Ok(Err(e))` arm.
    #[test]
    fn vec_for_address_param_returns_unsupported_via_err_arm() {
        use stellar_xdr::{Int128Parts, ScVal, ScVec, VecM};
        let entries = make_approve_spec();
        // Spec: approve(from: Address, amount: i128). Arity = 2.
        // ScVal::Vec(Some(empty)) for the Address param: routes to sc_object_to_json
        // which returns Err(InvalidPair), with no panic.
        let vec_val = ScVal::Vec(Some(ScVec(VecM::default())));
        let amount_val = ScVal::I128(Int128Parts { hi: 0, lo: 500 });
        let args = vec![vec_val, amount_val];
        let result = render_typed_args(&entries, "CTEST...", "approve", &args);
        // The Ok(Err(e)) arm fires, wrapping the InvalidPair error.
        assert!(
            matches!(
                result,
                Err(super::Sep48Error::UnsupportedArgType { arg_index: 0, .. })
            ),
            "ScVal::Vec for Address param must return UnsupportedArgType at index 0 via Ok(Err) arm, got: {result:?}"
        );
    }

    /// Verifies that a zero-param function with zero args renders successfully
    /// and returns an empty args map with the correct contract + function fields.
    ///
    /// Covers the `Ok(TypedPreview { .. })` path where the loop body is never
    /// entered (args_map stays empty).
    #[test]
    fn zero_param_function_renders_successfully() {
        use stellar_xdr::{ScSpecEntry, ScSpecFunctionV0, StringM, VecM};
        let func = ScSpecFunctionV0 {
            doc: StringM::default(),
            name: "ping".try_into().unwrap(),
            inputs: VecM::default(),
            outputs: VecM::default(),
        };
        let entries = vec![ScSpecEntry::FunctionV0(func)];
        let result = render_typed_args(&entries, "CTEST...", "ping", &[]);
        let preview = result.expect("zero-param function with zero args must succeed");
        assert_eq!(preview.function, "ping");
        assert_eq!(preview.contract, "CTEST...");
        assert!(
            preview.args.is_empty(),
            "zero-param function must have empty args map"
        );
        assert!(preview.doc.is_none(), "no doc on this function");
    }

    /// Verifies that a function with a doc string populates `TypedPreview::doc`.
    ///
    /// Covers the `doc_str = Some(s)` branch in `render_typed_args`.
    #[test]
    fn function_with_doc_string_populates_preview_doc() {
        use stellar_xdr::{ScSpecEntry, ScSpecFunctionV0, VecM};
        let func = ScSpecFunctionV0 {
            doc: "Transfers tokens from sender to recipient."
                .try_into()
                .unwrap(),
            name: "transfer".try_into().unwrap(),
            inputs: VecM::default(),
            outputs: VecM::default(),
        };
        let entries = vec![ScSpecEntry::FunctionV0(func)];
        let result = render_typed_args(&entries, "CTEST...", "transfer", &[]);
        let preview = result.expect("function with doc must render successfully");
        assert_eq!(
            preview.doc.as_deref(),
            Some("Transfers tokens from sender to recipient."),
            "doc string must be present in TypedPreview"
        );
    }

    /// Verifies that `render_typed_args` produces the exact typed JSON map for a
    /// valid `approve(from: Address, amount: I128)` call with real ScVal values.
    ///
    /// Covers the `Ok(Ok(v)) => v` arm and the `args_map.insert` call.
    #[test]
    fn render_valid_approve_args_produces_exact_map() {
        use stellar_xdr::{AccountId, Int128Parts, PublicKey, ScAddress, ScVal, Uint256};
        let entries = make_approve_spec();
        let from_val = ScVal::Address(ScAddress::Account(AccountId(
            PublicKey::PublicKeyTypeEd25519(Uint256([0u8; 32])),
        )));
        let amount_val = ScVal::I128(Int128Parts {
            hi: 0,
            lo: 1_000_000,
        });
        let args = vec![from_val, amount_val];
        let result = render_typed_args(&entries, "CTEST...", "approve", &args);
        let preview = result.expect("valid approve call must render successfully");
        assert_eq!(preview.function, "approve");
        assert_eq!(preview.contract, "CTEST...");
        // Amount is an I128; soroban_spec_tools renders it as a string.
        assert_eq!(
            preview.args.get("amount").and_then(|v| v.as_str()),
            Some("1000000"),
            "amount I128 must render as string '1000000'"
        );
        // From is an Address, rendered as the strkey string.
        assert!(
            preview.args.contains_key("from"),
            "from parameter must be present in args map"
        );
    }
}
