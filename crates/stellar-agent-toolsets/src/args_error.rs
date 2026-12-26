//! Refusals of [`crate::validate_toolset_tool_args`].

/// A reason [`crate::validate_toolset_tool_args`] refuses a payload.
///
/// No variant carries a key or a value of the payload, so neither `Display`
/// nor `Debug` can leak secret-shaped input.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum ToolsetArgsError {
    /// The payload contains a key of [`crate::ARGS_KEY_DENYLIST`] at some depth.
    #[error(
        "toolset args payload contains a JS-runtime-dangerous key \
         (matched denylist constant: {matched_key}); payload rejected"
    )]
    DangerousKey {
        /// The denylist constant that matched, not a copy of the input key.
        matched_key: &'static str,
    },

    /// The payload nests deeper than [`crate::TOOLSET_ARGS_MAX_DEPTH`].
    #[error(
        "toolset args payload nesting depth {depth} exceeds the maximum of {max_depth}; \
         payload rejected"
    )]
    NestingTooDeep {
        /// Depth of the refused node; the root has depth 0.
        depth: usize,
        /// The limit that was exceeded.
        max_depth: usize,
    },

    /// The payload has more nodes than [`crate::TOOLSET_ARGS_MAX_NODES`].
    #[error(
        "toolset args payload node count exceeds the maximum of {count_limit}; \
         payload rejected"
    )]
    TooManyNodes {
        /// The limit that was exceeded.
        count_limit: usize,
    },
}
