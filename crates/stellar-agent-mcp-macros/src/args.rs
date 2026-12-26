use darling::FromMeta;

/// Arguments of a `#[mcp_tool_item(...)]` marker.
#[derive(Debug, FromMeta)]
pub(crate) struct McpToolItemArgs {
    pub(super) name: String,
    pub(super) destructive_hint: bool,
    pub(super) read_only_hint: bool,
    pub(super) chain_id_required: bool,
    #[darling(default)]
    pub(super) value_kind: Option<String>,
}
