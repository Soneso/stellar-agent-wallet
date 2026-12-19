//! CLI output renderers for human-readable (non-JSON) formats.
//!
//! The `table` module holds the `--output table` renderers of `balances` and
//! `fees stats`, and the selected-fee line of `pay` and `accounts create`.

pub(super) mod table;
