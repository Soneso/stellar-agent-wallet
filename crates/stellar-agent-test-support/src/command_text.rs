//! Assertion that a printed command quotes a profile name for the shell.

/// A profile name whose apostrophe opens a shell quote that never closes, unless
/// the command quotes the name.
pub const NAME_TO_QUOTE: &str = "it's mine";

const QUOTED_NAME: &str = r#"'it'"'"'s mine'"#;

const NAME_POSITIONS: [&str; 2] = ["--profile ", "rotate-audit-key "];

/// The one command that names a profile the user has yet to choose.
const NEW_PROFILE_COMMAND: &str = "`stellar-agent profile init --profile NEW_NAME --engine noop`";

/// Asserts that each profile name in `text` starts with `NAME_TO_QUOTE` in shell
/// quotes.
///
/// Only a name after `--profile ` or `rotate-audit-key ` is found; one after
/// `--profile=` is not checked. The name `NEW_NAME` of the command
/// `profile init --profile NEW_NAME --engine noop` is skipped.
///
/// # Panics
///
/// Panics with `text` when a name starts otherwise, or when it finds no name.
pub fn assert_commands_quote_the_name(text: &str) {
    let named = text.replace(NEW_PROFILE_COMMAND, "");
    let names: Vec<&str> = NAME_POSITIONS
        .iter()
        .flat_map(|position| named.split(position).skip(1))
        .collect();
    assert!(!names.is_empty(), "no command holds a name: {text}");
    assert!(
        names.iter().all(|name| name.starts_with(QUOTED_NAME)),
        "a command holds the name without quotes: {text}"
    );
}
