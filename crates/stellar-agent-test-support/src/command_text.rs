//! Assertion that a printed command survives a copy into a shell.

/// A profile name that a POSIX shell splits and leaves with an open quote
/// unless the name is quoted.
pub const NAME_TO_QUOTE: &str = "it's mine";

/// [`NAME_TO_QUOTE`] as one shell argument.
const QUOTED_NAME: &str = r"'it'\''s mine'";

/// What stands before a profile name in a command.
const NAME_POSITIONS: [&str; 2] = ["--profile ", "rotate-audit-key "];

/// The one command that names a profile the user has yet to choose.
const NEW_PROFILE_COMMAND: &str = "`stellar-agent profile init --profile NEW_NAME --engine noop`";

/// Asserts that `text` holds a command with a profile name, and that each one
/// writes [`NAME_TO_QUOTE`] as one shell argument. The command that creates the
/// profile `NEW_NAME` is left out.
///
/// # Panics
///
/// Panics with `text` when a name is not quoted, or when no command holds one.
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
