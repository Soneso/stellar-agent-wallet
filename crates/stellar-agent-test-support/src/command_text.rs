//! Assertion that a printed command survives a copy into a shell.

/// A profile name that a POSIX shell splits and leaves with an open quote
/// unless the name is quoted.
pub const NAME_TO_QUOTE: &str = "it's mine";

/// [`NAME_TO_QUOTE`] as one shell argument.
const QUOTED_NAME: &str = r"'it'\''s mine'";

/// What stands before a profile name in a command.
const NAME_POSITIONS: [&str; 2] = ["--profile ", "rotate-audit-key "];

/// Asserts that `text` holds a command with a profile name, and that each one
/// writes [`NAME_TO_QUOTE`] as one shell argument. A placeholder such as
/// `<new-name>` is no name.
///
/// # Panics
///
/// Panics with `text` when a name is not quoted, or when no command holds one.
pub fn assert_commands_quote_the_name(text: &str) {
    let names: Vec<&str> = NAME_POSITIONS
        .iter()
        .flat_map(|position| text.split(position).skip(1))
        .filter(|name| !name.starts_with('<'))
        .collect();
    assert!(!names.is_empty(), "no command holds a name: {text}");
    assert!(
        names.iter().all(|name| name.starts_with(QUOTED_NAME)),
        "a command holds the name without quotes: {text}"
    );
}
