//! Redaction of URLs and of JSON parse errors for error texts and displays.

const INVALID_URL: &str = "<invalid-url>";

/// Reduces a URL to `scheme://host[:port]` for error texts and logs.
///
/// The result drops credentials, path, query, and fragment, any of which can
/// hold a token. A URL that does not parse gives `<invalid-url>`, and one
/// without a host gives `<unknown-host>` in place of the host. A port that is
/// the default of the scheme is omitted.
#[must_use]
pub fn redact_url_authority(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .map(|u| {
            let host = u.host_str().unwrap_or("<unknown-host>");
            match u.port() {
                Some(p) => format!("{}://{}:{}", u.scheme(), host, p),
                None => format!("{}://{}", u.scheme(), host),
            }
        })
        .unwrap_or_else(|| INVALID_URL.to_owned())
}

/// Removes the username and password from a URL and keeps the rest.
///
/// The path and query stay, so a token in either stays too. Use
/// [`redact_url_authority`] where the text does not need them. The URL is
/// returned in its normalized form.
///
/// Text that does not parse gives `<invalid-url>`. So does a URL that cannot
/// carry credentials, because it has no host or uses the `file` scheme. `u:p@h`
/// parses as such a URL, with the scheme `u`.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::redact::redact_url_userinfo;
///
/// assert_eq!(
///     redact_url_userinfo("https://user:pass@friendbot.stellar.org/"),
///     "https://friendbot.stellar.org/",
/// );
/// assert_eq!(
///     redact_url_userinfo("https://friendbot.stellar.org"),
///     "https://friendbot.stellar.org/",
/// );
/// assert_eq!(redact_url_userinfo("not-a-url"), "<invalid-url>");
/// ```
#[must_use]
pub fn redact_url_userinfo(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|mut u| {
            u.set_username("").ok()?;
            u.set_password(None).ok()?;
            Some(u.to_string())
        })
        .unwrap_or_else(|| INVALID_URL.to_owned())
}

/// The refusal text for an RPC URL input that carries a username or a
/// password. Each caller prefixes the name of its input.
///
/// The text quotes no part of the refused value, so the credentials never
/// reach an error message.
pub const CREDENTIALED_URL_INPUT_REFUSAL: &str = "never carries credentials; only a testnet \
     profile file may hold an endpoint URL with a username or password";

/// Describes a `serde_json` parse failure by its category and position.
///
/// A `serde_json` error can quote the value, variant, or field it refused. A
/// caller that reports a parse failure uses this text instead of the error.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::redact::describe_json_error;
///
/// let error = serde_json::from_str::<u8>("\"MARKER\"").unwrap_err();
/// assert_eq!(
///     describe_json_error(&error),
///     "has a missing field or a field of the wrong type or value (line 1, column 8)"
/// );
/// ```
#[must_use]
pub fn describe_json_error(error: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let what = match error.classify() {
        Category::Syntax => "is not valid JSON",
        Category::Eof => "ends before the value is complete",
        Category::Data => "has a missing field or a field of the wrong type or value",
        Category::Io => "could not be read",
    };
    format!("{what} (line {}, column {})", error.line(), error.column())
}

#[cfg(test)]
mod tests {
    use super::{redact_url_authority, redact_url_userinfo};

    #[test]
    fn redact_url_authority_strips_userinfo_path_query_and_fragment() {
        let redacted =
            redact_url_authority("https://user:secrettoken@rpc.example.com:8443/path?q=1#frag");

        assert_eq!(redacted, "https://rpc.example.com:8443");
    }

    #[test]
    fn redact_url_authority_invalid_url_returns_existing_fallback() {
        assert_eq!(redact_url_authority("not a url"), "<invalid-url>");
    }

    #[test]
    fn redact_url_userinfo_strips_user_password() {
        let result = redact_url_userinfo("https://user:pass@friendbot.stellar.org/");
        assert_eq!(
            result, "https://friendbot.stellar.org/",
            "userinfo must be stripped"
        );
    }

    #[test]
    fn redact_url_userinfo_passes_clean_url_unchanged() {
        // Note: the url crate normalizes https://... to include a trailing slash.
        let result = redact_url_userinfo("https://friendbot.stellar.org");
        assert_eq!(
            result, "https://friendbot.stellar.org/",
            "clean URL without userinfo must pass through (normalized)"
        );
    }

    #[test]
    fn redact_url_userinfo_replaces_a_url_it_cannot_redact() {
        for input in [
            "not-a-url",
            "https://u:p@",
            "https://u:p@h:99999/",
            "u:p@h",
            "file://h/x",
        ] {
            assert_eq!(redact_url_userinfo(input), "<invalid-url>", "{input}");
        }
    }
}
