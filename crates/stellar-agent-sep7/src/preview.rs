//! JSON preview of a parsed SEP-7 request, for the operator to read.

use serde_json::{Value, json};
use stellar_agent_network::counterparty::fetch::is_private_or_reserved;
use stellar_agent_network::counterparty::validation::strip_trailing_dot;

use crate::parse::{MemoType, Sep7PayParams, Sep7Request, Sep7TxParams};
use crate::verify::SignatureStatus;

/// What the operator needs to judge a `callback` before anything is sent there.
///
/// The flags describe the text of the URL. No name is resolved, so a host
/// without a flag can still lead into a private network.
#[derive(Debug, Clone)]
pub struct CallbackInfo {
    /// `host[:port]`: without user information, and without the default port of
    /// the scheme. Empty when the URL has no host.
    authority: String,
    /// Whether the scheme is `https`.
    pub is_https: bool,
    /// Whether the host is an IP address that [`is_private_or_reserved`] names,
    /// `localhost`, a name below it, or `localhost.localdomain`.
    pub is_private_or_loopback: bool,
    /// Whether the scheme is `file`, `gopher`, `javascript`, `data`, or `ftp`.
    pub is_dangerous_scheme: bool,
}

/// Inspects a `callback` value of the form `url:<url>`.
///
/// Returns `None` if the value is absent, has no `url:` prefix, or does not
/// parse as a URL. The parser refuses the last two.
pub fn inspect_callback(callback_raw: Option<&str>) -> Option<CallbackInfo> {
    let raw = callback_raw?;

    let url_str = raw.strip_prefix("url:")?;

    let parsed = url::Url::parse(url_str).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let authority = parsed.host_str().map_or_else(String::new, |h| {
        if let Some(port) = parsed.port() {
            format!("{h}:{port}")
        } else {
            h.to_owned()
        }
    });

    let is_https = scheme == "https";
    let is_dangerous_scheme = matches!(
        scheme.as_str(),
        "file" | "gopher" | "javascript" | "data" | "ftp"
    );

    let is_private_or_loopback = is_private_or_loopback_host(parsed.host_str().unwrap_or(""));

    Some(CallbackInfo {
        authority,
        is_https,
        is_private_or_loopback,
        is_dangerous_scheme,
    })
}

fn is_private_or_loopback_host(host: &str) -> bool {
    // `Url::host_str` keeps the brackets of an IPv6 address.
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let host = strip_trailing_dot(host).to_ascii_lowercase();
    if let Ok(addr) = host.parse::<std::net::IpAddr>() {
        return is_private_or_reserved(addr);
    }
    host == "localhost" || host.ends_with(".localhost") || host == "localhost.localdomain"
}

/// Builds the JSON preview of a parsed request.
///
/// `signature_status` must come from the check of the URI behind this
/// `request`. The function cannot detect another one.
///
/// Anyone can write a domain into a URI. `origin_domain` is therefore null
/// unless the status is [`SignatureStatus::Verified`]. The `will_auto_*` fields
/// are always false, because this crate acts on nothing.
///
/// The request comes from the dApp. The caller must treat text such as `msg` as
/// untrusted, and must not sign `xdr` before the operator approves it. It must
/// also show the callback `authority` before anything is sent there. A nested
/// `chain` appears only as `chain_present`, and only for `tx`.
pub fn build_preview(request: &Sep7Request, signature_status: &SignatureStatus) -> Value {
    match request {
        Sep7Request::Tx(tx) => build_tx_preview(tx, signature_status),
        Sep7Request::Pay(pay) => build_pay_preview(pay, signature_status),
    }
}

fn build_tx_preview(tx: &Sep7TxParams, sig_status: &SignatureStatus) -> Value {
    let callback_info = inspect_callback(tx.callback_raw.as_deref());
    let callback_json = build_callback_json(callback_info.as_ref());
    let origin_verified = sig_status == &SignatureStatus::Verified;

    json!({
        "operation": "tx",
        "xdr": tx.xdr_canonical,
        "replace": tx.replace,
        "pubkey": tx.pubkey,
        "msg": tx.msg,
        "network_passphrase": tx.network_passphrase,
        "callback": callback_json,
        "chain_present": tx.chain.is_some(),
        "origin_domain": tx.origin_domain.as_ref().filter(|_| origin_verified),
        "origin_verified": origin_verified,
        "signature_status": sig_status.as_str(),
        "will_auto_submit": false,
        "will_auto_post_callback": false,
    })
}

fn build_pay_preview(pay: &Sep7PayParams, sig_status: &SignatureStatus) -> Value {
    let callback_info = inspect_callback(pay.callback_raw.as_deref());
    let callback_json = build_callback_json(callback_info.as_ref());
    let origin_verified = sig_status == &SignatureStatus::Verified;

    let memo_type_str = pay.memo_type.as_ref().map(|mt| match mt {
        MemoType::MemoText => "MEMO_TEXT",
        MemoType::MemoId => "MEMO_ID",
        MemoType::MemoHash => "MEMO_HASH",
        MemoType::MemoReturn => "MEMO_RETURN",
    });

    json!({
        "operation": "pay",
        "destination": pay.destination,
        "amount": pay.amount,
        "asset_code": pay.asset_code,
        "asset_issuer": pay.asset_issuer,
        "memo": pay.memo,
        "memo_type": memo_type_str,
        "msg": pay.msg,
        "network_passphrase": pay.network_passphrase,
        "callback": callback_json,
        "origin_domain": pay.origin_domain.as_ref().filter(|_| origin_verified),
        "origin_verified": origin_verified,
        "signature_status": sig_status.as_str(),
        "will_auto_submit": false,
        "will_auto_post_callback": false,
    })
}

fn build_callback_json(info: Option<&CallbackInfo>) -> Value {
    match info {
        None => Value::Null,
        Some(cb) => {
            json!({
                "authority": cb.authority,
                "is_https": cb.is_https,
                "is_private_or_loopback": cb.is_private_or_loopback,
                "is_dangerous_scheme": cb.is_dangerous_scheme,
                "will_auto_post": false,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    /// Classifies private, loopback, reserved, IPv4-mapped IPv6, and public hosts
    /// for callback preview warnings.
    #[test]
    fn is_private_or_loopback_host_classifies_hosts() {
        let cases = [
            ("private_ip_192_168", "192.168.1.1", true),
            ("loopback_127", "127.0.0.1", true),
            ("localhost", "localhost", true),
            ("public_ip", "8.8.8.8", false),
            ("public_domain", "example.com", false),
            ("ipv6_loopback", "::1", true),
            ("ipv6_unspecified", "::", true),
            ("ipv6_multicast", "ff02::1", true),
            ("ipv6_mapped_private_ipv4", "::ffff:192.168.1.1", true),
            ("ipv4_broadcast", "255.255.255.255", true),
            ("ipv4_documentation_range", "192.0.2.1", true),
            ("ipv4_multicast", "224.0.0.1", true),
            ("ipv4_link_local", "169.254.1.1", true),
            ("ipv4_unspecified", "0.0.0.0", true),
            ("localhost_localdomain", "localhost.localdomain", true),
            ("ipv6_global_unicast", "2606:4700:4700::1111", false),
            ("ipv4_shared_address_space", "100.64.0.1", true),
            ("ipv4_protocol_assignments", "192.0.0.8", true),
            ("ipv4_benchmarking", "198.18.0.1", true),
            ("ipv6_nat64_private_ipv4", "64:ff9b::10.0.0.5", true),
            ("ipv6_nat64_public_ipv4", "64:ff9b::8.8.8.8", false),
            ("ipv6_mapped_loopback", "::ffff:127.0.0.1", true),
            ("ipv6_in_brackets", "[fd00::1]", true),
            ("below_localhost", "wallet.localhost", true),
            ("trailing_dot", "localhost.", true),
            ("upper_case", "LOCALHOST", true),
            ("localhost_as_a_suffix_only", "notlocalhost", false),
        ];

        for (case, host, expected) in cases {
            assert_eq!(
                is_private_or_loopback_host(host),
                expected,
                "case {case}: host {host:?}"
            );
        }
    }

    #[test]
    fn dangerous_scheme_flagged() {
        let info = inspect_callback(Some("url:file:///etc/passwd")).unwrap();
        assert!(info.is_dangerous_scheme);
    }

    #[test]
    fn non_https_callback_flagged() {
        let info = inspect_callback(Some("url:http://example.com/cb")).unwrap();
        assert!(!info.is_https);
    }

    #[test]
    fn https_callback_passes() {
        let info = inspect_callback(Some("url:https://example.com/cb")).unwrap();
        assert!(info.is_https);
        assert!(!info.is_private_or_loopback);
    }

    #[test]
    fn no_callback_returns_null() {
        let val = build_callback_json(None);
        assert_eq!(val, Value::Null);
    }

    #[test]
    fn preview_will_auto_post_callback_is_always_false() {
        let pay = Sep7PayParams {
            destination: "GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO".to_owned(),
            amount: None,
            asset_code: None,
            asset_issuer: None,
            memo: None,
            memo_type: None,
            callback_raw: Some("url:https://example.com/cb".to_owned()),
            msg: None,
            network_passphrase: None,
            origin_domain: None,
            signature_raw: None,
        };
        let preview = build_pay_preview(&pay, &SignatureStatus::Absent);
        assert_eq!(preview["will_auto_post_callback"], false);
        assert_eq!(preview["will_auto_submit"], false);
        // Callback block also has will_auto_post = false.
        assert_eq!(preview["callback"]["will_auto_post"], false);
    }

    // ── build_tx_preview coverage ─────────────────────────────────────────────

    fn minimal_tx_params() -> Sep7TxParams {
        Sep7TxParams {
            // A valid canonical XDR string is not required here; preview does not
            // re-validate; we use a placeholder that represents the field.
            xdr_canonical: "AAAA".to_owned(),
            replace: None,
            callback_raw: None,
            pubkey: None,
            chain: None,
            msg: None,
            network_passphrase: None,
            origin_domain: None,
            signature_raw: None,
        }
    }

    #[test]
    fn build_tx_preview_absent_status() {
        // Exercises build_tx_preview with no callback and no origin_domain.
        let tx = minimal_tx_params();
        let preview = build_tx_preview(&tx, &SignatureStatus::Absent);
        assert_eq!(preview["operation"], "tx");
        assert_eq!(preview["signature_status"], "absent");
        assert_eq!(preview["origin_verified"], false);
        assert_eq!(preview["callback"], Value::Null);
        assert_eq!(preview["chain_present"], false);
        assert_eq!(preview["will_auto_submit"], false);
        assert_eq!(preview["will_auto_post_callback"], false);
    }

    /// Both kinds of link show the sender's domain only when its signature is
    /// verified.
    #[test]
    fn only_a_verified_link_shows_its_origin_domain() {
        let mut tx = minimal_tx_params();
        tx.origin_domain = Some("example.com".to_owned());
        let mut pay = base_pay_params();
        pay.origin_domain = Some("example.com".to_owned());
        for request in [Sep7Request::Tx(tx), Sep7Request::Pay(pay)] {
            for (status, shown) in [
                (SignatureStatus::Verified, json!("example.com")),
                (SignatureStatus::Failed, Value::Null),
                (SignatureStatus::Absent, Value::Null),
                (SignatureStatus::MissingRequired, Value::Null),
                (SignatureStatus::NotChecked, Value::Null),
            ] {
                let preview = build_preview(&request, &status);
                assert_eq!(preview["origin_domain"], shown, "{status:?}");
                assert_eq!(
                    preview["origin_verified"],
                    status == SignatureStatus::Verified
                );
                assert_eq!(preview["signature_status"], status.as_str());
            }
        }
    }

    #[test]
    fn build_tx_preview_with_callback_shows_authority() {
        let mut tx = minimal_tx_params();
        tx.callback_raw = Some("url:https://signing.example.com/sign".to_owned());
        tx.chain = Some("web+stellar:pay?destination=G...".to_owned());
        let preview = build_tx_preview(&tx, &SignatureStatus::NotChecked);
        assert_eq!(preview["callback"]["authority"], "signing.example.com");
        assert_eq!(preview["callback"]["is_https"], true);
        assert_eq!(preview["chain_present"], true);
        assert_eq!(preview["signature_status"], "not_checked");
    }

    // ── build_pay_preview memo types ──────────────────────────────────────────

    fn base_pay_params() -> Sep7PayParams {
        Sep7PayParams {
            destination: "GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO".to_owned(),
            amount: None,
            asset_code: None,
            asset_issuer: None,
            memo: None,
            memo_type: None,
            callback_raw: None,
            msg: None,
            network_passphrase: None,
            origin_domain: None,
            signature_raw: None,
        }
    }

    #[test]
    fn build_pay_preview_memo_text() {
        let mut pay = base_pay_params();
        pay.memo = Some("hello".to_owned());
        pay.memo_type = Some(MemoType::MemoText);
        let preview = build_pay_preview(&pay, &SignatureStatus::Absent);
        assert_eq!(preview["memo_type"], "MEMO_TEXT");
        assert_eq!(preview["memo"], "hello");
    }

    #[test]
    fn build_pay_preview_memo_id() {
        let mut pay = base_pay_params();
        pay.memo = Some("12345".to_owned());
        pay.memo_type = Some(MemoType::MemoId);
        let preview = build_pay_preview(&pay, &SignatureStatus::Absent);
        assert_eq!(preview["memo_type"], "MEMO_ID");
    }

    #[test]
    fn build_pay_preview_memo_hash() {
        let mut pay = base_pay_params();
        pay.memo = Some("aGVsbG8=".to_owned());
        pay.memo_type = Some(MemoType::MemoHash);
        let preview = build_pay_preview(&pay, &SignatureStatus::Absent);
        assert_eq!(preview["memo_type"], "MEMO_HASH");
    }

    #[test]
    fn build_pay_preview_memo_return() {
        let mut pay = base_pay_params();
        pay.memo = Some("aGVsbG8=".to_owned());
        pay.memo_type = Some(MemoType::MemoReturn);
        let preview = build_pay_preview(&pay, &SignatureStatus::Absent);
        assert_eq!(preview["memo_type"], "MEMO_RETURN");
    }

    #[test]
    fn build_pay_preview_no_memo_type_is_null() {
        let pay = base_pay_params();
        let preview = build_pay_preview(&pay, &SignatureStatus::Absent);
        assert_eq!(preview["memo_type"], Value::Null);
    }

    #[test]
    fn build_pay_preview_with_callback_and_origin() {
        let mut pay = base_pay_params();
        pay.callback_raw = Some("url:https://cb.example.com/pay".to_owned());
        pay.origin_domain = Some("example.com".to_owned());
        let preview = build_pay_preview(&pay, &SignatureStatus::Failed);
        assert_eq!(preview["callback"]["authority"], "cb.example.com");
        assert_eq!(preview["origin_domain"], Value::Null);
        assert_eq!(preview["origin_verified"], false);
        assert_eq!(preview["signature_status"], "failed");
    }

    #[test]
    fn build_preview_dispatches_to_tx_and_pay() {
        // Exercises the build_preview match dispatch (line 147) for both arms.
        let tx = Sep7Request::Tx(minimal_tx_params());
        let tx_preview = build_preview(&tx, &SignatureStatus::Absent);
        assert_eq!(tx_preview["operation"], "tx");

        let pay = Sep7Request::Pay(base_pay_params());
        let pay_preview = build_preview(&pay, &SignatureStatus::Absent);
        assert_eq!(pay_preview["operation"], "pay");
    }

    #[test]
    fn callback_without_url_prefix_returns_none() {
        // inspect_callback returns None when the `url:` prefix is absent.
        let result = inspect_callback(Some("https://example.com/cb"));
        assert!(result.is_none());
    }

    #[test]
    fn callback_with_port_shows_port_in_authority() {
        let info = inspect_callback(Some("url:https://example.com:8443/cb")).unwrap();
        assert_eq!(info.authority, "example.com:8443");
    }
}
