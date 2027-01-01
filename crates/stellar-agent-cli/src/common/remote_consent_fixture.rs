//! Software-authenticator browser shared by protected consent CLI tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::net::SocketAddr;
use stellar_agent_core::approval::protected_fixtures::{SIGNED_ORIGIN, SIGNED_RP_ID};

pub(crate) struct Browser {
    client: reqwest::Client,
    address: SocketAddr,
    cookie: String,
}
impl Browser {
    pub(crate) fn new(address: SocketAddr) -> Self {
        Self {
            client: reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            address,
            cookie: String::new(),
        }
    }
    pub(crate) fn request(&self, method: &str, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(
                method.parse().unwrap(),
                format!("https://{}{path}", self.address),
            )
            .header("host", SIGNED_ORIGIN.trim_start_matches("https://"))
            .header("origin", SIGNED_ORIGIN)
            .header("cookie", &self.cookie)
    }
    pub(crate) async fn login(&mut self) {
        let options: Value = self
            .request("POST", "/login/challenge")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let assertion = stellar_agent_test_support::webauthn::fixture_authenticator().assert(
            URL_SAFE_NO_PAD
                .decode(options["challenge"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            SIGNED_ORIGIN,
            SIGNED_RP_ID,
            5,
            1,
        );
        let response = self.request("POST", "/login/assertion").json(&json!({"assertion":{
            "id":URL_SAFE_NO_PAD.encode(assertion.credential_id),
            "response":{"authenticator_data":URL_SAFE_NO_PAD.encode(assertion.authenticator_data),
            "client_data_json":URL_SAFE_NO_PAD.encode(assertion.client_data_json),
            "signature":URL_SAFE_NO_PAD.encode(assertion.signature_der)}
        }})).send().await.unwrap();
        assert_eq!(response.status(), 200);
        self.cookie = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
    }
    pub(crate) async fn page(&self, nonce: &str) -> Value {
        let response = self
            .request("GET", &format!("/approval/{nonce}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let html = response.text().await.unwrap();
        let body = html
            .split("id=\"presence-data\"")
            .nth(1)
            .unwrap()
            .split_once('>')
            .unwrap()
            .1
            .split("</script>")
            .next()
            .unwrap();
        serde_json::from_str(body).unwrap()
    }
    pub(crate) async fn action(
        &self,
        nonce: &str,
        page: &Value,
        action: &str,
        body: &Value,
    ) -> reqwest::Response {
        self.request("POST", &format!("/approval/{nonce}/{action}"))
            .header("x-stellar-approval-csrf", page["csrf"].as_str().unwrap())
            .json(body)
            .send()
            .await
            .unwrap()
    }
    pub(crate) async fn consent(&self, nonce: &str) {
        let page = self.page(nonce).await;
        let response = self
            .action(
                nonce,
                &page,
                "challenge",
                &json!({"consent_view_digest":page["consent_view_digest"]}),
            )
            .await;
        assert_eq!(response.status(), 200);
        let options: Value = response.json().await.unwrap();
        assert_eq!(options["rp_id"], SIGNED_RP_ID);
        let assertion = stellar_agent_test_support::webauthn::fixture_authenticator().assert(
            URL_SAFE_NO_PAD
                .decode(options["challenge"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            SIGNED_ORIGIN,
            SIGNED_RP_ID,
            5,
            2,
        );
        let response = self.action(nonce,&page,"assertion",&json!({
            "request_id":options["request_id"],
            "credential_id_b64url":URL_SAFE_NO_PAD.encode(assertion.credential_id),
            "authenticator_data_b64url":URL_SAFE_NO_PAD.encode(assertion.authenticator_data),
            "client_data_json_b64url":URL_SAFE_NO_PAD.encode(assertion.client_data_json),
            "signature_der_b64url":URL_SAFE_NO_PAD.encode(assertion.signature_der)
        })).await;
        assert_eq!(response.status(), 200);
    }
}
