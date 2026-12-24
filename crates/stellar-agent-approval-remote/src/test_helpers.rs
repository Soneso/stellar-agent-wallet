//! Software WebAuthn authenticator for tests — produces valid and
//! adversarial assertions without a real platform authenticator.
//!
//! Precedented cross-crate p256 signing pattern: mirrors the fixture in
//! `stellar-agent-webauthn-bridge/tests/integration_callbacks.rs`
//! (`valid_assertion_fixture`), generalised here into a reusable, parametric
//! builder so adversarial variants (wrong challenge, wrong RP-ID, UV-absent,
//! arbitrary sign counter) share one signing implementation instead of
//! hand-rolled byte arrays per test.
//!
//! [`pinned_leaf`] generates the certificate files of a pinned TLS load
//! together with their pin. [`alpn_get`] sends one HTTP/1.1 request over a
//! TLS connection that offers chosen ALPN protocols.
//!
//! Compiled only under `#[cfg(any(test, feature = "test-helpers"))]` — never
//! present in a production binary.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::SecretKey;
use p256::ecdsa::signature::hazmat::PrehashSigner as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use sha2::{Digest as _, Sha256};

use crate::wire::{AssertionResponseWire, AssertionWire};

/// WebAuthn `authenticatorData` flag bits (W3C WebAuthn Level 2 §6.1).
pub const FLAG_UP: u8 = 0x01;
/// User-verified bit.
pub const FLAG_UV: u8 = 0x04;
/// Backup-eligible bit.
pub const FLAG_BE: u8 = 0x08;
/// Backup-state bit.
pub const FLAG_BS: u8 = 0x10;

/// A software authenticator backed by a fixed, deterministic P-256 keypair.
///
/// Deterministic (not randomly generated) so `pubkey_uncompressed()` is
/// stable across test runs — tests enroll this exact public key into the
/// operator-credential store fixture.
pub struct SoftwareAuthenticator {
    signing_key: SigningKey,
    pubkey_uncompressed: [u8; 65],
    credential_id_b64url: String,
}

impl SoftwareAuthenticator {
    /// Constructs a software authenticator with a fixed keypair derived from
    /// `seed` (32 bytes) and the given credential id.
    ///
    /// # Panics
    ///
    /// Never panics in practice: `SecretKey::from_slice` only fails for a
    /// seed that is not a valid P-256 scalar (zero or >= the curve order),
    /// which no fixed test seed used in this crate's test suite is.
    #[must_use]
    pub fn new(seed: [u8; 32], credential_id_b64url: impl Into<String>) -> Self {
        #[allow(
            clippy::expect_used,
            reason = "test-only; a well-formed 32-byte seed always yields a valid P-256 secret key"
        )]
        let secret_key = SecretKey::from_slice(&seed).expect("valid P-256 seed");
        let signing_key = SigningKey::from(&secret_key);
        let pubkey_point = secret_key.public_key().to_encoded_point(false);
        let mut pubkey_uncompressed = [0u8; 65];
        pubkey_uncompressed.copy_from_slice(pubkey_point.as_bytes());
        Self {
            signing_key,
            pubkey_uncompressed,
            credential_id_b64url: credential_id_b64url.into(),
        }
    }

    /// The 65-byte uncompressed SEC1 public key for this authenticator.
    #[must_use]
    pub fn pubkey_uncompressed(&self) -> [u8; 65] {
        self.pubkey_uncompressed
    }

    /// The base64url public-key form used by `OperatorApprovalCredential`.
    #[must_use]
    pub fn pubkey_uncompressed_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.pubkey_uncompressed)
    }

    /// The credential id this authenticator presents.
    #[must_use]
    pub fn credential_id_b64url(&self) -> &str {
        &self.credential_id_b64url
    }

    /// Produces a WebAuthn assertion over `challenge`, with full control
    /// over every field that can be adversarially mutated.
    ///
    /// `flags` is the raw `authenticatorData` flags byte — pass
    /// `FLAG_UP | FLAG_UV` for a normal assertion, or omit `FLAG_UV` to
    /// produce a UV-absent adversarial assertion.
    /// `client_data_members` replaces or adds members before signing.
    ///
    /// # Panics
    ///
    /// Never panics in practice: signing a fixed-size digest with the
    /// authenticator's own valid key cannot fail.
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "adversarial-fixture builder")]
    pub fn sign_assertion(
        &self,
        challenge: &[u8; 32],
        rp_id: &str,
        origin: &str,
        flags: u8,
        sign_count: u32,
        client_data_members: &[(&str, serde_json::Value)],
    ) -> AssertionWire {
        let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge);
        let mut client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": origin,
            "crossOrigin": false,
        });
        for (name, value) in client_data_members {
            client_data[*name] = value.clone();
        }
        let client_data_json = client_data.to_string().into_bytes();

        let mut authenticator_data =
            vec![0u8; stellar_agent_core::approval::webauthn::AUTH_DATA_MIN_BYTES];
        authenticator_data[..stellar_agent_core::approval::webauthn::RP_ID_HASH_BYTES]
            .copy_from_slice(&Sha256::digest(rp_id.as_bytes()));
        authenticator_data[stellar_agent_core::approval::webauthn::FLAGS_OFFSET] = flags;
        authenticator_data[stellar_agent_core::approval::webauthn::SIGN_COUNT_RANGE]
            .copy_from_slice(&sign_count.to_be_bytes());

        let client_hash = Sha256::digest(&client_data_json);
        let mut sig_payload = Vec::with_capacity(authenticator_data.len() + 32);
        sig_payload.extend_from_slice(&authenticator_data);
        sig_payload.extend_from_slice(&client_hash);
        let digest = Sha256::digest(&sig_payload);

        #[allow(
            clippy::expect_used,
            reason = "test-only; signing a fixed-size digest with a valid key never fails"
        )]
        let signature: Signature = self
            .signing_key
            .sign_prehash(&digest)
            .expect("prehash signing never fails for a valid key");
        let signature = signature.normalize_s().unwrap_or(signature);
        let signature_der = signature.to_der().as_bytes().to_vec();

        AssertionWire {
            id: self.credential_id_b64url.clone(),
            response: AssertionResponseWire {
                authenticator_data: URL_SAFE_NO_PAD.encode(&authenticator_data),
                client_data_json: URL_SAFE_NO_PAD.encode(&client_data_json),
                signature: URL_SAFE_NO_PAD.encode(&signature_der),
            },
        }
    }

    /// A normal, valid assertion: UP + UV set, the given sign counter.
    #[must_use]
    pub fn sign_valid(
        &self,
        challenge: &[u8; 32],
        rp_id: &str,
        origin: &str,
        sign_count: u32,
    ) -> AssertionWire {
        self.sign_assertion(challenge, rp_id, origin, FLAG_UP | FLAG_UV, sign_count, &[])
    }
}

/// A leaf certificate for a pinned TLS load, the certificate that issued
/// it, the leaf's private key, and the pin of the leaf.
///
/// The pin is SHA-256 of the SubjectPublicKeyInfo DER that `rcgen` encodes
/// from the leaf's key pair, so it does not depend on reading the
/// certificate back.
pub struct PinnedLeaf {
    /// The leaf certificate, one PEM `CERTIFICATE` block.
    pub cert_pem: String,
    /// The issuing certificate, one PEM `CERTIFICATE` block.
    pub issuer_pem: String,
    /// The leaf's private key, PKCS#8 PEM.
    pub key_pem: String,
    /// SHA-256 of the leaf key's SubjectPublicKeyInfo DER.
    pub pin: [u8; 32],
}

impl PinnedLeaf {
    /// The chain file a server presents: the leaf, then its issuer.
    #[must_use]
    pub fn chain_pem(&self) -> String {
        format!("{}{}", self.cert_pem, self.issuer_pem)
    }
}

/// Generates a certificate authority and a leaf for `host` it signs, both
/// with fresh keys of `algorithm`.
///
/// # Panics
///
/// Panics when `rcgen` cannot generate a key of `algorithm` or sign a
/// certificate for `host`, which no supported algorithm and DNS name does.
#[must_use]
pub fn pinned_leaf(host: &str, algorithm: &'static rcgen::SignatureAlgorithm) -> PinnedLeaf {
    #[allow(
        clippy::expect_used,
        reason = "test-only; generation with a supported algorithm and a DNS name succeeds"
    )]
    pinned_leaf_core(host, algorithm, |params| params).expect("pinned leaf")
}

fn pinned_leaf_core(
    host: &str,
    algorithm: &'static rcgen::SignatureAlgorithm,
    parameters: impl Fn(rcgen::CertificateParams) -> rcgen::CertificateParams,
) -> Result<PinnedLeaf, rcgen::Error> {
    use rcgen::PublicKeyData as _;
    let issuer_key = rcgen::KeyPair::generate_for(algorithm)?;
    let mut issuer_params = parameters(rcgen::CertificateParams::new(Vec::<String>::new())?);
    issuer_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer_cert = issuer_params.self_signed(&issuer_key)?;
    let issuer = rcgen::Issuer::new(issuer_params, issuer_key);
    let leaf_key = rcgen::KeyPair::generate_for(algorithm)?;
    let leaf = parameters(rcgen::CertificateParams::new(vec![host.to_owned()])?)
        .signed_by(&leaf_key, &issuer)?;
    Ok(PinnedLeaf {
        cert_pem: leaf.pem(),
        issuer_pem: issuer_cert.pem(),
        key_pem: leaf_key.serialize_pem(),
        pin: Sha256::digest(leaf_key.subject_public_key_info()).into(),
    })
}

/// Longest validity [`bounded_pinned_leaf`] accepts: two days.
pub const MAX_BOUNDED_LIFETIME: std::time::Duration =
    std::time::Duration::from_secs(2 * 24 * 60 * 60);

/// A [`PinnedLeaf`] whose issuer and leaf share one bounded validity window.
pub struct BoundedLeaf {
    /// The certificates, the leaf key and the pin.
    pub leaf: PinnedLeaf,
    /// Start of both certificates' validity, whole seconds since the Unix epoch.
    pub not_before: std::time::SystemTime,
    /// End of both certificates' validity, whole seconds since the Unix epoch.
    pub not_after: std::time::SystemTime,
}

/// Generates a certificate authority and a leaf for the DNS name `host` it
/// signs, both with fresh ECDSA P-256 keys. Validity starts at the current
/// whole second and lasts `lifetime` truncated to seconds, with a one-second minimum.
///
/// # Errors
///
/// Returns `leaf_lifetime_invalid` for a zero lifetime or one longer than
/// [`MAX_BOUNDED_LIFETIME`], `leaf_host_invalid` when `host` is not a DNS
/// name, `clock_unavailable` when the system clock reads before the Unix
/// epoch, and `leaf_generation_failed` when key generation or signing fails.
pub fn bounded_pinned_leaf(
    host: &str,
    lifetime: std::time::Duration,
) -> std::io::Result<BoundedLeaf> {
    if lifetime.is_zero() || lifetime > MAX_BOUNDED_LIFETIME {
        return Err(peer_error("leaf_lifetime_invalid"));
    }
    if !matches!(
        rustls_pki_types::ServerName::try_from(host),
        Ok(rustls_pki_types::ServerName::DnsName(_))
    ) {
        return Err(peer_error("leaf_host_invalid"));
    }
    // Certificate times have whole-second resolution.
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| peer_error("clock_unavailable"))?;
    let start = std::time::Duration::from_secs(since_epoch.as_secs());
    let lifetime = std::time::Duration::from_secs(lifetime.as_secs().max(1));
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let failed = |_: rcgen::Error| peer_error("leaf_generation_failed");
    let bounded = |mut params: rcgen::CertificateParams| {
        params.not_before = epoch + start;
        params.not_after = epoch + start + lifetime;
        params
    };
    let leaf = pinned_leaf_core(host, &rcgen::PKCS_ECDSA_P256_SHA256, bounded).map_err(failed)?;
    Ok(BoundedLeaf {
        leaf,
        not_before: std::time::UNIX_EPOCH + start,
        not_after: std::time::UNIX_EPOCH + start + lifetime,
    })
}

/// The result of [`alpn_get`]: the protocol the handshake selected and the
/// raw HTTP/1.1 response.
pub struct AlpnReply {
    /// The ALPN protocol the server selected, if any.
    pub protocol: Option<Vec<u8>>,
    /// The response bytes up to the server's close.
    pub response: String,
}

/// Connects to loopback `port` with SNI `host`, trusting only `issuer_pem`,
/// offers `alpn`, and sends `GET path` with `Host: authority` over HTTP/1.1.
///
/// # Errors
///
/// Returns the handshake or I/O error, including the server's refusal of
/// every offered protocol.
pub async fn alpn_get(
    port: u16,
    host: &str,
    issuer_pem: &str,
    alpn: &[&[u8]],
    authority: &str,
    path: &str,
) -> std::io::Result<AlpnReply> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut stream = alpn_connect(port, host, issuer_pem, alpn).await?;
    let protocol = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nhost: {authority}\r\nconnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await?;
    Ok(AlpnReply {
        protocol,
        response: String::from_utf8_lossy(&response).into_owned(),
    })
}

/// Completes only the TLS handshake of [`alpn_get`] and returns the
/// protocol the server selected.
///
/// # Errors
///
/// Returns the handshake error, including the server's refusal of every
/// offered protocol.
pub async fn alpn_handshake(
    port: u16,
    host: &str,
    issuer_pem: &str,
    alpn: &[&[u8]],
) -> std::io::Result<Option<Vec<u8>>> {
    let stream = alpn_connect(port, host, issuer_pem, alpn).await?;
    Ok(stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec))
}

async fn alpn_connect(
    port: u16,
    host: &str,
    issuer_pem: &str,
    alpn: &[&[u8]],
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    use rustls_pki_types::pem::PemObject as _;

    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls_pki_types::CertificateDer::pem_slice_iter(issuer_pem.as_bytes()) {
        roots
            .add(certificate.map_err(std::io::Error::other)?)
            .map_err(std::io::Error::other)?;
    }
    connect_tls(("127.0.0.1", port), host, roots, alpn).await
}

async fn connect_tls(
    dial: (&str, u16),
    host: &str,
    roots: rustls::RootCertStore,
    alpn: &[&[u8]],
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    use std::sync::Arc;
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(std::io::Error::other)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let server_name =
        rustls_pki_types::ServerName::try_from(host.to_owned()).map_err(std::io::Error::other)?;
    let tcp = dial_peer(dial, tokio::net::TcpStream::connect).await?;
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
}

async fn dial_peer<'a, T, F: std::future::Future<Output = std::io::Result<T>>>(
    target: (&'a str, u16),
    connect: impl FnOnce((&'a str, u16)) -> F,
) -> std::io::Result<T> {
    connect(target).await
}

fn peer_error(code: &'static str) -> std::io::Error {
    std::io::Error::other(code)
}

/// Checks a supplied pair with the signed listener's pin and TLS configuration owners.
/// The caller owns and clears the private buffer after this call.
///
/// # Errors
/// Returns fixed errors for a wrong pin or an invalid certificate/key pair.
pub fn validate_pinned_pair(pair: &crate::ProvisionedTls, pin: &[u8; 32]) -> std::io::Result<()> {
    crate::tls::verify_pin(pair, pin).map_err(|_| peer_error("peer_pin_mismatch"))?;
    crate::tls::signed_server_config(pair)
        .map(|_| ())
        .map_err(|_| peer_error("peer_pair_invalid"))
}

/// Checks an optional operator CA PEM bundle strictly: non-empty PEM certificates
/// where every certificate is accepted by the rustls root store.
///
/// # Errors
/// Returns a fixed error when the PEM is empty, malformed, or contains an unusable root.
pub fn validate_optional_ca(bytes: &[u8]) -> std::io::Result<()> {
    let mut roots = rustls::RootCertStore::empty();
    add_strict_ca(&mut roots, bytes)
}

/// Validates a strict CA PEM bundle and returns one standalone PEM block per certificate
/// so tools that read only the first PEM block per invocation import every root.
///
/// # Errors
/// Returns a fixed error when the PEM is empty, malformed, or contains an unusable root.
pub fn split_strict_ca_pem(bytes: &[u8]) -> std::io::Result<Vec<String>> {
    let certificates = pem_certificates(bytes).map_err(|_| peer_error("trust_ca_invalid"))?;
    let mut roots = rustls::RootCertStore::empty();
    let mut blocks = Vec::with_capacity(certificates.len());
    for certificate in certificates {
        let encoded = base64::engine::general_purpose::STANDARD.encode(certificate.as_ref());
        roots
            .add(certificate)
            .map_err(|_| peer_error("trust_ca_invalid"))?;
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            let line = std::str::from_utf8(chunk).map_err(|_| peer_error("trust_ca_invalid"))?;
            pem.push_str(line);
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        blocks.push(pem);
    }
    Ok(blocks)
}

fn add_strict_ca(roots: &mut rustls::RootCertStore, bytes: &[u8]) -> std::io::Result<()> {
    for certificate in pem_certificates(bytes).map_err(|_| peer_error("trust_ca_invalid"))? {
        roots
            .add(certificate)
            .map_err(|_| peer_error("trust_ca_invalid"))?;
    }
    Ok(())
}

/// Normal TLS trust, using the system bundle and an optional inherited CA.
/// Neither source changes the peer's signed name or pin.
pub struct PeerTrust(rustls::RootCertStore);

impl PeerTrust {
    /// Loads SSL_CERT_FILE, or the supported Linux system bundle when unset.
    ///
    /// # Errors
    /// Returns fixed errors for invalid overrides, bundle reads and root material.
    pub fn system(optional_ca: Option<&[u8]>) -> std::io::Result<Self> {
        Self::load(
            std::env::var_os("SSL_CERT_FILE"),
            |path| std::fs::read(path),
            optional_ca,
        )
    }

    /// Resolves trust with injected environment and file access for offline checks.
    ///
    /// # Errors
    /// Invalid overrides never fall back. OS roots require at least one usable
    /// certificate; every optional CA certificate must be usable.
    pub fn load(
        override_path: Option<std::ffi::OsString>,
        read: impl FnOnce(&std::path::Path) -> std::io::Result<Vec<u8>>,
        optional_ca: Option<&[u8]>,
    ) -> std::io::Result<Self> {
        let path = match override_path {
            Some(value) => {
                let value = value
                    .into_string()
                    .map_err(|_| peer_error("trust_override_invalid"))?;
                if value.is_empty() {
                    return Err(peer_error("trust_override_invalid"));
                }
                std::path::PathBuf::from(value)
            }
            None => std::path::PathBuf::from("/etc/ssl/certs/ca-certificates.crt"),
        };
        let bytes = read(&path).map_err(|_| peer_error("trust_bundle_unavailable"))?;
        let certificates =
            pem_certificates(&bytes).map_err(|_| peer_error("trust_bundle_invalid"))?;
        let mut roots = rustls::RootCertStore::empty();
        let (added, _) = roots.add_parsable_certificates(certificates);
        if added == 0 {
            return Err(peer_error("trust_bundle_unusable"));
        }
        if let Some(bytes) = optional_ca {
            add_strict_ca(&mut roots, bytes)?;
        }
        Ok(Self(roots))
    }
}

fn pem_certificates(
    bytes: &[u8],
) -> std::io::Result<Vec<rustls_pki_types::CertificateDer<'static>>> {
    use rustls_pki_types::pem::PemObject as _;
    // PEM decoding tolerates surrounding text. Trust files must contain complete
    // certificate blocks; outside them only whitespace and comment lines are accepted.
    let text = std::str::from_utf8(bytes).map_err(|_| peer_error("pem_invalid"))?;
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        match line {
            "-----BEGIN CERTIFICATE-----" if !inside => inside = true,
            "-----END CERTIFICATE-----" if inside => inside = false,
            line if inside && !line.starts_with("-----") => {}
            line if !inside && (line.is_empty() || line.starts_with('#')) => {}
            _ => return Err(peer_error("pem_invalid")),
        }
    }
    if inside {
        return Err(peer_error("pem_invalid"));
    }
    let certificates = rustls_pki_types::CertificateDer::pem_slice_iter(bytes)
        .map(|certificate| certificate.map(|certificate| certificate.into_owned()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| peer_error("pem_invalid"))?;
    if certificates.is_empty() {
        return Err(peer_error("pem_empty"));
    }
    Ok(certificates)
}

/// Backend reachability is separate from signed TLS and HTTP identity.
pub struct PeerEndpoint<'a> {
    /// The actual backend host or IP, never rewritten to localhost.
    pub dial_host: &'a str,
    /// The backend port, independent of the public origin port.
    pub dial_port: u16,
    /// The signed DNS name verified by rustls.
    pub server_name: &'a str,
    /// The HTTP Host authority of the intended public origin.
    pub authority: &'a str,
}

/// A normally verified peer leaf and bounded HTTP/1.1 response.
pub struct PeerObservation {
    /// Public DER certificate observed in the actual TLS handshake.
    pub leaf_der: Vec<u8>,
    /// Raw HTTP response; callers must not retain session-bearing content in reports.
    pub response: Vec<u8>,
}

/// Sends a bounded request after normal trust, hostname and SPKI verification.
/// Extra headers permit direct negative Host/Origin probes against the same peer.
///
/// # Errors
/// Returns fixed errors for handshake, pin, timeout and transport failures.
pub async fn peer_request(
    endpoint: &PeerEndpoint<'_>,
    trust: &PeerTrust,
    pin: &[u8; 32],
    path: &str,
    headers: &str,
) -> std::io::Result<PeerObservation> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let work = async {
        let mut stream = connect_tls(
            (endpoint.dial_host, endpoint.dial_port),
            endpoint.server_name,
            trust.0.clone(),
            &[b"http/1.1"],
        )
        .await
        .map_err(|_| peer_error("peer_tls_refused"))?;
        let leaf_der = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or_else(|| peer_error("peer_leaf_missing"))?
            .to_vec();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&leaf_der)
        );
        crate::tls::verify_pin(
            &crate::ProvisionedTls {
                cert_pem: pem.into_bytes(),
                key_pem: Vec::new(),
                fingerprint_sha256_hex: String::new(),
            },
            pin,
        )
        .map_err(|_| peer_error("peer_pin_mismatch"))?;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\n{headers}Connection: close\r\n\r\n",
            endpoint.authority
        );
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|_| peer_error("peer_write_failed"))?;
        let mut response = Vec::new();
        // One byte beyond the limit distinguishes a complete bounded response.
        stream
            .take(1_048_577)
            .read_to_end(&mut response)
            .await
            .map_err(|_| peer_error("peer_read_failed"))?;
        if response.len() > 1_048_576 {
            return Err(peer_error("peer_response_too_large"));
        }
        Ok(PeerObservation { leaf_der, response })
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), work)
        .await
        .map_err(|_| peer_error("peer_timeout"))?
}

/// Owns an isolated HTTPS control page server, with a two-minute maximum lifetime.
/// Explicit shutdown joins the task; dropping the owner also closes the listener.
pub struct ControlledPages {
    address: std::net::SocketAddr,
    handle: axum_server::Handle<std::net::SocketAddr>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl ControlledPages {
    /// Serves the supplied control HTML over the existing signed HTTP/1.1 TLS stack.
    ///
    /// # Errors
    /// Returns fixed errors for TLS setup, binding and listener configuration.
    pub async fn start(
        address: std::net::SocketAddr,
        leaf: &PinnedLeaf,
        html: String,
    ) -> std::io::Result<Self> {
        Self::start_pem(
            address,
            leaf.chain_pem().into_bytes(),
            leaf.key_pem.as_bytes().to_vec(),
            html,
        )
        .await
    }

    /// Serves the supplied control HTML using caller-supplied PEM bytes, zeroizing
    /// the private key buffer immediately after building the TLS configuration.
    ///
    /// # Errors
    /// Returns fixed errors for TLS setup, binding and listener configuration.
    pub async fn start_pem(
        address: std::net::SocketAddr,
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        html: String,
    ) -> std::io::Result<Self> {
        let mut tls = crate::ProvisionedTls {
            cert_pem,
            key_pem,
            fingerprint_sha256_hex: String::new(),
        };
        let config = crate::tls::signed_server_config(&tls);
        tls.key_pem.fill(0);
        let config = config.map_err(|_| peer_error("control_tls_invalid"))?;
        let listener =
            std::net::TcpListener::bind(address).map_err(|_| peer_error("control_bind_failed"))?;
        listener
            .set_nonblocking(true)
            .map_err(|_| peer_error("control_listener_failed"))?;
        let address = listener
            .local_addr()
            .map_err(|_| peer_error("control_listener_failed"))?;
        let handle = axum_server::Handle::new();
        let app = axum::Router::new().fallback(move || {
            let html = html.clone();
            async move { axum::response::Html(html) }
        });
        let server = axum_server::from_tcp_rustls(listener, config)
            .map_err(|_| peer_error("control_listener_failed"))?
            .handle(handle.clone())
            .serve(app.into_make_service());
        let task = tokio::spawn(async move {
            tokio::time::timeout(std::time::Duration::from_secs(120), server)
                .await
                .map_err(|_| peer_error("control_lifetime_expired"))?
                .map_err(|_| peer_error("control_serve_failed"))
        });
        Ok(Self {
            address,
            handle,
            task,
        })
    }

    /// The bound backend address, including its assigned port.
    #[must_use]
    pub fn address(&self) -> std::net::SocketAddr {
        self.address
    }

    /// Stops accepting requests and joins the server before resources are removed.
    ///
    /// # Errors
    /// Returns a fixed shutdown error if joining fails or exceeds five seconds.
    pub async fn shutdown(mut self) -> std::io::Result<()> {
        self.handle.shutdown();
        tokio::time::timeout(std::time::Duration::from_secs(5), &mut self.task)
            .await
            .map_err(|_| peer_error("control_shutdown_timeout"))?
            .map_err(|_| peer_error("control_shutdown_failed"))?
    }
}

impl Drop for ControlledPages {
    fn drop(&mut self) {
        self.handle.shutdown();
        self.task.abort();
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]
mod tests {
    use super::*;

    fn verify_leaf_for_host(
        leaf: &PinnedLeaf,
        host: &str,
        at: std::time::SystemTime,
    ) -> std::io::Result<()> {
        use rustls::client::danger::ServerCertVerifier as _;
        use rustls_pki_types::pem::PemObject as _;
        fn unverified<E>(_: E) -> std::io::Error {
            peer_error("leaf_unverified")
        }
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(
                rustls_pki_types::CertificateDer::from_pem_slice(leaf.issuer_pem.as_bytes())
                    .map_err(unverified)?,
            )
            .map_err(unverified)?;
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            std::sync::Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(unverified)?;
        let end_entity = rustls_pki_types::CertificateDer::from_pem_slice(leaf.cert_pem.as_bytes())
            .map_err(unverified)?;
        let name = rustls_pki_types::ServerName::try_from(host.to_owned()).map_err(unverified)?;
        let now = rustls_pki_types::UnixTime::since_unix_epoch(
            at.duration_since(std::time::UNIX_EPOCH)
                .map_err(unverified)?,
        );
        verifier
            .verify_server_cert(&end_entity, &[], &name, &[], now)
            .map(|_| ())
            .map_err(|error| {
                if format!("{error:?}").contains("CaUsedAsEndEntity") {
                    peer_error("issuer_is_ca")
                } else {
                    unverified(error)
                }
            })
    }

    const HOST: &str = "peer.example.invalid";
    const UNUSABLE: &[u8] = b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";

    fn address() -> std::net::SocketAddr {
        if cfg!(target_os = "linux") {
            "127.0.0.2:0"
        } else {
            "[::1]:0"
        }
        .parse()
        .unwrap()
    }

    fn trust(bytes: &[u8], optional: Option<&[u8]>) -> std::io::Result<PeerTrust> {
        PeerTrust::load(
            Some("offline-bundle".into()),
            |path| {
                assert_eq!(path, std::path::Path::new("offline-bundle"));
                Ok(bytes.to_vec())
            },
            optional,
        )
    }

    #[test]
    fn bounded_pinned_leaf_is_short_lived_named_and_fallible() {
        use rcgen::PublicKeyData as _;
        let unbounded = pinned_leaf(HOST, &rcgen::PKCS_ECDSA_P384_SHA384);
        assert_eq!(
            rcgen::KeyPair::from_pem(&unbounded.key_pem)
                .unwrap()
                .algorithm(),
            &rcgen::PKCS_ECDSA_P384_SHA384
        );
        assert!(pinned_leaf_core(HOST, &rcgen::PKCS_RSA_SHA256, |params| params).is_err());
        assert!(std::panic::catch_unwind(|| pinned_leaf(HOST, &rcgen::PKCS_RSA_SHA256)).is_err());
        let first = bounded_pinned_leaf(HOST, MAX_BOUNDED_LIFETIME).unwrap();
        let second = bounded_pinned_leaf(HOST, MAX_BOUNDED_LIFETIME).unwrap();
        assert_ne!(first.leaf.pin, second.leaf.pin);
        assert_ne!(first.leaf.issuer_pem, second.leaf.issuer_pem);
        assert_ne!(first.leaf.key_pem, second.leaf.key_pem);
        let key = rcgen::KeyPair::from_pem(&first.leaf.key_pem).unwrap();
        assert_eq!(
            first.leaf.pin,
            <[u8; 32]>::from(Sha256::digest(key.subject_public_key_info()))
        );
        assert_eq!(
            first.not_after.duration_since(first.not_before).unwrap(),
            MAX_BOUNDED_LIFETIME
        );
        let inside = first.not_before + std::time::Duration::from_secs(1);
        verify_leaf_for_host(&first.leaf, HOST, inside).unwrap();
        verify_leaf_for_host(&first.leaf, HOST, std::time::SystemTime::now()).unwrap();
        let issuer_as_leaf = PinnedLeaf {
            cert_pem: first.leaf.issuer_pem.clone(),
            issuer_pem: first.leaf.issuer_pem.clone(),
            key_pem: String::new(),
            pin: [0; 32],
        };
        assert_eq!(
            verify_leaf_for_host(&issuer_as_leaf, HOST, inside)
                .unwrap_err()
                .to_string(),
            "issuer_is_ca"
        );
        verify_leaf_for_host(&first.leaf, HOST, first.not_after).unwrap();
        for (host, at) in [
            ("other.example.invalid", inside),
            (HOST, first.not_after + std::time::Duration::from_secs(1)),
            (HOST, first.not_before - std::time::Duration::from_secs(1)),
        ] {
            assert_eq!(
                verify_leaf_for_host(&first.leaf, host, at)
                    .unwrap_err()
                    .to_string(),
                "leaf_unverified"
            );
        }
        let crossed = PinnedLeaf {
            issuer_pem: second.leaf.issuer_pem.clone(),
            ..first.leaf
        };
        assert!(verify_leaf_for_host(&crossed, HOST, inside).is_err());
        for (requested, seconds) in [(60_000, 60), (1, 1), (1_500, 1)] {
            let short =
                bounded_pinned_leaf(HOST, std::time::Duration::from_millis(requested)).unwrap();
            assert_eq!(
                short.not_after.duration_since(short.not_before).unwrap(),
                std::time::Duration::from_secs(seconds)
            );
        }
        for lifetime in [
            std::time::Duration::ZERO,
            MAX_BOUNDED_LIFETIME + std::time::Duration::from_secs(1),
        ] {
            assert_eq!(
                bounded_pinned_leaf(HOST, lifetime)
                    .err()
                    .unwrap()
                    .to_string(),
                "leaf_lifetime_invalid"
            );
        }
        for host in ["", "127.0.0.1", "bad host"] {
            assert_eq!(
                bounded_pinned_leaf(host, MAX_BOUNDED_LIFETIME)
                    .err()
                    .unwrap()
                    .to_string(),
                "leaf_host_invalid"
            );
        }
    }

    #[test]
    fn peer_trust_requires_system_roots_and_strict_optional_ca() {
        let leaf = crate::signed_origin_test_leaf(HOST);
        let issuer = leaf.issuer_pem.as_bytes();
        let default = PeerTrust::load(
            None,
            |path| {
                assert_eq!(
                    path,
                    std::path::Path::new("/etc/ssl/certs/ca-certificates.crt")
                );
                Ok(issuer.to_vec())
            },
            None,
        )
        .unwrap();
        assert_eq!(default.0.len(), 1);
        assert_eq!(trust(issuer, None).unwrap().0.len(), 1);
        let other = crate::signed_origin_test_leaf("other.example.invalid");
        assert_eq!(
            trust(issuer, Some(other.issuer_pem.as_bytes()))
                .unwrap()
                .0
                .len(),
            2
        );
        let mixed = [issuer, UNUSABLE].concat();
        assert_eq!(trust(&mixed, None).unwrap().0.len(), 1);
        let malformed = [
            issuer,
            b"-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n",
        ]
        .concat();
        assert_eq!(
            trust(&malformed, None).err().unwrap().to_string(),
            "trust_bundle_invalid"
        );
        assert_eq!(
            trust(issuer, Some(&malformed)).err().unwrap().to_string(),
            "trust_ca_invalid"
        );
        assert_eq!(
            trust(&[b"SENTINEL\n".as_slice(), issuer].concat(), None)
                .err()
                .unwrap()
                .to_string(),
            "trust_bundle_invalid"
        );
        assert_eq!(
            trust(UNUSABLE, Some(issuer)).err().unwrap().to_string(),
            "trust_bundle_unusable"
        );
        for bytes in [
            b"".as_slice(),
            b"-----BEGIN CERTIFICATE-----\nAQID",
            b"-----END CERTIFICATE-----\n",
            b"-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n",
            b"SENTINEL",
            &[0xff],
        ] {
            assert_eq!(
                trust(bytes, Some(issuer)).err().unwrap().to_string(),
                "trust_bundle_invalid"
            );
            assert_eq!(
                trust(issuer, Some(bytes)).err().unwrap().to_string(),
                "trust_ca_invalid"
            );
        }
        assert_eq!(
            trust(issuer, Some(UNUSABLE)).err().unwrap().to_string(),
            "trust_ca_invalid"
        );
        let error = PeerTrust::load(
            Some("SENTINEL".into()),
            |_| Err(peer_error("SENTINEL")),
            None,
        )
        .err()
        .unwrap();
        assert_eq!(error.to_string(), "trust_bundle_unavailable");
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut overrides = vec![std::ffi::OsString::new()];
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            overrides.push(std::ffi::OsString::from_vec(vec![0xff]));
        }
        for value in overrides {
            assert_eq!(
                PeerTrust::load(
                    Some(value),
                    |_| panic!("invalid override must precede file access"),
                    None
                )
                .err()
                .unwrap()
                .to_string(),
                "trust_override_invalid"
            );
        }
        for bytes in [b"-----BEGIN CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n".as_slice(),
            b"-----BEGIN OTHER-----\nAQID\n-----END OTHER-----\n"] {
            assert!(trust(bytes, None).is_err());
        }
        assert_eq!(
            trust(&[b"# platform root\n\n".as_slice(), issuer].concat(), None)
                .unwrap()
                .0
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn peer_dial_preserves_non_loopback_backend() {
        let target = ("192.0.2.21", 8444);
        let observed = dial_peer(target, |actual| async move {
            assert_eq!(actual, target);
            Ok(actual.1)
        })
        .await
        .unwrap();
        assert_eq!(observed, 8444);
    }

    #[tokio::test]
    async fn peer_tls_observation_checks_the_served_leaf() {
        use rustls_pki_types::pem::PemObject as _;
        let leaf = crate::signed_origin_test_leaf(HOST);
        let pages = ControlledPages::start(address(), &leaf, "controlled-page".into())
            .await
            .unwrap();
        let dial = pages.address().ip().to_string();
        let endpoint = PeerEndpoint {
            dial_host: &dial,
            dial_port: pages.address().port(),
            server_name: HOST,
            authority: "peer.example.invalid:9443",
        };
        let roots = trust(leaf.issuer_pem.as_bytes(), None).unwrap();
        let observed = peer_request(&endpoint, &roots, &leaf.pin, "/", "")
            .await
            .unwrap();
        let expected =
            rustls_pki_types::CertificateDer::from_pem_slice(leaf.cert_pem.as_bytes()).unwrap();
        assert_eq!(observed.leaf_der, expected.as_ref());
        assert!(String::from_utf8_lossy(&observed.response).contains("controlled-page"));
        assert_eq!(
            peer_request(&endpoint, &roots, &[0; 32], "/", "")
                .await
                .err()
                .unwrap()
                .to_string(),
            "peer_pin_mismatch"
        );
        let unrelated = crate::signed_origin_test_leaf(HOST);
        assert_eq!(
            peer_request(
                &endpoint,
                &trust(unrelated.issuer_pem.as_bytes(), None).unwrap(),
                &leaf.pin,
                "/",
                ""
            )
            .await
            .err()
            .unwrap()
            .to_string(),
            "peer_tls_refused"
        );
        let wrong_name = PeerEndpoint {
            server_name: "foreign.example.invalid",
            ..endpoint
        };
        assert_eq!(
            peer_request(&wrong_name, &roots, &leaf.pin, "/", "")
                .await
                .err()
                .unwrap()
                .to_string(),
            "peer_tls_refused"
        );
        pages.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn controlled_tls_pages_stop_with_the_attempt() {
        let leaf = crate::signed_origin_test_leaf(HOST);
        let pages = ControlledPages::start(address(), &leaf, "page".into())
            .await
            .unwrap();
        let bound = pages.address();
        assert!(tokio::net::TcpStream::connect(bound).await.is_ok());
        pages.shutdown().await.unwrap();
        assert!(tokio::net::TcpStream::connect(bound).await.is_err());
        let pages = ControlledPages::start(address(), &leaf, "page".into())
            .await
            .unwrap();
        let bound = pages.address();
        drop(pages);
        tokio::task::yield_now().await;
        assert!(tokio::net::TcpStream::connect(bound).await.is_err());
        let mut invalid = crate::signed_origin_test_leaf(HOST);
        invalid.key_pem = "invalid control pair".into();
        assert_eq!(
            ControlledPages::start(address(), &invalid, "page".into())
                .await
                .err()
                .unwrap()
                .to_string(),
            "control_tls_invalid"
        );
    }

    #[test]
    fn split_strict_ca_pem_separates_and_validates_every_certificate() {
        let first = crate::signed_origin_test_leaf("first.example.invalid");
        let second = crate::signed_origin_test_leaf("second.example.invalid");
        let combined = format!("{}{}", first.issuer_pem, second.issuer_pem);
        let split = split_strict_ca_pem(combined.as_bytes()).unwrap();
        assert_eq!(split.len(), 2);
        assert_ne!(split[0], split[1]);
        for block in &split {
            validate_optional_ca(block.as_bytes()).unwrap();
            assert_eq!(block.matches("-----BEGIN CERTIFICATE-----").count(), 1);
            assert_eq!(block.matches("-----END CERTIFICATE-----").count(), 1);
        }
        let with_bad_second = format!(
            "{}{}",
            first.issuer_pem,
            std::str::from_utf8(UNUSABLE).unwrap()
        );
        assert_eq!(
            split_strict_ca_pem(with_bad_second.as_bytes())
                .unwrap_err()
                .to_string(),
            "trust_ca_invalid"
        );
        assert_eq!(
            split_strict_ca_pem(b"").unwrap_err().to_string(),
            "trust_ca_invalid"
        );
    }
}
