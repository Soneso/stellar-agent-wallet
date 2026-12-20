- `stellar_agent_core::approval::webauthn::pre_verify_assertion` rejects high-S compact signatures with `WebAuthnAssertionError::SignatureInvalid`. It previously accepted otherwise valid high-S signatures.

- A source build of the wallet needs a C compiler and no Perl, because it compiles no OpenSSL. It previously compiled OpenSSL from vendored source, which also needed Perl.
