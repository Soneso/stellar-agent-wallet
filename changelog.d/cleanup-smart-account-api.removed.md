- Breaking: `stellar_agent_core::approval::webauthn::pre_verify_assertion_with` is removed. Code that calls it must call `stellar_agent_core::approval::webauthn::pre_verify_assertion`, which runs the same checks without a verification callback.

- Breaking: `stellar_agent_core::HIGH_VALUE_THRESHOLD_STROOPS` and `stellar_agent_core::constants::HIGH_VALUE_THRESHOLD_STROOPS` are removed, because no wallet path reached the comparison that read them. Code that used the value must define it itself.

- Breaking: `stellar_agent_smart_account::webauthn::pre_verifier` and its re-export `stellar_agent_smart_account::webauthn::pre_verify_assertion` are removed. Code that calls it must call `stellar_agent_core::approval::webauthn::pre_verify_assertion` and convert its error with `SaError::from`.

- Breaking: `stellar_agent_smart_account::webauthn::sig_normalize` and its re-exports `webauthn::normalize_der_to_compact_low_s` and `webauthn::NormalisedSignature` are removed. Code that uses them must use the items of the same name in `stellar_agent_core::approval::webauthn`, whose function returns `WebAuthnSignatureError`.
