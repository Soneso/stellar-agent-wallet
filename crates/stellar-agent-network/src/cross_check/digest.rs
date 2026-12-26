//! Witness digest byte layout, version 2.
//!
//! SHA-256 starts with `b"stellar-agent/cross-check/v2\0"`.
//! A classic witness digests ledger observations; a Soroban witness digests
//! one simulation, as the last paragraph below describes.
//!
//! Observations follow in ascending explicit `WitnessEntry` tag order.
//! Equal kinds retain input field order, including the pool's channel order.
//! Each observation contributes its one-byte tag and length-prefixed `LedgerKey` XDR.
//! Lengths are u32 big-endian; signed i64 and unsigned u32 fields are big-endian.
//! Options use a zero byte for absence or a one byte followed by their value.
//! Strings use a u32 byte length followed by UTF-8 bytes; booleans use one byte.
//! Accounts encode presence, sequence, native balance, subentry count, net sponsoring,
//! selling liabilities, and optional flags.
//! Flags encode required, revocable, immutable, and clawback booleans in that order.
//! Trustlines encode presence followed by balance, limit, and raw u32 flags.
//! Destinations encode presence, optional home domain, and optional flags.
//! Issuers encode presence and optional flags; memo observations encode one boolean.
//! Claimable balances encode presence and length-prefixed complete entry XDR.
//! Absent pool channels encode a zero presence byte.
//!
//! A Soroban simulation contributes its one-byte tag, then, in place of a
//! ledger key, the length-prefixed SHA-256 of the unsigned envelope's XDR.
//! Each of the primary's authorization entries follows in order as
//! length-prefixed XDR, normalized to a zero nonce, a zero signature
//! expiration ledger, and a `Void` signature, so the digest names what was
//! simulated and not what the endpoint chose. The primary's simulation ledger
//! ends the payload as a u32.
//!
//! A contract payment digests its ledger observations and then the oracle's
//! answers: the ledger of the entry read as a u32, the simulation tag, the
//! length-prefixed SHA-256 of the recording envelope's XDR, the
//! length-prefixed XDR of the oracle's transaction data, and the oracle's
//! simulation ledger as a u32.

use super::{
    classic::{Observation, Observed},
    inputs::invalid_observation,
};
use crate::account::AccountFlagsView;
use sha2::{Digest, Sha256};
use stellar_agent_core::{cross_check::WitnessEntry, error::WalletError};
use stellar_xdr::{
    Limits, ScVal, SorobanAuthorizationEntry, SorobanCredentials, SorobanTransactionData,
    TransactionEnvelope, WriteXdr,
};

/// Domain prefix of every witness digest. Its version names the byte layout, so
/// digests of two layouts never compare equal.
const PREFIX: &[u8] = b"stellar-agent/cross-check/v2\0";

fn bytes(out: &mut Vec<u8>, value: &[u8]) -> Result<(), WalletError> {
    let len = u32::try_from(value.len()).map_err(|_| invalid_observation())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn flags(out: &mut Vec<u8>, value: &Option<AccountFlagsView>) {
    out.push(u8::from(value.is_some()));
    if let Some(value) = value {
        out.extend([
            u8::from(value.auth_required),
            u8::from(value.auth_revocable),
            u8::from(value.auth_immutable),
            u8::from(value.auth_clawback_enabled),
        ]);
    }
}

/// The oracle's answers for one contract payment.
pub(super) struct SacAnswer<'a> {
    pub(super) envelope: &'a TransactionEnvelope,
    pub(super) data: &'a SorobanTransactionData,
    pub(super) entries_ledger: u32,
    pub(super) simulation_ledger: u32,
}

pub(super) fn inputs_digest(
    observations: &[Observation],
    answer: Option<&SacAnswer<'_>>,
) -> Result<[u8; 32], WalletError> {
    let mut out = PREFIX.to_vec();
    for observation in observations {
        out.push(observation.kind as u8);
        bytes(
            &mut out,
            &observation
                .key
                .to_xdr(Limits::none())
                .map_err(|_| invalid_observation())?,
        )?;
        match &observation.value {
            Observed::Account(v) => {
                out.push(1);
                out.extend_from_slice(&v.sequence.to_be_bytes());
                out.extend_from_slice(&v.native_balance.to_be_bytes());
                out.extend_from_slice(&v.subentry_count.to_be_bytes());
                out.extend_from_slice(&v.net_sponsoring.to_be_bytes());
                out.extend_from_slice(&v.selling_liabilities.to_be_bytes());
                flags(&mut out, &v.flags);
            }
            Observed::Trustline(v) => {
                out.push(u8::from(v.state.is_some()));
                if let Some((balance, limit, flags)) = v.state {
                    out.extend_from_slice(&balance.to_be_bytes());
                    out.extend_from_slice(&limit.to_be_bytes());
                    out.extend_from_slice(&flags.to_be_bytes());
                }
            }
            Observed::Destination(v) => {
                out.push(u8::from(v.present.is_some()));
                if let Some((home_domain, account_flags)) = &v.present {
                    out.push(u8::from(home_domain.is_some()));
                    if let Some(domain) = home_domain {
                        bytes(&mut out, domain.as_bytes())?;
                    }
                    flags(&mut out, account_flags);
                }
            }
            Observed::Issuer(v) => {
                out.push(u8::from(v.flags.is_some()));
                if let Some(value) = &v.flags {
                    flags(&mut out, value);
                }
            }
            Observed::Claimable(v) => {
                out.push(u8::from(v.entry.is_some()));
                if let Some(entry) = &v.entry {
                    bytes(
                        &mut out,
                        &entry
                            .to_xdr(Limits::none())
                            .map_err(|_| invalid_observation())?,
                    )?;
                }
            }
            Observed::Memo(value) => out.push(u8::from(*value)),
            Observed::Absent => out.push(0),
        }
    }
    if let Some(answer) = answer {
        out.extend_from_slice(&answer.entries_ledger.to_be_bytes());
        simulated_envelope(&mut out, answer.envelope)?;
        bytes(
            &mut out,
            &answer
                .data
                .to_xdr(Limits::none())
                .map_err(|_| invalid_observation())?,
        )?;
        out.extend_from_slice(&answer.simulation_ledger.to_be_bytes());
    }
    Ok(Sha256::digest(out).into())
}

/// The simulation tag and the digest of the simulated envelope.
fn simulated_envelope(
    out: &mut Vec<u8>,
    envelope: &TransactionEnvelope,
) -> Result<(), WalletError> {
    out.push(WitnessEntry::SorobanSimulation as u8);
    let xdr = envelope
        .to_xdr(Limits::none())
        .map_err(|_| invalid_observation())?;
    bytes(out, &Sha256::digest(xdr))
}

/// Digests one Soroban simulation: the unsigned envelope, the primary's
/// normalized authorization entries, and the primary's simulation ledger.
pub(super) fn soroban_inputs_digest(
    envelope: &TransactionEnvelope,
    primary_auth: &[SorobanAuthorizationEntry],
    primary_ledger: u32,
) -> Result<[u8; 32], WalletError> {
    let mut out = PREFIX.to_vec();
    simulated_envelope(&mut out, envelope)?;
    for entry in primary_auth {
        let mut entry = entry.clone();
        if let SorobanCredentials::Address(credentials) = &mut entry.credentials {
            credentials.nonce = 0;
            credentials.signature_expiration_ledger = 0;
            credentials.signature = ScVal::Void;
        }
        bytes(
            &mut out,
            &entry
                .to_xdr(Limits::none())
                .map_err(|_| invalid_observation())?,
        )?;
    }
    out.extend_from_slice(&primary_ledger.to_be_bytes());
    Ok(Sha256::digest(out).into())
}
