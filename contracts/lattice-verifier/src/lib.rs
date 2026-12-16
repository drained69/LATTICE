//! # LATTICE verifier
//!
//! A stateless, non-upgradeable verifier contract that lets any
//! [OpenZeppelin smart account](https://crates.io/crates/stellar-accounts)
//! (`stellar-accounts` 0.8) accept **ML-DSA** (FIPS 204) post-quantum
//! signatures, using the `verify_sig_ml_dsa_*` host functions added in
//! Protocol 30 ("Bell").
//!
//! It implements the OpenZeppelin `Verifier` interface:
//!
//! ```text
//! verify(hash: Bytes, key_data: Bytes, sig_data: Bytes) -> bool
//! canonicalize_key(key_data: Bytes) -> Bytes
//! batch_canonicalize_key(key_data: Vec<Bytes>) -> Vec<Bytes>
//! ```
//!
//! ## Key commitments
//!
//! OpenZeppelin smart accounts store at most 256 bytes of key data per
//! external signer, but an ML-DSA public key is 1312 to 2592 bytes. LATTICE
//! therefore stores a 33-byte **key commitment** in the account:
//!
//! ```text
//! key_data = level (1 byte: 44, 65 or 87) || sha256(public_key) (32 bytes)
//! ```
//!
//! and the signer supplies the full public key with every signature:
//!
//! ```text
//! sig_data = public_key || signature
//! ```
//!
//! `verify` checks that the supplied key hashes to the commitment before it
//! verifies the signature, so the commitment binds the account to exactly one
//! ML-DSA key. A side benefit: the account's storage footprint (and rent)
//! stays as small as an ed25519 signer's.
//!
//! ## Domain separation
//!
//! Signatures use the FIPS 204 context string [`ML_DSA_CONTEXT`]
//! (`"stellar-lattice-v1"`). A signature produced for any other protocol with
//! the same key will not verify here, and vice versa.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contractmeta, panic_with_error, Bytes, BytesN, Env, Vec,
};

contractmeta!(key = "name", val = "LATTICE ML-DSA verifier");
contractmeta!(key = "binver", val = "1.0.0");

/// FIPS 204 context string every LATTICE signature is bound to.
pub const ML_DSA_CONTEXT: &[u8] = b"stellar-lattice-v1";

/// Length of the key commitment stored in the smart account.
pub const KEY_DATA_LEN: u32 = 33;

/// ML-DSA-44 (NIST security category 2).
pub const LEVEL_44: u8 = 44;
/// ML-DSA-65 (NIST security category 3).
pub const LEVEL_65: u8 = 65;
/// ML-DSA-87 (NIST security category 5).
pub const LEVEL_87: u8 = 87;

pub const ML_DSA_44_PK_LEN: u32 = 1312;
pub const ML_DSA_44_SIG_LEN: u32 = 2420;
pub const ML_DSA_65_PK_LEN: u32 = 1952;
pub const ML_DSA_65_SIG_LEN: u32 = 3309;
pub const ML_DSA_87_PK_LEN: u32 = 2592;
pub const ML_DSA_87_SIG_LEN: u32 = 4627;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VerifierError {
    /// `key_data` is not 33 bytes long.
    InvalidKeyDataLength = 1,
    /// The first byte of `key_data` is not 44, 65 or 87.
    UnsupportedLevel = 2,
    /// `sig_data` is not `public_key || signature` for the key's level.
    InvalidSigDataLength = 3,
    /// The supplied public key does not hash to the committed key.
    KeyCommitmentMismatch = 4,
}

/// Public key and signature lengths for an ML-DSA level.
pub fn lengths(level: u8) -> Option<(u32, u32)> {
    match level {
        LEVEL_44 => Some((ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN)),
        LEVEL_65 => Some((ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN)),
        LEVEL_87 => Some((ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN)),
        _ => None,
    }
}

fn parse_key_data(e: &Env, key_data: &Bytes) -> (u8, BytesN<32>) {
    if key_data.len() != KEY_DATA_LEN {
        panic_with_error!(e, VerifierError::InvalidKeyDataLength);
    }
    let level = key_data.get_unchecked(0);
    if lengths(level).is_none() {
        panic_with_error!(e, VerifierError::UnsupportedLevel);
    }
    let commitment: BytesN<32> = key_data
        .slice(1..KEY_DATA_LEN)
        .try_into()
        .unwrap_or_else(|_| panic_with_error!(e, VerifierError::InvalidKeyDataLength));
    (level, commitment)
}

/// Builds the 33-byte key commitment for an ML-DSA public key.
pub fn commit(e: &Env, level: u8, public_key: &Bytes) -> Bytes {
    let Some((pk_len, _)) = lengths(level) else {
        panic_with_error!(e, VerifierError::UnsupportedLevel);
    };
    if public_key.len() != pk_len {
        panic_with_error!(e, VerifierError::InvalidSigDataLength);
    }
    let mut out = Bytes::from_array(e, &[level]);
    out.append(&e.crypto().sha256(public_key).to_bytes().into());
    out
}

#[contract]
pub struct LatticeVerifier;

#[contractimpl]
impl LatticeVerifier {
    /// Verifies an ML-DSA signature over `hash` for the key committed to in
    /// `key_data`. Returns `true` on success and traps on any failure, which
    /// is the convention OpenZeppelin smart accounts expect.
    pub fn verify(e: Env, hash: Bytes, key_data: Bytes, sig_data: Bytes) -> bool {
        let (level, commitment) = parse_key_data(&e, &key_data);
        let (pk_len, sig_len) = lengths(level).unwrap();
        if sig_data.len() != pk_len + sig_len {
            panic_with_error!(&e, VerifierError::InvalidSigDataLength);
        }
        let public_key = sig_data.slice(0..pk_len);
        if e.crypto().sha256(&public_key).to_bytes() != commitment {
            panic_with_error!(&e, VerifierError::KeyCommitmentMismatch);
        }
        let signature = sig_data.slice(pk_len..pk_len + sig_len);
        let ctx = Bytes::from_slice(&e, ML_DSA_CONTEXT);
        let crypto = e.crypto();
        match level {
            LEVEL_44 => crypto.ml_dsa_44_verify(
                &public_key.try_into().unwrap(),
                &hash,
                &signature.try_into().unwrap(),
                &ctx,
            ),
            LEVEL_65 => crypto.ml_dsa_65_verify(
                &public_key.try_into().unwrap(),
                &hash,
                &signature.try_into().unwrap(),
                &ctx,
            ),
            _ => crypto.ml_dsa_87_verify(
                &public_key.try_into().unwrap(),
                &hash,
                &signature.try_into().unwrap(),
                &ctx,
            ),
        }
        true
    }

    /// Returns the canonical form of `key_data`. A commitment is already
    /// canonical: one ML-DSA key has exactly one commitment per level.
    pub fn canonicalize_key(e: Env, key_data: Bytes) -> Bytes {
        parse_key_data(&e, &key_data);
        key_data
    }

    /// Batch form of [`Self::canonicalize_key`], preserving order.
    pub fn batch_canonicalize_key(e: Env, key_data: Vec<Bytes>) -> Vec<Bytes> {
        let mut out = Vec::new(&e);
        for k in key_data.iter() {
            parse_key_data(&e, &k);
            out.push_back(k);
        }
        out
    }

    /// Client helper: the 33-byte `key_data` to register for a public key.
    pub fn key_data(e: Env, level: u32, public_key: Bytes) -> Bytes {
        let level: u8 = level
            .try_into()
            .unwrap_or_else(|_| panic_with_error!(&e, VerifierError::UnsupportedLevel));
        commit(&e, level, &public_key)
    }

    /// The FIPS 204 context string signatures must be bound to.
    pub fn context(e: Env) -> Bytes {
        Bytes::from_slice(&e, ML_DSA_CONTEXT)
    }
}

#[cfg(test)]
mod test;
