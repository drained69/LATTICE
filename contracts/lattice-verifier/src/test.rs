extern crate std;

use super::*;
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey};
use sha2::{Digest, Sha256};
use soroban_sdk::{Bytes, Env};
use std::vec::Vec as StdVec;

fn keypair<P: MlDsaParams>(seed: u8, msg: &[u8], ctx: &[u8]) -> (StdVec<u8>, StdVec<u8>) {
    let sk = SigningKey::<P>::from_seed(&[seed; 32].into());
    let expanded = sk.expanded_key();
    let sig = expanded.sign_deterministic(msg, ctx).unwrap();
    (
        expanded.verifying_key().encode().to_vec(),
        sig.encode().to_vec(),
    )
}

fn sign(level: u8, seed: u8, msg: &[u8], ctx: &[u8]) -> (StdVec<u8>, StdVec<u8>) {
    match level {
        44 => keypair::<MlDsa44>(seed, msg, ctx),
        65 => keypair::<MlDsa65>(seed, msg, ctx),
        _ => keypair::<MlDsa87>(seed, msg, ctx),
    }
}

fn key_data_for(e: &Env, level: u8, pk: &[u8]) -> Bytes {
    let mut v = std::vec![level];
    v.extend_from_slice(&Sha256::digest(pk));
    Bytes::from_slice(e, &v)
}

fn sig_data_for(e: &Env, pk: &[u8], sig: &[u8]) -> Bytes {
    let mut v = pk.to_vec();
    v.extend_from_slice(sig);
    Bytes::from_slice(e, &v)
}

fn setup() -> (Env, LatticeVerifierClient<'static>) {
    let e = Env::default();
    let id = e.register(LatticeVerifier, ());
    let client = LatticeVerifierClient::new(&e, &id);
    (e, client)
}

#[test]
fn verifies_all_levels() {
    let (e, client) = setup();
    let msg = [7u8; 32];
    for level in [44u8, 65, 87] {
        let (pk, sig) = sign(level, level, &msg, ML_DSA_CONTEXT);
        let ok = client.verify(
            &Bytes::from_slice(&e, &msg),
            &key_data_for(&e, level, &pk),
            &sig_data_for(&e, &pk, &sig),
        );
        assert!(ok, "level {level}");
    }
}

#[test]
fn key_data_helper_matches_offchain_commitment() {
    let (e, client) = setup();
    let (pk, _) = sign(44, 1, b"x", ML_DSA_CONTEXT);
    let on_chain = client.key_data(&44, &Bytes::from_slice(&e, &pk));
    assert_eq!(on_chain, key_data_for(&e, 44, &pk));
    assert_eq!(on_chain.len(), KEY_DATA_LEN);
}

#[test]
fn rejects_wrong_message() {
    let (e, client) = setup();
    let (pk, sig) = sign(44, 1, &[1u8; 32], ML_DSA_CONTEXT);
    let res = client.try_verify(
        &Bytes::from_slice(&e, &[2u8; 32]),
        &key_data_for(&e, 44, &pk),
        &sig_data_for(&e, &pk, &sig),
    );
    assert!(res.is_err());
}

#[test]
fn rejects_wrong_context() {
    let (e, client) = setup();
    let msg = [1u8; 32];
    let (pk, sig) = sign(44, 1, &msg, b"some-other-protocol");
    let res = client.try_verify(
        &Bytes::from_slice(&e, &msg),
        &key_data_for(&e, 44, &pk),
        &sig_data_for(&e, &pk, &sig),
    );
    assert!(res.is_err());
}

#[test]
fn rejects_key_substitution() {
    // An attacker signs with their own key but the account committed to the
    // owner's key: the commitment check must catch it.
    let (e, client) = setup();
    let msg = [3u8; 32];
    let (owner_pk, _) = sign(44, 1, &msg, ML_DSA_CONTEXT);
    let (attacker_pk, attacker_sig) = sign(44, 2, &msg, ML_DSA_CONTEXT);
    let res = client.try_verify(
        &Bytes::from_slice(&e, &msg),
        &key_data_for(&e, 44, &owner_pk),
        &sig_data_for(&e, &attacker_pk, &attacker_sig),
    );
    assert_eq!(res, Err(Ok(VerifierError::KeyCommitmentMismatch.into())));
}

#[test]
fn rejects_level_confusion() {
    // A 44 key/sig presented under a 65 commitment has the wrong length.
    let (e, client) = setup();
    let msg = [3u8; 32];
    let (pk, sig) = sign(44, 1, &msg, ML_DSA_CONTEXT);
    let res = client.try_verify(
        &Bytes::from_slice(&e, &msg),
        &key_data_for(&e, 65, &pk),
        &sig_data_for(&e, &pk, &sig),
    );
    assert_eq!(res, Err(Ok(VerifierError::InvalidSigDataLength.into())));
}

#[test]
fn rejects_malformed_key_data() {
    let (e, client) = setup();
    let res = client.try_canonicalize_key(&Bytes::from_slice(&e, &[44u8; 10]));
    assert_eq!(res, Err(Ok(VerifierError::InvalidKeyDataLength.into())));
    let res = client.try_canonicalize_key(&Bytes::from_slice(&e, &[1u8; 33]));
    assert_eq!(res, Err(Ok(VerifierError::UnsupportedLevel.into())));
}

#[test]
fn canonicalize_is_identity_and_batch_preserves_order() {
    let (e, client) = setup();
    let a = key_data_for(&e, 44, &[1u8; 1312]);
    let b = key_data_for(&e, 87, &[2u8; 2592]);
    assert_eq!(client.canonicalize_key(&a), a);
    let out = client.batch_canonicalize_key(&soroban_sdk::vec![&e, a.clone(), b.clone()]);
    assert_eq!(out, soroban_sdk::vec![&e, a, b]);
}

#[test]
fn verification_cost_report() {
    let (e, client) = setup();
    let msg = [9u8; 32];
    for level in [44u8, 65, 87] {
        let (pk, sig) = sign(level, 5, &msg, ML_DSA_CONTEXT);
        let kd = key_data_for(&e, level, &pk);
        let sd = sig_data_for(&e, &pk, &sig);
        let m = Bytes::from_slice(&e, &msg);
        e.cost_estimate().budget().reset_default();
        client.verify(&m, &kd, &sd);
        let cpu = e.cost_estimate().budget().cpu_instruction_cost();
        std::println!("ML-DSA-{level}: {cpu} CPU instructions");
        // Must fit comfortably inside the 100M per-transaction CPU limit.
        assert!(cpu < 40_000_000, "ML-DSA-{level} too expensive: {cpu}");
    }
}

/// Cross-implementation vector shared with sdk/src/test/sdk.test.ts: the
/// ML-DSA-44 key derived from seed [7; 32] must commit to the same key data
/// in Rust (RustCrypto ml-dsa) and TypeScript (@noble/post-quantum).
#[test]
fn cross_implementation_vector() {
    let e = Env::default();
    let sk = SigningKey::<MlDsa44>::from_seed(&[7u8; 32].into());
    let pk = sk.expanded_key().verifying_key().encode().to_vec();
    let kd = key_data_for(&e, 44, &pk);
    let mut hex = std::string::String::new();
    for b in kd.iter() {
        hex.push_str(&std::format!("{b:02x}"));
    }
    std::println!("ML-DSA-44 seed [7;32] key_data = {hex}");
    assert_eq!(hex, CROSS_VECTOR_KEY_DATA);
}

const CROSS_VECTOR_KEY_DATA: &str =
    "2c86c769d3b468de487eb9a09f242f7fa0b997a07ef4ded49627e7bf9539f28b62";
