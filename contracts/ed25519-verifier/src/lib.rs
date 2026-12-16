//! Classical ed25519 verifier implementing the OpenZeppelin `Verifier`
//! interface. In a LATTICE account it holds the everyday key. It behaves like
//! the `stellar-accounts` ed25519 verifier: stateless and not upgradeable.
#![no_std]

use soroban_sdk::{contract, contractimpl, contractmeta, Bytes, BytesN, Env, Vec};

contractmeta!(key = "name", val = "LATTICE ed25519 verifier");

#[contract]
pub struct Ed25519Verifier;

#[contractimpl]
impl Ed25519Verifier {
    /// Traps if the signature is invalid, returns `true` otherwise.
    pub fn verify(e: Env, hash: Bytes, key_data: BytesN<32>, sig_data: BytesN<64>) -> bool {
        e.crypto().ed25519_verify(&key_data, &hash, &sig_data);
        true
    }

    pub fn canonicalize_key(e: Env, key_data: BytesN<32>) -> Bytes {
        Bytes::from_array(&e, &key_data.to_array())
    }

    pub fn batch_canonicalize_key(e: Env, key_data: Vec<BytesN<32>>) -> Vec<Bytes> {
        let mut out = Vec::new(&e);
        for k in key_data.iter() {
            out.push_back(Bytes::from_array(&e, &k.to_array()));
        }
        out
    }
}
