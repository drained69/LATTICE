//! # LATTICE account
//!
//! An [OpenZeppelin smart account](https://crates.io/crates/stellar-accounts)
//! (`stellar-accounts` 0.8) with nothing custom in its authorization logic:
//! every check is the audited library's `do_check_auth`. What makes it a
//! LATTICE account is how it is configured at deployment:
//!
//! * one `Default` context rule named `owner`, with
//! * a classical signer (ed25519 key or passkey, through a verifier contract),
//! * a post-quantum signer (an ML-DSA key commitment, through
//!   `lattice-verifier`), and
//! * the `lattice-guard` policy, which decides when the post-quantum signer
//!   is required.
//!
//! Because LATTICE only adds a verifier and a policy, **any existing
//! OpenZeppelin smart account can become quantum-safe without redeploying**:
//! it calls `add_signer` with an ML-DSA commitment and `add_policy` with the
//! guard.
#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl, contractmeta,
    crypto::Hash,
    Address, BytesN, Env, Map, String, Symbol, Val, Vec,
};
use stellar_accounts::smart_account::{
    add_context_rule, do_check_auth, AuthDigestPreimage, AuthPayload, ContextRule, ContextRuleType,
    ExecutionEntryPoint, Signer, SmartAccount, SmartAccountError,
};

contractmeta!(key = "name", val = "LATTICE smart account");
contractmeta!(key = "binver", val = "1.0.0");

#[contract]
pub struct LatticeAccount;

#[contractimpl]
impl LatticeAccount {
    /// Creates the `owner` rule (id 0) with the given signers and policies.
    /// Policies are installed in the same call, so the guard sees the rule's
    /// signers and refuses to install if no post-quantum signer is present.
    pub fn __constructor(e: Env, signers: Vec<Signer>, policies: Map<Address, Val>) {
        add_context_rule(
            &e,
            &ContextRuleType::Default,
            &String::from_str(&e, "owner"),
            None,
            &signers,
            &policies,
        );
    }
}

#[contractimpl]
impl CustomAccountInterface for LatticeAccount {
    type Error = SmartAccountError;
    type Signature = AuthPayload;

    fn __check_auth(
        e: Env,
        signature_payload: Hash<32>,
        signatures: AuthPayload,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        do_check_auth(&e, &signature_payload, &signatures, &auth_contexts)
    }
}

#[contractimpl(contracttrait)]
impl SmartAccount for LatticeAccount {}

#[contractimpl(contracttrait)]
impl ExecutionEntryPoint for LatticeAccount {}
