//! End-to-end tests of a LATTICE account, using the built wasm and real
//! signatures. Nothing here mocks authorization: every call goes through the
//! OpenZeppelin smart account's `__check_auth`, the ed25519 and ML-DSA
//! verifier contracts and the guard policy, exactly as on the network.
//!
//! Run `./scripts/build.sh` first so `wasm/` is up to date.

use ed25519_dalek::{Signer as _, SigningKey as EdKey};
use ml_dsa::{MlDsa44, SigningKey as PqKey};
use soroban_sdk::{
    map,
    testutils::{Address as _, Ledger, LedgerInfo},
    token::{StellarAssetClient, TokenClient},
    xdr::{
        Hash as XdrHash, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs,
        Limits, ReadXdr, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, VecM, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, Symbol, TryFromVal, Val,
};

mod account {
    soroban_sdk::contractimport!(file = "../../wasm/lattice_account.wasm");
}
mod guard {
    soroban_sdk::contractimport!(file = "../../wasm/lattice_guard.wasm");
}
mod pq_verifier {
    soroban_sdk::contractimport!(file = "../../wasm/lattice_verifier.wasm");
}
mod ed_verifier {
    soroban_sdk::contractimport!(file = "../../wasm/ed25519_verifier.wasm");
}
mod protocol {
    soroban_sdk::contractimport!(file = "../../wasm/demo_protocol.wasm");
}
const PROTOCOL_V2: &[u8] = include_bytes!("../../../wasm/demo_protocol_v2.wasm");

const CTX: &[u8] = b"stellar-lattice-v1";
const EXPIRATION: u32 = 1_000;
const XLM: i128 = 10_000_000;

struct Keys {
    ed: EdKey,
    pq: ml_dsa::ExpandedSigningKey<MlDsa44>,
    pq_pk: Vec<u8>,
}

impl Keys {
    fn new(seed: u8) -> Self {
        let ed = EdKey::from_bytes(&[seed; 32]);
        let pq = PqKey::<MlDsa44>::from_seed(&[seed.wrapping_add(100); 32].into());
        let pq = pq.expanded_key().clone();
        let pq_pk = pq.verifying_key().encode().to_vec();
        Keys { ed, pq, pq_pk }
    }
}

struct World {
    e: Env,
    account: Address,
    guard: Address,
    pq_verifier: Address,
    ed_verifier: Address,
    xlm: Address,
    protocol: Address,
    keys: Keys,
    classical: account::Signer,
    pq: account::Signer,
    nonce: std::cell::Cell<i64>,
}

fn pq_key_data(e: &Env, pk: &[u8]) -> Bytes {
    use sha2::{Digest, Sha256};
    let mut v = vec![44u8];
    v.extend_from_slice(&Sha256::digest(pk));
    Bytes::from_slice(e, &v)
}

fn setup() -> World {
    let e = Env::default();
    e.ledger().set(LedgerInfo {
        timestamp: 1_765_000_000,
        protocol_version: 30,
        sequence_number: 100,
        network_id: [7u8; 32],
        base_reserve: 10,
        min_temp_entry_ttl: 100,
        min_persistent_entry_ttl: 10_000,
        max_entry_ttl: 3_110_400,
    });
    e.cost_estimate().budget().reset_unlimited();

    let keys = Keys::new(1);
    let pq_verifier = e.register(pq_verifier::WASM, ());
    let ed_verifier = e.register(ed_verifier::WASM, ());
    let guard = e.register(guard::WASM, ());

    let issuer = Address::generate(&e);
    let xlm = e.register_stellar_asset_contract_v2(issuer).address();

    let classical = account::Signer::External(
        ed_verifier.clone(),
        Bytes::from_array(&e, &keys.ed.verifying_key().to_bytes()),
    );
    let pq = account::Signer::External(pq_verifier.clone(), pq_key_data(&e, &keys.pq_pk));
    let params = guard::GuardParams {
        pq_verifier: pq_verifier.clone(),
        limits: map![&e, (xlm.clone(), 100 * XLM)],
        window_secs: 86_400,
        sensitive_fns: soroban_sdk::vec![&e],
        allowed_calls: soroban_sdk::Map::new(&e),
    };
    let policies: soroban_sdk::Map<Address, Val> = map![&e, (guard.clone(), params.into_val(&e))];
    let account = e.register(
        account::WASM,
        (
            soroban_sdk::vec![&e, classical.clone(), pq.clone()],
            policies,
        ),
    );
    let protocol = e.register(protocol::WASM, (account.clone(),));

    // Fund the account (the only mocked auth: the asset issuer minting).
    e.mock_all_auths();
    StellarAssetClient::new(&e, &xlm).mint(&account, &(10_000 * XLM));
    e.set_auths(&[]);

    World {
        e,
        account,
        guard,
        pq_verifier,
        ed_verifier,
        xlm,
        protocol,
        keys,
        classical,
        pq,
        nonce: std::cell::Cell::new(1),
    }
}

fn scval<T: IntoVal<Env, Val>>(e: &Env, v: T) -> ScVal {
    ScVal::try_from_val(e, &v.into_val(e)).unwrap()
}

fn invocation(contract: &Address, f: &str, args: Vec<ScVal>) -> SorobanAuthorizedInvocation {
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: contract.into(),
            function_name: f.try_into().unwrap(),
            args: args.try_into().unwrap(),
        }),
        sub_invocations: VecM::default(),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Sign {
    Classical,
    Pq,
    Both,
    /// The ML-DSA signature of an attacker's key, presented for the owner's
    /// commitment.
    WrongPqKey,
}

impl World {
    /// Builds the auth entry a wallet would submit: the signers sign the
    /// OpenZeppelin `AuthDigestPreimage` digest for this invocation.
    fn authorize(&self, root: SorobanAuthorizedInvocation, sign: Sign) {
        let e = &self.e;
        let nonce = self.nonce.get();
        self.nonce.set(nonce + 1);
        let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: XdrHash(e.ledger().get().network_id),
            nonce,
            signature_expiration_ledger: EXPIRATION,
            invocation: root.clone(),
        });
        let payload: BytesN<32> = e
            .crypto()
            .sha256(&Bytes::from_slice(
                e,
                &preimage.to_xdr(Limits::none()).unwrap(),
            ))
            .to_bytes();
        let rule_ids = soroban_sdk::vec![e, 0u32];
        let digest_preimage = account::AuthDigestPreimage {
            account: self.account.clone(),
            signature_payload: payload,
            context_rule_ids: rule_ids.clone(),
        };
        let digest = account::Client::new(e, &self.account).auth_digest(&digest_preimage);
        let msg = digest.to_array();

        let mut signers = soroban_sdk::Map::<account::Signer, Bytes>::new(e);
        if matches!(sign, Sign::Classical | Sign::Both) {
            let sig = self.keys.ed.sign(&msg).to_bytes();
            signers.set(self.classical.clone(), Bytes::from_array(e, &sig));
        }
        if matches!(sign, Sign::Pq | Sign::Both | Sign::WrongPqKey) {
            let (pk, key) = if sign == Sign::WrongPqKey {
                let k = Keys::new(66);
                (k.pq_pk.clone(), k.pq)
            } else {
                (self.keys.pq_pk.clone(), self.keys.pq.clone())
            };
            let sig = key.sign_deterministic(&msg, CTX).unwrap().encode().to_vec();
            let mut sd = pk;
            sd.extend_from_slice(&sig);
            signers.set(self.pq.clone(), Bytes::from_slice(e, &sd));
        }
        let auth = account::AuthPayload {
            signers,
            context_rule_ids: rule_ids,
        };
        e.set_auths(&[SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: (&self.account).into(),
                nonce,
                signature_expiration_ledger: EXPIRATION,
                signature: scval(e, auth),
            }),
            root_invocation: root,
        }]);
    }

    fn transfer(&self, amount: i128, sign: Sign) -> Result<(), String> {
        let e = &self.e;
        let to = Address::generate(e);
        self.authorize(
            invocation(
                &self.xlm,
                "transfer",
                vec![
                    scval(e, self.account.clone()),
                    scval(e, to.clone()),
                    scval(e, amount),
                ],
            ),
            sign,
        );
        TokenClient::new(e, &self.xlm)
            .try_transfer(&self.account, &to, &amount)
            .map(|_| ())
            .map_err(|err| format!("{err:?}"))
    }

    fn upgrade_protocol(&self, hash: &BytesN<32>, sign: Sign) -> Result<(), String> {
        let e = &self.e;
        self.authorize(
            invocation(&self.protocol, "upgrade", vec![scval(e, hash.clone())]),
            sign,
        );
        protocol::Client::new(e, &self.protocol)
            .try_upgrade(hash)
            .map(|_| ())
            .map_err(|err| format!("{err:?}"))
    }

    fn execute(
        &self,
        target: &Address,
        f: &str,
        args: soroban_sdk::Vec<Val>,
        sign: Sign,
    ) -> Result<(), String> {
        let e = &self.e;
        let sym = Symbol::new(e, f);
        self.authorize(
            invocation(
                &self.account,
                "execute",
                vec![
                    scval(e, target.clone()),
                    scval(e, sym.clone()),
                    scval(e, args.clone()),
                ],
            ),
            sign,
        );
        account::Client::new(e, &self.account)
            .try_execute(target, &sym, &args)
            .map(|_| ())
            .map_err(|err| format!("{err:?}"))
    }

    /// Calls one of the account's own management functions.
    fn manage(&self, f: &str, args: soroban_sdk::Vec<Val>, sign: Sign) -> Result<(), String> {
        let e = &self.e;
        let sc = args.iter().map(|a| scval(e, a)).collect();
        self.authorize(invocation(&self.account, f, sc), sign);
        e.try_invoke_contract::<Val, soroban_sdk::Error>(&self.account, &Symbol::new(e, f), args)
            .map(|_| ())
            .map_err(|err| format!("{err:?}"))
    }

    fn add_key(&self, signer: &account::Signer, sign: Sign) -> Result<(), String> {
        let args = soroban_sdk::vec![&self.e, 0u32.into_val(&self.e), signer.into_val(&self.e)];
        self.manage("add_signer", args, sign)
    }

    fn remove_key(&self, signer: &account::Signer, sign: Sign) -> Result<(), String> {
        let id = account::Client::new(&self.e, &self.account).get_signer_id(signer);
        let args = soroban_sdk::vec![&self.e, 0u32.into_val(&self.e), id.into_val(&self.e)];
        self.manage("remove_signer", args, sign)
    }

    /// Makes later calls sign with the keys made from `seed`. Returns the
    /// previous keys' signers (classical, ML-DSA).
    fn use_keys(&mut self, seed: u8) -> (account::Signer, account::Signer) {
        let keys = Keys::new(seed);
        let ed_pk = Bytes::from_array(&self.e, &keys.ed.verifying_key().to_bytes());
        let classical = account::Signer::External(self.ed_verifier.clone(), ed_pk);
        let pq_data = pq_key_data(&self.e, &keys.pq_pk);
        let pq = account::Signer::External(self.pq_verifier.clone(), pq_data);
        self.keys = keys;
        (
            std::mem::replace(&mut self.classical, classical),
            std::mem::replace(&mut self.pq, pq),
        )
    }

    fn balance(&self) -> i128 {
        TokenClient::new(&self.e, &self.xlm).balance(&self.account)
    }
}

#[test]
fn everyday_payment_with_classical_key() {
    let w = setup();
    assert_eq!(w.transfer(25 * XLM, Sign::Classical), Ok(()));
    assert_eq!(w.balance(), 9_975 * XLM);
    let remaining = guard::Client::new(&w.e, &w.guard).remaining(&w.account, &0, &w.xlm);
    assert_eq!(remaining, 75 * XLM);
}

#[test]
fn large_payment_needs_ml_dsa() {
    let w = setup();
    assert!(w.transfer(500 * XLM, Sign::Classical).is_err());
    assert_eq!(w.balance(), 10_000 * XLM);
    assert_eq!(w.transfer(500 * XLM, Sign::Both), Ok(()));
    assert_eq!(w.balance(), 9_500 * XLM);
}

#[test]
fn ml_dsa_key_alone_can_do_everything() {
    let w = setup();
    assert_eq!(w.transfer(5_000 * XLM, Sign::Pq), Ok(()));
}

#[test]
fn stolen_classical_key_cannot_upgrade_protocol() {
    let w = setup();
    let v2 = w.e.deployer().upload_contract_wasm(PROTOCOL_V2);
    let client = protocol::Client::new(&w.e, &w.protocol);
    assert_eq!(client.version(), 1);

    // Attacker holds the classical key (e.g. broken by a quantum computer).
    assert!(w.upgrade_protocol(&v2, Sign::Classical).is_err());
    assert_eq!(client.version(), 1);

    // The owner signs with ML-DSA: the upgrade goes through.
    assert_eq!(w.upgrade_protocol(&v2, Sign::Both), Ok(()));
    assert_eq!(client.version(), 2);
}

#[test]
fn routine_admin_action_works_with_classical_key_once_approved() {
    let w = setup();
    let e = &w.e;
    let set_fee = || {
        w.authorize(
            invocation(&w.protocol, "set_fee", vec![scval(e, 50u32)]),
            Sign::Classical,
        );
        protocol::Client::new(e, &w.protocol)
            .try_set_fee(&50)
            .is_ok()
    };
    assert!(!set_fee());

    // The everyday key cannot approve calls for itself; the owner can.
    let args = soroban_sdk::vec![
        e,
        w.account.into_val(e),
        0u32.into_val(e),
        w.protocol.into_val(e),
        soroban_sdk::vec![e, Symbol::new(e, "set_fee")].into_val(e)
    ];
    assert!(w
        .execute(&w.guard, "set_allowed_calls", args.clone(), Sign::Classical)
        .is_err());
    assert_eq!(
        w.execute(&w.guard, "set_allowed_calls", args, Sign::Both),
        Ok(())
    );
    assert!(set_fee());
    assert_eq!(protocol::Client::new(e, &w.protocol).fee_bps(), 50);
}

#[test]
fn attacker_ml_dsa_key_is_rejected() {
    let w = setup();
    let v2 = w.e.deployer().upload_contract_wasm(PROTOCOL_V2);
    assert!(w.upgrade_protocol(&v2, Sign::WrongPqKey).is_err());
    assert_eq!(protocol::Client::new(&w.e, &w.protocol).version(), 1);
}

#[test]
fn classical_key_cannot_add_signers_or_remove_guard() {
    let w = setup();
    let e = &w.e;
    let attacker =
        account::Signer::External(w.ed_verifier.clone(), Bytes::from_array(e, &[9u8; 32]));
    w.authorize(
        invocation(
            &w.account,
            "add_signer",
            vec![scval(e, 0u32), scval(e, attacker.clone())],
        ),
        Sign::Classical,
    );
    assert!(account::Client::new(e, &w.account)
        .try_add_signer(&0, &attacker)
        .is_err());

    w.authorize(
        invocation(
            &w.account,
            "remove_policy",
            vec![scval(e, 0u32), scval(e, 0u32)],
        ),
        Sign::Classical,
    );
    assert!(account::Client::new(e, &w.account)
        .try_remove_policy(&0, &0)
        .is_err());
    assert_eq!(
        account::Client::new(e, &w.account)
            .get_context_rule(&0)
            .policies
            .len(),
        1
    );
}

#[test]
fn lockdown_panic_button() {
    let w = setup();
    let e = &w.e;
    let args = soroban_sdk::vec![e, w.account.into_val(e)];

    // Any key can pull the switch.
    assert_eq!(
        w.execute(&w.guard, "lockdown", args.clone(), Sign::Classical),
        Ok(())
    );
    assert!(guard::Client::new(e, &w.guard).is_locked(&w.account));

    // Now even a small payment needs ML-DSA.
    assert!(w.transfer(XLM, Sign::Classical).is_err());
    assert_eq!(w.transfer(XLM, Sign::Both), Ok(()));

    // Only ML-DSA can lift it.
    assert!(w
        .execute(&w.guard, "lift_lockdown", args.clone(), Sign::Classical)
        .is_err());
    assert_eq!(
        w.execute(&w.guard, "lift_lockdown", args, Sign::Both),
        Ok(())
    );
    assert_eq!(w.transfer(XLM, Sign::Classical), Ok(()));
}

#[test]
fn owner_changes_allowance_with_ml_dsa() {
    let w = setup();
    let e = &w.e;
    let args = soroban_sdk::vec![
        e,
        w.account.into_val(e),
        0u32.into_val(e),
        w.xlm.into_val(e),
        (1_000 * XLM).into_val(e)
    ];
    assert!(w
        .execute(&w.guard, "set_limit", args.clone(), Sign::Classical)
        .is_err());
    assert_eq!(w.execute(&w.guard, "set_limit", args, Sign::Both), Ok(()));
    assert_eq!(w.transfer(900 * XLM, Sign::Classical), Ok(()));
}

#[test]
fn replayed_signature_is_rejected() {
    let w = setup();
    let e = &w.e;
    let to = Address::generate(e);
    let root = invocation(
        &w.xlm,
        "transfer",
        vec![
            scval(e, w.account.clone()),
            scval(e, to.clone()),
            scval(e, XLM),
        ],
    );
    w.nonce.set(42);
    w.authorize(root.clone(), Sign::Classical);
    TokenClient::new(e, &w.xlm).transfer(&w.account, &to, &XLM);
    // Same nonce again.
    w.nonce.set(42);
    w.authorize(root, Sign::Classical);
    assert!(TokenClient::new(e, &w.xlm)
        .try_transfer(&w.account, &to, &XLM)
        .is_err());
}

#[test]
fn verifier_and_guard_addresses_are_wired() {
    let w = setup();
    let rule = account::Client::new(&w.e, &w.account).get_context_rule(&0);
    assert_eq!(rule.signers.len(), 2);
    assert_eq!(rule.policies, soroban_sdk::vec![&w.e, w.guard.clone()]);
    let cfg = guard::Client::new(&w.e, &w.guard)
        .config(&w.account, &0)
        .unwrap();
    assert_eq!(cfg.pq_verifier, w.pq_verifier);
}

#[test]
fn cost_of_post_quantum_upgrade() {
    let w = setup();
    let v2 = w.e.deployer().upload_contract_wasm(PROTOCOL_V2);
    w.e.cost_estimate().budget().reset_default();
    w.upgrade_protocol(&v2, Sign::Both).unwrap();
    let cpu = w.e.cost_estimate().budget().cpu_instruction_cost();
    let mem = w.e.cost_estimate().budget().memory_bytes_cost();
    println!("PQ-guarded upgrade: {cpu} CPU instructions, {mem} bytes memory");
    assert!(cpu < 100_000_000);
}

#[test]
fn existing_account_upgrades_to_lattice_without_redeploying() {
    let w = setup();
    let e = w.e.clone();
    let e = &e;
    // A plain OpenZeppelin smart account with only a classical key and no
    // policy, like most smart wallets today.
    let plain = e.register(
        account::WASM,
        (
            soroban_sdk::vec![e, w.classical.clone()],
            soroban_sdk::Map::<Address, Val>::new(e),
        ),
    );
    let mut w2 = World {
        account: plain.clone(),
        nonce: std::cell::Cell::new(500),
        ..w
    };
    let protocol2 = e.register(protocol::WASM, (plain.clone(),));
    w2.protocol = protocol2;
    let v2 = e.deployer().upload_contract_wasm(PROTOCOL_V2);
    let acct = account::Client::new(e, &plain);

    // 1. Add the ML-DSA signer (classical key alone can still do this today).
    w2.authorize(
        invocation(
            &plain,
            "add_signer",
            vec![scval(e, 0u32), scval(e, w2.pq.clone())],
        ),
        Sign::Classical,
    );
    acct.add_signer(&0, &w2.pq);

    // 2. Attach the guard. Without a policy every rule signer must sign.
    let params = guard::GuardParams {
        pq_verifier: w2.pq_verifier.clone(),
        limits: soroban_sdk::map![e, (w2.xlm.clone(), 100 * XLM)],
        window_secs: 86_400,
        sensitive_fns: soroban_sdk::vec![e],
        allowed_calls: soroban_sdk::Map::new(e),
    };
    let pv: Val = params.into_val(e);
    w2.authorize(
        invocation(
            &plain,
            "add_policy",
            vec![scval(e, 0u32), scval(e, w2.guard.clone()), scval(e, pv)],
        ),
        Sign::Both,
    );
    acct.add_policy(&0, &w2.guard, &pv);

    // 3. From now on a stolen classical key cannot upgrade the protocol.
    assert!(w2.upgrade_protocol(&v2, Sign::Classical).is_err());
    assert_eq!(w2.upgrade_protocol(&v2, Sign::Both), Ok(()));
    assert_eq!(protocol::Client::new(e, &w2.protocol).version(), 2);
}

#[test]
fn stockpiled_approvals_cannot_bypass_the_allowance() {
    let w = setup();
    let e = &w.e;
    let sac = TokenClient::new(e, &w.xlm);
    let thief = Address::generate(e);
    let approve = |amount: i128, sign| {
        w.authorize(
            invocation(
                &w.xlm,
                "approve",
                vec![
                    scval(e, w.account.clone()),
                    scval(e, thief.clone()),
                    scval(e, amount),
                    scval(e, 10_000u32),
                ],
            ),
            sign,
        );
        sac.try_approve(&w.account, &thief, &amount, &10_000)
            .is_ok()
    };
    assert!(!approve(100 * XLM, Sign::Classical));
    assert_eq!(sac.allowance(&w.account, &thief), 0);
    // The owner can approve, and the everyday key can revoke.
    assert!(approve(100 * XLM, Sign::Both));
    assert!(approve(0, Sign::Classical));
    assert_eq!(sac.allowance(&w.account, &thief), 0);
}

/// Accounts and signatures made by the TypeScript SDK
/// (`node sdk/scripts/auth-fixture.mjs`) must work with the real contracts.
#[test]
fn sdk_signatures_work_with_the_contracts() {
    use sha2::{Digest, Sha256};
    let fixture: std::collections::HashMap<&str, &str> = include_str!("../fixtures/sdk_auth.txt")
        .lines()
        .filter_map(|l| l.split_once(' '))
        .collect();
    let xdr = |name: &str| {
        let h = fixture[name];
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let e = Env::default();
    e.ledger().set(LedgerInfo {
        timestamp: 1_765_000_000,
        protocol_version: 30,
        sequence_number: 100,
        network_id: Sha256::digest(b"Test SDF Network ; September 2015").into(),
        base_reserve: 10,
        min_temp_entry_ttl: 100,
        min_persistent_entry_ttl: 10_000,
        max_entry_ttl: 3_110_400,
    });
    e.cost_estimate().budget().reset_unlimited();
    let at = |name: &str| Address::from_str(&e, fixture[name]);
    let val = |name: &str| {
        let v = ScVal::from_xdr(xdr(name), Limits::none()).unwrap();
        Val::try_from_val(&e, &v).unwrap()
    };
    let sign = |name: &str| {
        let entry = SorobanAuthorizationEntry::from_xdr(xdr(name), Limits::none()).unwrap();
        e.set_auths(&[entry]);
    };

    e.register_at(&at("pqVerifier"), pq_verifier::WASM, ());
    e.register_at(&at("edVerifier"), ed_verifier::WASM, ());
    e.register_at(&at("guard"), guard::WASM, ());
    let account = at("account");
    e.register_at(&account, account::WASM, (val("signers"), val("policies")));
    e.register_at(&at("protocol"), protocol::WASM, (account.clone(),));
    let protocol = protocol::Client::new(&e, &at("protocol"));
    let v2 = e.deployer().upload_contract_wasm(PROTOCOL_V2);

    sign("set_fee_unapproved_classical");
    assert!(protocol.try_set_fee(&40).is_err());

    sign("approve_set_fee_both");
    account::Client::new(&e, &account).execute(
        &at("guard"),
        &Symbol::new(&e, "set_allowed_calls"),
        &soroban_sdk::Vec::try_from_val(&e, &val("approve_set_fee_args")).unwrap(),
    );
    sign("set_fee_classical");
    protocol.set_fee(&40);
    assert_eq!(protocol.fee_bps(), 40);

    sign("upgrade_classical");
    assert!(protocol.try_upgrade(&v2).is_err());
    sign("upgrade_pq");
    protocol.upgrade(&v2);
    assert_eq!(protocol.version(), 2);
}

/// The owner loses both keys while the account is locked down, and takes it
/// back with nothing but the backup ML-DSA key.
#[test]
fn backup_ml_dsa_key_recovers_the_account() {
    const OWNER: u8 = 1;
    const BACKUP: u8 = 2;
    const NEW: u8 = 3;
    let mut w = setup();
    let guard = guard::Client::new(&w.e, &w.guard);
    assert_eq!(w.transfer(60 * XLM, Sign::Classical), Ok(()));

    w.use_keys(BACKUP);
    let backup = w.pq.clone();
    // An unregistered backup key can do nothing.
    assert!(w.transfer(XLM, Sign::Pq).is_err());
    w.use_keys(OWNER);
    // A thief with the everyday key cannot register a key of their own.
    assert!(w.add_key(&backup, Sign::Classical).is_err());
    assert_eq!(w.add_key(&backup, Sign::Pq), Ok(()));
    let lockdown_args = soroban_sdk::vec![&w.e, w.account.into_val(&w.e)];
    let guard_id = w.guard.clone();
    assert_eq!(
        w.execute(
            &guard_id,
            "lockdown",
            lockdown_args.clone(),
            Sign::Classical
        ),
        Ok(())
    );

    // Recovery: new keys in, lost keys out, all signed by the backup alone.
    w.use_keys(NEW);
    let (new_classical, new_pq) = (w.classical.clone(), w.pq.clone());
    w.use_keys(OWNER);
    let (old_classical, old_pq) = (w.classical.clone(), w.pq.clone());
    w.use_keys(BACKUP);
    assert_eq!(w.add_key(&new_pq, Sign::Pq), Ok(()));
    assert_eq!(w.add_key(&new_classical, Sign::Pq), Ok(()));
    assert_eq!(w.remove_key(&old_classical, Sign::Pq), Ok(()));
    assert_eq!(w.remove_key(&old_pq, Sign::Pq), Ok(()));

    // The new keys lift the lockdown; the guard's limits are unchanged and
    // still count what the old everyday key spent.
    w.use_keys(NEW);
    assert!(w.transfer(XLM, Sign::Classical).is_err());
    assert_eq!(
        w.execute(&guard_id, "lift_lockdown", lockdown_args, Sign::Pq),
        Ok(())
    );
    assert_eq!(guard.remaining(&w.account, &0, &w.xlm), 40 * XLM);
    assert!(w.transfer(41 * XLM, Sign::Classical).is_err());
    assert_eq!(w.transfer(40 * XLM, Sign::Classical), Ok(()));
    assert_eq!(w.transfer(500 * XLM, Sign::Pq), Ok(()));

    // The lost keys are worthless now, and the backup still works.
    w.use_keys(OWNER);
    assert!(w.transfer(XLM, Sign::Classical).is_err());
    assert!(w.transfer(XLM, Sign::Pq).is_err());
    w.use_keys(BACKUP);
    assert_eq!(w.transfer(XLM, Sign::Pq), Ok(()));
}
