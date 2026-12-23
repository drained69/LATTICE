extern crate std;

use super::*;
use soroban_sdk::{
    auth::{ContractContext, ContractExecutable, CreateContractHostFnContext},
    map,
    testutils::{Address as _, Ledger},
    vec, Bytes, BytesN, Env, IntoVal, String,
};

struct T {
    e: Env,
    guard: LatticeGuardClient<'static>,
    account: Address,
    pq_verifier: Address,
    classical: Signer,
    pq: Signer,
    rule: ContextRule,
    usdc: Address,
}

const RULE_ID: u32 = 0;

fn setup() -> T {
    let e = Env::default();
    e.mock_all_auths();
    e.ledger().set_timestamp(1_000_000);
    let guard_id = e.register(LatticeGuard, ());
    let guard = LatticeGuardClient::new(&e, &guard_id);
    let account = Address::generate(&e);
    let pq_verifier = Address::generate(&e);
    let ed_verifier = Address::generate(&e);
    let usdc = Address::generate(&e);
    let classical = Signer::External(ed_verifier, Bytes::from_array(&e, &[1u8; 32]));
    let pq = Signer::External(pq_verifier.clone(), Bytes::from_array(&e, &[44u8; 33]));
    let rule = ContextRule {
        id: RULE_ID,
        context_type: ContextRuleType::Default,
        name: String::from_str(&e, "owner"),
        signers: vec![&e, classical.clone(), pq.clone()],
        signer_ids: vec![&e, 0, 1],
        policies: vec![&e, guard_id.clone()],
        policy_ids: vec![&e, 0],
        valid_until: None,
    };
    let params = GuardParams {
        pq_verifier: pq_verifier.clone(),
        limits: map![&e, (usdc.clone(), 100_0000000i128)],
        window_secs: 86_400,
        sensitive_fns: vec![&e],
        allowed_calls: map![&e],
    };
    guard.install(&params, &rule, &account);
    T {
        e,
        guard,
        account,
        pq_verifier,
        classical,
        pq,
        rule,
        usdc,
    }
}

fn call(e: &Env, contract: &Address, fn_name: &str, args: soroban_sdk::Vec<Val>) -> Context {
    Context::Contract(ContractContext {
        contract: contract.clone(),
        fn_name: Symbol::new(e, fn_name),
        args,
    })
}

fn transfer(t: &T, token: &Address, amount: i128) -> Context {
    let to = Address::generate(&t.e);
    call(
        &t.e,
        token,
        "transfer",
        vec![
            &t.e,
            t.account.into_val(&t.e),
            to.into_val(&t.e),
            amount.into_val(&t.e),
        ],
    )
}

impl T {
    fn enforce(&self, ctx: &Context, signers: soroban_sdk::Vec<Signer>) -> Result<(), GuardError> {
        match self
            .guard
            .try_enforce(ctx, &signers, &self.rule, &self.account)
        {
            Ok(_) => Ok(()),
            Err(Ok(err)) => Err(GuardError::try_from(err).unwrap_or_else(|_| panic!("{err:?}"))),
            Err(Err(e)) => panic!("{e:?}"),
        }
    }
    fn classical_only(&self) -> soroban_sdk::Vec<Signer> {
        vec![&self.e, self.classical.clone()]
    }
    fn with_pq(&self) -> soroban_sdk::Vec<Signer> {
        vec![&self.e, self.classical.clone(), self.pq.clone()]
    }
}

#[test]
fn install_rejects_rule_without_pq_signer() {
    let t = setup();
    let mut rule = t.rule.clone();
    rule.id = 7;
    rule.signers = vec![&t.e, t.classical.clone()];
    let params = t.guard.config(&t.account, &RULE_ID).unwrap();
    let res = t.guard.try_install(&params, &rule, &t.account);
    assert_eq!(res, Err(Ok(GuardError::RuleHasNoPqSigner.into())));
}

#[test]
fn install_validates_window_and_limits() {
    let t = setup();
    let mut params = t.guard.config(&t.account, &RULE_ID).unwrap();
    params.window_secs = 60;
    assert_eq!(
        t.guard.try_install(&params, &t.rule, &t.account),
        Err(Ok(GuardError::InvalidWindow.into()))
    );
    params.window_secs = 86_400;
    params.limits.set(t.usdc.clone(), -1);
    assert_eq!(
        t.guard.try_install(&params, &t.rule, &t.account),
        Err(Ok(GuardError::InvalidLimit.into()))
    );
}

#[test]
fn classical_transfer_within_allowance_is_allowed_and_tracked() {
    let t = setup();
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 40_0000000), t.classical_only()),
        Ok(())
    );
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 60_0000000), t.classical_only()),
        Ok(())
    );
    assert_eq!(t.guard.remaining(&t.account, &RULE_ID, &t.usdc), 0);
}

#[test]
fn classical_transfer_over_allowance_needs_pq() {
    let t = setup();
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 60_0000000), t.classical_only()),
        Ok(())
    );
    // Splitting into small payments does not get around the allowance.
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 50_0000000), t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
    // The ML-DSA key can always move funds, and does not use the allowance.
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 10_000_000_000), t.with_pq()),
        Ok(())
    );
    assert_eq!(t.guard.remaining(&t.account, &RULE_ID, &t.usdc), 40_0000000);
}

#[test]
fn allowance_refills_fully_after_window() {
    let t = setup();
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 100_0000000), t.classical_only()),
        Ok(())
    );
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 1), t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
    t.e.ledger().set_timestamp(1_000_000 + 86_400);
    assert_eq!(
        t.guard.remaining(&t.account, &RULE_ID, &t.usdc),
        100_0000000
    );
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 100_0000000), t.classical_only()),
        Ok(())
    );
}

#[test]
fn allowance_returns_as_payments_age() {
    let t = setup();
    let pay = |amount| t.enforce(&transfer(&t, &t.usdc, amount), t.classical_only());
    assert_eq!(pay(60_0000000), Ok(()));
    t.e.ledger().set_timestamp(1_000_000 + 43_200);
    assert_eq!(pay(40_0000000), Ok(()));
    // The first payment is a full window old; the second is not.
    t.e.ledger().set_timestamp(1_000_000 + 86_400);
    assert_eq!(t.guard.remaining(&t.account, &RULE_ID, &t.usdc), 60_0000000);
    assert_eq!(pay(60_0000001), Err(GuardError::PqSignatureRequired));
    assert_eq!(pay(60_0000000), Ok(()));
}

#[test]
fn never_more_than_the_limit_in_any_window() {
    // A thief takes whatever is available, as often as possible, for three
    // days. Check every window that starts at a payment.
    let t = setup();
    let mut paid: std::vec::Vec<(u64, i128)> = std::vec::Vec::new();
    let mut now = 1_000_000u64;
    let mut step = 0u64;
    while now < 1_000_000 + 3 * 86_400 {
        t.e.ledger().set_timestamp(now);
        let left = t.guard.remaining(&t.account, &RULE_ID, &t.usdc);
        // Vary the amounts so that payments share and span groups.
        let amount = left.min(1_0000000 + (step as i128 % 7) * 3_0000000);
        if amount > 0 {
            assert_eq!(
                t.enforce(&transfer(&t, &t.usdc, amount), t.classical_only()),
                Ok(())
            );
            paid.push((now, amount));
        }
        step += 1;
        now += 600 + (step % 5) * 421;
    }
    assert!(paid.len() > 20);
    for (start, _) in &paid {
        let sum: i128 = paid
            .iter()
            .filter(|(at, _)| at >= start && *at < start + 86_400)
            .map(|(_, a)| a)
            .sum();
        assert!(sum <= 100_0000000, "{sum} in the window from {start}");
    }
}

#[test]
fn no_double_spend_around_a_window_boundary() {
    let t = setup();
    t.e.ledger().set_timestamp(1_000_000 + 86_400 - 1);
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 100_0000000), t.classical_only()),
        Ok(())
    );
    t.e.ledger().set_timestamp(1_000_000 + 86_400 + 1);
    assert_eq!(t.guard.remaining(&t.account, &RULE_ID, &t.usdc), 0);
}

#[test]
fn spending_history_stays_small() {
    let t = setup();
    for i in 0..400u64 {
        t.e.ledger().set_timestamp(1_000_000 + i * 600);
        assert_eq!(
            t.enforce(&transfer(&t, &t.usdc, 1), t.classical_only()),
            Ok(())
        );
    }
    let stored: Vec<Spend> = t.e.as_contract(&t.guard.address, || {
        t.e.storage()
            .persistent()
            .get(&DataKey::Spends(t.account.clone(), RULE_ID, t.usdc.clone()))
            .unwrap()
    });
    assert!(stored.len() as u64 <= SPEND_SLOTS + 2, "{}", stored.len());
}

#[test]
fn lowering_the_limit_counts_past_spending() {
    let t = setup();
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 10_0000000), t.classical_only()),
        Ok(())
    );
    t.guard
        .set_limit(&t.account, &RULE_ID, &t.usdc, &15_0000000);
    assert_eq!(t.guard.remaining(&t.account, &RULE_ID, &t.usdc), 5_0000000);
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 5_0000001), t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
}

#[test]
fn token_without_allowance_needs_pq() {
    let t = setup();
    let other = Address::generate(&t.e);
    assert_eq!(
        t.enforce(&transfer(&t, &other, 1), t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
}

#[test]
fn burn_counts_against_allowance() {
    let t = setup();
    let burn = |amount: i128| {
        let args = vec![&t.e, t.account.into_val(&t.e), amount.into_val(&t.e)];
        t.enforce(&call(&t.e, &t.usdc, "burn", args), t.classical_only())
    };
    assert_eq!(burn(70_0000000), Ok(()));
    assert_eq!(burn(40_0000000), Err(GuardError::PqSignatureRequired));
}

#[test]
fn approvals_need_pq_but_revoking_does_not() {
    let t = setup();
    let approve = |amount: i128| {
        call(
            &t.e,
            &t.usdc,
            "approve",
            vec![
                &t.e,
                t.account.into_val(&t.e),
                Address::generate(&t.e).into_val(&t.e),
                amount.into_val(&t.e),
                1000u32.into_val(&t.e),
            ],
        )
    };
    assert_eq!(
        t.enforce(&approve(1), t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
    assert_eq!(t.enforce(&approve(1), t.with_pq()), Ok(()));
    assert_eq!(t.enforce(&approve(0), t.classical_only()), Ok(()));
}

#[test]
fn zero_amount_on_an_unlisted_contract_needs_pq() {
    // For example an NFT whose `transfer(from, to, id)` moves token 0.
    let t = setup();
    let nft = Address::generate(&t.e);
    assert_eq!(
        t.enforce(&transfer(&t, &nft, 0), t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
}

#[test]
fn negative_or_unreadable_amount_is_rejected() {
    let t = setup();
    let to = Address::generate(&t.e);
    let bad = call(
        &t.e,
        &t.usdc,
        "transfer",
        vec![
            &t.e,
            t.account.into_val(&t.e),
            to.into_val(&t.e),
            (-5i128).into_val(&t.e),
        ],
    );
    assert_eq!(
        t.enforce(&bad, t.classical_only()),
        Err(GuardError::InvalidAmount)
    );
    let missing = call(
        &t.e,
        &t.usdc,
        "transfer",
        vec![&t.e, t.account.into_val(&t.e)],
    );
    assert_eq!(
        t.enforce(&missing, t.classical_only()),
        Err(GuardError::InvalidAmount)
    );
}

#[test]
fn sensitive_calls_on_any_contract_need_pq() {
    let t = setup();
    let protocol = Address::generate(&t.e);
    for f in crate::DEFAULT_SENSITIVE {
        let ctx = call(&t.e, &protocol, f, vec![&t.e]);
        assert_eq!(
            t.enforce(&ctx, t.classical_only()),
            Err(GuardError::PqSignatureRequired),
            "{f}"
        );
        assert_eq!(t.enforce(&ctx, t.with_pq()), Ok(()), "{f}");
    }
}

#[test]
fn custom_sensitive_function_needs_pq() {
    let t = setup();
    let protocol = Address::generate(&t.e);
    let ctx = call(&t.e, &protocol, "set_fee", vec![&t.e]);
    allow(&t, &protocol, &["set_fee"]);
    assert_eq!(t.enforce(&ctx, t.classical_only()), Ok(()));
    // The owner's sensitive list wins over an earlier approval.
    t.guard.set_sensitive(
        &t.account,
        &RULE_ID,
        &vec![&t.e, Symbol::new(&t.e, "set_fee")],
    );
    assert_eq!(
        t.enforce(&ctx, t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
}

fn allow(t: &T, contract: &Address, fns: &[&str]) {
    let mut v = Vec::new(&t.e);
    for f in fns {
        v.push_back(Symbol::new(&t.e, f));
    }
    t.guard
        .set_allowed_calls(&t.account, &RULE_ID, contract, &v);
}

#[test]
fn unapproved_calls_need_pq_whatever_their_name() {
    let t = setup();
    let app = Address::generate(&t.e);
    let thief = Address::generate(&t.e);
    for f in [
        "withdraw",
        "redeem",
        "remove_liquidity",
        "submit",
        "claim",
        "withdraw_fees",
        "set_oracle",
        "set_fee",
        "update_wasm",
        "upgrade_contract",
        "transfer_admin",
        "a_name_nobody_thought_of",
    ] {
        let ctx = call(
            &t.e,
            &app,
            f,
            vec![
                &t.e,
                t.account.into_val(&t.e),
                10_000_000_000_000i128.into_val(&t.e),
                thief.into_val(&t.e),
            ],
        );
        assert_eq!(
            t.enforce(&ctx, t.classical_only()),
            Err(GuardError::PqSignatureRequired),
            "{f}"
        );
        assert_eq!(t.enforce(&ctx, t.with_pq()), Ok(()), "{f}");
    }
}

#[test]
fn approval_covers_one_function_on_one_contract() {
    let t = setup();
    let dao = Address::generate(&t.e);
    let other = Address::generate(&t.e);
    allow(&t, &dao, &["vote"]);
    let check = |c: &Address, f| t.enforce(&call(&t.e, c, f, vec![&t.e]), t.classical_only());
    assert_eq!(check(&dao, "vote"), Ok(()));
    assert_eq!(
        check(&dao, "withdraw"),
        Err(GuardError::PqSignatureRequired)
    );
    assert_eq!(check(&other, "vote"), Err(GuardError::PqSignatureRequired));

    // An empty list takes the approval back.
    allow(&t, &dao, &[]);
    assert_eq!(check(&dao, "vote"), Err(GuardError::PqSignatureRequired));

    // Lockdown overrides approvals.
    allow(&t, &dao, &["vote"]);
    t.guard.lockdown(&t.account);
    assert_eq!(check(&dao, "vote"), Err(GuardError::PqSignatureRequired));
}

#[test]
fn sensitive_functions_cannot_be_approved() {
    let t = setup();
    let app = Address::generate(&t.e);
    for f in crate::DEFAULT_SENSITIVE {
        assert_eq!(
            t.guard.try_set_allowed_calls(
                &t.account,
                &RULE_ID,
                &app,
                &vec![&t.e, Symbol::new(&t.e, f)]
            ),
            Err(Ok(GuardError::SensitiveFunction.into())),
            "{f}"
        );
    }
    let mut params = t.guard.config(&t.account, &RULE_ID).unwrap();
    params
        .allowed_calls
        .set(app, vec![&t.e, Symbol::new(&t.e, "upgrade")]);
    assert_eq!(
        t.guard.try_install(&params, &t.rule, &t.account),
        Err(Ok(GuardError::SensitiveFunction.into()))
    );
}

#[test]
fn approvals_do_not_reach_the_account_or_guard() {
    let t = setup();
    allow(&t, &t.account, &["execute"]);
    allow(&t, &t.guard.address, &["set_limit"]);
    for (c, f) in [(&t.account, "execute"), (&t.guard.address, "set_limit")] {
        assert_eq!(
            t.enforce(&call(&t.e, c, f, vec![&t.e]), t.classical_only()),
            Err(GuardError::PqSignatureRequired),
            "{f}"
        );
    }
}

#[test]
fn account_management_needs_pq() {
    let t = setup();
    for f in [
        "add_signer",
        "remove_signer",
        "remove_policy",
        "add_context_rule",
        "execute",
    ] {
        let ctx = call(&t.e, &t.account, f, vec![&t.e]);
        assert_eq!(
            t.enforce(&ctx, t.classical_only()),
            Err(GuardError::PqSignatureRequired),
            "{f}"
        );
        assert_eq!(t.enforce(&ctx, t.with_pq()), Ok(()));
    }
}

#[test]
fn deploying_contracts_needs_pq() {
    let t = setup();
    let ctx = Context::CreateContractHostFn(CreateContractHostFnContext {
        executable: ContractExecutable::Wasm(BytesN::from_array(&t.e, &[0u8; 32])),
        salt: BytesN::from_array(&t.e, &[0u8; 32]),
    });
    assert_eq!(
        t.enforce(&ctx, t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
    assert_eq!(t.enforce(&ctx, t.with_pq()), Ok(()));
}

#[test]
fn lockdown_switch_works_with_classical_key_and_locks_everything() {
    let t = setup();
    let pull = call(
        &t.e,
        &t.account,
        "execute",
        vec![
            &t.e,
            t.guard.address.into_val(&t.e),
            symbol_short!("lockdown").into_val(&t.e),
            vec![&t.e, t.account.clone()].into_val(&t.e),
        ],
    );
    assert_eq!(t.enforce(&pull, t.classical_only()), Ok(()));
    t.guard.lockdown(&t.account);
    assert!(t.guard.is_locked(&t.account));

    // Even a tiny allowed transfer now needs ML-DSA.
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 1), t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
    assert_eq!(t.enforce(&transfer(&t, &t.usdc, 1), t.with_pq()), Ok(()));

    // Lifting lockdown goes through execute(lift_lockdown) and needs ML-DSA.
    let lift = call(
        &t.e,
        &t.account,
        "execute",
        vec![
            &t.e,
            t.guard.address.into_val(&t.e),
            Symbol::new(&t.e, "lift_lockdown").into_val(&t.e),
            vec![&t.e, t.account.clone()].into_val(&t.e),
        ],
    );
    assert_eq!(
        t.enforce(&lift, t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
    assert_eq!(t.enforce(&lift, t.with_pq()), Ok(()));
    t.guard.lift_lockdown(&t.account);
    assert!(!t.guard.is_locked(&t.account));
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 1), t.classical_only()),
        Ok(())
    );
}

#[test]
fn lockdown_execute_targeting_another_contract_is_not_exempt() {
    let t = setup();
    let fake_guard = Address::generate(&t.e);
    let ctx = call(
        &t.e,
        &t.account,
        "execute",
        vec![
            &t.e,
            fake_guard.into_val(&t.e),
            symbol_short!("lockdown").into_val(&t.e),
            vec![&t.e, t.account.clone()].into_val(&t.e),
        ],
    );
    assert_eq!(
        t.enforce(&ctx, t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
}

#[test]
fn calls_to_the_guard_itself_need_pq() {
    let t = setup();
    let ctx = call(&t.e, &t.guard.address, "set_limit", vec![&t.e]);
    assert_eq!(
        t.enforce(&ctx, t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
}

#[test]
fn no_signer_is_rejected() {
    let t = setup();
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 1), vec![&t.e]),
        Err(GuardError::NoSigner)
    );
}

#[test]
fn signer_with_other_verifier_is_not_pq() {
    // A signer whose key data looks like an ML-DSA commitment but points to a
    // different verifier contract must not count as post-quantum.
    let t = setup();
    let impostor = Signer::External(
        Address::generate(&t.e),
        Bytes::from_array(&t.e, &[44u8; 33]),
    );
    let protocol = Address::generate(&t.e);
    let ctx = call(&t.e, &protocol, "upgrade", vec![&t.e]);
    assert_eq!(
        t.enforce(&ctx, vec![&t.e, impostor]),
        Err(GuardError::PqSignatureRequired)
    );
    assert_eq!(
        t.pq_verifier,
        t.guard.config(&t.account, &RULE_ID).unwrap().pq_verifier
    );
}

#[test]
fn uninstall_clears_state() {
    let t = setup();
    let params = t.guard.config(&t.account, &RULE_ID).unwrap();
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 100_0000000), t.classical_only()),
        Ok(())
    );
    t.guard.uninstall(&t.rule, &t.account);
    assert!(t.guard.config(&t.account, &RULE_ID).is_none());
    assert_eq!(
        t.enforce(&transfer(&t, &t.usdc, 1), t.classical_only()),
        Err(GuardError::NotInstalled)
    );
    t.guard.install(&params, &t.rule, &t.account);
    assert_eq!(
        t.guard.remaining(&t.account, &RULE_ID, &t.usdc),
        100_0000000
    );
}

#[test]
fn set_limit_updates_allowance() {
    let t = setup();
    let eurc = Address::generate(&t.e);
    t.guard.set_limit(&t.account, &RULE_ID, &eurc, &5);
    assert_eq!(
        t.enforce(&transfer(&t, &eurc, 5), t.classical_only()),
        Ok(())
    );
    assert_eq!(
        t.enforce(&transfer(&t, &eurc, 1), t.classical_only()),
        Err(GuardError::PqSignatureRequired)
    );
}

#[test]
fn enforce_requires_account_auth() {
    // Without the account's authorization nobody can drive enforce() to
    // consume someone else's allowance.
    let t = setup();
    t.e.set_auths(&[]);
    let ctx = transfer(&t, &t.usdc, 1);
    let res = t
        .guard
        .try_enforce(&ctx, &t.classical_only(), &t.rule, &t.account);
    assert!(res.is_err());
}
