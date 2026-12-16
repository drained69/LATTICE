//! # LATTICE guard
//!
//! A policy contract for [OpenZeppelin smart accounts](https://crates.io/crates/stellar-accounts)
//! that decides **when a post-quantum signature is required**.
//!
//! A LATTICE account has two kinds of signers on one context rule:
//!
//! * a **classical** signer (a passkey or an ed25519 key) for everyday use,
//! * a **post-quantum** signer: an ML-DSA key checked by the
//!   [`lattice-verifier`](../lattice_verifier) contract.
//!
//! The guard lets the classical signer act alone for low-risk actions, and
//! requires the post-quantum signer for everything that could hand an attacker
//! control of the account or a protocol:
//!
//! | Action | Classical only | Needs ML-DSA |
//! |---|---|---|
//! | Token transfer / approve / burn within the allowance | ✅ | |
//! | Token movement over the allowance, or of a token with no allowance | | ✅ |
//! | `upgrade`, `set_admin`, ownership and role changes, `mint`, `clawback`… on **any** contract | | ✅ |
//! | Managing the account itself (signers, rules, policies, `execute`) | | ✅ |
//! | Deploying contracts | | ✅ |
//! | In strict mode: calls to contracts not on the allowlist | | ✅ |
//! | Pulling the **lockdown** switch | ✅ | |
//! | Anything at all while the account is in lockdown | | ✅ |
//!
//! ## Allowance
//!
//! Each token's allowance is a **token bucket**: it holds at most `limit` and
//! refills continuously at `limit / window_secs` per second. A stolen
//! classical key can therefore move at most `limit` at once and then only
//! the trickle that refills, never two full allowances back to back around a
//! window boundary. Movements signed with the ML-DSA key do not touch the
//! bucket.
//!
//! Lockdown is the panic button: if the classical key may be compromised (or
//! a "Q-day" is announced), either key can freeze the account into
//! post-quantum-only mode. Only the ML-DSA key can lift it.
//!
//! The guard implements the OpenZeppelin `Policy` interface
//! (`install`, `enforce`, `uninstall`). Configuration changes are made by the
//! account through `execute`, so they always need the ML-DSA signature,
//! except `lockdown`.
#![no_std]

mod types;

use soroban_sdk::{
    auth::{Context, ContractContext},
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype,
    panic_with_error, symbol_short, Address, Env, Map, Symbol, TryFromVal, Val, Vec,
};
pub use types::{ContextRule, ContextRuleType, Signer};

contractmeta!(key = "name", val = "LATTICE guard policy");
contractmeta!(key = "binver", val = "1.0.0");

/// Maximum number of tokens with a classical allowance per rule.
pub const MAX_LIMITS: u32 = 20;
/// Maximum number of extra sensitive function names per rule.
pub const MAX_EXTRA_SENSITIVE: u32 = 20;
/// Maximum number of contracts in the classical allowlist.
pub const MAX_ALLOWLIST: u32 = 20;
/// Shortest allowed allowance window: one hour.
pub const MIN_WINDOW_SECS: u64 = 3_600;
/// Longest allowed allowance window: 30 days.
pub const MAX_WINDOW_SECS: u64 = 30 * 86_400;

const DAY_IN_LEDGERS: u32 = 17_280;
const TTL_EXTEND_TO: u32 = 90 * DAY_IN_LEDGERS;
const TTL_THRESHOLD: u32 = TTL_EXTEND_TO - 7 * DAY_IN_LEDGERS;

/// Function names that change who controls a contract or its supply. A call
/// to any of these, on any contract, needs the post-quantum signer.
pub const DEFAULT_SENSITIVE: [&str; 28] = [
    // Code changes.
    "upgrade",
    "upgrade_fleet",
    "set_executable",
    "migrate",
    // Admin / owner hand-over (OpenZeppelin `stellar-access`, SAC, common
    // two-step patterns).
    "set_admin",
    "set_owner",
    "propose_admin",
    "accept_admin",
    "set_pending_admin",
    "transfer_ownership",
    "accept_ownership",
    "renounce_ownership",
    "transfer_admin_role",
    "accept_admin_transfer",
    "renounce_admin",
    // Role-based access control.
    "grant_role",
    "revoke_role",
    "renounce_role",
    "set_admin_role",
    "set_role_admin",
    "set_pauser",
    "set_manager",
    "set_operator",
    "set_guardian",
    // Supply and freezing.
    "mint",
    "clawback",
    "set_authorized",
    "set_minter",
];

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum GuardError {
    /// This action needs a signature from the account's ML-DSA key.
    PqSignatureRequired = 1,
    /// The guard is not installed for this account and context rule.
    NotInstalled = 2,
    /// No signer was authenticated for this context.
    NoSigner = 3,
    /// The context rule has no signer that uses the configured ML-DSA
    /// verifier, so nothing could ever satisfy the guard.
    RuleHasNoPqSigner = 4,
    /// Allowance amounts must not be negative.
    InvalidLimit = 5,
    /// The allowance window is outside 1 hour to 30 days.
    InvalidWindow = 6,
    /// Too many allowances or sensitive function names.
    TooManyEntries = 7,
    /// A token amount in the call could not be read or was negative.
    InvalidAmount = 8,
}

/// Parameters the account passes to [`LatticeGuard::install`].
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct GuardParams {
    /// The ML-DSA verifier contract whose signers count as post-quantum.
    pub pq_verifier: Address,
    /// Per-token amount the classical signer may move per window.
    pub limits: Map<Address, i128>,
    /// Length of the allowance window, in seconds.
    pub window_secs: u64,
    /// Extra function names that always need the post-quantum signer.
    pub sensitive_fns: Vec<Symbol>,
    /// Strict mode. When not empty, the classical signer may only call these
    /// contracts (plus tokens that have an allowance). Calls to any other
    /// contract need the post-quantum signer. Use it to stop a stolen
    /// classical key from, for example, withdrawing a lending position to a
    /// new address.
    pub classical_allowlist: Vec<Address>,
}

/// The classical allowance left for one token, as of `updated`.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Bucket {
    pub available: i128,
    pub updated: u64,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Config(Address, u32),
    Buckets(Address, u32),
    Lockdown(Address),
}

/// Classical-only approval of a token movement within its allowance.
#[contractevent(topics = ["lattice", "classical_spend"])]
pub struct ClassicalSpend {
    #[topic]
    pub account: Address,
    pub token: Address,
    pub amount: i128,
    pub remaining: i128,
    pub limit: i128,
}

/// A context approved by the post-quantum signer.
#[contractevent(topics = ["lattice", "pq_approved"])]
pub struct PqApproved {
    #[topic]
    pub account: Address,
    pub contract: Option<Address>,
    pub fn_name: Option<Symbol>,
}

#[contractevent(topics = ["lattice", "lockdown"])]
pub struct LockdownEngaged {
    #[topic]
    pub account: Address,
}

#[contractevent(topics = ["lattice", "lockdown_lifted"])]
pub struct LockdownLifted {
    #[topic]
    pub account: Address,
}

#[contractevent(topics = ["lattice", "limit_set"])]
pub struct LimitSet {
    #[topic]
    pub account: Address,
    pub context_rule_id: u32,
    pub token: Address,
    pub limit: i128,
}

#[contract]
pub struct LatticeGuard;

fn is_pq_signer(signer: &Signer, pq_verifier: &Address) -> bool {
    matches!(signer, Signer::External(v, _) if v == pq_verifier)
}

fn validate_config(e: &Env, cfg: &GuardParams) {
    if cfg.limits.len() > MAX_LIMITS
        || cfg.sensitive_fns.len() > MAX_EXTRA_SENSITIVE
        || cfg.classical_allowlist.len() > MAX_ALLOWLIST
    {
        panic_with_error!(e, GuardError::TooManyEntries);
    }
    if cfg.window_secs < MIN_WINDOW_SECS || cfg.window_secs > MAX_WINDOW_SECS {
        panic_with_error!(e, GuardError::InvalidWindow);
    }
    for (_, limit) in cfg.limits.iter() {
        if limit < 0 {
            panic_with_error!(e, GuardError::InvalidLimit);
        }
    }
}

fn load_config(e: &Env, account: &Address, rule_id: u32) -> GuardParams {
    let key = DataKey::Config(account.clone(), rule_id);
    let cfg: GuardParams = e
        .storage()
        .persistent()
        .get(&key)
        .unwrap_or_else(|| panic_with_error!(e, GuardError::NotInstalled));
    e.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
    cfg
}

fn save_config(e: &Env, account: &Address, rule_id: u32, cfg: &GuardParams) {
    let key = DataKey::Config(account.clone(), rule_id);
    e.storage().persistent().set(&key, cfg);
    e.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
}

fn is_locked(e: &Env, account: &Address) -> bool {
    e.storage()
        .persistent()
        .has(&DataKey::Lockdown(account.clone()))
}

fn is_sensitive_fn(e: &Env, fn_name: &Symbol, extra: &Vec<Symbol>) -> bool {
    DEFAULT_SENSITIVE
        .iter()
        .any(|name| Symbol::new(e, name) == *fn_name)
        || extra.contains(fn_name)
}

/// For token-moving calls made by `account`, returns the amount moved.
/// `Some(Err)` means the call moves tokens but the amount is unreadable.
fn token_amount(e: &Env, fn_name: &Symbol, args: &Vec<Val>) -> Option<Result<i128, ()>> {
    let idx = if *fn_name == symbol_short!("transfer") || *fn_name == symbol_short!("approve") {
        2 // transfer(from, to, amount) / approve(from, spender, amount, live_until)
    } else if *fn_name == symbol_short!("burn") {
        1 // burn(from, amount)
    } else if *fn_name == Symbol::new(e, "transfer_from") {
        3 // transfer_from(spender, from, to, amount)
    } else if *fn_name == Symbol::new(e, "burn_from") {
        2 // burn_from(spender, from, amount)
    } else {
        return None;
    };
    Some(
        args.get(idx)
            .and_then(|v| i128::try_from_val(e, &v).ok())
            .filter(|a| *a >= 0)
            .ok_or(()),
    )
}

/// Whether a `execute(target, target_fn, args)` call on the account is just
/// pulling this guard's lockdown switch, which any signer may do.
fn is_lockdown_execute(e: &Env, fn_name: &Symbol, args: &Vec<Val>) -> bool {
    if *fn_name != symbol_short!("execute") {
        return false;
    }
    let target = args.get(0).and_then(|v| Address::try_from_val(e, &v).ok());
    let target_fn = args.get(1).and_then(|v| Symbol::try_from_val(e, &v).ok());
    target == Some(e.current_contract_address()) && target_fn == Some(symbol_short!("lockdown"))
}

/// The allowance available now: the stored level plus what has refilled
/// since, capped at `limit`. A token never used starts full.
fn available_now(cfg: &GuardParams, limit: i128, bucket: Option<Bucket>, now: u64) -> i128 {
    let Some(b) = bucket else { return limit };
    let elapsed = now.saturating_sub(b.updated);
    let refill = if elapsed >= cfg.window_secs {
        limit
    } else {
        // elapsed < window_secs <= 30 days, so the product only overflows for
        // absurd limits, where a full refill is the right answer anyway.
        limit
            .checked_mul(elapsed as i128)
            .map(|x| x / cfg.window_secs as i128)
            .unwrap_or(limit)
    };
    b.available.saturating_add(refill).min(limit).max(0)
}

fn load_buckets(e: &Env, account: &Address, rule_id: u32) -> Map<Address, Bucket> {
    e.storage()
        .persistent()
        .get(&DataKey::Buckets(account.clone(), rule_id))
        .unwrap_or_else(|| Map::new(e))
}

fn charge_allowance(
    e: &Env,
    account: &Address,
    rule_id: u32,
    cfg: &GuardParams,
    token: &Address,
    amount: i128,
) {
    let limit = cfg.limits.get(token.clone()).unwrap_or(0);
    let now = e.ledger().timestamp();
    let mut buckets = load_buckets(e, account, rule_id);
    let available = available_now(cfg, limit, buckets.get(token.clone()), now);
    if amount > available {
        panic_with_error!(e, GuardError::PqSignatureRequired);
    }
    let remaining = available - amount;
    buckets.set(
        token.clone(),
        Bucket {
            available: remaining,
            updated: now,
        },
    );
    let key = DataKey::Buckets(account.clone(), rule_id);
    e.storage().persistent().set(&key, &buckets);
    e.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
    ClassicalSpend {
        account: account.clone(),
        token: token.clone(),
        amount,
        remaining,
        limit,
    }
    .publish(e);
}

#[contractimpl]
impl LatticeGuard {
    // ------------------------------------------------------------------
    // OpenZeppelin `Policy` interface
    // ------------------------------------------------------------------

    /// Called by the smart account when the guard is attached to a context
    /// rule. The rule must already contain a signer for `pq_verifier`, so the
    /// account can never lock itself out by installing the guard.
    pub fn install(
        e: Env,
        install_params: GuardParams,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        smart_account.require_auth();
        validate_config(&e, &install_params);
        let has_pq = context_rule
            .signers
            .iter()
            .any(|s| is_pq_signer(&s, &install_params.pq_verifier));
        if !has_pq {
            panic_with_error!(&e, GuardError::RuleHasNoPqSigner);
        }
        save_config(&e, &smart_account, context_rule.id, &install_params);
    }

    /// Called by the smart account for every authorization context matched
    /// to a rule that carries this guard. Traps to reject.
    pub fn enforce(
        e: Env,
        context: Context,
        authenticated_signers: Vec<Signer>,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        smart_account.require_auth();
        let cfg = load_config(&e, &smart_account, context_rule.id);

        if authenticated_signers.is_empty() {
            panic_with_error!(&e, GuardError::NoSigner);
        }

        let (contract, fn_name, args) = match &context {
            Context::Contract(ContractContext {
                contract,
                fn_name,
                args,
            }) => (
                Some(contract.clone()),
                Some(fn_name.clone()),
                Some(args.clone()),
            ),
            _ => (None, None, None),
        };

        // Post-quantum signature present: everything is allowed.
        if authenticated_signers
            .iter()
            .any(|s| is_pq_signer(&s, &cfg.pq_verifier))
        {
            PqApproved {
                account: smart_account.clone(),
                contract,
                fn_name,
            }
            .publish(&e);
            return;
        }

        // From here on only classical signers approved this context.
        let (Some(contract), Some(fn_name), Some(args)) = (contract, fn_name, args) else {
            // Deploying contracts always needs the post-quantum signer.
            panic_with_error!(&e, GuardError::PqSignatureRequired);
        };

        // The panic button works with any signer, even during lockdown.
        if contract == smart_account && is_lockdown_execute(&e, &fn_name, &args) {
            return;
        }

        if is_locked(&e, &smart_account)
            || contract == smart_account
            || contract == e.current_contract_address()
            || is_sensitive_fn(&e, &fn_name, &cfg.sensitive_fns)
        {
            panic_with_error!(&e, GuardError::PqSignatureRequired);
        }

        match token_amount(&e, &fn_name, &args) {
            None => {
                // Not a token movement. In strict mode the contract must be
                // allowlisted; otherwise classical is enough.
                if !cfg.classical_allowlist.is_empty()
                    && !cfg.classical_allowlist.contains(&contract)
                {
                    panic_with_error!(&e, GuardError::PqSignatureRequired);
                }
            }
            Some(Err(())) => panic_with_error!(&e, GuardError::InvalidAmount),
            Some(Ok(amount)) => {
                charge_allowance(&e, &smart_account, context_rule.id, &cfg, &contract, amount)
            }
        }
    }

    /// Called by the smart account when the guard is removed from a rule.
    /// Removing it is an account-management action, so it already needed the
    /// post-quantum signer.
    pub fn uninstall(e: Env, context_rule: ContextRule, smart_account: Address) {
        smart_account.require_auth();
        let p = e.storage().persistent();
        p.remove(&DataKey::Config(smart_account.clone(), context_rule.id));
        p.remove(&DataKey::Buckets(smart_account, context_rule.id));
    }

    // ------------------------------------------------------------------
    // Account controls (called by the account through `execute`)
    // ------------------------------------------------------------------

    /// Freezes the account into post-quantum-only mode. Any signer can pull
    /// this switch.
    pub fn lockdown(e: Env, smart_account: Address) {
        smart_account.require_auth();
        let key = DataKey::Lockdown(smart_account.clone());
        e.storage().persistent().set(&key, &true);
        e.storage()
            .persistent()
            .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
        LockdownEngaged {
            account: smart_account,
        }
        .publish(&e);
    }

    /// Lifts lockdown. Needs the post-quantum signer.
    pub fn lift_lockdown(e: Env, smart_account: Address) {
        smart_account.require_auth();
        e.storage()
            .persistent()
            .remove(&DataKey::Lockdown(smart_account.clone()));
        LockdownLifted {
            account: smart_account,
        }
        .publish(&e);
    }

    /// Sets the classical allowance for one token. Needs the post-quantum
    /// signer. A limit of 0 means every movement of the token needs ML-DSA.
    pub fn set_limit(
        e: Env,
        smart_account: Address,
        context_rule_id: u32,
        token: Address,
        limit: i128,
    ) {
        smart_account.require_auth();
        if limit < 0 {
            panic_with_error!(&e, GuardError::InvalidLimit);
        }
        let mut cfg = load_config(&e, &smart_account, context_rule_id);
        cfg.limits.set(token.clone(), limit);
        validate_config(&e, &cfg);
        save_config(&e, &smart_account, context_rule_id, &cfg);
        LimitSet {
            account: smart_account,
            context_rule_id,
            token,
            limit,
        }
        .publish(&e);
    }

    /// Replaces the extra sensitive function names. Needs the post-quantum
    /// signer.
    pub fn set_sensitive(
        e: Env,
        smart_account: Address,
        context_rule_id: u32,
        sensitive_fns: Vec<Symbol>,
    ) {
        smart_account.require_auth();
        let mut cfg = load_config(&e, &smart_account, context_rule_id);
        cfg.sensitive_fns = sensitive_fns;
        validate_config(&e, &cfg);
        save_config(&e, &smart_account, context_rule_id, &cfg);
    }

    /// Replaces the strict-mode allowlist (empty turns strict mode off).
    /// Needs the post-quantum signer.
    pub fn set_allowlist(
        e: Env,
        smart_account: Address,
        context_rule_id: u32,
        contracts: Vec<Address>,
    ) {
        smart_account.require_auth();
        let mut cfg = load_config(&e, &smart_account, context_rule_id);
        cfg.classical_allowlist = contracts;
        validate_config(&e, &cfg);
        save_config(&e, &smart_account, context_rule_id, &cfg);
    }

    /// Changes the allowance window. Needs the post-quantum signer.
    pub fn set_window(e: Env, smart_account: Address, context_rule_id: u32, window_secs: u64) {
        smart_account.require_auth();
        let mut cfg = load_config(&e, &smart_account, context_rule_id);
        cfg.window_secs = window_secs;
        validate_config(&e, &cfg);
        save_config(&e, &smart_account, context_rule_id, &cfg);
    }

    // ------------------------------------------------------------------
    // Views
    // ------------------------------------------------------------------

    pub fn config(e: Env, smart_account: Address, context_rule_id: u32) -> Option<GuardParams> {
        e.storage()
            .persistent()
            .get(&DataKey::Config(smart_account, context_rule_id))
    }

    pub fn is_locked(e: Env, smart_account: Address) -> bool {
        is_locked(&e, &smart_account)
    }

    /// Amount of `token` the classical signer can move right now.
    pub fn remaining(e: Env, smart_account: Address, context_rule_id: u32, token: Address) -> i128 {
        let Some(cfg) = Self::config(e.clone(), smart_account.clone(), context_rule_id) else {
            return 0;
        };
        let limit = cfg.limits.get(token.clone()).unwrap_or(0);
        let bucket = load_buckets(&e, &smart_account, context_rule_id).get(token);
        available_now(&cfg, limit, bucket, e.ledger().timestamp())
    }

    /// The built-in list of function names that always need ML-DSA.
    pub fn default_sensitive(e: Env) -> Vec<Symbol> {
        let mut v = Vec::new(&e);
        for name in DEFAULT_SENSITIVE {
            v.push_back(Symbol::new(&e, name));
        }
        v
    }
}

#[cfg(test)]
mod test;
