# Security model and internal review

LATTICE has **not** been audited by a third party. This document describes what it is designed to guarantee, what it assumes, and the findings of the internal end-to-end review, with how each was resolved.

## Threat model

The attacker controls the owner's **everyday (classical) key**: phished, leaked, malware, or broken by a quantum computer. They can sign anything with it and submit any transaction.

The attacker does **not** control any of the owner's ML-DSA keys (the main one and any backup), which are meant to be kept offline.

## Guarantees

With the guard installed on the account's rule(s), a holder of only the everyday key:

| Cannot | Enforced by |
|---|---|
| Move more of a token than its allowance (at most `limit` in any period of `window_secs`) | `charge_allowance` rolling window; tokens without a limit have limit 0 |
| Let someone else spend tokens later | `approve` for more than 0 needs ML-DSA; the everyday key can only revoke |
| Call any function the owner has not approved for that contract, whatever its name | `allowed_calls`; everything else is denied |
| Call `upgrade`, `migrate`, `set_admin`, ownership/role functions, `mint`, `clawback`, … on any contract | denied by default; the 39 names in `DEFAULT_SENSITIVE` cannot even be approved, and the owner can add more |
| Add or remove signers, rules or policies, or `execute` arbitrary calls through the account | every call targeting the account itself needs ML-DSA (the only exception is `execute(guard, "lockdown", …)`) |
| Reconfigure or uninstall the guard | calls targeting the guard need ML-DSA; uninstalling goes through the account |
| Deploy contracts from the account | non-contract contexts need ML-DSA |
| Use a different ML-DSA key | OZ `do_check_auth` rejects signers that are not in the rule (`UnauthorizedSigner`); the verifier binds the account to one key through `sha256(pk)` |
| Replay an earlier ML-DSA signature | the signed digest covers the Soroban auth payload (nonce, expiry, network, invocation tree) |
| Do anything during lockdown | `is_locked` check; lifting needs ML-DSA |

Token movements **nested** inside other calls (a DEX pulling funds, for example) also require the account's authorization, so they reach the guard as their own auth contexts and are charged against the allowance.

## Assumptions

- The OpenZeppelin `stellar-accounts` 0.8.0 `do_check_auth` is correct. Its behaviour that LATTICE relies on was checked against the source: every supplied signer must belong to a selected rule and is verified; only rule members are passed to `enforce`; with policies present, the policy decides.
- The Protocol 30 `ml_dsa_*_verify` host functions are correct. A cross-implementation test signs with `@noble/post-quantum` and verifies on-chain.
- The guard is installed on **every** rule that classical signers can satisfy alone. LATTICE accounts created by the SDK have a single rule.
- Token contracts follow SEP-41 argument order (`transfer(from, to, amount)` …). A call to a SEP-41 function name whose amount can't be read is **rejected** (fail closed). A token whose value-moving function has another name is an ordinary call, which needs ML-DSA unless the owner approves it.
- Approved functions are safe with any arguments. The guard does not inspect the arguments of approved calls.

## Internal review findings (2026-12-16)

| # | Severity | Finding | Resolution |
|---|---|---|---|
| 1 | Medium | The fixed allowance window let a stolen key spend the allowance twice within seconds, just before and just after a window boundary. | Replaced with a continuously refilling token bucket. Test: `no_double_spend_around_a_window_boundary`. |
| 2 | High (scanner) | The scanner recognised LATTICE verifiers and guards by their interface (`context()` / `config()`), so a look-alike contract that always approves could earn an "A, quantum-safe" grade. | Verifiers and guards are now recognised only when their on-chain wasm hash equals the reviewed LATTICE build. The guard must also point at the rule's own ML-DSA verifier. Verified on testnet: an account using an older guard build no longer gets guard credit. |
| 3 | Low (scanner) | Context-rule IDs have gaps after a rule is removed, so scanning `0..count` could miss a classical-only rule. | IDs are probed until every rule has been found; rules that can't be found are counted as unsafe. |
| 4 | Low | Common admin hand-over names (`migrate`, `propose_admin`, `accept_admin`, `set_pending_admin`, `set_minter`, `set_pauser`, …) were not in the default sensitive list. | Added; the test now covers every default name. |
| 5 | Low (availability) | Read-only views and the web scanner needed a specific funded account to exist on testnet. | Views now simulate with an unfunded source, which RPC accepts. |
| 6 | Low (availability) | `TRY_AGAIN_LATER` from RPC failed the action. | Retried with backoff. |

## Second review (2026-12-23)

Fixed in guard 2.0.0. Accounts on guard 1.0.0 (wasm `fb2523cf…`) stay exposed to 7 and 8 until they switch.

| # | Severity | Finding | Resolution |
|---|---|---|---|
| 7 | High | The guard allowed any function whose name was not on its list. A stolen everyday key could call `withdraw(amount, to)` on a lending pool, or an upgrade function with an unusual name (`upgrade_contract`, `update_wasm`). | Deny by default: only approved (contract, function) pairs. Tests: `unapproved_calls_need_pq_whatever_their_name`, `approval_covers_one_function_on_one_contract`. |
| 8 | Medium | The refilling allowance let a thief spend almost twice the limit in the first window (a full bucket plus the refill). | A rolling window. Test: `never_more_than_the_limit_in_any_window`. |
| 9 | High (scanner) | Contracts whose code could not be read, or whose upgrade function had an unusual name, got a B and "code cannot be replaced". | Upgradeability is read from the bytecode's host-function imports; unreadable contracts are "unknown". |
| 10 | High (scanner) | An account with an ML-DSA signer and an unrecognised policy passed, although the policy might accept the classical signer alone. | Passes only if every rule has the LATTICE guard or requires all signers. |
| 11 | Medium (scanner) | An asset whose admin could not be loaded was reported as native XLM (100/100), and an admin contract with no visible owner counted as quantum-safe. | Only the real native contract is exempt; only accounts that require ML-DSA count as safe admins. |

## Third review (2026-12-23)

An end-to-end audit of the contracts, SDK, CLI, scanner, web app, dependencies and binaries.

| # | Severity | Finding | Resolution |
|---|---|---|---|
| 12 | High (SDK) | The SDK signed whatever auth entries the RPC server returned. A dishonest server could answer a `set_fee` request with a `set_admin` entry and receive a valid ML-DSA signature for it. | Only the requested call is signed. Anything else is refused unless the caller accepts it (`approveExtra`, `--allow-nested`). Test: `a dishonest RPC server cannot choose what the owner signs`. |
| 13 | High | `approve` was charged against the allowance when granted, but spent later. A thief could approve up to the limit every day and drain it all at once, even after lockdown (5 days: 5 times the limit). | `approve` needs ML-DSA, except to revoke. Test: `stockpiled_approvals_cannot_bypass_the_allowance`. |
| 14 | Medium (scanner) | An account with unreviewed code that merely reported good rules passed with a B, and made contracts it administers an A. | Unverified account code no longer passes. |
| 15 | Medium (CLI) | `demo` on mainnet would have moved real XLM to an account whose keys were not saved yet, then failed. | The demo refuses to run on mainnet, and saves its keys first. |
| 16 | Low | A zero-amount `transfer` on a contract without a limit was allowed, which could move token 0 of an unusual NFT. | Needs ML-DSA. |
| 17 | Low (CLI) | Amounts went through floating point, `limit xlm` without an amount set the limit to 0, `limit` assumed 7 decimals, and malformed arguments were silently changed. | Exact decimal parsing with the token's own decimals; bad input is an error. |
| 18 | Low (CLI) | Key files were briefly readable by other users before their permissions were set, and any error counted as a "blocked" attack in the demo. | Created with mode 0600; only guard rejections count. |
| 19 | Low (dependency) | `axios` 1.20.0, through the Stellar SDK, has a known vulnerability (GHSA-6746-99mh-37fc). | Overridden with a fixed version. |
| 20 | Low (scanner) | Accounts with no active signers were called quantum-vulnerable, and RPC failures were reported as "not found". | Reported as locked, and as a failed scan. |
| 21 | Low (availability) | Public RPC endpoints are several servers. If one lagged behind, the SDK could report a contract it had just deployed as missing, which stopped the demo. | The SDK asks again until the answer includes its own latest transaction. Test: `an RPC server that lags behind is asked again`. |

Every file in `wasm/` can be rebuilt byte for byte with the compiler pinned in `rust-toolchain.toml`.

### Known limits

- Any ML-DSA key can act alone, at once: there is no delay or veto if one is stolen. A thief who has one can also remove the others.
- Losing the only ML-DSA key is final. Register a backup key (`lattice backup`), which can replace lost keys (`lattice recover`). Test: `backup_ml_dsa_key_recovers_the_account`.
- The contracts do not stop an ML-DSA key from removing the last ML-DSA key. The SDK and CLI refuse to.
- The CLI stores both keys in one file, so a thief who reads that file has both.
- Several Rust crates used only by tests, plus `heapless` 0.8 inside the older Soroban SDK that `lattice-account` needs, have open advisories.

Reviewed and found sound: the verifier's length, level and commitment checks before the host call; the 33-byte commitment within OZ's 256-byte key limit; the guard's `require_auth` on every state-changing entry point; the lockdown exemption, which matches only `execute(this_guard, "lockdown", …)` on the account itself; saturating arithmetic in the allowance; HTML escaping of every on-chain value in the web app.

## Reporting

Please open a GitHub issue for anything you find. Don't include secrets or private keys.
