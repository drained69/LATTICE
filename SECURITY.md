# Security model and internal review

LATTICE has **not** been audited by a third party. This document describes what it is designed to guarantee, what it assumes, and the findings of the internal end-to-end review, with how each was resolved.

## Threat model

The attacker controls the owner's **everyday (classical) key**: phished, leaked, malware, or broken by a quantum computer. They can sign anything with it and submit any transaction.

The attacker does **not** control the owner's ML-DSA key, which is meant to be kept offline.

## Guarantees

With the guard installed on the account's rule(s), a holder of only the everyday key:

| Cannot | Enforced by |
|---|---|
| Move more of a token than its allowance (at most `limit` at once, then `limit / window` per second) | `charge_allowance` token bucket; tokens without a limit have limit 0 |
| Call `upgrade`, `migrate`, `set_admin`, ownership/role functions, `mint`, `clawback`, … on any contract | `DEFAULT_SENSITIVE` (28 names) plus the owner's own list |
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
- Token contracts follow SEP-41 argument order (`transfer(from, to, amount)` …). A call to a SEP-41 function name whose amount can't be read is **rejected** (fail closed). A token whose value-moving function has another name is not recognised as a token; use strict mode (`classical_allowlist`) for accounts that hold such tokens.

## Internal review findings (2026-12-16)

| # | Severity | Finding | Resolution |
|---|---|---|---|
| 1 | Medium | The fixed allowance window let a stolen key spend the allowance twice within seconds, just before and just after a window boundary. | Replaced with a continuously refilling token bucket. Test: `no_double_spend_around_a_window_boundary`. |
| 2 | High (scanner) | The scanner recognised LATTICE verifiers and guards by their interface (`context()` / `config()`), so a look-alike contract that always approves could earn an "A, quantum-safe" grade. | Verifiers and guards are now recognised only when their on-chain wasm hash equals the reviewed LATTICE build. The guard must also point at the rule's own ML-DSA verifier. Verified on testnet: an account using an older guard build no longer gets guard credit. |
| 3 | Low (scanner) | Context-rule IDs have gaps after a rule is removed, so scanning `0..count` could miss a classical-only rule. | IDs are probed until every rule has been found; rules that can't be found are counted as unsafe. |
| 4 | Low | Common admin hand-over names (`migrate`, `propose_admin`, `accept_admin`, `set_pending_admin`, `set_minter`, `set_pauser`, …) were not in the default sensitive list. | Added; the test now covers every default name. |
| 5 | Low (availability) | Read-only views and the web scanner needed a specific funded account to exist on testnet. | Views now simulate with an unfunded source, which RPC accepts. |
| 6 | Low (availability) | `TRY_AGAIN_LATER` from RPC failed the action. | Retried with backoff. |

Reviewed and found sound: the verifier's length, level and commitment checks before the host call; the 33-byte commitment within OZ's 256-byte key limit; the guard's `require_auth` on every state-changing entry point; the lockdown exemption, which matches only `execute(this_guard, "lockdown", …)` on the account itself; checked arithmetic and the overflow fallback in the bucket refill; HTML escaping of every on-chain value in the web app.

## Reporting

Please open a GitHub issue for anything you find. Don't include secrets or private keys.
