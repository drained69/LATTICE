<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
  <img src="docs/images/logo.svg" width="96" alt="LATTICE logo">
</picture>

# LATTICE

**Post-quantum security for Stellar smart accounts**

A stolen key should not be enough to take over a protocol.

[![Tests](https://github.com/drained69/LATTICE/actions/workflows/tests.yml/badge.svg)](https://github.com/drained69/LATTICE/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-1f35ff)](LICENSE)
[![Stellar Protocol 30](https://img.shields.io/badge/Stellar-Protocol_30-1f35ff)](#how-lattice-uses-stellar)
[![Network: testnet](https://img.shields.io/badge/network-testnet-1f35ff)](#live-on-testnet)

[**Open the web app**](https://lattice-stellar.vercel.app) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Security review](SECURITY.md)

</div>

[![The LATTICE web app](docs/images/web-app.png)](https://lattice-stellar.vercel.app)

LATTICE gives a Stellar smart account two keys and decides, call by call, which one is needed.

- **The everyday key** (ed25519) makes payments within an allowance and calls the functions you approved.
- **The ML-DSA key** (FIPS 204, post-quantum) stays offline. It is required for anything that could ruin you: upgrading a contract, handing over admin rights, changing your own signers, or spending more than the allowance.

If the everyday key is phished, leaked or someday broken by a quantum computer, the thief can spend at most the allowance in any 24 hours and call the functions you approved. They cannot withdraw your DeFi positions, take over the protocols you administer, or remove LATTICE.

The signature check and the rules both run on-chain, using the ML-DSA host functions that arrived with Protocol 30. LATTICE was built for **Stellar Hacks: Full Orbit**.

## Contents

| Understand it | Use it | Check it |
|---|---|---|
| [Why it exists](#why-it-exists) | [Quick start](#quick-start) | [Live on testnet](#live-on-testnet) |
| [Who it is for](#who-it-is-for) | [Web app](#web-app) | [Tests](#tests) |
| [How it works](#how-it-works) | [Command line](#command-line) | [Performance](#performance) |
| [How LATTICE uses Stellar](#how-lattice-uses-stellar) | [TypeScript SDK](#typescript-sdk) | [Limitations](#limitations) |
| [How it compares](#how-it-compares) | [Backup and recovery](#backup-and-recovery) | [Security review](SECURITY.md) |

## Quick start

**In your browser.** Open [lattice-stellar.vercel.app](https://lattice-stellar.vercel.app) and press **Run the whole story**. It deploys an account, attacks it with the stolen everyday key, then recovers it with a backup key. There is nothing to install and no wallet to connect.

**On your computer.** You need Node.js 22.12 or newer. You don't need Rust, a wallet or any secrets.

```bash
git clone https://github.com/drained69/LATTICE.git && cd LATTICE
npm run setup      # install and build the SDK, CLI and web app
npm run demo       # the full story on Stellar testnet, 2 to 4 minutes
npm run web        # the web app on http://localhost:5173
```

The demo creates a throwaway fee payer, funded by friendbot. Every transaction it sends is real and is printed with a block explorer link.

## Why it exists

- **Admin keys are the weakest point in Soroban DeFi.** An attacker doesn't have to break the math: a stolen admin key is enough to call `upgrade` or `set_admin`. A single ed25519 key should not be able to replace the code that holds everyone's funds.
- **Quantum risk is real for long-lived keys.** A `G…` address *is* an ed25519 public key, so a large enough quantum computer could work out the secret key from the address alone and forge signatures. Protocol 30 added ML-DSA host functions, so contracts can now check post-quantum signatures. The first uses are appearing (in December 2026 [MoneyGram signed a mainnet transfer](https://crossmint.com/announcement/post-quantum-signers-stellar-moneygram) with a post-quantum key through a Crossmint wallet), but a signature check alone doesn't decide *when* the strong key should be required. LATTICE is that missing policy.
- **Pure post-quantum is too heavy for daily use.** An ML-DSA-44 signature is 2,420 bytes against 64 for ed25519, and the key behind it has to be kept offline to be worth having. LATTICE asks for it only when the stakes are high, so everyday payments stay small and need only the key at hand.

## Who it is for

1. **Protocol teams and DAOs.** Put the protocol's admin or upgrade rights behind a LATTICE account. Routine operations (fees, parameters) still go through with the ops key; upgrades and admin transfers need the ML-DSA key, which stays offline.
2. **Treasuries and high-value wallets.** Daily spending stays easy, large transfers need the cold post-quantum key, and the hot key can pull a lockdown if something feels wrong.
3. **Wallets and smart-account builders.** LATTICE is a drop-in signer verifier plus policy for OpenZeppelin `stellar-accounts`, so an existing OZ smart account can add it without redeploying (see the e2e test `existing_account_upgrades_to_lattice_without_redeploying`).
4. **Everyone who wants to know their exposure.** The **Quantum Readiness Scanner** grades any Stellar address (G-account, token, protocol, smart account) on who can control it and whether a quantum or stolen-key attacker could take it.

## How it works

### What each key can do

| Action | Everyday key | With ML-DSA |
|---|:---:|:---:|
| Pay within the allowance | Allowed | Allowed |
| Call a function you approved on that contract | Allowed | Allowed |
| Pull the lockdown switch | Allowed | Allowed |
| Pay more than the allowance, or a token without one | **Blocked** | Allowed |
| Let someone else spend tokens (`approve`) | **Blocked** | Allowed |
| Upgrade a contract, change an admin or role, mint, claw back | **Blocked** | Allowed |
| Change the account's own keys, rules or guard | **Blocked** | Allowed |
| Deploy a contract, or make any call you have not approved | **Blocked** | Allowed |
| Anything else during lockdown | **Blocked** | Allowed |

### How a transaction is authorized

Stellar calls the account's `__check_auth` whenever something needs its approval. The rules run there, so no app or website can skip them.

```mermaid
sequenceDiagram
    actor Owner
    participant Stellar as Stellar network
    participant Account as LATTICE account
    participant Verifier as Signature verifiers
    participant Guard as lattice-guard
    Owner->>Stellar: Transaction signed with one or both keys
    Stellar->>Account: __check_auth
    Account->>Verifier: Is each signature valid?
    Verifier-->>Account: Yes
    Account->>Guard: enforce(call, signers)
    alt Allowed
        Guard-->>Account: OK
        Account-->>Stellar: Authorized, the call runs
    else Denied
        Guard-->>Stellar: PqSignatureRequired, everything reverts
    end
```

### How the guard decides

The guard checks these rules in order and stops at the first one that applies.

| | If the call… | Then |
|---:|---|---|
| 1 | is signed with the ML-DSA key | Allow |
| 2 | deploys a contract | **Deny** |
| 3 | pulls the lockdown switch | Allow |
| 4 | happens during lockdown | **Deny** |
| 5 | targets the account itself or the guard | **Deny** |
| 6 | is one of the 39 takeover functions | **Deny** |
| 7 | pays or burns tokens within the allowance, or revokes a token approval | Allow |
| 8 | pays or burns more than that, or grants a token approval | **Deny** |
| 9 | is a function the owner approved on that contract | Allow |
| 10 | is anything else | **Deny** |

The allowance is a rolling window per token, 24 hours by default. The takeover functions, such as `upgrade`, `set_admin`, `transfer_ownership`, `grant_role`, `mint` and `clawback`, can never be approved for the everyday key.

### Components

| Component | Path | What it does |
|---|---|---|
| `lattice-verifier` | `contracts/lattice-verifier` | Stateless ML-DSA verifier for OZ smart accounts. The key data is 33 bytes, `level ‖ sha256(pk)`, a commitment that fits OZ's 256-byte limit on external keys. The signature data is `pk ‖ sig`. It checks the commitment, then calls `ml_dsa_{44,65,87}_verify` with the FIPS 204 context `"stellar-lattice-v1"`. |
| `lattice-guard` | `contracts/lattice-guard` | An OZ policy contract. It decides, per call, whether the classical signer alone is enough or the ML-DSA signer is required. It denies by default: the classical signer can only spend within a per-token allowance (at most `limit` in any rolling window, default 24 h) and call the (contract, function) pairs the owner approved. 39 functions that hand over control (`upgrade`, `set_admin`, `transfer_ownership`, `grant_role`, `mint`, `clawback`, …) can never be approved. It also protects itself (the account's own config and the guard can never be changed classically) and has a lockdown switch. |
| `lattice-account` | `contracts/lattice-account` | An OpenZeppelin `stellar-accounts` 0.8 smart account (`SmartAccount` + `ExecutionEntryPoint`) used for the demo. Any OZ account works. |
| `ed25519-verifier` | `contracts/ed25519-verifier` | The everyday-key verifier (a raw ed25519 signature over the auth digest). |
| `demo-protocol` | `contracts/demo-protocol` | A small upgradeable protocol (`set_fee`, `upgrade`, `set_admin`) used to show admin-key protection. |
| integration tests | `contracts/integration-tests` | 16 end-to-end tests with **real** ed25519 and ML-DSA signatures and no mocked auth. |
| SDK + CLI | `sdk/` | TypeScript library (`lattice-sdk`) and the `lattice` CLI: keys, account creation, auth signing, guarded calls, lockdown, limits, backup and recovery, and the scanner. |
| Web app | `web/` | Quantum Readiness Scanner plus an interactive "use it, then attack it" console that runs entirely in the browser against testnet. |

<details>
<summary><b>Guard contract reference</b>: functions, events, errors and limits</summary>

<br>

| Function | What it does |
|---|---|
| `install`, `uninstall`, `enforce` | The OpenZeppelin policy interface, called by the smart account |
| `lockdown` | Blocks everything the everyday key can do; either key can call it |
| `lift_lockdown` | Ends lockdown (ML-DSA) |
| `set_limit` | Changes a token's allowance (ML-DSA) |
| `set_allowed_calls` | Changes which functions the everyday key may call on a contract (ML-DSA) |
| `set_sensitive` | Changes the owner's extra list of functions that always need ML-DSA (ML-DSA) |
| `set_window` | Changes the allowance window (ML-DSA) |
| `config`, `is_locked`, `remaining`, `default_sensitive` | Read the settings, the lockdown state, the allowance left and the built-in takeover functions |

**Events:** `classical_spend`, `pq_approved`, `lockdown`, `lockdown_lifted`, `limit_set`, `allowed_calls_set`.

| Code | Error | Meaning |
|---:|---|---|
| 1 | `PqSignatureRequired` | The call needs a signature from the ML-DSA key |
| 2 | `NotInstalled` | The guard is not installed for this account and rule |
| 3 | `NoSigner` | No signer was authenticated |
| 4 | `RuleHasNoPqSigner` | The rule has no ML-DSA signer, so nothing could ever satisfy the guard |
| 5 | `InvalidLimit` | An allowance is negative |
| 6 | `InvalidWindow` | The window is outside 1 hour to 30 days |
| 7 | `TooManyEntries` | Too many tokens, contracts or functions |
| 8 | `InvalidAmount` | The amount in a token call is unreadable or negative |
| 9 | `SensitiveFunction` | A takeover function cannot be approved for the everyday key |

**Limits:** 20 tokens with an allowance, 20 contracts with approved functions, 20 functions per contract.

</details>

## How LATTICE uses Stellar

The account, its rules and the post-quantum signature check are all Soroban contracts. LATTICE uses ten Stellar features and tools, plus two from the wider ecosystem.

| | Tool | How LATTICE uses it | Where |
|---|---|---|---|
| **Network** | **ML-DSA host functions** (Protocol 30, [CAP-87](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0087.md)) | `ml_dsa_44_verify`, `ml_dsa_65_verify` and `ml_dsa_87_verify` check the post-quantum signature on-chain. LATTICE is built around them. | [`lattice-verifier`](contracts/lattice-verifier/src/lib.rs) |
| | **Smart accounts and Soroban authorization** | A LATTICE account is a contract with its own `__check_auth`. Stellar calls it whenever something needs the account's approval, and that is where the guard's rules apply. | [`lattice-account`](contracts/lattice-account/src/lib.rs), [`lattice-guard`](contracts/lattice-guard/src/lib.rs) |
| | **Soroban smart contracts** | Five contracts: verifier, guard, account, everyday-key verifier and demo protocol. The guard keeps its rules in contract storage, extends their lifetime when they are used, and emits an event for each everyday payment, ML-DSA approval, lockdown and rule change. | [`contracts/`](contracts) |
| | **Stellar Asset Contract** and the SEP-41 token interface | The account holds and sends XLM and other Stellar assets through their token contracts. The guard reads the amount in `transfer`, `burn` and `approve` calls to apply the allowance. | [`lattice-guard`](contracts/lattice-guard/src/lib.rs), [`client.ts`](sdk/src/client.ts) |
| **Developer tools** | **Soroban Rust SDK** (`soroban-sdk` 30.0.0) | All contracts are written with it, and its test environment runs the contract tests. `lattice-account` uses 28.0.0, which the OpenZeppelin library requires. | [`contracts/`](contracts) |
| | **Stellar CLI** 30.0.1 | `stellar contract build` compiles the contracts reproducibly. The `lattice` command also works as a Stellar CLI plugin: `stellar lattice scan …`. | [`build.sh`](scripts/build.sh), [`cli.ts`](sdk/src/cli.ts) |
| | **Stellar JavaScript SDK** 17.x | Builds, simulates, signs and sends every transaction in the SDK, CLI and web app, including the smart account's authorization entries. | [`client.ts`](sdk/src/client.ts) |
| **Services** | **Stellar RPC** | Simulates and sends transactions, waits for results, and reads contract state and code. The scanner uses it to see who controls a contract and whether its code can be replaced. | [`client.ts`](sdk/src/client.ts), [`scan.ts`](sdk/src/scan.ts) |
| | **Horizon** | The scanner reads the signers, thresholds and balances of classic `G…` accounts. | [`scan.ts`](sdk/src/scan.ts) |
| | **Friendbot** | Funds throwaway testnet fee payers, so nobody needs an account or a secret to try LATTICE. | [`client.ts`](sdk/src/client.ts) |
| **Ecosystem** | **OpenZeppelin `stellar-accounts`** 0.8.0 | The smart account framework. LATTICE plugs in as a signer verifier and a policy, without changing its authorization logic. | [`lattice-account`](contracts/lattice-account/src/lib.rs) |
| | **Stellar Expert** | Every transaction and contract links to this block explorer. | [`config.ts`](sdk/src/config.ts) |

Not used today: passkeys, browser wallets such as Freighter, and anchors.

## How it compares

| | What it offers | What LATTICE adds |
|---|---|---|
| [`soroban-ml-dsa`](https://github.com/latticework-dev/soroban-ml-dsa) | A testnet proof of concept: a contract account authorized by ML-DSA alone, verified inside the contract. It reports about 77.5M CPU instructions for ML-DSA-65 | The Protocol 30 host function, at about 2.7M instructions, and a policy that keeps ML-DSA for risky actions instead of every action |
| [Crossmint wallets](https://crossmint.com/announcement/post-quantum-signers-stellar-moneygram) | Smart contract wallets, offered as a service, that can add post-quantum signers | An open-source verifier and policy that any OpenZeppelin smart account can install, including one that administers a protocol |
| [Stellar's Stage 2](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update) (planned for Q1 2027) | Post-quantum signers for classic `G…` accounts, with the option to require both signature types | Rules per call: a rolling allowance, approved functions and lockdown, for contract accounts, today |

Stage 2 will not make LATTICE redundant: it protects the *keys* of classic accounts, while LATTICE limits what a stolen everyday key can *do*. We know of no other Stellar project that combines a post-quantum key with per-call rules like these, but we have not surveyed every one.

## Web app

### Live attack

Make keys, deploy your own LATTICE account, and play the thief. **Run the whole story** does it in one click, or you can try each action yourself. Actions outlined in red are attacks, and they should all be blocked.

![The console after the whole story: attacks blocked and the account recovered](docs/images/console.png)

### Quantum Readiness Scanner

Paste any testnet address to see who controls it, and how it would survive a stolen key or a quantum computer. Each report has its own link that you can share.

![A scan of testnet USDC, graded F because one classical admin key can mint](docs/images/scanner.png)

| Grade | A | B | C | D | F |
|---|:---:|:---:|:---:|:---:|:---:|
| Score | 90 to 100 | 75 to 89 | 50 to 74 | 25 to 49 | below 25 |

The scanner follows admin keys from contract to contract, and reads from the bytecode whether a contract can replace its own code. Anything it cannot verify never passes.

## Command line

Run commands with `node sdk/dist/cli.js`. To type `lattice` or `stellar lattice` instead, run `npm link` in `sdk/`.

| Command | What it does | Key |
|---|---|---|
| `lattice init` | Funds a fee payer and finds the shared contracts | |
| `lattice keygen --name alice` | Makes an ed25519 and an ML-DSA-44 key (`--level 65` or `87` for larger ones) | |
| `lattice create --name alice --xlm-limit 100 --fund 1000` | Deploys an account with an allowance of 100 XLM a day | |
| `lattice info alice` | Shows the account's keys, rules and balance | |
| `lattice pay <address> 25 --from alice` | Pays within the allowance | Everyday |
| `lattice pay <address> 500 --from alice --sign both` | Pays more than the allowance | ML-DSA |
| `lattice call <contract> upgrade bytes:<hash> --from alice --sign both` | Calls any contract function | ML-DSA |
| `lattice allow <contract> vote claim --from alice` | Approves functions for the everyday key | ML-DSA |
| `lattice limit xlm 250 --from alice` | Changes an allowance | ML-DSA |
| `lattice lockdown --from alice` | Blocks the everyday key | Everyday |
| `lattice unlock --from alice` | Lifts lockdown | ML-DSA |
| `lattice backup --from alice --out <file>` | Registers a backup ML-DSA key and saves it to a file | ML-DSA |
| `lattice recover --backup <file> --name alice2` | Takes the account back after losing keys | Backup |
| `lattice revoke <key> --from alice` | Removes a lost or leaked key | ML-DSA |
| `lattice scan <address> [--json]` | Grades an address | |

<details>
<summary><b>More options and environment variables</b></summary>

<br>

`--from` takes an account name or its `C…` address. Each key name holds one account per network. Other options: `create --window <seconds>` (allowance window, 1 hour to 30 days) and `create --allow C…:vote+claim` (functions approved for the everyday key). Amounts use the token's own decimals. `call` refuses to sign if the function would also authorize other calls, such as a token transfer; it lists them, and `--allow-nested` accepts them. Add `--network mainnet` or `--network local` to any command (mainnet has not been tested). `LATTICE_DEBUG=1` prints the full error when a call fails.

All environment variables are optional, and none needs a secret:

| Variable | Default | Purpose |
|---|---|---|
| `LATTICE_NETWORK` | `testnet` | `testnet`, `mainnet` or `local` (also `--network`) |
| `LATTICE_RPC_URL` / `LATTICE_HORIZON_URL` | network default | override the Soroban RPC / Horizon URL |
| `LATTICE_FEE_PAYER_SECRET` | auto-generated | fee payer for CLI transactions; otherwise a key is created and friendbot-funded in `.lattice/` (gitignored, 0600) |
| `LATTICE_HOME` | `.lattice/` in the current folder | where the CLI keeps keys and account records. Set it if you run `lattice` from other folders, so that keys never end up inside another project |
| `NODE_USE_ENV_PROXY=1` | – | only needed if your machine reaches the internet through an HTTP(S) proxy |

</details>

## TypeScript SDK

The SDK is not published on npm, so use it from this repository. This is the core of [`quickstart.mjs`](sdk/examples/quickstart.mjs), which you can run with `node sdk/examples/quickstart.mjs`:

```js
// An everyday ed25519 key, plus an ML-DSA-44 key to keep offline.
const keys = newOwnerKeys(44);
const { contractId: account } = await client.createAccount(keys, deployments, {
  limits: { [xlm]: 100n * XLM }, // the everyday key may spend 100 XLM...
  windowSecs: 86_400, // ...in any 24 hours
});

// Within the allowance: the everyday key is enough.
await client.invokeAsAccount({
  account, keys, deployments, sign: "classical",
  contract: xlm, method: "transfer",
  args: [addr(account), addr(recipient), i128(25n * XLM)],
});

// 500 XLM fails with sign: "classical" and works with sign: "both".
```

`Scanner` grades addresses from code. `addBackupKey` and `recoverAccount` handle backups.

**Already have an OpenZeppelin smart account?** Add the ML-DSA key as a signer and `lattice-guard` as a policy. You don't need to redeploy or move funds. The end-to-end test [`existing_account_upgrades_to_lattice_without_redeploying`](contracts/integration-tests/tests/e2e.rs) shows each step.

## Backup and recovery

- **Everyday key lost or stolen, or the main ML-DSA key lost:** `recover` needs only the backup file, even on a new computer. It registers new keys, then removes every key except the backup. If it is interrupted, run it again.
- **Backup lost or leaked:** `revoke` it with the main key, then make a new one with `backup`.
- Allowances, approved functions and the account address stay the same. The CLI never removes an account's last ML-DSA key, which would lock it for good.
- Each ML-DSA key can act alone, so a backup is as powerful as the main key: store it offline, in a different place.

## Live on testnet

| Contract | ID |
|---|---|
| lattice-verifier (ML-DSA) | [`CA6W4DSDOXAXV7GUY5DSMZBBRXWJFEXMLQJN6RHPOJOP2TMKGNYAENIQ`](https://stellar.expert/explorer/testnet/contract/CA6W4DSDOXAXV7GUY5DSMZBBRXWJFEXMLQJN6RHPOJOP2TMKGNYAENIQ) |
| ed25519-verifier | [`CASJF6AWNI52BANCBXFQ5WCM65SA34EJJYBUDZZ4AQO5V5UWYDQB45OD`](https://stellar.expert/explorer/testnet/contract/CASJF6AWNI52BANCBXFQ5WCM65SA34EJJYBUDZZ4AQO5V5UWYDQB45OD) |
| lattice-guard | [`CAGDDID4RQH6MT5W67YBTHHUHCYM5BLTE5IFDMVM2DKRM3NPQSSPXVL2`](https://stellar.expert/explorer/testnet/contract/CAGDDID4RQH6MT5W67YBTHHUHCYM5BLTE5IFDMVM2DKRM3NPQSSPXVL2) |
| demo LATTICE account | [`CDSSY4YCBKGRH5BU5T4C4PDNXWBNHCEGQRD7YUHXSI5TRPLO6UYNQLDB`](https://stellar.expert/explorer/testnet/contract/CDSSY4YCBKGRH5BU5T4C4PDNXWBNHCEGQRD7YUHXSI5TRPLO6UYNQLDB) |
| demo protocol (admin = demo account) | [`CC2S2BGCGUKEC2OIVX2IHYF6CQFI7EVPKKG7H6GUIXFTORY7IVHRPVZY`](https://stellar.expert/explorer/testnet/contract/CC2S2BGCGUKEC2OIVX2IHYF6CQFI7EVPKKG7H6GUIXFTORY7IVHRPVZY) |

Guard 2.0.0 was deployed on 2026-12-23. The [previous guard](https://stellar.expert/explorer/testnet/contract/CC3H6HZTCOYF7BT6KR6E6PSFDTKJ2PMRRJWSASIVFE2U3EKJTVZMMCBZ) is version 1.0.0, which has the weaknesses described in [SECURITY.md](SECURITY.md) (findings 7 and 8): do not use it.

<details>
<summary><b>Transactions from the recorded demo run</b> (23 December 2026)</summary>

<br>

| Step | Tx |
|---|---|
| Deploy the LATTICE account | [`6ceb2b6c…`](https://stellar.expert/explorer/testnet/tx/6ceb2b6c372fee2ff584db9796e90bafcb6e363996d7c900c3b8fe67c5d51a1c) |
| Register the backup ML-DSA key | [`4587f9fb…`](https://stellar.expert/explorer/testnet/tx/4587f9fb6f1549c9ecc6d9d8f6eb4831d7b177c35cbe679ec140f4c85ec2e789) |
| Deploy the demo protocol (admin = the account) | [`0a08ad9a…`](https://stellar.expert/explorer/testnet/tx/0a08ad9a2129f9e166ca12c482526a26ddd5b9df4c9e9b8fd85b8b17d9fa5c73) |
| Approve `set_fee` for the everyday key, signed with ML-DSA | [`0a949b8f…`](https://stellar.expert/explorer/testnet/tx/0a949b8fa5803eed1fd315351d39ac23c3cc117123783d84f032a283d45fc1ce) |
| Pay 25 XLM with the everyday key (allowed) | [`b7d06eba…`](https://stellar.expert/explorer/testnet/tx/b7d06eba238de40e376df678cb9860e1d485e5d45d82737dcc98f32fd2f19088) |
| Change the protocol fee with the everyday key (allowed) | [`7a02360c…`](https://stellar.expert/explorer/testnet/tx/7a02360c1a8395d137c50d593d847e59d0dc94f7dca726883a4b314e4182f86b) |
| Lockdown with the everyday key | [`e2af1266…`](https://stellar.expert/explorer/testnet/tx/e2af1266562ff1e142261bc3a4561baf34a3fa5d39534d24cc7c7f49ec262f74) |
| Lift lockdown, signed with ML-DSA | [`26dbef6b…`](https://stellar.expert/explorer/testnet/tx/26dbef6b312d6451c7a0152dadf75011e8a0a9cea4ae7d11b649ec9aecd49b9f) |
| Upgrade the protocol to v2, signed with ML-DSA | [`57371b06…`](https://stellar.expert/explorer/testnet/tx/57371b06c230f98d5e2836504cac57f5185798bb9b79e5be465191e7982ef17e) |
| Move 500 XLM, signed with ML-DSA | [`8c5ae006…`](https://stellar.expert/explorer/testnet/tx/8c5ae006b3e0c2dba67da136bee1dac483366b5ecdd7a45fe4185eef2d59fb34) |
| Recovery, signed with the backup key: register a new ML-DSA key | [`c0c0850b…`](https://stellar.expert/explorer/testnet/tx/c0c0850b8b8bb12fbe4b9e1408588db34bdc0b49347067fbd3ff6584c9cb7dda) |
| Recovery: register a new everyday key | [`3c1bc608…`](https://stellar.expert/explorer/testnet/tx/3c1bc608870b947e0102ad7576193a02d04d869068a2d4eeb6aed16db52e60eb) |
| Recovery: remove a lost key | [`f859fa4a…`](https://stellar.expert/explorer/testnet/tx/f859fa4af00b3c2975c0952894ca2868b31ab59a0c3582016d232e3f79878dbd) |
| Recovery: remove the other lost key | [`168c275e…`](https://stellar.expert/explorer/testnet/tx/168c275ee2c6538f07f3f761774131003511cdeb8830cb4f01bea86c714d03d3) |
| Pay 1 XLM with the new everyday key | [`64137534…`](https://stellar.expert/explorer/testnet/tx/64137534a9eb8c8c69030363e500f275bc79cd3e4a9d803d3b4d2ab450b87615) |

The blocked attacks (900 XLM drain, malicious upgrade, `set_admin`, `remove_policy`, a payment during lockdown) fail in simulation and never reach the ledger, so they have no hash. Run `npm run demo` or the web app to see them rejected.

</details>

## Performance

Measured in the Rust test environment with the Protocol 30 budget. A transaction may use up to 400M CPU instructions.

| Operation | CPU instructions | Share of the limit | Public key | Signature |
|---|---:|---:|---:|---:|
| Verify ML-DSA-44 (default) | 1.67M | 0.4% | 1,312 bytes | 2,420 bytes |
| Verify ML-DSA-65 | 2.67M | 0.7% | 1,952 bytes | 3,309 bytes |
| Verify ML-DSA-87 | 4.30M | 1.1% | 2,592 bytes | 4,627 bytes |
| Protocol upgrade through a LATTICE account | 5.4M | 1.3% | | |

## Tests

```bash
npm test   # 57 contract tests + 36 SDK and CLI tests
```

- `lattice-verifier`: 10 tests, including a cross-implementation vector (the key from seed `[7;32]` gives the same key data in Rust and TypeScript) and a cost report.
- `lattice-guard`: 31 policy unit tests, including unapproved calls under any name, and a thief who spends whenever possible for three days without ever exceeding the limit in any window.
- `integration-tests`: 16 end-to-end tests with real signatures, including accounts and signatures made by the TypeScript SDK: everyday payments, an over-limit payment, a stolen key trying to upgrade, an attacker's own ML-DSA key, signer tampering, lockdown, limit changes, replay, recovery with a backup key, and an existing account adopting LATTICE in place.
- SDK and CLI: 36 tests (exact amounts, interrupted recoveries, RPC servers that lag behind, never losing track of an account, refusing to sign calls a dishonest RPC server adds, XDR map ordering, auth digest, ML-DSA vectors, key files, and the scanner's refusal to pass what it cannot verify).

GitHub Actions runs all of these on every push, along with formatting and lint checks and a build of the web app ([`tests.yml`](.github/workflows/tests.yml)). The live testnet demo is not part of it, because it depends on testnet being up.

The contract tests need Rust 1.97.0, which `rust-toolchain.toml` selects. To rebuild the contracts, run `./scripts/build.sh` with Stellar CLI 30.0.1. The compiled contracts are in `wasm/`, so you need neither for anything else.

## Limitations

The contracts, CLI, scanner and web app all work on testnet with real signatures, and nothing on-chain is mocked. Before you rely on LATTICE, know what it does not do.

**By design**

- **A stolen everyday key can still spend the allowance.** That is by design: at most `limit` in any window, until the owner pulls lockdown. The thief can also pull lockdown, which is a nuisance but moves nothing. Set the allowance to what you could afford to lose.
- **A stolen ML-DSA key can do everything, at once.** There is no delay or veto. That includes the backup key, and a thief can use it to remove yours. An account without a backup is still stuck if its only ML-DSA key is lost; `info` and the scanner point that out.
- **Approvals cover a function with any arguments.** If you approve `withdraw(amount, to)`, a thief can choose `to`. Only approve functions that are harmless in the wrong hands, such as `vote`.
- **Token approvals always need ML-DSA.** A spender can draw on an approval at any later time, even during lockdown, so the everyday key can only revoke them. Approvals you grant with ML-DSA also outlive lockdown: revoke them if a spender is compromised.
- **Allowance accounting relies on standard token function names** (`transfer`, `approve`, `burn`, `transfer_from`, `burn_from`, SEP-41). A value-moving function with another name is an ordinary call, so it needs ML-DSA unless you approve it. Tokens without a configured limit have a limit of 0, i.e. every transfer needs ML-DSA.
- **The guard protects the rules it is installed on.** An existing account that adopts LATTICE in place must also put the guard on (or remove) any other context rule that classical signers can satisfy alone. The scanner flags such rules.
- **The ML-DSA key is stored as a commitment** (`sha256(pk)`), so every PQ signature also carries the 1,312–2,592-byte public key. That costs bandwidth, not security.

**Not finished yet**

- **No third-party audit.** The code was reviewed internally (see [SECURITY.md](SECURITY.md)) but has not been audited by an outside firm. Don't put mainnet funds behind it yet.
- **Testnet only so far.** The CLI has a mainnet setting, but nothing has been deployed or tested there.
- **Only the account's own authorization is post-quantum.** The transaction envelope and the fee payer still use ed25519, as they do everywhere on Stellar today. Someone who breaks the fee payer's key can spend that fee payer's XLM, but cannot authorize anything for the LATTICE account. LATTICE also can't protect you from others' classical keys, such as the issuer of a token you hold.
- **The everyday key in the demo is a raw ed25519 key**, not a passkey/WebAuthn signer. LATTICE works with any OZ signer, including the OZ WebAuthn verifier, but only ed25519 is wired up and tested here.
- **The web console keeps keys in `localStorage`.** That is fine for a testnet demo and not acceptable for real funds. A production wallet would keep the ML-DSA seed offline or in hardware.
- **Scanner scoring is heuristic.** It recognises classic accounts, Stellar Asset Contracts, OZ smart accounts and protocols with common admin views (`admin`, `owner`, `get_admin`, …). LATTICE verifiers and guards are recognised by their **wasm hash**, so a look-alike contract gets no credit. Upgradeability is read from the bytecode, not from function names. Anything the scanner cannot read or recognise is reported as unknown and never passes.
- **Accounts using guard 1.0.0 must switch.** That version let unknown functions through (see [SECURITY.md](SECURITY.md)). Guards cannot be upgraded in place: with the ML-DSA key, remove the old policy and add the new guard. The scanner flags the old version.

[SECURITY.md](SECURITY.md) has the threat model, the guarantees and every issue found in the internal review.

## Repository layout

```
contracts/          Soroban contracts (Rust) + integration tests
wasm/               compiled contracts (committed so judges don't need Rust)
sdk/src/            TypeScript SDK
  client.ts         deploying, transactions, signing, backup and recovery
  auth.ts           checks what the owner is asked to sign
  keys.ts, scval.ts keys and contract encodings
  scan.ts           Quantum Readiness Scanner
  errors.ts         readable error messages
  cli.ts, cli/      the `lattice` CLI, one file per group of commands
sdk/examples/       runnable SDK example
web/src/            Vite web app
  scanner.ts        scanner section
  console.ts        live attack console
deployments/        testnet contract IDs
scripts/build.sh    rebuild all wasm
vercel.json         hosting settings for the web app
AGENTS.md           short instructions for AI agents and judges
SECURITY.md         threat model, guarantees and review findings
```

## License

[MIT](LICENSE)
