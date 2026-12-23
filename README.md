# LATTICE

**Post-quantum security for Stellar smart accounts.** You keep signing everyday transactions with the key you already use. An ML-DSA (FIPS 204) key, checked on-chain by the Protocol 30 host functions, is required for anything that could ruin you: upgrading a contract, handing over admin rights, changing your own signers, or moving more than your daily allowance.

If your everyday key is phished, leaked or someday broken by a quantum computer, the thief can spend at most your allowance per day and call the functions you approved for that key. Everything else needs the ML-DSA key: they cannot withdraw your DeFi positions, take over the protocols you administer, or remove LATTICE.

> Built for **Stellar Hacks: Full Orbit** on Protocol 30 "Bell" (soroban-sdk 30.0.0, Stellar CLI 30.0.1, JS SDK 17.x). It is live on testnet; the contract IDs and transaction hashes are listed below.

---

## Why

- **Admin keys are the weakest point in Soroban DeFi.** An attacker doesn't have to break the math: a stolen admin key is enough to call `upgrade` or `set_admin`. A single ed25519 key should not be able to replace the code that holds everyone's funds.
- **Quantum risk is real for long-lived keys.** A `G…` address *is* an ed25519 public key, so a large enough quantum computer could work out the secret key from the address alone and forge signatures. Protocol 30 added `ml_dsa_44/65/87_verify`, so contracts can now check post-quantum signatures. The first uses are appearing (in December 2026 [MoneyGram signed a mainnet transfer](https://crossmint.com/announcement/post-quantum-signers-stellar-moneygram) with a post-quantum key through a Crossmint wallet), but a signature check alone doesn't decide *when* the strong key should be required. LATTICE is that missing policy.
- **Pure post-quantum is too heavy for daily use.** An ML-DSA-44 signature is 2,420 bytes and costs about 1.7M CPU instructions to verify. LATTICE asks for it only when the stakes are high, so everyday payments don't carry that cost.

## Who it is for

1. **Protocol teams and DAOs.** Put the protocol's admin or upgrade rights behind a LATTICE account. Routine operations (fees, parameters) still go through with the ops key; upgrades and admin transfers need the ML-DSA key, which stays offline.
2. **Treasuries and high-value wallets.** Daily spending stays easy, large transfers need the cold post-quantum key, and the hot key can pull a lockdown if something feels wrong.
3. **Wallets and smart-account builders.** LATTICE is a drop-in signer verifier plus policy for OpenZeppelin `stellar-accounts`, so an existing OZ smart account can add it without redeploying (see the e2e test `existing_account_upgrades_to_lattice_without_redeploying`).
4. **Everyone who wants to know their exposure.** The **Quantum Readiness Scanner** grades any Stellar address (G-account, token, protocol, smart account) on who can control it and whether a quantum or stolen-key attacker could take it.

## How it compares

| | What it offers | What LATTICE adds |
|---|---|---|
| [`soroban-ml-dsa`](https://github.com/latticework-dev/soroban-ml-dsa) (August 2026) | An earlier contract account authorized by ML-DSA alone, verified inside the contract, with detailed cost measurements | The much cheaper Protocol 30 host functions, and a policy that keeps ML-DSA for risky actions instead of every action |
| [Crossmint wallets](https://crossmint.com/announcement/post-quantum-signers-stellar-moneygram) | Hosted smart wallets that can add post-quantum signers | An open-source verifier and policy that any OpenZeppelin smart account can install, including one that administers a protocol |
| [Stellar's Stage 2](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update) (planned for Q1 2027) | ML-DSA signers for classic `G…` accounts, with the option to require both signature types | Rules per call: a rolling allowance, approved functions and lockdown, for contract accounts, today |

Stage 2 will not make LATTICE redundant: it protects the *keys* of classic accounts, while LATTICE limits what a stolen everyday key can *do*. We know of no other Stellar project that combines a post-quantum key with per-call rules like these, but we have not surveyed every one.

---

## What is in the repo

| Component | Path | What it does |
|---|---|---|
| `lattice-verifier` | `contracts/lattice-verifier` | Stateless ML-DSA verifier for OZ smart accounts. The key data is 33 bytes, `level ‖ sha256(pk)`, a commitment that fits OZ's 256-byte limit on external keys. The signature data is `pk ‖ sig`. It checks the commitment, then calls `ml_dsa_{44,65,87}_verify` with the FIPS 204 context `"stellar-lattice-v1"`. |
| `lattice-guard` | `contracts/lattice-guard` | An OZ policy contract. It decides, per call, whether the classical signer alone is enough or the ML-DSA signer is required. It denies by default: the classical signer can only spend within a per-token allowance (at most `limit` in any rolling window, default 24 h) and call the (contract, function) pairs the owner approved. 39 functions that hand over control (`upgrade`, `set_admin`, `transfer_ownership`, `grant_role`, `mint`, `clawback`, …) can never be approved. It also protects itself (the account's own config and the guard can never be changed classically) and has a lockdown switch. |
| `lattice-account` | `contracts/lattice-account` | An OpenZeppelin `stellar-accounts` 0.8 smart account (`SmartAccount` + `ExecutionEntryPoint`) used for the demo. Any OZ account works. |
| `ed25519-verifier` | `contracts/ed25519-verifier` | The everyday-key verifier (a raw ed25519 signature over the auth digest). |
| `demo-protocol` | `contracts/demo-protocol` | A small upgradeable protocol (`set_fee`, `upgrade`, `set_admin`) used to show admin-key protection. |
| integration tests | `contracts/integration-tests` | 15 end-to-end tests with **real** ed25519 and ML-DSA signatures and no mocked auth. |
| SDK + CLI | `sdk/` | TypeScript library (`lattice-sdk`) and the `lattice` CLI: keygen, account creation, auth signing, guarded calls, lockdown, limits and the scanner. |
| Web app | `web/` | Quantum Readiness Scanner plus an interactive "use it, then attack it" console that runs entirely in the browser against testnet. |

### How a transaction is authorized

```
           ┌──────────────── LATTICE smart account (OZ stellar-accounts) ────────────────┐
 tx auth ─►│ rule "owner": signers = [ed25519 (everyday), ML-DSA (cold)]                 │
           │               policy  = lattice-guard                                       │
           │                                                                             │
           │ __check_auth ─► verify every signature supplied (ed25519 / lattice-verifier)│
           │              └► lattice-guard.enforce(context, authenticated signers)       │
           └─────────────────────────────────────────────────────────────────────────────┘
lattice-guard.enforce:
  ML-DSA signer present ................................. allow (event: PqApproved)
  lockdown engaged ...................................... deny, except "lockdown" itself
  target is the account itself or the guard ............. deny   (signers, rules, policies, upgrades)
  function is sensitive (upgrade, set_admin, mint, …) .... deny
  token transfer/burn ................................... allow while it fits the rolling allowance, then deny
  token approve ......................................... deny, except revoking (amount 0)
  (contract, function) approved by the owner ............ allow
  anything else ......................................... deny
```

A denial reverts the whole transaction. The SDK reads the diagnostic events and tells you the reason ("needs the ML-DSA signature").

---

## How to run

Requirements: **Node 22.12+**. You need Rust and Stellar CLI 30.0.1 only to rebuild the contracts or run the Rust tests; compiled wasm is committed in `wasm/`.

```bash
npm run setup      # installs and builds the SDK/CLI, installs the web app
npm run demo       # full scripted demo on Stellar testnet (≈2 minutes)
npm run web        # web app on http://localhost:5173
```

`npm run demo` runs against the testnet contracts listed in `deployments/testnet.json`. It creates and funds a throwaway fee payer through friendbot, deploys a fresh LATTICE account and a demo protocol, then plays out everyday use, an attack with a stolen key, lockdown and post-quantum recovery. Every line is a real testnet transaction with an explorer link.

In the web app:
- **Scan**: paste any `G…` or `C…` address, or click an example (testnet USDC, its issuer, native XLM, the demo protocol, the demo account).
- **Try it**: generate keys, deploy your own LATTICE account, then try each action. Red buttons are attacks with the stolen everyday key; they should all be blocked.

### Environment variables (all optional, no secrets needed)

| Variable | Default | Purpose |
|---|---|---|
| `LATTICE_NETWORK` | `testnet` | `testnet`, `mainnet` or `local` (also `--network`) |
| `LATTICE_RPC_URL` / `LATTICE_HORIZON_URL` | network default | override the Soroban RPC / Horizon URL |
| `LATTICE_FEE_PAYER_SECRET` | auto-generated | fee payer for CLI transactions; otherwise a key is created and friendbot-funded in `.lattice/` (gitignored, 0600) |
| `NODE_USE_ENV_PROXY=1` | – | only needed if your machine reaches the internet through an HTTP(S) proxy |

### CLI

```bash
node sdk/dist/cli.js init                                          # fund a fee payer, reuse deployments/testnet.json
node sdk/dist/cli.js keygen --name alice                           # ed25519 + ML-DSA-44 (or --level 65 / 87)
node sdk/dist/cli.js create --name alice --xlm-limit 100 --fund 200  # LATTICE account, 100 XLM/day everyday allowance
node sdk/dist/cli.js info alice
node sdk/dist/cli.js pay <G…|C…> 25 --from alice                   # everyday key
node sdk/dist/cli.js pay <G…|C…> 500 --from alice --sign both      # over the allowance: needs ML-DSA
node sdk/dist/cli.js call <contract> upgrade bytes:<hash> --from alice --sign both
node sdk/dist/cli.js allow <contract> vote claim --from alice      # let the everyday key call these alone (ML-DSA)
node sdk/dist/cli.js lockdown --from alice                         # panic button (everyday key)
node sdk/dist/cli.js unlock --from alice                           # ML-DSA
node sdk/dist/cli.js limit xlm 250 --from alice                    # change the allowance (ML-DSA)
node sdk/dist/cli.js scan <address> [--json]
```

`--from` takes an account name or its `C…` address. Each key name holds one account per network. Other options: `create --window <seconds>` (allowance window, 1 hour to 30 days) and `create --allow C…:vote+claim` (functions approved for the everyday key). Amounts use the token's own decimals. `call` refuses to sign if the function would also authorize other calls, such as a token transfer; it lists them, and `--allow-nested` accepts them. Add `--network mainnet|local` to any command.

### Tests

```bash
npm test   # cargo test --workspace (56 tests) + SDK tests (30)
```

- `lattice-verifier`: 10 tests, including a cross-implementation vector (the key from seed `[7;32]` gives the same key data in Rust and TypeScript) and a cost report.
- `lattice-guard`: 31 policy unit tests, including unapproved calls under any name, and a thief who spends whenever possible for three days without ever exceeding the limit in any window.
- `integration-tests`: 15 end-to-end tests with real signatures, including accounts and signatures made by the TypeScript SDK: everyday payments, an over-limit payment, a stolen key trying to upgrade, an attacker's own ML-DSA key, signer tampering, lockdown, limit changes, replay, and an existing account adopting LATTICE in place.
- SDK and CLI: 30 tests (exact amounts, never losing track of an account, refusing to sign calls a dishonest RPC server adds, XDR map ordering, auth digest, ML-DSA vectors, key files, and the scanner's refusal to pass what it cannot verify).

To rebuild the wasm: `./scripts/build.sh` (Stellar CLI 30.0.1, Rust with `wasm32v1-none`).

---

## Live on testnet

Guard 2.0.0 was deployed on 2026-12-23. The [previous guard](https://stellar.expert/explorer/testnet/contract/CC3H6HZTCOYF7BT6KR6E6PSFDTKJ2PMRRJWSASIVFE2U3EKJTVZMMCBZ) is version 1.0.0, which has the weaknesses described in [SECURITY.md](SECURITY.md) (findings 7 and 8): do not use it.

Shared contracts (`deployments/testnet.json`):

| Contract | ID |
|---|---|
| lattice-verifier (ML-DSA) | [`CA6W4DSDOXAXV7GUY5DSMZBBRXWJFEXMLQJN6RHPOJOP2TMKGNYAENIQ`](https://stellar.expert/explorer/testnet/contract/CA6W4DSDOXAXV7GUY5DSMZBBRXWJFEXMLQJN6RHPOJOP2TMKGNYAENIQ) |
| ed25519-verifier | [`CASJF6AWNI52BANCBXFQ5WCM65SA34EJJYBUDZZ4AQO5V5UWYDQB45OD`](https://stellar.expert/explorer/testnet/contract/CASJF6AWNI52BANCBXFQ5WCM65SA34EJJYBUDZZ4AQO5V5UWYDQB45OD) |
| lattice-guard | [`CAGDDID4RQH6MT5W67YBTHHUHCYM5BLTE5IFDMVM2DKRM3NPQSSPXVL2`](https://stellar.expert/explorer/testnet/contract/CAGDDID4RQH6MT5W67YBTHHUHCYM5BLTE5IFDMVM2DKRM3NPQSSPXVL2) |
| demo LATTICE account | [`CBUIFAUC7JSVXV7CDYEQXFOCHXTL45Y3I2ULRTPVHFWCI3WG27YIIDE3`](https://stellar.expert/explorer/testnet/contract/CBUIFAUC7JSVXV7CDYEQXFOCHXTL45Y3I2ULRTPVHFWCI3WG27YIIDE3) |
| demo protocol (admin = demo account) | [`CAXPB35MKQFUPAILRZQDKG64Q45R7QKTFJZIMZFAWAT5DL5TEQ2WDMSR`](https://stellar.expert/explorer/testnet/contract/CAXPB35MKQFUPAILRZQDKG64Q45R7QKTFJZIMZFAWAT5DL5TEQ2WDMSR) |

Transactions from the recorded demo run (2026-12-23):

| Step | Tx |
|---|---|
| Deploy the LATTICE account | [`618ac9b6…`](https://stellar.expert/explorer/testnet/tx/618ac9b690739d99537cd87a669a9f6cf2367bf17e4fc6a89bc82192b895b1f7) |
| Deploy the demo protocol (admin = the account) | [`de4e9a95…`](https://stellar.expert/explorer/testnet/tx/de4e9a956fdb248ad97f16e5ea95545e31a9ebc9846e7d5a0f4797ef95096d2c) |
| Approve `set_fee` for the everyday key, signed with ML-DSA | [`14875644…`](https://stellar.expert/explorer/testnet/tx/14875644b578a402f77bb6869b81a2dbeed082bb01cbff5ee21d00cc0fb75197) |
| Pay 25 XLM with the everyday key (allowed) | [`26728198…`](https://stellar.expert/explorer/testnet/tx/2672819805d6d39f6a64f7dea3b3d8cafa97cdb25c858795ef6d67e2b3ea7f4e) |
| Change the protocol fee with the everyday key (allowed) | [`ab6d2f86…`](https://stellar.expert/explorer/testnet/tx/ab6d2f8637c0b7067c8a7f33a845ea281918e50c89e12c17801b94a06d834ac1) |
| Lockdown with the everyday key | [`fb36cabe…`](https://stellar.expert/explorer/testnet/tx/fb36cabef4fa9aca412442638b39fc5e65c6bf4f2d766e48da2d8453d81f3d9d) |
| Lift lockdown, signed with ML-DSA | [`cf4dc1b0…`](https://stellar.expert/explorer/testnet/tx/cf4dc1b08ea1819f7d2eb6a6f5c4b9e3821e749448265e4b37d1143b279c23c1) |
| Upgrade the protocol to v2, signed with ML-DSA | [`54ab2197…`](https://stellar.expert/explorer/testnet/tx/54ab219758cf7e881d701623d923e3a015124396d731553b372bdc0d492385c4) |
| Move 500 XLM, signed with ML-DSA | [`683d5b97…`](https://stellar.expert/explorer/testnet/tx/683d5b9711cb37e8437871b1b63b6c6801fd2f4be63fb22d70e024b1f73dfce7) |

The blocked attacks (900 XLM drain, malicious upgrade, `set_admin`, `remove_policy`, a payment during lockdown) fail in simulation and never reach the ledger, so they have no hash. Run `npm run demo` to see them rejected, or replay them in the web console.

Measured cost (Rust test env, Protocol 30 budget): ML-DSA-44 verify ≈ 1.67M CPU instructions, ML-DSA-65 ≈ 2.67M, ML-DSA-87 ≈ 4.30M. A full PQ-guarded protocol upgrade through the account ≈ 5.4M, well under the 100M per-transaction limit.

---

## Honest status: what is finished, what is not

**Working and verified:** all five contracts, the ML-DSA-44/65/87 verifier, the guard policy, the CLI, the scanner, the web scanner and the web console. All of it was tested on testnet with real signatures, and nothing is mocked in the on-chain path.

**Limitations and simplifications:**
- **Only the account's own authorization is post-quantum.** The transaction envelope and the fee payer still use ed25519, as they do everywhere on Stellar today. Someone who breaks the fee payer's key can spend that fee payer's XLM, but cannot authorize anything for the LATTICE account. LATTICE also can't protect you from others' classical keys, such as the issuer of a token you hold.
- **A stolen everyday key can still spend the allowance.** That is by design: at most `limit` in any window, until the owner pulls lockdown. Set the allowance to what you could afford to lose.
- **Approvals cover a function with any arguments.** If you approve `withdraw(amount, to)`, a thief can choose `to`. Only approve functions that are harmless in the wrong hands, such as `vote`.
- **Token approvals always need ML-DSA.** A spender can draw on an approval at any later time, even during lockdown, so the everyday key can only revoke them. Approvals you grant with ML-DSA also outlive lockdown: revoke them if a spender is compromised.
- **Allowance accounting relies on standard token function names** (`transfer`, `approve`, `burn`, `transfer_from`, `burn_from`, SEP-41). A value-moving function with another name is an ordinary call, so it needs ML-DSA unless you approve it. Tokens without a configured limit have a limit of 0, i.e. every transfer needs ML-DSA.
- **Accounts using guard 1.0.0 must switch.** That version let unknown functions through (see [SECURITY.md](SECURITY.md)). Guards cannot be upgraded in place: with the ML-DSA key, remove the old policy and add the new guard. The scanner flags the old version.
- **The everyday key in the demo is a raw ed25519 key**, not a passkey/WebAuthn signer. LATTICE works with any OZ signer, including the OZ WebAuthn verifier, but only ed25519 is wired up and tested here.
- **The web console keeps keys in `localStorage`.** That is fine for a testnet demo and not acceptable for real funds. A production wallet would keep the ML-DSA seed offline or in hardware.
- **The ML-DSA key is stored as a commitment** (`sha256(pk)`), so every PQ signature also carries the 1,312–2,592-byte public key. That costs bandwidth, not security.
- **The guard protects the rules it is installed on.** An existing account that adopts LATTICE in place must also put the guard on (or remove) any other context rule that classical signers can satisfy alone. The scanner flags such rules.
- **Scanner scoring is heuristic.** It recognises classic accounts, Stellar Asset Contracts, OZ smart accounts and protocols with common admin views (`admin`, `owner`, `get_admin`, …). LATTICE verifiers and guards are recognised by their **wasm hash**, so a look-alike contract gets no credit. Upgradeability is read from the bytecode, not from function names. Anything the scanner cannot read or recognise is reported as unknown and never passes.
- **No third-party audit.** The code was reviewed internally (see [SECURITY.md](SECURITY.md)) but has not been audited by an outside firm. Don't put mainnet funds behind it yet.
- The web console uses the testnet friendbot, so it only works on testnet.

## Repository layout

```
contracts/          Soroban contracts (Rust) + integration tests
wasm/               compiled contracts (committed so judges don't need Rust)
sdk/                TypeScript SDK + `lattice` CLI + scanner
web/                Vite web app (scanner + interactive console)
deployments/        testnet contract IDs
scripts/build.sh    rebuild all wasm
```

## License

MIT
