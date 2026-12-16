# LATTICE

**Post-quantum security for Stellar smart accounts.** You keep signing everyday transactions with the key you already use. An ML-DSA (FIPS 204) key, checked on-chain by the Protocol 30 host functions, is required for anything that could ruin you: upgrading a contract, handing over admin rights, changing your own signers, or moving more than your daily allowance.

If your everyday key is phished, leaked or someday broken by a quantum computer, the thief can spend at most your allowance. They cannot drain the account, take over the protocols it administers, or remove LATTICE.

> Built for **Stellar Hacks: Full Orbit** on Protocol 30 "Bell" (soroban-sdk 30.0.0, Stellar CLI 30.0.1, JS SDK 17.x). It is live on testnet; the contract IDs and transaction hashes are listed below.

---

## Why

- **Admin keys are the weakest point in Soroban DeFi.** Most protocol hacks don't break the math; they use a stolen admin key to call `upgrade` or `set_admin`. A single ed25519 key should not be able to replace the code that holds everyone's funds.
- **Quantum risk is real for long-lived keys.** Every ed25519 public key on the ledger is exposed today, and attackers can "harvest now, decrypt later". Protocol 30 added `ml_dsa_44/65/87_verify`, so post-quantum signatures can be checked on-chain. Without a product around them, though, nobody uses them.
- **Pure post-quantum is too heavy for daily use.** An ML-DSA-44 signature is 2,420 bytes and costs about 1.7M CPU instructions to verify. LATTICE asks for it only when the stakes are high, so everyday payments stay as cheap as they are today.

## Who it is for

1. **Protocol teams and DAOs.** Put the protocol's admin or upgrade rights behind a LATTICE account. Routine operations (fees, parameters) still go through with the ops key; upgrades and admin transfers need the ML-DSA key, which stays offline.
2. **Treasuries and high-value wallets.** Daily spending stays easy, large transfers need the cold post-quantum key, and the hot key can pull a lockdown if something feels wrong.
3. **Wallets and smart-account builders.** LATTICE is a drop-in signer verifier plus policy for OpenZeppelin `stellar-accounts`, so an existing OZ smart account can add it without redeploying (see the e2e test `existing_account_upgrades_to_lattice_without_redeploying`).
4. **Everyone who wants to know their exposure.** The **Quantum Readiness Scanner** grades any Stellar address (G-account, token, protocol, smart account) on who can control it and whether a quantum or stolen-key attacker could take it.

---

## What is in the repo

| Component | Path | What it does |
|---|---|---|
| `lattice-verifier` | `contracts/lattice-verifier` | Stateless ML-DSA verifier for OZ smart accounts. The key data is 33 bytes, `level ‖ sha256(pk)`, a commitment that fits OZ's 256-byte limit on external keys. The signature data is `pk ‖ sig`. It checks the commitment, then calls `ml_dsa_{44,65,87}_verify` with the FIPS 204 context `"stellar-lattice-v1"`. |
| `lattice-guard` | `contracts/lattice-guard` | An OZ policy contract. It decides, per call, whether the classical signer alone is enough or the ML-DSA signer is required. It enforces a per-token allowance per time window (default 24 h), a list of 19 always-sensitive functions (`upgrade`, `set_admin`, `transfer_ownership`, `mint`, `clawback`, `grant_role`, …) plus custom ones, self-protection (the account's own config and the guard can never be changed classically), lockdown, and an optional strict allowlist. |
| `lattice-account` | `contracts/lattice-account` | An OpenZeppelin `stellar-accounts` 0.8 smart account (`SmartAccount` + `ExecutionEntryPoint`) used for the demo. Any OZ account works. |
| `ed25519-verifier` | `contracts/ed25519-verifier` | The everyday-key verifier (a raw ed25519 signature over the auth digest). |
| `demo-protocol` | `contracts/demo-protocol` | A small upgradeable protocol (`set_fee`, `upgrade`, `set_admin`) used to show admin-key protection. |
| integration tests | `contracts/integration-tests` | 13 end-to-end tests with **real** ed25519 and ML-DSA signatures and no mocked auth. |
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
  token transfer/approve/burn ........................... allow while it fits the allowance, then deny
  anything else ......................................... allow  (deny if strict allowlist is set)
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
node sdk/dist/cli.js lockdown --from alice                         # panic button (everyday key)
node sdk/dist/cli.js unlock --from alice                           # ML-DSA
node sdk/dist/cli.js limit xlm 250 --from alice                    # change the allowance (ML-DSA)
node sdk/dist/cli.js scan <address> [--json]
```

Other options: `create --window <seconds>` (allowance window) and `create --strict <C…,C…>` (strict allowlist). Add `--network mainnet|local` to any command.

### Tests

```bash
npm test   # cargo test --workspace (45 tests) + SDK tests (11)
```

- `lattice-verifier`: 10 tests, including a cross-implementation vector (the key from seed `[7;32]` gives the same key data in Rust and TypeScript) and a cost report.
- `lattice-guard`: 22 policy unit tests.
- `integration-tests`: 13 end-to-end tests with real signatures: everyday payments, an over-limit payment, a stolen key trying to upgrade, an attacker's own ML-DSA key, signer tampering, lockdown, limit changes, replay, and an existing account adopting LATTICE in place.
- SDK: 11 tests (XDR map ordering, auth digest, ML-DSA vectors, key files).

To rebuild the wasm: `./scripts/build.sh` (Stellar CLI 30.0.1, Rust with `wasm32v1-none`).

---

## Live on testnet

Shared contracts (`deployments/testnet.json`):

| Contract | ID |
|---|---|
| lattice-verifier (ML-DSA) | [`CDZTBRPQWB2LBT6CGLKJEIEGT2EQQLIA4OFGKHFYKQ5AN45GGNO2KXKA`](https://stellar.expert/explorer/testnet/contract/CDZTBRPQWB2LBT6CGLKJEIEGT2EQQLIA4OFGKHFYKQ5AN45GGNO2KXKA) |
| ed25519-verifier | [`CAYPMBR65E3MF3SEGZRKXZISOV3OMTQMPWY2KFRUCZAA6VH56UAUSNTY`](https://stellar.expert/explorer/testnet/contract/CAYPMBR65E3MF3SEGZRKXZISOV3OMTQMPWY2KFRUCZAA6VH56UAUSNTY) |
| lattice-guard | [`CACEB4FSIYUW7BRWMHGCOLWYQZSQVKYATFTV3CG5X4OJQJTWJWXF6WPX`](https://stellar.expert/explorer/testnet/contract/CACEB4FSIYUW7BRWMHGCOLWYQZSQVKYATFTV3CG5X4OJQJTWJWXF6WPX) |
| demo LATTICE account | [`CALLGIVOQOYPKNQZ44CEFUPBLIU3UX56ERMC3L6KVSXDGF5QJO3WQRJY`](https://stellar.expert/explorer/testnet/contract/CALLGIVOQOYPKNQZ44CEFUPBLIU3UX56ERMC3L6KVSXDGF5QJO3WQRJY) |
| demo protocol (admin = demo account) | [`CAGQWP6IVEZWFW6GEKIIODMC7RUZDPQRC55SH2NV7SYJ3ZMOXKGQKNPZ`](https://stellar.expert/explorer/testnet/contract/CAGQWP6IVEZWFW6GEKIIODMC7RUZDPQRC55SH2NV7SYJ3ZMOXKGQKNPZ) |

Transactions from the recorded demo run (2026-12-16):

| Step | Tx |
|---|---|
| Deploy the LATTICE account | [`79fe8366…`](https://stellar.expert/explorer/testnet/tx/79fe83669c989b57cabaf51fe6137897f775314b09a0375ad8a07670fc1aeff5) |
| Pay 25 XLM with the everyday key (allowed) | [`8c751544…`](https://stellar.expert/explorer/testnet/tx/8c7515444ba210359587152e4244fbcb16834b37a18a0316073fbbef383fac74) |
| Lockdown with the everyday key | [`9f4bb3fa…`](https://stellar.expert/explorer/testnet/tx/9f4bb3fa5bafb284021270b1a84498ae21d69261f6f3a23ae17554d21b8a96bc) |
| Upgrade the protocol to v2, signed with ML-DSA | [`1d737d0f…`](https://stellar.expert/explorer/testnet/tx/1d737d0fd39458790ca153b6a7561587343dcce6ba01029badfe375b91354f9d) |
| Move 500 XLM, signed with ML-DSA | [`9f628c1f…`](https://stellar.expert/explorer/testnet/tx/9f628c1fbf054f8d91226c1f13fb80ec902f53fa033c56fcc4d71b20562efc69) |

The blocked attacks (900 XLM drain, malicious upgrade, `set_admin`, `remove_policy`, a payment during lockdown) fail in simulation and never reach the ledger, so they have no hash. Run `npm run demo` to see them rejected, or replay them in the web console.

Measured cost (Rust test env, Protocol 30 budget): ML-DSA-44 verify ≈ 1.67M CPU instructions, ML-DSA-65 ≈ 2.67M, ML-DSA-87 ≈ 4.30M. A full PQ-guarded protocol upgrade through the account ≈ 5.4M, well under the 100M per-transaction limit.

---

## Honest status: what is finished, what is not

**Working and verified:** all five contracts, the ML-DSA-44/65/87 verifier, the guard policy, the CLI, the scanner, the web scanner and the web console. All of it was tested on testnet with real signatures, and nothing is mocked in the on-chain path.

**Limitations and simplifications:**
- **Fixed allowance window, not a rolling one.** The allowance resets at the end of a fixed window (default 24 h) that starts with the first spend. A thief could spend one allowance just before a reset and another just after.
- **Allowance accounting relies on standard token function names** (`transfer`, `approve`, `burn`, `transfer_from`, `burn_from`, SEP-41). A non-standard token whose value-moving function has another name is treated as "other contract". Use strict mode (`classical_allowlist`) or add the function to the sensitive list to cover it. Tokens without a configured limit have a limit of 0, i.e. every transfer needs ML-DSA.
- **The everyday key in the demo is a raw ed25519 key**, not a passkey/WebAuthn signer. LATTICE works with any OZ signer, including the OZ WebAuthn verifier, but only ed25519 is wired up and tested here.
- **The web console keeps keys in `localStorage`.** That is fine for a testnet demo and not acceptable for real funds. A production wallet would keep the ML-DSA seed offline or in hardware.
- **The ML-DSA key is stored as a commitment** (`sha256(pk)`), so every PQ signature also carries the 1,312–2,592-byte public key. That costs bandwidth, not security.
- **Scanner scoring is heuristic.** It recognises classic accounts, Stellar Asset Contracts, OZ smart accounts (with or without LATTICE) and protocols with common admin views (`admin`, `owner`, `get_admin`, …). Contracts with unusual access control get a conservative score and an "unknown" finding.
- **Not audited.** This is hackathon code. Don't put mainnet funds behind it yet.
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
