# AGENTS.md

Instructions for agents and judges who want to run LATTICE.

## One command to start the demo

```bash
npm run setup && npm run demo
```

`npm run demo` runs the full scripted demo on Stellar **testnet**:
- It creates a throwaway fee payer, funded by friendbot.
- It deploys a LATTICE account and a demo protocol.
- It runs everyday payments, an attacker with the stolen everyday key (every attack is blocked), lockdown, an upgrade with the post-quantum (ML-DSA) key, and recovery with a backup key after both keys are lost.
- It finishes with a quantum readiness scan.

It takes 2 to 4 minutes, depending on testnet, and needs internet access to `soroban-testnet.stellar.org`, `horizon-testnet.stellar.org` and `friendbot.stellar.org`.

Web app (scanner + interactive console): https://lattice-stellar.vercel.app, or `npm run web` and open http://localhost:5173.

## Setup

| Need | Version | Required for |
|---|---|---|
| Node.js | 22.12+ | SDK, CLI, demo, web app |
| Rust + `wasm32v1-none` target | 1.97.0 (pinned in `rust-toolchain.toml`) | only to rebuild the contracts / run Rust tests |
| Stellar CLI | 30.0.1 | only to rebuild the contracts (`./scripts/build.sh`) |

The compiled wasm is committed in `wasm/` and the testnet contract IDs are in `deployments/testnet.json`, so you don't need Rust to run the demo or the web app.

```bash
npm run setup            # npm ci + build in sdk/, npm ci in web/
npm test                 # cargo test --workspace (57 tests) + SDK tests (36)
./scripts/build.sh       # rebuild wasm/ (optional)
npm run web:build        # type-check + production build of the web app
```

## Environment variables

None are required, and no secrets are needed.

| Variable | Default | Notes |
|---|---|---|
| `LATTICE_NETWORK` | `testnet` | `testnet`, `mainnet` or `local` |
| `LATTICE_RPC_URL` | network default | Soroban RPC override |
| `LATTICE_HORIZON_URL` | network default | Horizon override |
| `LATTICE_FEE_PAYER_SECRET` | unset | Use your own fee payer. Without it, the CLI creates one in `.lattice/fee-payer.json` (gitignored, mode 0600) and funds it with friendbot. |
| `LATTICE_HOME` | `.lattice/` in the current folder | Where the CLI keeps keys and account records. |
| `NODE_USE_ENV_PROXY` | unset | Set to `1` only if your network forces an HTTP(S) proxy, so that Node's `fetch` uses it. |

## Where things are

- `contracts/lattice-verifier`: the ML-DSA verifier (Protocol 30 host functions).
- `contracts/lattice-guard`: the policy that decides when ML-DSA is required.
- `contracts/integration-tests/tests/e2e.rs`: end-to-end behaviour with real signatures; the best place to read what the system guarantees.
- `sdk/src/client.ts`: transaction building, smart-account signing, backup and recovery.
- `sdk/src/auth.ts`: checks what the RPC server asks the owner to sign.
- `sdk/src/scan.ts`: the Quantum Readiness Scanner.
- `sdk/src/cli/commands/`: the `lattice` CLI, one file per group of commands; `demo.ts` is the demo script.
- `sdk/examples/quickstart.mjs`: a short, runnable SDK example.
- `web/src/scanner.ts` and `web/src/console.ts`: the two halves of the web app.

## Conventions

- Contracts use soroban-sdk 30.0.0. The exception is `lattice-account`, which uses 28.0.0 because OpenZeppelin `stellar-accounts` 0.8.0 requires it. Contracts call each other only through the wasm ABI, so mixing versions is safe.
- Never commit anything under `.lattice/`: it holds keys.
- After changing a contract, run `./scripts/build.sh` and commit the updated `wasm/`. Builds are reproducible with the pinned Rust version and Stellar CLI 30.0.1; other versions change the wasm hashes the scanner relies on.
- After changing how the SDK encodes or signs, run `node sdk/scripts/auth-fixture.mjs` and commit the fixture, then run the Rust tests.
