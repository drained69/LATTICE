/**
 * The scanner must never give a passing grade (75+) to something it could not
 * verify. These tests run it against a fake network.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { Asset, xdr } from "@stellar/stellar-sdk";
import {
  NETWORKS,
  OUTDATED_GUARD_HASHES,
  Scanner,
  addr,
  bytes,
  canReplaceOwnCode,
  fromHex,
  guardParamsScVal,
  struct,
  sym,
  u32,
  vec,
  type LatticeClient,
} from "../index.js";
import { readWasm } from "../node.js";

const TARGET = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const VERIFIER = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
const POLICY = "CDDMIV4QAIZKKKLETRJG7IQEA3SLMOPXXG32MK7LQ43ADORJSHSFPRXC";
const ADMIN = "CAZVNCJVBEFRRJOGNWIMRGDZKAECOOMY74BFRH2TU6ZSBB55SGGU45GE";
const HASH = { verifier: "aa".repeat(32), guard: "bb".repeat(32), account: "cc".repeat(32), other: "dd".repeat(32) };
const PASS = 75;

interface Fake {
  hashes?: Record<string, string>;
  assets?: string[];
  wasm?: Record<string, Uint8Array>;
  views?: Record<string, xdr.ScVal>;
}

function scanner(f: Fake): Scanner {
  const net = NETWORKS.testnet;
  const client = {
    net,
    nativeAssetContract: () => Asset.native().contractId(net.passphrase),
    tryViewRaw: async (id: string, method: string) => f.views?.[`${id}.${method}`],
    rpc: {
      getContractWasmByContractId: async (id: string) => {
        const w = f.wasm?.[id];
        if (!w) throw new Error("RPC unavailable");
        return w;
      },
    },
  } as unknown as LatticeClient;
  const s = new Scanner(client, {
    wasmHashes: { lattice_verifier: HASH.verifier, lattice_guard: HASH.guard, lattice_account: HASH.account },
  });
  (s as unknown as { instanceOf: unknown }).instanceOf = async (id: string) => {
    if (f.assets?.includes(id)) return { executable: { type: "contractExecutableStellarAsset" }, storage: [] };
    const wasmHash = { value: fromHex(f.hashes?.[id] ?? HASH.other) };
    return { executable: { type: "contractExecutableWasm", wasmHash }, storage: [] };
  };
  return s;
}

/** An account with an ed25519 and an ML-DSA signer on one rule. */
function account(policies: string[], hashes: Record<string, string> = {}, pqKeys = 1): Fake {
  const keyData = new Uint8Array(33);
  keyData[0] = 44;
  return {
    hashes: { [TARGET]: HASH.account, [VERIFIER]: HASH.verifier, ...hashes },
    wasm: { [TARGET]: readWasm("lattice_account") },
    views: {
      [`${TARGET}.get_context_rules_count`]: u32(1),
      [`${TARGET}.get_context_rule`]: struct({
        id: u32(0),
        name: xdr.ScVal.scvString("owner"),
        policies: vec(policies.map(addr)),
        signers: vec([
          vec([sym("External"), addr(ADMIN), bytes(new Uint8Array(32))]),
          ...Array.from({ length: pqKeys }, () => vec([sym("External"), addr(VERIFIER), bytes(keyData)])),
        ]),
      }),
      [`${POLICY}.config`]: guardParamsScVal({ pqVerifier: VERIFIER, limits: { [ADMIN]: 5n }, windowSecs: 3600, allowedCalls: { [ADMIN]: ["vote"] } }),
    },
  };
}

test("upgradeability is read from the bytecode", async () => {
  assert.equal(await canReplaceOwnCode(readWasm("demo_protocol")), true);
  assert.equal(await canReplaceOwnCode(readWasm("ed25519_verifier")), false);
  // (module (import "l" "6" (func))): no function called "upgrade" anywhere.
  const importing = (name: string) =>
    new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 2, 7, 1, 1, 108, 1, name.charCodeAt(0), 0, 0]);
  assert.equal(await canReplaceOwnCode(importing("6")), true);
  assert.equal(await canReplaceOwnCode(importing("j")), true);
  assert.equal(await canReplaceOwnCode(importing("0")), false);
});

test("a contract whose code cannot be read is unknown, not safe", async () => {
  const r = await scanner({}).scan(TARGET);
  assert.ok(r.score < PASS);
  assert.match(r.verdict, /Unknown/);
});

test("an upgradeable contract without a visible admin does not pass", async () => {
  const r = await scanner({ wasm: { [TARGET]: readWasm("demo_protocol") } }).scan(TARGET);
  assert.ok(r.score < PASS);
  assert.ok(r.findings.some((f) => f.title === "Admin not found"));
});

test("a fixed contract without an admin passes", async () => {
  const r = await scanner({ wasm: { [TARGET]: readWasm("ed25519_verifier") } }).scan(TARGET);
  assert.equal(r.score, 85);
});

test("an admin contract with no visible owner is not a safe admin", async () => {
  const r = await scanner({
    wasm: { [TARGET]: readWasm("demo_protocol"), [ADMIN]: readWasm("ed25519_verifier") },
    views: { [`${TARGET}.admin`]: addr(ADMIN) },
  }).scan(TARGET);
  assert.ok(r.score < PASS);
  assert.equal(r.controllers[0].quantumSafe, false);
});

test("only the native asset may have no admin", async () => {
  const native = Asset.native().contractId(NETWORKS.testnet.passphrase);
  assert.equal((await scanner({ assets: [native] }).scan(native)).score, 100);
  const usdc = VERIFIER;
  assert.ok((await scanner({ assets: [usdc] }).scan(usdc)).score < PASS);
});

test("an account with the LATTICE guard gets an A", async () => {
  const r = await scanner(account([POLICY], { [POLICY]: HASH.guard })).scan(TARGET);
  assert.equal(r.grade, "A");
  assert.ok(r.findings.some((f) => f.detail.includes("move 1 token(s)") && f.detail.includes("call 1 approved")));
});

test("a protocol whose admin is a LATTICE account gets an A", async () => {
  const proto = "CC3H6HZTCOYF7BT6KR6E6PSFDTKJ2PMRRJWSASIVFE2U3EKJTVZMMCBZ";
  const f = account([POLICY], { [POLICY]: HASH.guard });
  f.wasm![proto] = readWasm("demo_protocol");
  f.views![`${proto}.admin`] = addr(TARGET);
  assert.equal((await scanner(f).scan(proto)).grade, "A");
});

test("an unrecognised policy may not require the ML-DSA signer", async () => {
  const r = await scanner(account([POLICY])).scan(TARGET);
  assert.ok(r.score < PASS);
  assert.equal(r.controllers[0].quantumSafe, false);
});

test("without policies every signer must sign, so the ML-DSA signer is enforced", async () => {
  const r = await scanner(account([])).scan(TARGET);
  assert.ok(r.score >= PASS);
});

test("the outdated guard is flagged even if deployments still name it", async () => {
  const [old] = OUTDATED_GUARD_HASHES;
  const r = await scanner(account([POLICY], { [POLICY]: old })).scan(TARGET);
  assert.ok(r.score < PASS);
  assert.ok(r.findings.some((f) => f.title === "Outdated LATTICE guard"));
});

test("unreviewed account code does not pass", async () => {
  const r = await scanner(account([POLICY], { [POLICY]: HASH.guard, [TARGET]: HASH.other })).scan(TARGET);
  assert.ok(r.score < PASS);
  assert.ok(r.findings.some((f) => f.title === "Account code not verified"));
});

test("an account nobody can sign for is locked, not vulnerable", async () => {
  const G = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
  const realFetch = globalThis.fetch;
  const withWeight = async (weight: number) => {
    globalThis.fetch = (async () =>
      Response.json({ signers: [{ key: G, weight, type: "ed25519_public_key" }], thresholds: {}, balances: [] })) as typeof fetch;
    try {
      return (await scanner({}).scan(G)).score;
    } finally {
      globalThis.fetch = realFetch;
    }
  };
  assert.ok((await withWeight(0)) >= PASS);
  assert.ok((await withWeight(1)) < PASS);
});

test("a missing backup key is pointed out, without failing the account", async () => {
  const one = await scanner(account([POLICY], { [POLICY]: HASH.guard })).scan(TARGET);
  const two = await scanner(account([POLICY], { [POLICY]: HASH.guard }, 2)).scan(TARGET);
  assert.ok(one.findings.some((f) => f.title === "No backup ML-DSA key"));
  assert.ok(two.findings.some((f) => f.title === "2 ML-DSA keys"));
  assert.equal(one.score, two.score);
});
