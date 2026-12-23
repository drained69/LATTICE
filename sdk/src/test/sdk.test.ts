import { test } from "node:test";
import assert from "node:assert/strict";
import { Account, Address, Keypair, SorobanDataBuilder, xdr } from "@stellar/stellar-sdk";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  ClassicalKey,
  MlDsaKey,
  authDigest,
  authPayloadScVal,
  compareScVal,
  guardParamsScVal,
  addr,
  bytes,
  i128,
  keyCommitment,
  countInvocations,
  fromKeyFile,
  toKeyFile,
  newOwnerKeys,
  parseUnits,
  u32,
  LatticeClient,
} from "../index.js";
import { scValToNative } from "@stellar/stellar-sdk";

const C1 = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const C2 = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";

test("ML-DSA key commitment matches the Rust implementation (cross vector)", () => {
  const key = new MlDsaKey(44, new Uint8Array(32).fill(7));
  assert.equal(Buffer.from(key.keyData()).toString("hex"), "2c86c769d3b468de487eb9a09f242f7fa0b997a07ef4ded49627e7bf9539f28b62");
});

test("commitment is level || sha256(public key)", () => {
  const key = MlDsaKey.generate(65);
  const kd = key.keyData();
  assert.equal(kd.length, 33);
  assert.equal(kd[0], 65);
  assert.deepEqual(kd.slice(1), sha256(key.publicKey));
  assert.deepEqual(keyCommitment(65, key.publicKey), kd);
});

test("sigData is public key || signature and verifies only with the LATTICE context", () => {
  for (const level of [44, 65, 87] as const) {
    const key = MlDsaKey.generate(level);
    const msg = sha256(new TextEncoder().encode("payload"));
    const sd = key.sigData(msg);
    const lens = { 44: [1312, 2420], 65: [1952, 3309], 87: [2592, 4627] }[level];
    assert.equal(sd.length, lens[0] + lens[1]);
    assert.deepEqual(sd.slice(0, lens[0]), key.publicKey);
    assert.ok(key.verify(msg, sd));
    assert.ok(!key.verify(sha256(msg), sd));
  }
});

test("key files round-trip", () => {
  const keys = newOwnerKeys(44);
  const back = fromKeyFile(JSON.parse(JSON.stringify(toKeyFile(keys))));
  assert.deepEqual(back.pq.publicKey, keys.pq.publicKey);
  assert.equal(back.classical.keypair.publicKey(), keys.classical.keypair.publicKey());
});

test("classical key signs raw messages with ed25519", () => {
  const k = ClassicalKey.generate();
  const msg = new Uint8Array(32).fill(1);
  assert.ok(Keypair.fromPublicKey(k.keypair.publicKey()).verify(Buffer.from(msg), Buffer.from(k.sign(msg))));
});

test("AuthPayload encodes as a sorted map with sorted signers", () => {
  const sA = { kind: "external" as const, verifier: C2, keyData: new Uint8Array(32) };
  const sB = { kind: "external" as const, verifier: C1, keyData: new Uint8Array(33) };
  const v = authPayloadScVal([[sA, new Uint8Array([1])], [sB, new Uint8Array([2])]], [0]);
  assert.equal(v.type, "scvMap");
  const m = (v as Extract<xdr.ScVal, { type: "scvMap" }>).map!;
  assert.deepEqual(m.map((e) => scValToNative(e.key)), ["context_rule_ids", "signers"]);
  const signers = (m[1].val as Extract<xdr.ScVal, { type: "scvMap" }>).map!;
  for (let i = 1; i < signers.length; i++) assert.ok(compareScVal(signers[i - 1].key, signers[i].key) < 0);
});

test("guard params use the contract's field names", () => {
  const v = guardParamsScVal({ pqVerifier: C1, limits: { [C2]: 5n, [C1]: 7n }, windowSecs: 3600 });
  const native = scValToNative(v);
  assert.deepEqual(Object.keys(native).sort(), ["allowed_calls", "limits", "pq_verifier", "sensitive_fns", "window_secs"]);
  assert.equal(native.window_secs, 3600n);
  const v2 = guardParamsScVal({ pqVerifier: C1, limits: {}, windowSecs: 3600, allowedCalls: { [C2]: ["vote", "claim"] } });
  assert.deepEqual(scValToNative(v2).allowed_calls, { [C2]: ["vote", "claim"] });
});

test("i128 encodes negatives and large values", () => {
  for (const n of [0n, 1n, -1n, 10n ** 30n, -(10n ** 30n)]) assert.equal(scValToNative(i128(n)), n);
});

test("address ordering follows the host: accounts before contracts, then bytes", () => {
  const g = addr(Keypair.random().publicKey());
  assert.ok(compareScVal(g, addr(C1)) < 0);
  const [a, b] = [addr(C1), addr(C2)];
  assert.equal(Math.sign(compareScVal(a, b)), -Math.sign(compareScVal(b, a)));
  assert.ok(compareScVal(bytes(new Uint8Array([1])), bytes(new Uint8Array([1, 0]))) < 0);
});

test("auth digest binds the account", () => {
  const p = new Uint8Array(32).fill(3);
  assert.notDeepEqual(authDigest(C1, p, [0]), authDigest(C2, p, [0]));
  assert.notDeepEqual(authDigest(C1, p, [0]), authDigest(C1, p, [0, 0]));
});

test("countInvocations counts the whole tree", () => {
  const leaf = (n: string) =>
    new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({ contractAddress: Address.fromString(C1).toScAddress(), functionName: n, args: [] }),
      ),
      subInvocations: [],
    });
  const root = new xdr.SorobanAuthorizedInvocation({ function: leaf("a").function, subInvocations: [leaf("b"), leaf("c")] });
  assert.equal(countInvocations(root), 3);
});

test("amounts convert exactly or not at all", () => {
  assert.equal(parseUnits("1.5", 7), 15_000_000n);
  assert.equal(parseUnits("123456789012.1234567", 7), 1234567890121234567n);
  assert.equal(parseUnits("1.1", 18), 1_100_000_000_000_000_000n);
  assert.equal(parseUnits("2.50", 1), 25n);
  for (const bad of ["", "abc", "-1", "1e3", "0.00000001", "1.", "Infinity"]) assert.throws(() => parseUnits(bad, 7), bad);
});

test("a dishonest RPC server cannot choose what the owner signs", async () => {
  const cl = new LatticeClient({ feePayer: Keypair.random() });
  const keys = newOwnerKeys(44);
  const call = (functionName: string, subInvocations: xdr.SorobanAuthorizedInvocation[] = []) =>
    new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({ contractAddress: new Address(C2).toScAddress(), functionName, args: [u32(5)] }),
      ),
      subInvocations,
    });
  // Runs set_fee against a server that asks for `root` to be signed, and
  // reports whether a signature left the client.
  const signs = async (root: xdr.SorobanAuthorizedInvocation, approveExtra?: (c: string[]) => boolean) => {
    let sims = 0;
    const entry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({ address: new Address(C1).toScAddress(), nonce: 1n, signatureExpirationLedger: 0, signature: xdr.ScVal.scvVoid() }),
      ),
      rootInvocation: root,
    });
    Object.assign(cl.rpc, {
      getAccount: async () => new Account(cl.feePayer.publicKey(), "1"),
      simulateTransaction: async () => {
        if (sims++) return { _parsed: true, latestLedger: 1, events: [], error: "stop here" };
        return { _parsed: true, latestLedger: 1, transactionData: new SorobanDataBuilder(), minResourceFee: "1", events: [], result: { auth: [entry], retval: xdr.ScVal.scvVoid() } };
      },
    });
    const deployments = { network: "testnet", wasmHashes: {}, pqVerifier: C1, edVerifier: C1, guard: C1 };
    await assert.rejects(cl.invokeAsAccount({ account: C1, keys, deployments, contract: C2, method: "set_fee", args: [u32(5)], sign: "both", approveExtra }));
    return sims > 1;
  };
  assert.equal(await signs(call("set_fee")), true);
  assert.equal(await signs(call("set_admin")), false);
  assert.equal(await signs(call("set_fee", [call("transfer")])), false);
  let seen: string[] = [];
  assert.equal(await signs(call("set_fee", [call("transfer")]), (c) => ((seen = c), true)), true);
  assert.deepEqual(seen, [`${C2}.transfer(5)`]);
});

test("an RPC server that lags behind is asked again", async () => {
  const cl = new LatticeClient({ feePayer: Keypair.random() });
  Object.assign(cl, { seen: { ledger: 10, sequence: 7n } });
  let sims = 0;
  let reads = 0;
  Object.assign(cl.rpc, {
    // The first answer comes from a server that has not seen ledger 10 yet.
    simulateTransaction: async () =>
      sims++
        ? { _parsed: true, latestLedger: 10, transactionData: new SorobanDataBuilder(), minResourceFee: "1", events: [], result: { auth: [], retval: u32(2) } }
        : { _parsed: true, latestLedger: 9, events: [], error: "HostError: Error(Storage, MissingValue)" },
    getAccount: async () => new Account(cl.feePayer.publicKey(), reads++ ? "7" : "6"),
  });
  assert.equal(await cl.view(C1, "version"), 2);
  assert.equal(sims, 2);
  await assert.rejects(cl.deployContract("00".repeat(32)));
  assert.equal(reads, 2);
});
