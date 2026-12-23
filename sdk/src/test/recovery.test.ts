import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair } from "@stellar/stellar-sdk";
import { LatticeClient, MlDsaKey, fromBackupFile, newOwnerKeys, signerScVal, toBackupFile, type OwnerKeys, type SignerSpec } from "../index.js";

const ACCOUNT = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const PQ = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
const ED = "CC3H6HZTCOYF7BT6KR6E6PSFDTKJ2PMRRJWSASIVFE2U3EKJTVZMMCBZ";
const deployments = { network: "testnet", wasmHashes: {}, pqVerifier: PQ, edVerifier: ED, guard: ED };

/** A client whose account keeps its keys in memory. `failAt` makes the nth change fail. */
function fakeAccount(owner: OwnerKeys, failAt = Infinity) {
  const cl = new LatticeClient({ feePayer: Keypair.random() });
  const specs = cl.signersFor(owner, deployments);
  let next = 2;
  const keys = [{ id: 0, spec: specs.classical }, { id: 1, spec: specs.pq }];
  const state = { failAt, calls: [] as string[], signedBy: new Set<MlDsaKey>() };
  Object.assign(cl, {
    view: async () => ({
      signers: keys.map((k) => { const s = k.spec as Extract<SignerSpec, { kind: "external" }>; return ["External", s.verifier, s.keyData]; }),
      signer_ids: keys.map((k) => k.id),
    }),
    invokeAsAccount: async (p: Parameters<LatticeClient["invokeAsAccount"]>[0]) => {
      if (state.calls.length + 1 === state.failAt) throw new Error("network down");
      assert.equal(p.contract, ACCOUNT);
      assert.equal(p.sign, "pq");
      const arg = p.args[1];
      if (p.method === "add_signer") {
        const all = [...added, specs.classical, specs.pq];
        keys.push({ id: next++, spec: all.find((s) => signerScVal(s).toXDR("base64") === arg.toXDR("base64"))! });
      } else {
        keys.splice(keys.findIndex((k) => k.id === (arg as { u32: number }).u32), 1);
      }
      state.calls.push(p.method);
      state.signedBy.add(p.keys.pq);
      return { hash: "", explorerUrl: "" };
    },
  });
  const added: SignerSpec[] = [];
  /** Tells the fake which keys may be added, to turn arguments back into signers. */
  const expect = (k: OwnerKeys) => { const s = cl.signersFor(k, deployments); added.push(s.classical, s.pq); };
  return { cl, keys, state, expect };
}

const pqOnly = (pq: MlDsaKey): OwnerKeys => ({ ...newOwnerKeys(), pq });

test("backup files round-trip and other files are refused", () => {
  const key = MlDsaKey.generate(65);
  const back = fromBackupFile(JSON.parse(JSON.stringify(toBackupFile(key, "testnet", ACCOUNT))));
  assert.deepEqual(back.keyData(), key.keyData());
  assert.throws(() => fromBackupFile({} as never), /not a LATTICE backup/);
});

test("recovery puts the new keys in before removing the lost ones", async () => {
  const [owner, newKeys, backup] = [newOwnerKeys(), newOwnerKeys(), MlDsaKey.generate()];
  const { cl, keys, state, expect } = fakeAccount(owner);
  expect(pqOnly(backup));
  expect(newKeys);
  await cl.addBackupKey({ account: ACCOUNT, keys: owner, deployments, backup });
  assert.equal(await cl.addBackupKey({ account: ACCOUNT, keys: owner, deployments, backup }), undefined);
  state.calls.length = 0;
  state.signedBy.clear();
  await cl.recoverAccount({ account: ACCOUNT, backup, newKeys, deployments });
  assert.deepEqual(state.calls, ["add_signer", "add_signer", "remove_signer", "remove_signer"]);
  assert.deepEqual([...state.signedBy], [backup]);
  const { classical, pq } = cl.signersFor(newKeys, deployments);
  assert.deepEqual(keys.map((k) => k.spec), [cl.signersFor(pqOnly(backup), deployments).pq, pq, classical]);
});

test("an interrupted recovery can be finished by running it again", async () => {
  for (const failAt of [2, 3, 4, 5]) {
    const [owner, newKeys, backup] = [newOwnerKeys(), newOwnerKeys(), MlDsaKey.generate()];
    const { cl, keys, state, expect } = fakeAccount(owner, failAt);
    expect(pqOnly(backup));
    expect(newKeys);
    await cl.addBackupKey({ account: ACCOUNT, keys: owner, deployments, backup });
    const p = { account: ACCOUNT, backup, newKeys, deployments };
    await assert.rejects(cl.recoverAccount(p), /network down/);
    state.failAt = Infinity;
    await cl.recoverAccount(p);
    assert.equal(keys.length, 3);
    assert.equal(state.calls.length, 5);
  }
});

test("an unregistered backup cannot recover, and the last ML-DSA key cannot be removed", async () => {
  const owner = newOwnerKeys();
  const { cl, state, expect } = fakeAccount(owner);
  const backup = MlDsaKey.generate();
  await assert.rejects(cl.recoverAccount({ account: ACCOUNT, backup, newKeys: newOwnerKeys(), deployments }), /not registered/);
  const remove = (id: number) => cl.removeSigner({ account: ACCOUNT, keys: owner, deployments, id });
  await assert.rejects(remove(1), /only ML-DSA key/);
  expect(pqOnly(backup));
  await cl.addBackupKey({ account: ACCOUNT, keys: owner, deployments, backup });
  await assert.rejects(remove(1), /signs the removal/);
  await remove(2);
  assert.deepEqual(state.calls, ["add_signer", "remove_signer"]);
});
