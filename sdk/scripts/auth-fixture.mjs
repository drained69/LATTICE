/**
 * Writes contracts/integration-tests/fixtures/sdk_auth.txt: account arguments
 * and signed auth entries made by the SDK, which the Rust end-to-end tests run
 * against the real contracts. Run it (after `npm run build`) when the SDK's
 * encoding or signing changes. The keys are fixed test keys.
 */
import { writeFileSync } from "node:fs";
import { Address, Keypair, StrKey, hash, xdr } from "@stellar/stellar-sdk";
import { ClassicalKey, LatticeClient, MlDsaKey, addr, bytes, sym, toHex, u32, vec } from "../dist/index.js";
import { readWasm, repoRoot } from "../dist/node.js";

const id = (n) => StrKey.encodeContract(Buffer.alloc(32, n));
const d = { network: "testnet", wasmHashes: {}, pqVerifier: id(1), edVerifier: id(2), guard: id(3) };
const account = id(4), protocol = id(5), token = id(6);
const keys = {
  classical: new ClassicalKey(Keypair.fromRawEd25519Seed(Buffer.alloc(32, 7))),
  pq: new MlDsaKey(65, new Uint8Array(32).fill(8)),
};
const client = new LatticeClient({ network: "testnet", feePayer: keys.classical.keypair });

let nonce = 1n;
function signed(contract, functionName, args, mode) {
  const contractFn = new xdr.InvokeContractArgs({ contractAddress: new Address(contract).toScAddress(), functionName, args });
  const entry = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
      new xdr.SorobanAddressCredentials({ address: new Address(account).toScAddress(), nonce: nonce++, signatureExpirationLedger: 0, signature: xdr.ScVal.scvVoid() }),
    ),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(contractFn),
      subInvocations: [],
    }),
  });
  return client.signAccountEntry(entry, 1000, account, keys, client.signersFor(keys, d), mode);
}

const [signers, policies] = client.accountArgs(keys, d, { limits: { [token]: 1_000n }, windowSecs: 86_400, allowedCalls: { [token]: ["vote", "claim"] } });
const approveArgs = vec([addr(account), u32(0), addr(protocol), vec([sym("set_fee")])]);
const v2 = bytes(hash(readWasm("demo_protocol_v2")));
const values = {
  signers,
  policies,
  approve_set_fee_args: approveArgs,
  set_fee_unapproved_classical: signed(protocol, "set_fee", [u32(40)], "classical"),
  approve_set_fee_both: signed(account, "execute", [addr(d.guard), sym("set_allowed_calls"), approveArgs], "both"),
  set_fee_classical: signed(protocol, "set_fee", [u32(40)], "classical"),
  upgrade_classical: signed(protocol, "upgrade", [v2], "classical"),
  upgrade_pq: signed(protocol, "upgrade", [v2], "pq"),
};
const lines = [
  ...Object.entries({ pqVerifier: d.pqVerifier, edVerifier: d.edVerifier, guard: d.guard, account, protocol }),
  ...Object.entries(values).map(([k, v]) => [k, toHex(v.toXDR())]),
].map((kv) => kv.join(" "));
writeFileSync(`${repoRoot()}/contracts/integration-tests/fixtures/sdk_auth.txt`, lines.join("\n") + "\n");
