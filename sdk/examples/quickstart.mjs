// Creates a LATTICE account on testnet, pays from it, and shows what a stolen
// everyday key cannot do. Run it with: node sdk/examples/quickstart.mjs
import { Keypair, Networks, Asset } from "@stellar/stellar-sdk";
import { LatticeClient, addr, i128, newOwnerKeys } from "lattice-sdk";
import { loadDeployments } from "lattice-sdk/node";

const XLM = 10_000_000n; // 1 XLM in stroops
const xlm = Asset.native().contractId(Networks.TESTNET);
const deployments = loadDeployments("testnet");

const feePayer = Keypair.random();
const client = new LatticeClient({ network: "testnet", feePayer });
await client.ensureFunded(feePayer.publicKey()); // friendbot

// An everyday ed25519 key, plus an ML-DSA-44 key to keep offline.
const keys = newOwnerKeys(44);
const { contractId: account } = await client.createAccount(keys, deployments, {
  limits: { [xlm]: 100n * XLM }, // the everyday key may spend 100 XLM...
  windowSecs: 86_400, // ...in any 24 hours
});
await client.sendFromFeePayer(account, 1_000n * XLM);

const pay = (amount, sign) =>
  client.invokeAsAccount({
    account, keys, deployments, sign,
    contract: xlm, method: "transfer",
    args: [addr(account), addr(feePayer.publicKey()), i128(amount)],
  });

console.log("25 XLM, everyday key:", (await pay(25n * XLM, "classical")).explorerUrl);
await pay(500n * XLM, "classical").catch((e) => console.log("500 XLM, everyday key:", e.message));
console.log("500 XLM, both keys:", (await pay(500n * XLM, "both")).explorerUrl);
