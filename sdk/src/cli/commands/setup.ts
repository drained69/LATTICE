/** `keygen`, `init` and `create`: everything needed to get an account. */
import type { Command } from "commander";
import { hasOutdatedGuard } from "../../client.js";
import { newOwnerKeys, type MlDsaLevel } from "../../keys.js";
import { loadDeployments, readWasm, saveDeployments } from "../../node.js";
import { checkWindow } from "../../scval.js";
import { levelOption, parseAllowedCalls, toStroops } from "../args.js";
import { client, connect } from "../context.js";
import { info, link, ok, run, step } from "../output.js";
import { accounts, loadKeys, saveAccount, saveKeys } from "../state.js";

export function setupCommands(program: Command): void {
  program
    .command("keygen")
    .description("Create an owner key pair: an everyday ed25519 key and a post-quantum ML-DSA key")
    .option("--name <name>", "key name", "owner")
    .addOption(levelOption())
    .action((o) =>
      run(async () => {
        const keys = newOwnerKeys(Number(o.level) as MlDsaLevel);
        const p = saveKeys(o.name, keys);
        ok(`Created keys "${o.name}" → ${p}`);
        info(`everyday key (ed25519): ${keys.classical.keypair.publicKey()}`);
        info(`post-quantum key: ML-DSA-${keys.pq.level}, commitment ${Buffer.from(keys.pq.keyData()).toString("hex")}`);
        info("Back up the file. The ML-DSA seed is the key that protects upgrades and large transfers: keep it offline.");
      }),
    );

  program
    .command("init")
    .description("Fund the fee payer and deploy the shared LATTICE contracts (verifier, guard)")
    .option("--force", "redeploy even if deployments/<network>.json exists")
    .action((o) =>
      run(async () => {
        const cl = client(program);
        step(`Fee payer ${cl.feePayer.publicKey()}`);
        await cl.ensureFunded(cl.feePayer.publicKey());
        ok("funded");
        const existing = loadDeployments(cl.net.name);
        if (existing && !o.force && !hasOutdatedGuard(existing)) {
          ok(`Using existing deployment in deployments/${cl.net.name}.json`);
          info(`lattice-verifier ${existing.pqVerifier}\n  lattice-guard    ${existing.guard}`);
          return;
        }
        if (existing && hasOutdatedGuard(existing)) info("the deployed guard is an outdated version; replacing it");
        step(`Deploying LATTICE to ${cl.net.name}`);
        const d = await cl.deployInfrastructure(readWasm);
        saveDeployments(d);
        ok(`lattice-verifier ${d.pqVerifier}`);
        ok(`ed25519-verifier ${d.edVerifier}`);
        ok(`lattice-guard    ${d.guard}`);
        info(`saved to deployments/${cl.net.name}.json`);
      }),
    );

  program
    .command("create")
    .description("Deploy a LATTICE account for a key pair")
    .option("--name <name>", "key and account name", "owner")
    .option("--xlm-limit <xlm>", "XLM the everyday key may move per window", "100")
    .option("--window <seconds>", "allowance window, from 3600 (1 hour) to 2592000 (30 days)", "86400")
    .option("--fund <xlm>", "XLM to send the new account from the fee payer", "0")
    .option("--allow <calls>", "functions the everyday key may call alone, e.g. C…:vote+claim,C…:set_fee")
    .action((o) =>
      run(async () => {
        const { cl, d } = connect(program);
        const keys = loadKeys(o.name);
        // A second account under this name would replace the only record of the first.
        const existing = accounts()[cl.net.name]?.[o.name];
        if (existing) {
          throw new Error(`"${o.name}" already has a LATTICE account on ${cl.net.name}: ${existing}\n  For another one, create keys with a new name: lattice keygen --name <name>`);
        }
        // Read every option before deploying, so that a typo cannot leave a half-made account.
        const fund = toStroops(o.fund);
        const guard = {
          limits: { [cl.nativeAssetContract()]: toStroops(o.xlmLimit) },
          windowSecs: checkWindow(Number(o.window)),
          allowedCalls: parseAllowedCalls(o.allow),
        };
        step(`Creating LATTICE account "${o.name}"`);
        const { contractId, tx } = await cl.createAccount(keys, d, guard);
        saveAccount(cl.net.name, o.name, contractId);
        ok(`account ${contractId}`);
        link(tx);
        if (fund > 0n) {
          const r = await cl.sendFromFeePayer(contractId, fund);
          ok(`funded with ${o.fund} XLM`);
          link(r);
        }
      }),
    );
}
