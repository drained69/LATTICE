/** `demo`: the whole LATTICE story, as real testnet transactions. */
import { Keypair, type xdr } from "@stellar/stellar-sdk";
import type { Command } from "commander";
import { hasOutdatedGuard, type SignMode } from "../../client.js";
import { MlDsaKey, fromHex, newOwnerKeys, toBackupFile, type OwnerKeys } from "../../keys.js";
import { loadDeployments, readWasm, saveDeployments } from "../../node.js";
import { Scanner } from "../../scan.js";
import { addr, bytes, i128, u32 } from "../../scval.js";
import { XLM } from "../args.js";
import { client } from "../context.js";
import { attempt, bold, dim, green, info, link, magenta, ok, red, run, step } from "../output.js";
import { moveAccount, saveAccount, saveKeys, statePath, writeSecretFile } from "../state.js";

export function demoCommand(program: Command): void {
  program
    .command("demo")
    .description("Run the full LATTICE story on testnet: everyday payments, a blocked takeover, lockdown, a post-quantum upgrade, recovery with a backup key")
    .action(() =>
      run(async () => {
        const cl = client(program);
        if (!cl.net.friendbotUrl) throw new Error("The demo spends its own funds, so it only runs on test networks.");
        console.log(bold(magenta("\nLATTICE: post-quantum security for Stellar")) + dim(`  (${cl.net.name})`));

        step("1. Fee payer and shared contracts");
        await cl.ensureFunded(cl.feePayer.publicKey());
        ok(`fee payer ${cl.feePayer.publicKey()}`);
        let d = loadDeployments(cl.net.name);
        if (!d || hasOutdatedGuard(d)) {
          d = await cl.deployInfrastructure(readWasm);
          saveDeployments(d);
        }
        ok(`lattice-verifier ${d.pqVerifier}`);
        ok(`lattice-guard    ${d.guard}`);

        step("2. A new owner: everyday ed25519 key + ML-DSA-44 post-quantum key");
        const keys = newOwnerKeys(44);
        const name = `demo-${Date.now()}`;
        info(`saved as ${saveKeys(name, keys)}`);
        info(`everyday key ${keys.classical.keypair.publicKey()}`);
        info(`ML-DSA-44 public key: 1312 bytes, stored on-chain as a 33-byte commitment`);

        step("3. Deploy the LATTICE account (allowance: 100 XLM/day for the everyday key)");
        const xlmSac = cl.nativeAssetContract();
        const acct = await cl.createAccount(keys, d, { limits: { [xlmSac]: 100n * XLM }, windowSecs: 86_400 });
        const id = acct.contractId;
        saveAccount(cl.net.name, name, id);
        ok(`LATTICE account ${id}`);
        link(acct.tx);
        const fund = await cl.sendFromFeePayer(id, 1_000n * XLM);
        ok("funded with 1,000 XLM");
        link(fund);
        const backup = MlDsaKey.generate(44);
        const backupPath = statePath("backups", `${name}.json`);
        writeSecretFile(backupPath, toBackupFile(backup, cl.net.name, id));
        link((await cl.addBackupKey({ account: id, keys, deployments: d, backup }))!);
        ok(`backup ML-DSA key registered, saved as ${backupPath}`);

        step("4. Deploy a protocol whose admin is the LATTICE account");
        const proto = await cl.deployContract(d.wasmHashes.demo_protocol, [addr(id)]);
        const protocolId = proto.contractId;
        ok(`demo protocol ${protocolId} (version ${await cl.view(protocolId, "version")})`);
        link(proto.tx);

        const as = (contractId: string, method: string, args: xdr.ScVal[], sign: SignMode) =>
          cl.invokeAsAccount({ account: id, keys, deployments: d!, contract: contractId, method, args, sign });
        const bob = Keypair.random().publicKey();
        await cl.ensureFunded(bob);

        const allowed = await cl.setAllowedCalls({ account: id, keys, deployments: d, contract: protocolId, functions: ["set_fee"] });
        ok("owner approves set_fee for the everyday key (signed with ML-DSA)");
        link(allowed);

        step("5. Everyday use: one key, no friction");
        await attempt("pay 25 XLM with the everyday key", () => as(xlmSac, "transfer", [addr(id), addr(bob), i128(25n * XLM)], "classical"), true);
        await attempt("change the protocol fee with the everyday key", () => as(protocolId, "set_fee", [u32(25)], "classical"), true);

        step("6. Attack: the everyday key is stolen (or broken by a quantum computer)");
        await attempt("attacker sends 900 XLM", () => as(xlmSac, "transfer", [addr(id), addr(bob), i128(900n * XLM)], "classical"), false);
        await attempt("attacker upgrades the protocol to malicious code", () => as(protocolId, "upgrade", [bytes(fromHex(d!.wasmHashes.demo_protocol_v2))], "classical"), false);
        await attempt("attacker hands the protocol to themselves (set_admin)", () => as(protocolId, "set_admin", [addr(bob)], "classical"), false);
        await attempt("attacker removes the LATTICE guard", () => as(id, "remove_policy", [u32(0), u32(0)], "classical"), false);
        info(`protocol admin is still ${String(await cl.view(protocolId, "admin")).slice(0, 10)}…, version ${await cl.view(protocolId, "version")}`);

        step("7. Panic button: the owner pulls lockdown with the everyday key");
        await attempt("lockdown", () => cl.invokeGuard({ account: id, keys, deployments: d!, method: "lockdown", sign: "classical" }), true);
        await attempt("even a 1 XLM payment with the everyday key", () => as(xlmSac, "transfer", [addr(id), addr(bob), i128(XLM)], "classical"), false);

        step("8. The owner acts with the ML-DSA key (FIPS 204, verified on-chain by Protocol 30)");
        await attempt("lift lockdown with ML-DSA", () => cl.invokeGuard({ account: id, keys, deployments: d!, method: "lift_lockdown", sign: "both" }), true);
        await attempt("upgrade the protocol with ML-DSA", () => as(protocolId, "upgrade", [bytes(fromHex(d!.wasmHashes.demo_protocol_v2))], "both"), true);
        ok(`protocol is now version ${await cl.view(protocolId, "version")}`);
        await attempt("move 500 XLM with ML-DSA", () => as(xlmSac, "transfer", [addr(id), addr(bob), i128(500n * XLM)], "both"), true);

        step("9. The owner loses both keys and recovers with the backup ML-DSA key");
        const newKeys = newOwnerKeys(44);
        const newName = `${name}-recovered`;
        saveKeys(newName, newKeys);
        const recovery = await cl.recoverAccount({
          account: id, backup, newKeys, deployments: d, onAdded: () => moveAccount(cl.net.name, newName, id),
        });
        ok("new keys registered, lost keys removed");
        recovery.forEach(link);
        const pay = (k: OwnerKeys, sign: SignMode) => () =>
          cl.invokeAsAccount({ account: id, keys: k, deployments: d!, contract: xlmSac, method: "transfer", args: [addr(id), addr(bob), i128(XLM)], sign });
        await attempt("whoever finds the lost ML-DSA key pays 1 XLM", pay(keys, "pq"), false);
        await attempt("the owner pays 1 XLM with the new everyday key", pay(newKeys, "classical"), true);

        step("10. Quantum readiness scan");
        const scanner = new Scanner(cl, d);
        for (const target of [protocolId, id, cl.feePayer.publicKey()]) {
          const r = await scanner.scan(target);
          console.log(`  ${r.score >= 90 ? green(r.grade) : red(r.grade)} ${String(r.score).padStart(3)}/100  ${target.slice(0, 10)}…  ${r.verdict}`);
        }

        d.demo = { account: id, protocol: protocolId, ranAt: new Date().toISOString() };
        saveDeployments(d);
        console.log(`\n${green(bold("Done."))} Every step above is a real ${cl.net.name} transaction.`);
        info(`try it yourself: lattice info ${newName}`);
        info(`account  ${cl.explorerContract(id)}`);
        info(`protocol ${cl.explorerContract(protocolId)}`);
      }),
    );
}
