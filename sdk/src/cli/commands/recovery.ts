/** Losing and replacing keys: `backup`, `recover` and `revoke`. */
import type { Command } from "commander";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { MlDsaKey, fromBackupFile, newOwnerKeys, toBackupFile, toHex, type MlDsaLevel } from "../../keys.js";
import { levelOption } from "../args.js";
import { connect, connectAs } from "../context.js";
import { info, keyLabel, link, ok, run } from "../output.js";
import { accounts, loadKeys, moveAccount, readBackup, saveKeys, statePath, writeSecretFile } from "../state.js";

export function recoveryCommands(program: Command): void {
  program
    .command("backup")
    .description("Register a backup ML-DSA key, so that losing the main one does not lock you out (needs ML-DSA)")
    .requiredOption("--out <file>", "where to write the backup key: a USB stick or another device, not next to the main key")
    .option("--from <account>", "account name or address", "owner")
    .addOption(levelOption())
    .action((o) =>
      run(async () => {
        const { cl, d, id, keys } = connectAs(program, o.from);
        const path = resolve(o.out);
        // The file is written before the key is registered, so a registered key
        // is never lost. If registering failed, running this again reuses it.
        let backup: MlDsaKey;
        if (existsSync(path)) {
          const f = readBackup(path);
          if (f.account !== id || f.network !== cl.net.name) throw new Error(`${path} is the backup of another account (${f.account} on ${f.network})`);
          backup = fromBackupFile(f);
        } else {
          backup = MlDsaKey.generate(Number(o.level) as MlDsaLevel);
          writeSecretFile(path, toBackupFile(backup, cl.net.name, id));
        }
        const r = await cl.addBackupKey({ account: id, keys, deployments: d, backup });
        ok(r ? `backup key registered → ${path}` : `this backup key is already registered (${path})`);
        if (r) link(r);
        info(`ML-DSA-${backup.level}, commitment ${toHex(backup.keyData())}`);
        info("This file alone can control the account. Keep it offline, away from the main key. To use it: lattice recover");
      }),
    );

  program
    .command("recover")
    .description("Take back an account with its backup key: new keys go in, every other key is removed")
    .requiredOption("--backup <file>", "backup key file")
    .requiredOption("--name <name>", "name for the new keys")
    .addOption(levelOption("ML-DSA parameter set of the new key"))
    .action((o) =>
      run(async () => {
        const { cl, d } = connect(program);
        const f = readBackup(resolve(o.backup));
        if (f.network !== cl.net.name) throw new Error(`This backup is for ${f.network}. Add --network ${f.network}`);
        const owned = accounts()[cl.net.name]?.[o.name];
        if (owned && owned !== f.account) throw new Error(`"${o.name}" already has another account (${owned}). Choose a new name.`);
        await cl.ensureFunded(cl.feePayer.publicKey());
        // Saved before anything is sent. A repeated run picks the same keys up.
        if (!existsSync(statePath("keys", `${o.name}.json`))) saveKeys(o.name, newOwnerKeys(Number(o.level) as MlDsaLevel));
        const txs = await cl.recoverAccount({
          account: f.account, backup: fromBackupFile(f), newKeys: loadKeys(o.name), deployments: d,
          onAdded: () => {
            moveAccount(cl.net.name, o.name, f.account);
            ok(`new keys "${o.name}" now control ${f.account}`);
          },
        });
        ok("every other key has been removed, except this backup");
        txs.forEach(link);
      }),
    );

  program
    .command("revoke")
    .description("Remove a lost or leaked key from an account (needs ML-DSA; never removes the last ML-DSA key)")
    .argument("<key>", "the key as shown by `lattice info`")
    .option("--from <account>", "account name or address", "owner")
    .action((key, o) =>
      run(async () => {
        const { cl, d, id, keys } = connectAs(program, o.from);
        const target = (await cl.accountSigners(id, d)).find((s) => keyLabel(s) === key);
        if (!target) throw new Error(`No such key on the account. List its keys with: lattice info ${o.from}`);
        const r = await cl.removeSigner({ account: id, keys, deployments: d, id: target.id });
        ok(`removed ${key}`);
        link(r);
      }),
    );
}
