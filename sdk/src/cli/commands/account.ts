/** Using an account: `info`, `pay`, `call`, `lockdown`, `unlock`, `limit` and `allow`. */
import type { Command } from "commander";
import type { SignMode } from "../../client.js";
import { addr, i128, u32 } from "../../scval.js";
import { parseArg, signOption, tokenUnits } from "../args.js";
import { connect, connectAs } from "../context.js";
import { bold, info, keyLabel, link, ok, red, run, yellow } from "../output.js";
import { accountId } from "../state.js";

export function accountCommands(program: Command): void {
  program
    .command("info")
    .description("Show a LATTICE account's rules, guard settings and allowance")
    .argument("[account]", "account name or C… address", "owner")
    .action((account) =>
      run(async () => {
        const { cl, d } = connect(program);
        const id = accountId(cl.net.name, account);
        const xlm = cl.nativeAssetContract();
        const rule = (await cl.view(id, "get_context_rule", [u32(0)])) as { name: string; policies: string[] };
        const remaining = (await cl.view(d.guard, "remaining", [addr(id), u32(0), addr(xlm)])) as bigint;
        const locked = await cl.view(d.guard, "is_locked", [addr(id)]);
        const bal = (await cl.view(xlm, "balance", [addr(id)])) as bigint;
        console.log(`${bold("LATTICE account")} ${id}`);
        const signers = await cl.accountSigners(id, d);
        info(`rule 0 "${rule.name}": ${signers.length} keys, ${rule.policies.length} policy`);
        for (const s of signers) info(`  ${s.type === "ml-dsa" ? "ML-DSA key  " : "everyday key"} ${keyLabel(s)}`);
        if (signers.filter((s) => s.type === "ml-dsa").length < 2) info(yellow("no backup ML-DSA key: if the only one is lost, it cannot be replaced (lattice backup)"));
        info(`balance: ${Number(bal) / 1e7} XLM`);
        info(`everyday allowance left: ${Number(remaining) / 1e7} XLM`);
        info(`lockdown: ${locked ? red("ENGAGED") : "off"}`);
        info(cl.explorerContract(id));
      }),
    );

  program
    .command("pay")
    .description("Send XLM (or any token) from a LATTICE account")
    .argument("<to>", "destination G… or C… address")
    .argument("<amount>", "amount in whole units")
    .option("--from <account>", "account name or address", "owner")
    .option("--token <contract>", "token contract (default: native XLM)")
    .option("--decimals <n>", "token decimals (default: read from the token)")
    .addOption(signOption())
    .action((to, amount, o) =>
      run(async () => {
        const { cl, d, id, keys } = connectAs(program, o.from);
        const token = o.token ?? cl.nativeAssetContract();
        const units = await tokenUnits(cl, token, amount, o.decimals);
        if (units === 0n) throw new Error("The amount must be more than 0");
        if (((await cl.view(token, "balance", [addr(id)])) as bigint) < units) throw new Error(`The account holds less than ${amount} of this token`);
        const r = await cl.invokeAsAccount({
          account: id, keys, deployments: d, contract: token, method: "transfer",
          args: [addr(id), addr(to), i128(units)], sign: o.sign as SignMode,
        });
        ok(`sent ${amount} to ${to}`);
        link(r);
      }),
    );

  program
    .command("call")
    .description("Call any contract function as the LATTICE account (args as type:value)")
    .argument("<contract>")
    .argument("<function>")
    .argument("[args...]", "u32:5 i128:100 u64:7 addr:C… sym:x bytes:hex str:x bool:true")
    .option("--from <account>", "account name or address", "owner")
    .addOption(signOption())
    .option("--allow-nested", "also authorize the calls this function makes on the account's behalf (they are listed first)")
    .action((contractId, fn, args: string[], o) =>
      run(async () => {
        const { cl, d, id, keys } = connectAs(program, o.from);
        const r = await cl.invokeAsAccount({
          account: id, keys, deployments: d, contract: contractId, method: fn,
          args: args.map(parseArg), sign: o.sign as SignMode,
          approveExtra: (calls) => {
            info(`also authorizes:\n    ${calls.join("\n    ")}`);
            if (!o.allowNested) info("run again with --allow-nested to accept these");
            return !!o.allowNested;
          },
        });
        ok(`${fn} succeeded${r.returnValue !== undefined ? ` → ${String(r.returnValue)}` : ""}`);
        link(r);
      }),
    );

  for (const [name, description, method, sign] of [
    ["lockdown", "Panic button: freeze the account into ML-DSA-only mode (any key can do this)", "lockdown", "classical"],
    ["unlock", "Lift lockdown (needs the ML-DSA key)", "lift_lockdown", "both"],
  ] as const) {
    program
      .command(name)
      .description(description)
      .option("--from <account>", "account name or address", "owner")
      .addOption(signOption(sign))
      .action((o) =>
        run(async () => {
          const { cl, d, id, keys } = connectAs(program, o.from);
          const r = await cl.invokeGuard({ account: id, keys, deployments: d, method, sign: o.sign as SignMode });
          ok(`${method} done`);
          link(r);
        }),
      );
  }

  program
    .command("limit")
    .description("Set the everyday allowance for a token (needs ML-DSA)")
    .argument("<token>", "token contract, or xlm")
    .argument("<amount>", "amount per window, in whole units")
    .option("--from <account>", "account name or address", "owner")
    .option("--decimals <n>", "token decimals (default: read from the token)")
    .action((tokenArg, amount, o) =>
      run(async () => {
        const { cl, d, id, keys } = connectAs(program, o.from);
        const token = tokenArg === "xlm" ? cl.nativeAssetContract() : tokenArg;
        const units = await tokenUnits(cl, token, amount, o.decimals);
        const r = await cl.invokeGuard({
          account: id, keys, deployments: d, method: "set_limit", args: [u32(0), addr(token), i128(units)], sign: "both",
        });
        ok(`everyday allowance is now ${amount}`);
        link(r);
      }),
    );

  program
    .command("allow")
    .description("Choose which functions of a contract the everyday key may call alone (none = remove; needs ML-DSA)")
    .argument("<contract>")
    .argument("[functions...]")
    .option("--from <account>", "account name or address", "owner")
    .action((contractId, functions: string[], o) =>
      run(async () => {
        const { cl, d, id, keys } = connectAs(program, o.from);
        const r = await cl.setAllowedCalls({
          account: id, keys, deployments: d, contract: contractId, functions,
        });
        ok(functions.length ? `everyday key may call ${functions.join(", ")}` : "approval removed");
        link(r);
      }),
    );
}
