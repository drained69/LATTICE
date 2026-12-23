#!/usr/bin/env node
/**
 * lattice: post-quantum security for Stellar smart accounts.
 *
 * Installed as both `lattice` and `stellar-lattice`, so with the binary on
 * PATH it also works as a Stellar CLI plugin: `stellar lattice scan C...`.
 */
import { Command, Option } from "commander";
import { Keypair, xdr } from "@stellar/stellar-sdk";
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { loadDeployments, readWasm, saveDeployments } from "./node.js";
import {
  LatticeClient,
  hasOutdatedGuard,
  SimulationError,
  type Deployments,
  type SignMode,
  type TxResult,
} from "./client.js";
import { fromHex, fromKeyFile, newOwnerKeys, toKeyFile, type KeyFile, type MlDsaLevel, type OwnerKeys } from "./keys.js";
import { addr, bytes, checkWindow, i128, parseUnits, sym, u32, u64, vec } from "./scval.js";
import { Scanner, type ScanReport } from "./scan.js";

// ------------------------------------------------------------------ output
const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code: number) => (s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = c(1), dim = c(2), red = c(31), green = c(32), yellow = c(33), cyan = c(36), magenta = c(35);

const ok = (msg: string) => console.log(`${green("✔")} ${msg}`);
const fail = (msg: string) => console.log(`${red("✘")} ${msg}`);
const step = (msg: string) => console.log(`\n${bold(cyan("▸ " + msg))}`);
const info = (msg: string) => console.log(`  ${dim(msg)}`);
const link = (r: TxResult) => info(`tx ${r.hash}\n  ${r.explorerUrl}`);

// ------------------------------------------------------------------ state
const STATE_DIR = process.env.LATTICE_HOME ?? join(process.cwd(), ".lattice");

function statePath(...p: string[]): string {
  return join(STATE_DIR, ...p);
}

function writeSecretFile(path: string, data: unknown): void {
  mkdirSync(join(path, ".."), { recursive: true, mode: 0o700 });
  writeFileSync(path, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
  chmodSync(path, 0o600);
}

function feePayer(): Keypair {
  const p = statePath("fee-payer.json");
  if (process.env.LATTICE_FEE_PAYER_SECRET) return Keypair.fromSecret(process.env.LATTICE_FEE_PAYER_SECRET);
  if (existsSync(p)) return Keypair.fromSecret(JSON.parse(readFileSync(p, "utf8")).secret);
  const kp = Keypair.random();
  writeSecretFile(p, { secret: kp.secret(), note: "Pays transaction fees only. Holds no LATTICE authority." });
  return kp;
}

function loadKeys(name: string): OwnerKeys {
  const p = statePath("keys", `${name}.json`);
  if (!existsSync(p)) throw new Error(`No keys named "${name}". Run: lattice keygen --name ${name}`);
  return fromKeyFile(JSON.parse(readFileSync(p, "utf8")) as KeyFile);
}

function saveKeys(name: string, keys: OwnerKeys): string {
  const p = statePath("keys", `${name}.json`);
  if (existsSync(p)) throw new Error(`Keys "${name}" already exist at ${p}`);
  writeSecretFile(p, toKeyFile(keys));
  return p;
}

interface AccountsFile {
  [network: string]: Record<string, string>;
}

function accounts(): AccountsFile {
  const p = statePath("accounts.json");
  return existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : {};
}

function saveAccount(net: string, name: string, id: string): void {
  const a = accounts();
  a[net] = { ...(a[net] ?? {}), [name]: id };
  writeSecretFile(statePath("accounts.json"), a);
}

function accountId(net: string, nameOrId: string): string {
  if (/^C[A-Z2-7]{55}$/.test(nameOrId)) return nameOrId;
  const id = accounts()[net]?.[nameOrId];
  if (!id) throw new Error(`No LATTICE account "${nameOrId}" on ${net}. Run: lattice create --name ${nameOrId}`);
  return id;
}

/** The account and its keys, given its name or its address. */
function openAccount(net: string, nameOrId: string): { id: string; keys: OwnerKeys } {
  const id = accountId(net, nameOrId);
  const name = id === nameOrId ? Object.entries(accounts()[net] ?? {}).find(([, v]) => v === id)?.[0] : nameOrId;
  if (!name) throw new Error(`No keys known for ${id}. Add its key name to ${statePath("accounts.json")}: {"${net}": {"<key name>": "${id}"}}`);
  return { id, keys: loadKeys(name) };
}

function client(opts: { network?: string }): LatticeClient {
  return new LatticeClient({ network: opts.network, feePayer: feePayer(), log: (m) => info(m) });
}

async function requireInfra(cl: LatticeClient): Promise<Deployments> {
  const d = loadDeployments(cl.net.name);
  if (!d) throw new Error(`LATTICE is not deployed on ${cl.net.name}. Run: lattice init`);
  return d;
}

/** Parses `type:value` arguments: u32:5 i128:100 u64:7 addr:C… sym:x bytes:hex str:x bool:true. */
function parseArg(s: string): xdr.ScVal {
  const i = s.indexOf(":");
  if (i < 0) {
    if (/^[GC][A-Z2-7]{55}$/.test(s)) return addr(s);
    throw new Error(`Argument "${s}" needs a type prefix, e.g. u32:5, i128:100, addr:C…, sym:name, bytes:hex`);
  }
  const t = s.slice(0, i);
  const v = s.slice(i + 1);
  switch (t) {
    case "u32":
      if (!/^\d+$/.test(v) || Number(v) > 0xffffffff) throw new Error(`"${v}" is not a u32`);
      return u32(Number(v));
    case "u64": return u64(BigInt(v));
    case "i128": return i128(BigInt(v));
    case "addr": return addr(v);
    case "sym": return sym(v);
    case "bytes": return bytes(fromHex(v));
    case "str": return xdr.ScVal.scvString(v);
    case "bool":
      if (v !== "true" && v !== "false") throw new Error(`"${v}" is not true or false`);
      return xdr.ScVal.scvBool(v === "true");
    default: throw new Error(`Unknown argument type "${t}"`);
  }
}

/** Parses `C…:fn+fn,C…:fn` into approved functions per contract. */
function parseAllowedCalls(s?: string): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const part of s ? s.split(",") : []) {
    const [contractId, fns] = part.split(":");
    if (!/^C[A-Z2-7]{55}$/.test(contractId) || !fns) throw new Error(`"${part}" should look like C…:function+function`);
    out[contractId] = [...(out[contractId] ?? []), ...fns.split("+")];
  }
  return out;
}

const XLM = 10_000_000n;
const toStroops = (xlm: string) => parseUnits(xlm, 7);

/** Converts an amount using the token's own decimals unless given. */
async function tokenUnits(cl: LatticeClient, token: string, amount: string, decimals?: string): Promise<bigint> {
  return parseUnits(amount, decimals !== undefined ? Number(decimals) : Number(await cl.view(token, "decimals")));
}

function printReport(r: ScanReport): void {
  const color = r.score >= 90 ? green : r.score >= 50 ? yellow : red;
  console.log(`\n${bold("LATTICE quantum readiness")}  ${dim(r.network)}`);
  console.log(`${r.address}`);
  console.log(`${color(bold(` ${r.grade}  ${r.score}/100 `))}  ${bold(r.verdict)}  ${dim("(" + r.kind + ")")}`);
  if (r.xlmBalance) info(`XLM held: ${r.xlmBalance}`);
  console.log("");
  const icon: Record<string, string> = { critical: red("■ CRITICAL"), high: red("■ HIGH    "), medium: yellow("■ MEDIUM  "), info: dim("■ INFO    "), good: green("■ OK      ") };
  for (const f of r.findings) {
    console.log(`${icon[f.severity]} ${bold(f.title)}`);
    console.log(`  ${dim(f.detail)}`);
  }
  if (r.controllers.length) {
    console.log(`\n${bold("Controlled by")}`);
    for (const ctl of r.controllers) {
      console.log(`  ${ctl.quantumSafe ? green("PQ-safe ") : red("classical")} ${ctl.role}: ${ctl.address === r.address ? "" : ctl.address + " "}${dim(ctl.summary)}`);
    }
  }
  console.log(`\n${bold("Recommendation")}  ${r.recommendation}`);
  info(r.explorerUrl);
}

async function run(fn: () => Promise<void>): Promise<void> {
  try {
    await fn();
  } catch (e) {
    const err = e as Error;
    fail(err.message);
    if (process.env.LATTICE_DEBUG && err instanceof SimulationError) console.error(err.detail);
    process.exitCode = 1;
  }
}

/** Runs an account-authorized call and reports whether the guard allowed it. */
async function attempt(label: string, fn: () => Promise<TxResult>, expectAllowed: boolean): Promise<TxResult | undefined> {
  try {
    const r = await fn();
    (expectAllowed ? ok : fail)(`${label}: ${expectAllowed ? "allowed" : "UNEXPECTEDLY allowed"}`);
    link(r);
    return r;
  } catch (e) {
    const err = e as Error;
    // A network problem must not pass for a blocked attack.
    if (!expectAllowed && !/LATTICE guard|Authorization rejected/.test(err.message)) throw e;
    (expectAllowed ? fail : ok)(`${label}: ${expectAllowed ? "FAILED" : "blocked"}`);
    info(err.message);
    if (expectAllowed) throw e;
    return undefined;
  }
}

// ------------------------------------------------------------------ commands
const program = new Command();
program
  .name("lattice")
  .description("Post-quantum (ML-DSA) security for Stellar smart accounts")
  .version("0.1.0")
  .addOption(new Option("-n, --network <name>", "testnet, mainnet or local").default(process.env.LATTICE_NETWORK ?? "testnet"));

program
  .command("keygen")
  .description("Create an owner key pair: an everyday ed25519 key and a post-quantum ML-DSA key")
  .option("--name <name>", "key name", "owner")
  .addOption(new Option("--level <level>", "ML-DSA parameter set").choices(["44", "65", "87"]).default("44"))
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
      const cl = client(program.opts());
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
      const cl = client(program.opts());
      const d = await requireInfra(cl);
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
        const r = await fundFromFeePayer(cl, contractId, fund);
        ok(`funded with ${o.fund} XLM`);
        link(r);
      }
    }),
  );

async function fundFromFeePayer(cl: LatticeClient, to: string, amount: bigint): Promise<TxResult> {
  const { Operation, TransactionBuilder, BASE_FEE } = await import("@stellar/stellar-sdk");
  const source = await cl.rpc.getAccount(cl.feePayer.publicKey());
  const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: cl.net.passphrase })
    .addOperation(
      Operation.invokeContractFunction({
        contract: cl.nativeAssetContract(),
        function: "transfer",
        args: [addr(cl.feePayer.publicKey()), addr(to), i128(amount)],
      }),
    )
    .setTimeout(180)
    .build();
  return cl.submit(tx);
}

program
  .command("info")
  .description("Show a LATTICE account's rules, guard settings and allowance")
  .argument("[account]", "account name or C… address", "owner")
  .action((account) =>
    run(async () => {
      const cl = client(program.opts());
      const d = await requireInfra(cl);
      const id = accountId(cl.net.name, account);
      const xlm = cl.nativeAssetContract();
      const rule = (await cl.view(id, "get_context_rule", [u32(0)])) as { name: string; signers: unknown[]; policies: string[] };
      const remaining = (await cl.view(d.guard, "remaining", [addr(id), u32(0), addr(xlm)])) as bigint;
      const locked = await cl.view(d.guard, "is_locked", [addr(id)]);
      const bal = (await cl.view(xlm, "balance", [addr(id)])) as bigint;
      console.log(`${bold("LATTICE account")} ${id}`);
      info(`rule 0 "${rule.name}": ${rule.signers.length} signers, ${rule.policies.length} policy`);
      info(`balance: ${Number(bal) / 1e7} XLM`);
      info(`everyday allowance left: ${Number(remaining) / 1e7} XLM`);
      info(`lockdown: ${locked ? red("ENGAGED") : "off"}`);
      info(cl.explorerContract(id));
    }),
  );

const signOpt = () => new Option("--sign <who>", "which keys sign").choices(["classical", "pq", "both"]).default("classical");

program
  .command("pay")
  .description("Send XLM (or any token) from a LATTICE account")
  .argument("<to>", "destination G… or C… address")
  .argument("<amount>", "amount in whole units")
  .option("--from <account>", "account name or address", "owner")
  .option("--token <contract>", "token contract (default: native XLM)")
  .option("--decimals <n>", "token decimals (default: read from the token)")
  .addOption(signOpt())
  .action((to, amount, o) =>
    run(async () => {
      const cl = client(program.opts());
      const d = await requireInfra(cl);
      const { id, keys } = openAccount(cl.net.name, o.from);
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
  .addOption(signOpt())
  .option("--allow-nested", "also authorize the calls this function makes on the account's behalf (they are listed first)")
  .action((contractId, fn, args: string[], o) =>
    run(async () => {
      const cl = client(program.opts());
      const d = await requireInfra(cl);
      const { id, keys } = openAccount(cl.net.name, o.from);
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

function guardCall(name: string, desc: string, method: string, defaultSign: SignMode) {
  return program
    .command(name)
    .description(desc)
    .option("--from <account>", "account name or address", "owner")
    .addOption(new Option("--sign <who>", "which keys sign").choices(["classical", "pq", "both"]).default(defaultSign))
    .action((o) =>
      run(async () => {
        const cl = client(program.opts());
        const d = await requireInfra(cl);
        const { id, keys } = openAccount(cl.net.name, o.from);
        const r = await cl.invokeAsAccount({
          account: id, keys, deployments: d, contract: id, method: "execute",
          args: [addr(d.guard), sym(method), vec([addr(id)])], sign: o.sign as SignMode,
        });
        ok(`${method} done`);
        link(r);
      }),
    );
}

guardCall("lockdown", "Panic button: freeze the account into ML-DSA-only mode (any key can do this)", "lockdown", "classical");
guardCall("unlock", "Lift lockdown (needs the ML-DSA key)", "lift_lockdown", "both");
program
  .command("limit")
  .description("Set the everyday allowance for a token (needs ML-DSA)")
  .argument("<token>", "token contract, or xlm")
  .argument("<amount>", "amount per window, in whole units")
  .option("--from <account>", "account name or address", "owner")
  .option("--decimals <n>", "token decimals (default: read from the token)")
  .action((tokenArg, amount, o) =>
    run(async () => {
      const cl = client(program.opts());
      const d = await requireInfra(cl);
      const { id, keys } = openAccount(cl.net.name, o.from);
      const token = tokenArg === "xlm" ? cl.nativeAssetContract() : tokenArg;
      const units = await tokenUnits(cl, token, amount, o.decimals);
      const r = await cl.invokeAsAccount({
        account: id, keys, deployments: d, contract: id, method: "execute",
        args: [addr(d.guard), sym("set_limit"), vec([addr(id), u32(0), addr(token), i128(units)])], sign: "both",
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
      const cl = client(program.opts());
      const d = await requireInfra(cl);
      const { id, keys } = openAccount(cl.net.name, o.from);
      const r = await cl.setAllowedCalls({
        account: id, keys, deployments: d, contract: contractId, functions,
      });
      ok(functions.length ? `everyday key may call ${functions.join(", ")}` : "approval removed");
      link(r);
    }),
  );

program
  .command("scan")
  .description("Quantum readiness scan of any Stellar account or contract")
  .argument("<address>", "G… account or C… contract")
  .option("--json", "print JSON")
  .action((address, o) =>
    run(async () => {
      const cl = client(program.opts());
      const report = await new Scanner(cl, loadDeployments(cl.net.name)).scan(address);
      if (o.json) console.log(JSON.stringify(report, null, 2));
      else printReport(report);
    }),
  );

program
  .command("demo")
  .description("Run the full LATTICE story on testnet: everyday payments, a blocked takeover, a post-quantum upgrade, lockdown")
  .action(() =>
    run(async () => {
      const cl = client(program.opts());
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
      const fund = await fundFromFeePayer(cl, id, 1_000n * XLM);
      ok("funded with 1,000 XLM");
      link(fund);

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
      await attempt("attacker upgrades the protocol to malicious code", () => as(protocolId, "upgrade", [bytes(Buffer.from(d!.wasmHashes.demo_protocol_v2, "hex"))], "classical"), false);
      await attempt("attacker hands the protocol to themselves (set_admin)", () => as(protocolId, "set_admin", [addr(bob)], "classical"), false);
      await attempt("attacker removes the LATTICE guard", () => as(id, "remove_policy", [u32(0), u32(0)], "classical"), false);
      info(`protocol admin is still ${String(await cl.view(protocolId, "admin")).slice(0, 10)}…, version ${await cl.view(protocolId, "version")}`);

      step("7. Panic button: the owner pulls lockdown with the everyday key");
      await attempt("lockdown", () => as(id, "execute", [addr(d!.guard), sym("lockdown"), vec([addr(id)])], "classical"), true);
      await attempt("even a 1 XLM payment with the everyday key", () => as(xlmSac, "transfer", [addr(id), addr(bob), i128(XLM)], "classical"), false);

      step("8. The owner acts with the ML-DSA key (FIPS 204, verified on-chain by Protocol 30)");
      await attempt("lift lockdown with ML-DSA", () => as(id, "execute", [addr(d!.guard), sym("lift_lockdown"), vec([addr(id)])], "both"), true);
      await attempt("upgrade the protocol with ML-DSA", () => as(protocolId, "upgrade", [bytes(Buffer.from(d!.wasmHashes.demo_protocol_v2, "hex"))], "both"), true);
      ok(`protocol is now version ${await cl.view(protocolId, "version")}`);
      await attempt("move 500 XLM with ML-DSA", () => as(xlmSac, "transfer", [addr(id), addr(bob), i128(500n * XLM)], "both"), true);

      step("9. Quantum readiness scan");
      const scanner = new Scanner(cl, d);
      for (const target of [protocolId, id, cl.feePayer.publicKey()]) {
        const r = await scanner.scan(target);
        console.log(`  ${r.score >= 90 ? green(r.grade) : red(r.grade)} ${String(r.score).padStart(3)}/100  ${target.slice(0, 10)}…  ${r.verdict}`);
      }

      d.demo = { account: id, protocol: protocolId, ranAt: new Date().toISOString() };
      saveDeployments(d);
      console.log(`\n${green(bold("Done."))} Every step above is a real ${cl.net.name} transaction.`);
      info(`try it yourself: lattice info ${name}`);
      info(`account  ${cl.explorerContract(id)}`);
      info(`protocol ${cl.explorerContract(protocolId)}`);
    }),
  );

program.parseAsync(process.argv);
