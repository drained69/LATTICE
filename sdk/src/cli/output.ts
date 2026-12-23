/** Terminal output and error reporting. */
import { StrKey } from "@stellar/stellar-sdk";
import type { AccountSigner, TxResult } from "../client.js";
import { SimulationError } from "../errors.js";
import { toHex } from "../keys.js";
import type { ScanReport } from "../scan.js";

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code: number) => (s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
export const bold = c(1), dim = c(2), red = c(31), green = c(32), yellow = c(33), cyan = c(36), magenta = c(35);

export const ok = (msg: string) => console.log(`${green("✔")} ${msg}`);
export const fail = (msg: string) => console.log(`${red("✘")} ${msg}`);
export const step = (msg: string) => console.log(`\n${bold(cyan("▸ " + msg))}`);
export const info = (msg: string) => console.log(`  ${dim(msg)}`);
export const link = (r: TxResult) => info(`tx ${r.hash}\n  ${r.explorerUrl}`);

export function printReport(r: ScanReport): void {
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

/** Runs a command, turning any error into a message and exit code 1. */
export async function run(fn: () => Promise<void>): Promise<void> {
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
export async function attempt(label: string, fn: () => Promise<TxResult>, expectAllowed: boolean): Promise<TxResult | undefined> {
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

/** How a registered key is shown by `info` and named in `revoke`. */
export function keyLabel(s: AccountSigner): string {
  if (s.spec.kind === "delegated") return s.spec.address;
  return s.type === "everyday" && s.spec.keyData.length === 32 ? StrKey.encodeEd25519PublicKey(s.spec.keyData as Buffer) : toHex(s.spec.keyData);
}
