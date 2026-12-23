/** Parsing of command-line values, and options shared by several commands. */
import { xdr } from "@stellar/stellar-sdk";
import { Option } from "commander";
import type { LatticeClient, SignMode } from "../client.js";
import { fromHex } from "../keys.js";
import { addr, bytes, i128, parseUnits, sym, u32, u64 } from "../scval.js";

/** Parses `type:value` arguments: u32:5 i128:100 u64:7 addr:C… sym:x bytes:hex str:x bool:true. */
export function parseArg(s: string): xdr.ScVal {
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
export function parseAllowedCalls(s?: string): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const part of s ? s.split(",") : []) {
    const [contractId, fns] = part.split(":");
    if (!/^C[A-Z2-7]{55}$/.test(contractId) || !fns) throw new Error(`"${part}" should look like C…:function+function`);
    out[contractId] = [...(out[contractId] ?? []), ...fns.split("+")];
  }
  return out;
}

export const XLM = 10_000_000n;
export const toStroops = (xlm: string) => parseUnits(xlm, 7);

/** Converts an amount using the token's own decimals unless given. */
export async function tokenUnits(cl: LatticeClient, token: string, amount: string, decimals?: string): Promise<bigint> {
  return parseUnits(amount, decimals !== undefined ? Number(decimals) : Number(await cl.view(token, "decimals")));
}

export const signOption = (preset: SignMode = "classical") =>
  new Option("--sign <who>", "which keys sign").choices(["classical", "pq", "both"]).default(preset);

export const levelOption = (description = "ML-DSA parameter set") =>
  new Option("--level <level>", description).choices(["44", "65", "87"]).default("44");
