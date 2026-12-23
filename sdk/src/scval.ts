/**
 * Encoders for the OpenZeppelin smart account and LATTICE contract types.
 *
 * `#[contracttype]` structs encode as ScMap with symbol keys sorted, enums as
 * ScVec `[Symbol(variant), ...fields]`. The host rejects ScMaps whose keys are
 * not sorted the way it orders values, so maps are built through `sortedMap`.
 */
import { Address, xdr } from "@stellar/stellar-sdk";
import { sha256 } from "@noble/hashes/sha2.js";

export type SignerSpec =
  | { kind: "external"; verifier: string; keyData: Uint8Array }
  | { kind: "delegated"; address: string };

export const sym = (s: string) => xdr.ScVal.scvSymbol(s);
export const u32 = (n: number) => xdr.ScVal.scvU32(n);
export const u64 = (n: bigint | number) => xdr.ScVal.scvU64(BigInt(n));
export const bytes = (b: Uint8Array) => xdr.ScVal.scvBytes(new Uint8Array(b));
export const addr = (a: string) => Address.fromString(a).toScVal();
export const vec = (items: xdr.ScVal[]) => xdr.ScVal.scvVec(items);

export function i128(v: bigint): xdr.ScVal {
  const mask = (1n << 64n) - 1n;
  return xdr.ScVal.scvI128(new xdr.Int128Parts({ hi: v >> 64n, lo: v & mask }));
}

const TYPE_ORDER = [
  "scvBool", "scvVoid", "scvError", "scvU32", "scvI32", "scvU64", "scvI64", "scvTimepoint",
  "scvDuration", "scvU128", "scvI128", "scvU256", "scvI256", "scvBytes", "scvString", "scvSymbol",
  "scvVec", "scvMap", "scvAddress",
];

/** Orders ScVals the way the Soroban host does, for the types we use. */
export function compareScVal(a: xdr.ScVal, b: xdr.ScVal): number {
  if (a.type !== b.type) return TYPE_ORDER.indexOf(a.type) - TYPE_ORDER.indexOf(b.type);
  switch (a.type) {
    case "scvSymbol":
      return compareBytes(a.sym.bytes, (b as typeof a).sym.bytes);
    case "scvString":
      return compareBytes(a.str.bytes, (b as typeof a).str.bytes);
    case "scvBytes":
      return compareBytes(a.bytes.value, (b as typeof a).bytes.value);
    case "scvU32":
      return a.u32 - (b as typeof a).u32;
    case "scvAddress":
      return compareAddress(a.address, (b as typeof a).address);
    case "scvVec": {
      const va = a.vec ?? [];
      const vb = (b as typeof a).vec ?? [];
      for (let i = 0; i < Math.min(va.length, vb.length); i++) {
        const c = compareScVal(va[i], vb[i]);
        if (c !== 0) return c;
      }
      return va.length - vb.length;
    }
    default:
      return compareBytes(a.toXDR(), b.toXDR());
  }
}

const ADDRESS_ORDER = [
  "scAddressTypeAccount", "scAddressTypeContract", "scAddressTypeMuxedAccount",
  "scAddressTypeClaimableBalance", "scAddressTypeLiquidityPool", "scAddressTypeMuxedContract",
];

function compareAddress(a: xdr.ScAddress, b: xdr.ScAddress): number {
  if (a.type !== b.type) return ADDRESS_ORDER.indexOf(a.type) - ADDRESS_ORDER.indexOf(b.type);
  if (a.type === "scAddressTypeAccount" && b.type === "scAddressTypeAccount") {
    return compareBytes(a.accountId.toXDR(), b.accountId.toXDR());
  }
  if (a.type === "scAddressTypeContract" && b.type === "scAddressTypeContract") {
    return compareBytes(a.contractId.value, b.contractId.value);
  }
  return compareBytes(a.toXDR(), b.toXDR());
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

export function sortedMap(entries: [xdr.ScVal, xdr.ScVal][]): xdr.ScVal {
  const sorted = [...entries].sort((x, y) => compareScVal(x[0], y[0]));
  return xdr.ScVal.scvMap(sorted.map(([key, val]) => new xdr.ScMapEntry({ key, val })));
}

/** A `#[contracttype]` struct: fields keyed by name, sorted. */
export function struct(fields: Record<string, xdr.ScVal>): xdr.ScVal {
  return sortedMap(Object.entries(fields).map(([k, v]) => [sym(k), v]));
}

export function signerScVal(s: SignerSpec): xdr.ScVal {
  return s.kind === "external"
    ? vec([sym("External"), addr(s.verifier), bytes(s.keyData)])
    : vec([sym("Delegated"), addr(s.address)]);
}

export interface GuardParams {
  pqVerifier: string;
  /** token contract id -> classical allowance per window (in stroops/base units) */
  limits: Record<string, bigint>;
  windowSecs: number;
  sensitiveFns?: string[];
  /** contract id -> functions the everyday key may call alone; all other calls need ML-DSA */
  allowedCalls?: Record<string, string[]>;
}

/** Rejects allowance windows the guard contract does not accept. */
export function checkWindow(secs: number): number {
  if (!Number.isInteger(secs) || secs < 3_600 || secs > 30 * 86_400) {
    throw new Error("The allowance window must be a whole number of seconds from 3600 (1 hour) to 2592000 (30 days)");
  }
  return secs;
}

export function guardParamsScVal(p: GuardParams): xdr.ScVal {
  return struct({
    pq_verifier: addr(p.pqVerifier),
    limits: sortedMap(Object.entries(p.limits).map(([t, v]) => [addr(t), i128(v)])),
    window_secs: u64(checkWindow(p.windowSecs)),
    sensitive_fns: vec((p.sensitiveFns ?? []).map(sym)),
    allowed_calls: sortedMap(Object.entries(p.allowedCalls ?? {}).map(([c, fns]) => [addr(c), vec(fns.map(sym))])),
  });
}

/** `AuthDigestPreimage` from stellar-accounts 0.8. */
export function authDigestPreimage(account: string, signaturePayload: Uint8Array, ruleIds: number[]): xdr.ScVal {
  return struct({
    account: addr(account),
    signature_payload: bytes(signaturePayload),
    context_rule_ids: vec(ruleIds.map(u32)),
  });
}

/** What every external signer signs: sha256(xdr(AuthDigestPreimage)). */
export function authDigest(account: string, signaturePayload: Uint8Array, ruleIds: number[]): Uint8Array {
  return sha256(authDigestPreimage(account, signaturePayload, ruleIds).toXDR());
}

/** `AuthPayload` from stellar-accounts 0.8. */
export function authPayloadScVal(signatures: [SignerSpec, Uint8Array][], ruleIds: number[]): xdr.ScVal {
  return struct({
    signers: sortedMap(signatures.map(([s, sig]) => [signerScVal(s), bytes(sig)])),
    context_rule_ids: vec(ruleIds.map(u32)),
  });
}

/** Converts a decimal string such as "1.5" to a token's smallest units, exactly. */
export function parseUnits(amount: string, decimals: number): bigint {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 38) throw new Error(`Invalid token decimals: ${decimals}`);
  const m = /^(\d+)(?:\.(\d+))?$/.exec(amount.trim());
  if (!m) throw new Error(`"${amount}" is not an amount`);
  const fraction = (m[2] ?? "").replace(/0+$/, "");
  if (fraction.length > decimals) throw new Error(`"${amount}" has more than ${decimals} decimal places`);
  return BigInt(m[1] + fraction.padEnd(decimals, "0"));
}
