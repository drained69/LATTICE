/** Turns failed simulations into sentences a person can act on. */
import type { rpc } from "@stellar/stellar-sdk";
import type { Deployments } from "./client.js";

export class SimulationError extends Error {
  readonly detail: string;
  constructor(message: string, detail: string) {
    super(message);
    this.detail = detail;
  }
}

const GUARD_ERRORS: Record<number, string> = {
  1: "Blocked by the LATTICE guard: this action needs the ML-DSA (post-quantum) signature.",
  2: "The LATTICE guard is not installed for this account rule.",
  3: "No signer authenticated.",
  4: "The rule has no ML-DSA signer, so the guard cannot be installed.",
  5: "Allowance amounts must not be negative.",
  6: "The allowance window must be between 1 hour and 30 days.",
  7: "Too many allowances, approved functions or sensitive functions.",
  8: "The token amount in the call is unreadable or negative.",
  9: "Functions that hand over control (upgrade, set_admin, mint, …) always need ML-DSA and cannot be approved for the everyday key.",
};
const VERIFIER_ERRORS: Record<number, string> = {
  1: "ML-DSA key data must be 33 bytes.",
  2: "Unsupported ML-DSA level.",
  3: "ML-DSA signature data has the wrong length for the key's level.",
  4: "The ML-DSA public key does not match the key registered on the account.",
};

/** Finds the first contract error in the simulation's diagnostic events. */
export function explainFailure(s: rpc.Api.SimulateTransactionErrorResponse, d?: Deployments): string | undefined {
  for (const ev of s.events ?? []) {
    let j: any;
    try {
      j = (ev as unknown as { toJson(): any }).toJson();
    } catch {
      continue;
    }
    const contractId: string | undefined = j?.event?.contract_id;
    const topics: any[] = j?.event?.body?.v0?.topics ?? [];
    if (topics[0]?.symbol !== "error") continue;
    const code = topics[1]?.error?.contract;
    if (d && contractId === d.guard && typeof code === "number") return GUARD_ERRORS[code];
    if (d && contractId === d.pqVerifier) {
      return typeof code === "number" ? VERIFIER_ERRORS[code] : "The ML-DSA signature did not verify.";
    }
    if (d && contractId === d.edVerifier) return "The ed25519 signature did not verify.";
  }
  return undefined;
}

export function simulationError(s: rpc.Api.SimulateTransactionResponse, d?: Deployments): Error {
  const errResp = s as rpc.Api.SimulateTransactionErrorResponse;
  const err = errResp.error ?? "simulation failed";
  return new SimulationError(explainFailure(errResp, d) ?? summarizeError(err), err);
}

/** Turns host errors into a readable sentence where we know the code. */
export function summarizeError(err: string): string {
  if (/Error\(Contract, #1\)/.test(err) && /lattice|enforce|PqSignatureRequired/i.test(err)) {
    return "Rejected by LATTICE guard: this action needs the ML-DSA (post-quantum) signature.";
  }
  if (/Error\(Auth, InvalidAction\)|Error\(Context, InvalidAction\)/.test(err)) {
    return "Authorization rejected by the smart account (signature or policy check failed).";
  }
  const first = err.split("\n")[0];
  return first.length > 300 ? first.slice(0, 300) + "…" : first;
}
