/**
 * Quantum readiness scanner.
 *
 * Given any Stellar address, works out what ultimately controls it and
 * whether that control would survive a quantum computer able to break
 * ed25519:
 *
 * - G... accounts: controlled by ed25519 keys, and the address *is* the
 *   public key, so a quantum attacker can derive the secret key from it.
 * - Stellar Asset Contracts: controlled by the issuer account.
 * - OpenZeppelin smart accounts: checked for a LATTICE ML-DSA signer and
 *   the LATTICE guard.
 * - Other contracts: checked for the ability to replace their own code (read
 *   from the bytecode, not from function names) and an admin/owner, whose own
 *   readiness is scanned in turn.
 *
 * Anything the scanner cannot read or recognise is reported as unknown and
 * never earns a passing grade.
 */
import { Address, Asset, contract, rpc, scValToNative, xdr } from "@stellar/stellar-sdk";
import type { Deployments, LatticeClient } from "./client.js";
import { ML_DSA_CONTEXT, OUTDATED_GUARD_HASHES } from "./config.js";
import { addr, u32 } from "./scval.js";

export type Severity = "critical" | "high" | "medium" | "info" | "good";

export interface Finding {
  severity: Severity;
  title: string;
  detail: string;
}

export interface Controller {
  role: string;
  address: string;
  quantumSafe: boolean;
  summary: string;
}

export type Kind =
  | "classic-account"
  | "lattice-account"
  | "smart-account"
  | "custom-account"
  | "stellar-asset"
  | "contract"
  | "not-found";

export interface ScanReport {
  address: string;
  network: string;
  kind: Kind;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  verdict: string;
  findings: Finding[];
  controllers: Controller[];
  xlmBalance?: string;
  functions?: string[];
  recommendation: string;
  explorerUrl: string;
  scannedAt: string;
}

/**
 * Host functions that replace a contract's own code. A contract can only be
 * upgraded by importing one of them, whatever it calls its functions.
 */
const CODE_REPLACING_IMPORTS = new Set([
  "l.6", // update_current_contract_wasm
  "l.j", // update_current_contract_executable_ref
]);
const ADMIN_LIKE = /admin|owner|governor|governance|manager|operator|role/;
const ADMIN_VIEWS = ["admin", "get_admin", "owner", "get_owner", "governor"];

/** Whether contract bytecode can replace itself. Throws on invalid wasm. */
export async function canReplaceOwnCode(wasm: Uint8Array): Promise<boolean> {
  const module = await WebAssembly.compile(new Uint8Array(wasm));
  return WebAssembly.Module.imports(module).some((i) => CODE_REPLACING_IMPORTS.has(`${i.module}.${i.name}`));
}

/**
 * Whether control by the scanned address needs a post-quantum signature. Only
 * accounts can show that: a contract with no visible admin is still driven by
 * whoever its own rules let in.
 */
function isSafeController(r: ScanReport | undefined): boolean {
  return !!r && (r.kind === "lattice-account" || r.kind === "smart-account" || r.kind === "classic-account") && r.score >= 75;
}

export function grade(score: number): ScanReport["grade"] {
  return score >= 90 ? "A" : score >= 75 ? "B" : score >= 50 ? "C" : score >= 25 ? "D" : "F";
}

/** Most context-rule IDs probed when looking for a smart account's rules. */
const MAX_RULE_PROBES = 64;

export class Scanner {
  private cache = new Map<string, ScanReport>();
  private readonly verifierHash?: string;
  private readonly guardHash?: string;
  private readonly accountHash?: string;

  /**
   * `deployments` gives the audited LATTICE wasm hashes. With them, a
   * verifier or guard only counts as LATTICE when its on-chain code is
   * byte-for-byte that wasm, so a look-alike contract cannot fake a good
   * grade. Without them the scanner falls back to interface checks and says
   * so in its findings.
   */
  constructor(
    private readonly client: LatticeClient,
    deployments?: Pick<Deployments, "wasmHashes">,
  ) {
    this.verifierHash = deployments?.wasmHashes.lattice_verifier;
    this.guardHash = deployments?.wasmHashes.lattice_guard;
    this.accountHash = deployments?.wasmHashes.lattice_account;
  }

  async scan(address: string, depth = 0): Promise<ScanReport> {
    const cached = this.cache.get(address);
    if (cached) return cached;
    let report: ScanReport;
    if (address.startsWith("G")) report = await this.scanClassic(address);
    else if (address.startsWith("C")) report = await this.scanContract(address, depth);
    else throw new Error("Address must start with G (account) or C (contract)");
    this.cache.set(address, report);
    return report;
  }

  private base(address: string, kind: Kind): Omit<ScanReport, "score" | "grade" | "verdict" | "recommendation"> {
    const net = this.client.net;
    const path = address.startsWith("G") ? "account" : "contract";
    return {
      address,
      network: net.name,
      kind,
      findings: [],
      controllers: [],
      explorerUrl: net.explorer ? `${net.explorer}/${path}/${address}` : address,
      scannedAt: new Date().toISOString(),
    };
  }

  private finish(
    r: Omit<ScanReport, "score" | "grade" | "verdict" | "recommendation">,
    score: number,
    verdict: string,
    recommendation: string,
  ): ScanReport {
    const s = Math.max(0, Math.min(100, Math.round(score)));
    return { ...r, score: s, grade: grade(s), verdict, recommendation };
  }

  // ---------------------------------------------------------------- G...
  private async scanClassic(address: string): Promise<ScanReport> {
    const res = await fetch(`${this.client.net.horizonUrl}/accounts/${address}`);
    if (res.status === 404) {
      const r = this.base(address, "not-found");
      r.findings.push({ severity: "info", title: "Account not found", detail: "This account does not exist on this network." });
      return this.finish(r, 0, "Not found", "Check the address and network.");
    }
    if (!res.ok) throw new Error(`Horizon error ${res.status}`);
    const acct = (await res.json()) as {
      signers: { key: string; weight: number; type: string }[];
      thresholds: { low_threshold: number; med_threshold: number; high_threshold: number };
      balances: { asset_type: string; balance: string; asset_code?: string }[];
    };
    const r = this.base(address, "classic-account");
    const active = acct.signers.filter((s) => s.weight > 0);
    const xlm = acct.balances.find((b) => b.asset_type === "native")?.balance;
    r.xlmBalance = xlm;
    if (active.length === 0) {
      r.findings.push({ severity: "good", title: "Locked account", detail: "No signer has any weight, so no key, classical or not, can act for this account." });
      return this.finish(r, 95, "Locked: no key can sign", "Nothing to do. The account can never be used again, including to move its balance.");
    }
    const masterActive = active.some((s) => s.key === address);
    r.findings.push({
      severity: "critical",
      title: "Controlled only by ed25519 keys",
      detail: `${active.length} active signer(s), all classical (${[...new Set(active.map((s) => s.type))].join(", ")}). Shor's algorithm breaks ed25519.`,
    });
    if (masterActive) {
      r.findings.push({
        severity: "critical",
        title: "The public key is the address",
        detail: "A G-address is the account's ed25519 public key, so it is already public: a quantum attacker can derive the secret key from it without waiting for a transaction (harvest now, forge later).",
      });
    }
    if (active.length > 1) {
      r.findings.push({
        severity: "high",
        title: "Multisig does not help",
        detail: "Every signer is ed25519. A quantum attacker who can break one key can break all of them.",
      });
    }
    const assets = acct.balances.filter((b) => b.asset_type !== "native").length;
    r.findings.push({
      severity: "info",
      title: "Holdings at risk",
      detail: `${xlm ?? "0"} XLM${assets ? ` and ${assets} other asset(s)` : ""}.`,
    });
    for (const s of active) {
      r.controllers.push({ role: s.key === address ? "master key" : "signer", address: s.key, quantumSafe: false, summary: `ed25519, weight ${s.weight}` });
    }
    return this.finish(
      r,
      5,
      "Quantum-vulnerable: classical keys only",
      "Move funds to a LATTICE account: everyday payments stay one-tap, and large or sensitive actions need an ML-DSA signature.",
    );
  }

  // ---------------------------------------------------------------- C...
  private async scanContract(address: string, depth: number): Promise<ScanReport> {
    const instance = await this.instanceOf(address);
    if (!instance) {
      const r = this.base(address, "not-found");
      r.findings.push({ severity: "info", title: "Contract not found", detail: "No contract instance at this address on this network." });
      return this.finish(r, 0, "Not found", "Check the address and network.");
    }

    if (instance.executable.type === "contractExecutableStellarAsset") {
      return this.scanStellarAsset(address, depth);
    }

    let fns: string[];
    let upgradeable: boolean;
    try {
      const wasm = await this.client.rpc.getContractWasmByContractId(address);
      upgradeable = await canReplaceOwnCode(wasm);
      fns = contract.Spec.fromWasm(wasm).funcs().map((f) => f.name.toString());
    } catch {
      return this.unknownContract(address, "Code could not be read", "The contract's code or interface could not be loaded, so nothing can be said about who controls it. Try again; if it persists, review the contract by hand.");
    }

    const xlmBalance = await this.xlmBalanceOf(address);
    if (fns.includes("__check_auth")) {
      return fns.includes("get_context_rule")
        ? this.scanSmartAccount(address, fns, xlmBalance)
        : this.scanCustomAccount(address, fns, xlmBalance);
    }
    return this.scanProtocol(address, fns, upgradeable, instance, xlmBalance, depth);
  }

  private unknownContract(address: string, title: string, detail: string, kind: Kind = "contract"): ScanReport {
    const r = this.base(address, kind);
    r.findings.push({ severity: "medium", title, detail });
    return this.finish(r, 30, "Unknown: could not be verified", "Treat this contract as quantum-vulnerable until its admin and code are verified.");
  }

  private async scanStellarAsset(address: string, depth: number): Promise<ScanReport> {
    const r = this.base(address, "stellar-asset");
    const native = address === this.client.nativeAssetContract();
    const admin = (await this.view(address, "admin")) as string | undefined;
    const name = (await this.view(address, "name")) as string | undefined;
    r.findings.push({ severity: "info", title: "Stellar Asset Contract", detail: `Asset ${name ?? "?"}.` });
    if (!admin && !native) {
      return this.unknownContract(address, "Admin could not be read", "This asset has an admin that can mint, claw back or freeze, but it could not be loaded.", "stellar-asset");
    }
    if (!admin) {
      r.findings.push({ severity: "good", title: "Native asset", detail: "XLM has no issuer or admin key." });
      return this.finish(r, 100, "No admin key", "Nothing to do: the native asset has no admin.");
    }
    const sub = depth < 1 ? await this.scan(admin, depth + 1) : undefined;
    const safe = isSafeController(sub);
    r.controllers.push({ role: "admin (mint, clawback, freeze)", address: admin, quantumSafe: safe, summary: sub?.verdict ?? "" });
    r.findings.push({
      severity: safe ? "good" : "critical",
      title: safe ? "Admin is quantum-safe" : "Admin key is classical",
      detail: safe
        ? "Minting, clawback and freezing need a post-quantum signature."
        : "Whoever breaks the admin's ed25519 key can mint unlimited supply, claw back or freeze holders.",
    });
    return this.finish(
      r,
      safe ? 92 : 10,
      safe ? "Admin protected by LATTICE" : "Quantum-vulnerable: classical admin can mint",
      safe ? "Keep the admin on a LATTICE account." : "Set the asset admin to a LATTICE account (set_admin), so mint and clawback need ML-DSA.",
    );
  }

  private async scanSmartAccount(address: string, fns: string[], xlmBalance?: string): Promise<ScanReport> {
    const r = this.base(address, "smart-account");
    r.functions = fns;
    r.xlmBalance = xlmBalance;
    const count = Number((await this.view(address, "get_context_rules_count")) ?? 0);
    let pqRules = 0;
    let guardedRules = 0;
    let classicalOnlyRules = 0;
    let unknownPolicyRules = 0;
    let outdatedGuard = false;
    let locked = false;
    let unverified = false;
    // Rule IDs are never reused, so after a rule is removed they have gaps:
    // probe IDs until every rule has been found.
    let found = 0;
    for (let id = 0; found < count && id < MAX_RULE_PROBES; id++) {
      const raw = await this.client.tryViewRaw(address, "get_context_rule", [u32(id)]);
      if (!raw) continue;
      found++;
      const rule = scValToNative(raw) as {
        id: number;
        name: string;
        signers: unknown[];
        policies: string[];
      };
      const pqVerifiers = new Set<string>();
      const pqSigners: string[] = [];
      for (const s of rule.signers) {
        if (Array.isArray(s) && s[0] === "External") {
          const verifier = s[1] as string;
          const keyData = s[2] as Uint8Array;
          if (keyData?.length === 33 && [44, 65, 87].includes(keyData[0]) && (await this.isLatticeVerifier(verifier))) {
            pqSigners.push(`ML-DSA-${keyData[0]}`);
            pqVerifiers.add(verifier);
          }
        }
      }
      let guarded = false;
      const policies = rule.policies ?? [];
      for (const policy of policies) {
        const policyHash = await this.codeHash(policy);
        if (policyHash && OUTDATED_GUARD_HASHES.has(policyHash)) {
          outdatedGuard = true;
          continue;
        }
        if (!(await this.isLatticeGuard(policy))) continue;
        const cfg = await this.view(policy, "config", [addr(address), u32(rule.id)]);
        // The guard only helps if it treats this rule's ML-DSA signer as the
        // post-quantum one.
        const config = cfg as { pq_verifier?: string; limits?: object; allowed_calls?: Record<string, string[]> } | undefined;
        const pqVerifier = config?.pq_verifier;
        if (pqVerifier && pqVerifiers.has(pqVerifier)) {
          guarded = true;
          const tokens = Object.keys(config?.limits ?? {}).length;
          const calls = Object.values(config?.allowed_calls ?? {}).reduce((n, fns) => n + fns.length, 0);
          r.findings.push({
            severity: "info",
            title: "What the everyday key can do alone",
            detail: `Rule ${rule.id}: move ${tokens} token(s) within an allowance and call ${calls} approved function(s). Everything else needs ML-DSA.`,
          });
          if ((await this.view(policy, "is_locked", [addr(address)])) === true) locked = true;
          r.findings.push(
            pqSigners.length > 1
              ? { severity: "good", title: `${pqSigners.length} ML-DSA keys`, detail: `Rule ${rule.id}: losing one key does not lock the owner out. Any one of them can act alone, so each needs the same protection.` }
              : { severity: "info", title: "No backup ML-DSA key", detail: `Rule ${rule.id}: if its only ML-DSA key is lost, the account is limited to what the everyday key can do, for good. Register a backup key (lattice backup).` },
          );
        }
      }
      if (pqSigners.length && (!this.verifierHash || (guarded && !this.guardHash))) unverified = true;
      if (pqSigners.length) pqRules++;
      if (pqSigners.length && guarded) guardedRules++;
      if (!pqSigners.length) classicalOnlyRules++;
      // Without policies every signer must sign. With them, the policy decides,
      // and an unrecognised one may accept the classical signer alone.
      const enforced = pqSigners.length > 0 && (guarded || policies.length === 0);
      if (pqSigners.length && !enforced) unknownPolicyRules++;
      r.controllers.push({
        role: `rule ${rule.id} "${rule.name}"`,
        address,
        quantumSafe: enforced,
        summary: `${rule.signers.length} signer(s)${pqSigners.length ? `, post-quantum: ${pqSigners.join(", ")}` : ", none post-quantum"}${guarded ? ", LATTICE guard" : policies.length ? ", unrecognised policy" : ""}`,
      });
    }
    if (found < count) {
      r.findings.push({ severity: "medium", title: "Some rules not inspected", detail: `Found ${found} of ${count} context rules.` });
      classicalOnlyRules += count - found;
    }
    if (unverified) {
      r.findings.push({
        severity: "medium",
        title: "LATTICE code not verified",
        detail: "The scanner had no reference wasm hashes, so it trusted the verifier and guard interfaces without checking their code.",
      });
    }
    if (guardedRules > 0) {
      r.kind = "lattice-account";
      r.findings.push({ severity: "good", title: "LATTICE guard active", detail: "Upgrades, admin changes, account management and large transfers need an ML-DSA signature." });
    }
    if (outdatedGuard) {
      r.findings.push({
        severity: "high",
        title: "Outdated LATTICE guard",
        detail: "This guard version lets the everyday key call any function whose name is not on a fixed list, such as withdrawing a lending position. Replace the policy with the current guard, using the ML-DSA key.",
      });
    }
    if (unknownPolicyRules > 0) {
      r.findings.push({
        severity: "high",
        title: "ML-DSA signer may not be required",
        detail: `${unknownPolicyRules} rule(s) have a post-quantum signer but leave the decision to a policy the scanner does not trust, which may accept the classical signer alone.`,
      });
    }
    const codeVerified = !!this.accountHash && (await this.codeHash(address)) === this.accountHash;
    if (!codeVerified) {
      r.findings.push({
        severity: "medium",
        title: "Account code not verified",
        detail: "This looks like an OpenZeppelin smart account, but its code is not the reviewed LATTICE build, so it may not follow the rules it reports, or may be upgradeable.",
      });
    }
    if (classicalOnlyRules > 0) {
      r.findings.push({
        severity: pqRules > 0 ? "high" : "critical",
        title: `${classicalOnlyRules} rule(s) with classical signers only`,
        detail: "Any rule without an ML-DSA signer can be satisfied by an attacker who breaks ed25519 or P-256 keys.",
      });
    }
    if (locked) r.findings.push({ severity: "good", title: "Lockdown engaged", detail: "Everything currently needs the ML-DSA key." });
    const enforcedEverywhere = pqRules > 0 && classicalOnlyRules + unknownPolicyRules === 0;
    const score = enforcedEverywhere ? (!codeVerified ? 70 : guardedRules > 0 ? 96 : 80) : pqRules > 0 ? 45 : 15;
    return this.finish(
      r,
      score,
      score >= 90 ? "Quantum-safe LATTICE account" : score >= 75 ? "Post-quantum signature required" : enforcedEverywhere ? "Post-quantum rules, but unverified account code" : pqRules > 0 ? "Post-quantum signature not enforced" : "Quantum-vulnerable smart account",
      score >= 90
        ? "Keep the ML-DSA seed offline. Pull the lockdown switch if the everyday key is ever exposed."
        : score >= 75
          ? "Keep the ML-DSA seed offline."
          : enforcedEverywhere
          ? "The rules are right. Have the account's code reviewed: check that it uses the OpenZeppelin authorization logic and cannot be upgraded with a classical key."
          : pqRules > 0 && guardedRules === 0
          ? "Attach the current LATTICE guard with `add_policy` to every rule, in place of policies that may accept the classical signer alone; no redeploy needed."
          : "Add an ML-DSA signer with `add_signer` and the LATTICE guard with `add_policy`; no redeploy needed.",
    );
  }

  private async scanCustomAccount(address: string, fns: string[], xlmBalance?: string): Promise<ScanReport> {
    const r = this.base(address, "custom-account");
    r.functions = fns;
    r.xlmBalance = xlmBalance;
    r.findings.push({
      severity: "high",
      title: "Custom account with unknown signature scheme",
      detail: "This account implements its own __check_auth. LATTICE cannot tell which keys it accepts; most use ed25519 or P-256 (passkeys), both breakable by a quantum computer.",
    });
    return this.finish(r, 30, "Unknown: custom account", "Use an OpenZeppelin smart account with the LATTICE signer and guard.");
  }

  private async scanProtocol(
    address: string,
    fns: string[],
    upgradeable: boolean,
    instance: xdr.ScContractInstance,
    xlmBalance: string | undefined,
    depth: number,
  ): Promise<ScanReport> {
    const r = this.base(address, "contract");
    r.functions = fns;
    r.xlmBalance = xlmBalance;
    const admins = new Map<string, string>();
    for (const v of ADMIN_VIEWS) {
      if (!fns.includes(v)) continue;
      const a = await this.view(address, v);
      if (typeof a === "string" && /^[GC][A-Z2-7]{55}$/.test(a)) admins.set(a, v);
    }
    // Addresses stored in instance storage under admin-like keys.
    for (const e of instance.storage ?? []) {
      const key = scValToNative(e.key);
      const keyName = (Array.isArray(key) ? String(key[0]) : String(key)).toLowerCase();
      if (!ADMIN_LIKE.test(keyName)) continue;
      if (e.val.type === "scvAddress") admins.set(Address.fromScVal(e.val).toString(), `storage:${keyName}`);
    }


    let allSafe = true;
    for (const [admin, via] of admins) {
      const sub = depth < 1 && admin !== address ? await this.scan(admin, depth + 1) : undefined;
      const safe = isSafeController(sub);
      allSafe &&= safe;
      const classical = sub?.kind === "classic-account" || sub?.kind === "smart-account";
      r.controllers.push({ role: `admin (${via})`, address: admin, quantumSafe: safe, summary: sub?.verdict ?? "not scanned" });
      r.findings.push({
        severity: safe ? "good" : "critical",
        title: safe ? "Admin is quantum-safe" : classical ? "Admin can be taken over with a broken ed25519 key" : "Admin not known to be quantum-safe",
        detail: safe
          ? `${admin.slice(0, 8)}… needs an ML-DSA signature to act as admin.`
          : `${admin.slice(0, 8)}… ${classical ? "is controlled by classical keys" : "could not be shown to need a post-quantum signature"}${upgradeable ? ": an attacker could upgrade this contract and drain it" : ""}.`,
      });
    }
    if (upgradeable) {
      const guarded = admins.size > 0 && allSafe;
      r.findings.unshift({
        severity: guarded ? "info" : "high",
        title: "Upgradeable code",
        detail: guarded
          ? "The contract can replace its own code, and its admin needs an ML-DSA signature."
          : "The contract can replace its own code: whoever controls that can take everything it holds.",
      });
    } else {
      r.findings.unshift({ severity: "good", title: "Code cannot be replaced", detail: "The bytecode does not use any of the host functions that change a contract's code." });
    }
    // The absence of a visible admin proves nothing if the contract can be
    // upgraded or its interface mentions one.
    const hiddenAdmin = admins.size === 0 && (upgradeable || fns.some((f) => ADMIN_LIKE.test(f)));
    if (hiddenAdmin) {
      r.findings.push({ severity: "medium", title: "Admin not found", detail: `The contract ${upgradeable ? "is upgradeable" : "has admin functions"} but the scanner could not find who controls it.` });
    }
    const score = admins.size === 0 ? (hiddenAdmin ? 40 : 85) : allSafe ? (upgradeable ? 93 : 95) : upgradeable ? 8 : 35;
    return this.finish(
      r,
      score,
      score >= 90 ? "Admin needs a post-quantum signature" : score >= 75 ? "No admin found" : hiddenAdmin ? "Unknown: admin not found" : "Quantum-vulnerable admin",
      score >= 90
        ? "Keep the admin on a LATTICE account."
        : score >= 75
          ? "Nothing to change: the code is fixed and no admin was found."
          : "Transfer the admin role to a LATTICE account (for example `set_admin`), so upgrades and admin changes need ML-DSA.",
    );
  }

  // ---------------------------------------------------------------- utils
  private async view(contractId: string, method: string, args: xdr.ScVal[] = []): Promise<unknown> {
    const raw = await this.client.tryViewRaw(contractId, method, args);
    return raw ? scValToNative(raw) : undefined;
  }

  private instanceCache = new Map<string, xdr.ScContractInstance | undefined>();
  private async instanceOf(id: string): Promise<xdr.ScContractInstance | undefined> {
    if (this.instanceCache.has(id)) return this.instanceCache.get(id);
    let instance: xdr.ScContractInstance | undefined;
    try {
      const entry = await this.client.rpc.getContractData(id, xdr.ScVal.scvLedgerKeyContractInstance(), rpc.Durability.Persistent);
      const data = entry.val;
      if (data.type === "contractData" && data.contractData.val.type === "scvContractInstance") {
        instance = data.contractData.val.instance;
      }
    } catch (e) {
      // Only "not found" means there is no contract; anything else is a failed scan.
      if ((e as { code?: number })?.code !== 404) throw new Error(`Could not read ${id}: ${(e as Error)?.message ?? "RPC error"}`);
    }
    this.instanceCache.set(id, instance);
    return instance;
  }

  /** Hex hash of a contract's wasm, or undefined for non-wasm or missing contracts. */
  private async codeHash(id: string): Promise<string | undefined> {
    const exe = (await this.instanceOf(id))?.executable;
    if (exe?.type !== "contractExecutableWasm") return undefined;
    return Array.from(exe.wasmHash.value, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  private async isLatticeVerifier(id: string): Promise<boolean> {
    if (this.verifierHash) return (await this.codeHash(id)) === this.verifierHash;
    const ctx = await this.view(id, "context");
    return ctx instanceof Uint8Array && ctx.length === ML_DSA_CONTEXT.length && ctx.every((b, i) => b === ML_DSA_CONTEXT[i]);
  }

  private async isLatticeGuard(id: string): Promise<boolean> {
    if (this.guardHash) return (await this.codeHash(id)) === this.guardHash;
    return (await this.view(id, "default_sensitive")) !== undefined;
  }

  private async xlmBalanceOf(id: string): Promise<string | undefined> {
    const sac = Asset.native().contractId(this.client.net.passphrase);
    const bal = await this.view(sac, "balance", [addr(id)]);
    if (typeof bal !== "bigint") return undefined;
    return (Number(bal) / 1e7).toFixed(7);
  }
}
