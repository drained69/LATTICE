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
 * - Other contracts: checked for an upgrade function and an admin/owner,
 *   whose own readiness is scanned in turn.
 */
import { Address, Asset, contract, rpc, scValToNative, xdr } from "@stellar/stellar-sdk";
import type { Deployments, LatticeClient } from "./client.js";
import { ML_DSA_CONTEXT } from "./config.js";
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

const UPGRADE_FNS = ["upgrade", "update_wasm", "upgrade_contract", "set_wasm", "update_code"];
const ADMIN_VIEWS = ["admin", "get_admin", "owner", "get_owner", "governor"];

export function grade(score: number): ScanReport["grade"] {
  return score >= 90 ? "A" : score >= 75 ? "B" : score >= 50 ? "C" : score >= 25 ? "D" : "F";
}

/** Most context-rule IDs probed when looking for a smart account's rules. */
const MAX_RULE_PROBES = 64;

export class Scanner {
  private cache = new Map<string, ScanReport>();
  private readonly verifierHash?: string;
  private readonly guardHash?: string;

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

    let fns: string[] = [];
    try {
      const wasm = await this.client.rpc.getContractWasmByContractId(address);
      const spec = contract.Spec.fromWasm(wasm);
      fns = spec.funcs().map((f) => f.name.toString());
    } catch {
      /* spec unavailable */
    }

    const xlmBalance = await this.xlmBalanceOf(address);
    if (fns.includes("__check_auth")) {
      return fns.includes("get_context_rule")
        ? this.scanSmartAccount(address, fns, xlmBalance)
        : this.scanCustomAccount(address, fns, xlmBalance);
    }
    return this.scanProtocol(address, fns, instance, xlmBalance, depth);
  }

  private async scanStellarAsset(address: string, depth: number): Promise<ScanReport> {
    const r = this.base(address, "stellar-asset");
    const admin = (await this.view(address, "admin")) as string | undefined;
    const name = (await this.view(address, "name")) as string | undefined;
    r.findings.push({ severity: "info", title: "Stellar Asset Contract", detail: `Asset ${name ?? "?"}.` });
    if (!admin) {
      r.findings.push({ severity: "good", title: "Native asset", detail: "XLM has no issuer or admin key." });
      return this.finish(r, 100, "No admin key", "Nothing to do: the native asset has no admin.");
    }
    const sub = depth < 1 ? await this.scan(admin, depth + 1) : undefined;
    const safe = (sub?.score ?? 0) >= 75;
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
      for (const policy of rule.policies ?? []) {
        if (!(await this.isLatticeGuard(policy))) continue;
        const cfg = await this.view(policy, "config", [addr(address), u32(rule.id)]);
        // The guard only helps if it treats this rule's ML-DSA signer as the
        // post-quantum one.
        const pqVerifier = (cfg as { pq_verifier?: string } | undefined)?.pq_verifier;
        if (pqVerifier && pqVerifiers.has(pqVerifier)) {
          guarded = true;
          if ((await this.view(policy, "is_locked", [addr(address)])) === true) locked = true;
        }
      }
      if (pqSigners.length && (!this.verifierHash || (guarded && !this.guardHash))) unverified = true;
      if (pqSigners.length) pqRules++;
      if (pqSigners.length && guarded) guardedRules++;
      if (!pqSigners.length) classicalOnlyRules++;
      r.controllers.push({
        role: `rule ${rule.id} "${rule.name}"`,
        address,
        quantumSafe: pqSigners.length > 0,
        summary: `${rule.signers.length} signer(s)${pqSigners.length ? `, post-quantum: ${pqSigners.join(", ")}` : ", none post-quantum"}${guarded ? ", LATTICE guard" : ""}`,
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
    if (pqRules > 0 && guardedRules === 0) {
      r.findings.push({ severity: "medium", title: "ML-DSA signer without guard", detail: "A post-quantum key is registered but no LATTICE guard decides when it is required." });
    }
    if (classicalOnlyRules > 0) {
      r.findings.push({
        severity: pqRules > 0 ? "high" : "critical",
        title: `${classicalOnlyRules} rule(s) with classical signers only`,
        detail: "Any rule without an ML-DSA signer can be satisfied by an attacker who breaks ed25519 or P-256 keys.",
      });
    }
    if (locked) r.findings.push({ severity: "good", title: "Lockdown engaged", detail: "Everything currently needs the ML-DSA key." });
    const score = guardedRules > 0 && classicalOnlyRules === 0 ? 96 : pqRules > 0 && classicalOnlyRules === 0 ? 85 : pqRules > 0 ? 45 : 15;
    return this.finish(
      r,
      score,
      score >= 90 ? "Quantum-safe LATTICE account" : score >= 75 ? "Post-quantum signer present" : "Quantum-vulnerable smart account",
      score >= 90
        ? "Keep the ML-DSA seed offline. Pull the lockdown switch if the everyday key is ever exposed."
        : pqRules > 0 && guardedRules === 0
          ? "Add the LATTICE guard with `add_policy`, so upgrades, admin changes and large transfers require the ML-DSA key; no redeploy needed."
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
    instance: xdr.ScContractInstance,
    xlmBalance: string | undefined,
    depth: number,
  ): Promise<ScanReport> {
    const r = this.base(address, "contract");
    r.functions = fns;
    r.xlmBalance = xlmBalance;
    const upgradeable = fns.some((f) => UPGRADE_FNS.includes(f));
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
      if (!/admin|owner|governor|manager|operator/.test(keyName)) continue;
      if (e.val.type === "scvAddress") admins.set(Address.fromScVal(e.val).toString(), `storage:${keyName}`);
    }


    let worst = 100;
    for (const [admin, via] of admins) {
      const sub = depth < 1 && admin !== address ? await this.scan(admin, depth + 1) : undefined;
      const safe = (sub?.score ?? 0) >= 75;
      worst = Math.min(worst, sub?.score ?? 20);
      r.controllers.push({ role: `admin (${via})`, address: admin, quantumSafe: safe, summary: sub?.verdict ?? "not scanned" });
      r.findings.push({
        severity: safe ? "good" : "critical",
        title: safe ? "Admin is quantum-safe" : "Admin can be taken over with a broken ed25519 key",
        detail: safe
          ? `${admin.slice(0, 8)}… is a LATTICE account: admin actions need ML-DSA.`
          : `${admin.slice(0, 8)}… is controlled by classical keys${upgradeable ? ": an attacker could upgrade this contract and drain it" : ""}.`,
      });
    }
    if (upgradeable) {
      const guarded = admins.size > 0 && worst >= 75;
      r.findings.unshift({
        severity: guarded ? "info" : "high",
        title: "Upgradeable code",
        detail: guarded
          ? "The contract has an upgrade function, and its admin needs an ML-DSA signature to use it."
          : "The contract has an upgrade function: whoever controls it can replace the code and everything it holds.",
      });
    } else {
      r.findings.unshift({ severity: "good", title: "No upgrade function", detail: "The code cannot be replaced." });
    }
    if (admins.size === 0 && upgradeable) {
      r.findings.push({ severity: "medium", title: "Admin not found", detail: "The contract is upgradeable but LATTICE could not find who controls it." });
      worst = 40;
    }
    const score = admins.size === 0 ? (upgradeable ? 40 : 85) : upgradeable ? (worst >= 75 ? 93 : 8) : worst >= 75 ? 95 : 35;
    return this.finish(
      r,
      score,
      score >= 90 ? "Admin protected by LATTICE" : score >= 75 ? "No classical admin found" : "Quantum-vulnerable admin",
      score >= 90
        ? "Keep the admin on a LATTICE account."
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
    } catch {
      instance = undefined;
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
