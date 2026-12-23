/**
 * LatticeClient: deploys LATTICE contracts, creates LATTICE accounts and
 * submits transactions authorized by a LATTICE account's classical and/or
 * ML-DSA keys.
 */
import {
  Account,
  Address,
  Asset,
  BASE_FEE,
  Keypair,
  Operation,
  TransactionBuilder,
  hash,
  rpc,
  scValToNative,
  xdr,
  authorizeEntry,
  buildAuthorizationEntryPreimage,
  type Transaction,
} from "@stellar/stellar-sdk";
import { randomBytes } from "@noble/hashes/utils.js";
import { OUTDATED_GUARD_HASHES, network as resolveNetwork, type NetworkConfig } from "./config.js";
import { fromHex, toHex, type OwnerKeys } from "./keys.js";
import {
  addr,
  authDigest,
  authPayloadScVal,
  guardParamsScVal,
  signerScVal,
  sym,
  u32,
  vec,
  type GuardParams,
  type SignerSpec,
} from "./scval.js";

export type SignMode = "classical" | "pq" | "both";

export interface Deployments {
  network: string;
  wasmHashes: Record<string, string>;
  pqVerifier: string;
  edVerifier: string;
  guard: string;
  /** Optional demo objects, filled in by `lattice demo`. */
  demo?: Record<string, string>;
}

/** Whether a deployment uses a guard version with known weaknesses. */
export function hasOutdatedGuard(d: Pick<Deployments, "wasmHashes">): boolean {
  return OUTDATED_GUARD_HASHES.has(d.wasmHashes.lattice_guard);
}

export interface TxResult {
  hash: string;
  returnValue?: unknown;
  ledger?: number;
  explorerUrl: string;
}

export const WASM_NAMES = [
  "lattice_verifier",
  "ed25519_verifier",
  "lattice_guard",
  "lattice_account",
  "demo_protocol",
  "demo_protocol_v2",
] as const;
export type WasmName = (typeof WASM_NAMES)[number];

/** Number of auth contexts an entry produces: one per invocation in its tree. */
export function countInvocations(inv: xdr.SorobanAuthorizedInvocation): number {
  return 1 + inv.subInvocations.reduce((n: number, s: xdr.SorobanAuthorizedInvocation) => n + countInvocations(s), 0);
}

/** Readable form of one authorized call, for confirmation prompts. */
function describeCall(fn: xdr.SorobanAuthorizedFunction): string {
  if (fn.type !== "sorobanAuthorizedFunctionTypeContractFn") return "deploy a contract";
  const c = fn.contractFn;
  const args = c.args.map((a) => {
    try {
      return JSON.stringify(scValToNative(a), (_k, v) => (typeof v === "bigint" ? v.toString() : v));
    } catch {
      return a.toXDR("base64");
    }
  });
  return `${Address.fromScAddress(c.contractAddress)}.${c.functionName}(${args.join(", ")})`;
}

/**
 * Every call an auth entry would authorize apart from the requested one. The
 * entry comes from the RPC server, which must not be able to choose what the
 * owner's keys sign.
 */
export function unrequestedCalls(
  root: xdr.SorobanAuthorizedInvocation,
  requested: { contract: string; method: string; args: xdr.ScVal[] },
): string[] {
  const out: string[] = [];
  const fn = root.function;
  const want = new xdr.InvokeContractArgs({
    contractAddress: Address.fromString(requested.contract).toScAddress(),
    functionName: requested.method,
    args: requested.args,
  });
  const isRequested =
    fn.type === "sorobanAuthorizedFunctionTypeContractFn" && fn.contractFn.toXDR("base64") === want.toXDR("base64");
  if (!isRequested) out.push(describeCall(fn));
  const walk = (inv: xdr.SorobanAuthorizedInvocation) => {
    for (const sub of inv.subInvocations) {
      out.push(describeCall(sub.function));
      walk(sub);
    }
  };
  walk(root);
  return out;
}

/** Function names the guard treats as token movements, governed by allowances. */
const TOKEN_FNS = ["transfer", "transfer_from", "approve", "burn", "burn_from"];

/** The address credentials of an entry, for both credential versions. */
function addressCreds(entry: xdr.SorobanAuthorizationEntry): xdr.SorobanAddressCredentials | undefined {
  const c = entry.credentials;
  if (c.type === "sorobanCredentialsAddress") return c.address;
  if (c.type === "sorobanCredentialsAddressV2") return c.addressV2;
  return undefined;
}

function withCreds(entry: xdr.SorobanAuthorizationEntry, creds: xdr.SorobanAddressCredentials): xdr.SorobanAuthorizationEntry {
  const credentials =
    entry.credentials.type === "sorobanCredentialsAddressV2"
      ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(creds)
      : xdr.SorobanCredentials.sorobanCredentialsAddress(creds);
  return new xdr.SorobanAuthorizationEntry({ credentials, rootInvocation: entry.rootInvocation });
}

export class LatticeClient {
  readonly net: NetworkConfig;
  readonly rpc: rpc.Server;
  readonly feePayer: Keypair;
  log: (msg: string) => void;

  constructor(opts: { network?: string; feePayer: Keypair; log?: (m: string) => void }) {
    this.net = resolveNetwork(opts.network);
    this.rpc = new rpc.Server(this.net.rpcUrl, { allowHttp: this.net.rpcUrl.startsWith("http://") });
    this.feePayer = opts.feePayer;
    this.log = opts.log ?? (() => {});
  }

  explorerTx(hashHex: string): string {
    return this.net.explorer ? `${this.net.explorer}/tx/${hashHex}` : hashHex;
  }

  explorerContract(id: string): string {
    return this.net.explorer ? `${this.net.explorer}/contract/${id}` : id;
  }

  nativeAssetContract(): string {
    return Asset.native().contractId(this.net.passphrase);
  }

  /** Creates and funds a G-account with friendbot if it does not exist yet. */
  async ensureFunded(account: string): Promise<void> {
    try {
      await this.rpc.getAccount(account);
      return;
    } catch {
      /* not found: fund it */
    }
    if (!this.net.friendbotUrl) throw new Error(`Account ${account} does not exist and ${this.net.name} has no friendbot`);
    const res = await fetch(`${this.net.friendbotUrl}?addr=${encodeURIComponent(account)}`);
    if (!res.ok && res.status !== 400) throw new Error(`Friendbot failed: ${res.status} ${await res.text()}`);
    for (let i = 0; i < 20; i++) {
      try {
        await this.rpc.getAccount(account);
        return;
      } catch {
        await sleep(1000);
      }
    }
    throw new Error(`Account ${account} not visible after funding`);
  }

  private async builder(): Promise<TransactionBuilder> {
    const source = await this.rpc.getAccount(this.feePayer.publicKey());
    return new TransactionBuilder(source, {
      fee: BASE_FEE,
      networkPassphrase: this.net.passphrase,
    }).setTimeout(180);
  }

  /**
   * A transaction for read-only simulation. Simulation does not check the
   * source account, so views work without a funded account (and survive a
   * testnet reset).
   */
  private viewTx(contract: string, method: string, args: xdr.ScVal[]): Transaction {
    return new TransactionBuilder(new Account(this.feePayer.publicKey(), "0"), {
      fee: BASE_FEE,
      networkPassphrase: this.net.passphrase,
    })
      .addOperation(Operation.invokeContractFunction({ contract, function: method, args }))
      .setTimeout(0)
      .build();
  }

  /** Simulates, assembles, signs with the fee payer, submits and waits. */
  async submit(tx: Transaction, opts: { simulated?: rpc.Api.SimulateTransactionSuccessResponse } = {}): Promise<TxResult> {
    let sim = opts.simulated;
    if (!sim) {
      const s = await this.rpc.simulateTransaction(tx);
      if (!rpc.Api.isSimulationSuccess(s)) throw simulationError(s);
      sim = s;
    }
    const prepared = rpc.assembleTransaction(tx, sim).build();
    prepared.sign(this.feePayer);
    let sent = await this.rpc.sendTransaction(prepared);
    // The RPC answers TRY_AGAIN_LATER when its queue is full; back off and retry.
    for (let i = 0; sent.status === "TRY_AGAIN_LATER" && i < 5; i++) {
      await sleep(2000 * (i + 1));
      sent = await this.rpc.sendTransaction(prepared);
    }
    if (sent.status === "ERROR" || sent.status === "TRY_AGAIN_LATER") {
      throw new Error(`sendTransaction ${sent.status}: ${sent.errorResult?.toXDR("base64") ?? ""}`);
    }
    const res = await this.rpc.pollTransaction(sent.hash, {
      attempts: 60,
      sleepStrategy: () => 1000,
    });
    if (res.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
      throw new Error(`Transaction ${sent.hash} ${res.status}`);
    }
    return {
      hash: sent.hash,
      ledger: res.ledger,
      returnValue: res.returnValue ? scValToNative(res.returnValue) : undefined,
      explorerUrl: this.explorerTx(sent.hash),
    };
  }

  /** Uploads wasm unless the same code is already on the network. */
  async uploadWasm(code: Uint8Array): Promise<string> {
    const wasmHash = hash(code);
    let exists = false;
    try {
      await this.rpc.getContractWasmByHash(wasmHash);
      exists = true;
    } catch {
      exists = false;
    }
    if (!exists) {
      const tx = (await this.builder()).addOperation(Operation.uploadContractWasm({ wasm: code as Buffer })).build();
      await this.submit(tx);
    }
    return toHex(wasmHash);
  }

  async deployContract(wasmHashHex: string, constructorArgs: xdr.ScVal[] = []): Promise<{ contractId: string; tx: TxResult }> {
    const tx = (await this.builder())
      .addOperation(
        Operation.createCustomContract({
          address: Address.fromString(this.feePayer.publicKey()),
          wasmHash: fromHex(wasmHashHex) as Buffer,
          salt: randomBytes(32) as Buffer,
          constructorArgs,
        }),
      )
      .build();
    const res = await this.submit(tx);
    return { contractId: res.returnValue as string, tx: res };
  }

  /** Uploads every LATTICE wasm and deploys the shared contracts. */
  async deployInfrastructure(readWasm: (name: WasmName) => Uint8Array): Promise<Deployments> {
    const wasmHashes: Record<string, string> = {};
    for (const name of WASM_NAMES) {
      this.log(`upload ${name}.wasm`);
      wasmHashes[name] = await this.uploadWasm(readWasm(name));
    }
    this.log("deploy lattice-verifier");
    const pqVerifier = (await this.deployContract(wasmHashes.lattice_verifier)).contractId;
    this.log("deploy ed25519-verifier");
    const edVerifier = (await this.deployContract(wasmHashes.ed25519_verifier)).contractId;
    this.log("deploy lattice-guard");
    const guard = (await this.deployContract(wasmHashes.lattice_guard)).contractId;
    return { network: this.net.name, wasmHashes, pqVerifier, edVerifier, guard };
  }

  signersFor(keys: OwnerKeys, d: Deployments): { classical: SignerSpec; pq: SignerSpec } {
    return {
      classical: { kind: "external", verifier: d.edVerifier, keyData: keys.classical.publicKey() },
      pq: { kind: "external", verifier: d.pqVerifier, keyData: keys.pq.keyData() },
    };
  }

  /** Deploys a new LATTICE account owned by `keys`. */
  async createAccount(
    keys: OwnerKeys,
    d: Deployments,
    guard: Omit<GuardParams, "pqVerifier">,
  ): Promise<{ contractId: string; tx: TxResult }> {
    if (hasOutdatedGuard(d)) {
      throw new Error(`The LATTICE guard deployed on ${d.network} is an outdated version. Redeploy it first: lattice init --force`);
    }
    return this.deployContract(d.wasmHashes.lattice_account, this.accountArgs(keys, d, guard));
  }

  /** Constructor arguments of a LATTICE account: its signers and policies. */
  accountArgs(keys: OwnerKeys, d: Deployments, guard: Omit<GuardParams, "pqVerifier">): xdr.ScVal[] {
    const { classical, pq } = this.signersFor(keys, d);
    const params = guardParamsScVal({ ...guard, pqVerifier: d.pqVerifier });
    const policies = xdr.ScVal.scvMap([new xdr.ScMapEntry({ key: addr(d.guard), val: params })]);
    return [vec([signerScVal(classical), signerScVal(pq)]), policies];
  }

  /**
   * Calls `contract.method(args)` with the LATTICE account authorizing it.
   * `sign` picks which owner keys sign; the guard decides whether that is
   * enough.
   *
   * The RPC server reports which calls need the account's authorization.
   * Anything beyond the requested call itself (such as a token transfer made
   * by the called contract) is only signed if `approveExtra` accepts it.
   */
  async invokeAsAccount(p: {
    account: string;
    keys: OwnerKeys;
    deployments: Deployments;
    contract: string;
    method: string;
    args: xdr.ScVal[];
    sign: SignMode;
    approveExtra?: (calls: string[]) => boolean | Promise<boolean>;
  }): Promise<TxResult> {
    const op = Operation.invokeContractFunction({ contract: p.contract, function: p.method, args: p.args });
    const draft = (await this.builder()).addOperation(op).build();
    const recorded = await this.rpc.simulateTransaction(draft);
    if (!rpc.Api.isSimulationSuccess(recorded)) throw simulationError(recorded, p.deployments);

    const validUntil = recorded.latestLedger + 100;
    const signers = this.signersFor(p.keys, p.deployments);
    const entries = recorded.result?.auth ?? [];
    const signed: xdr.SorobanAuthorizationEntry[] = [];
    for (const entry of entries) {
      const creds = addressCreds(entry);
      if (!creds) {
        signed.push(entry); // the fee payer, as transaction source
        continue;
      }
      const who = Address.fromScAddress(creds.address).toString();
      if (who === p.account) {
        const extra = unrequestedCalls(entry.rootInvocation, p);
        if (extra.length && !(await p.approveExtra?.(extra))) {
          throw new Error(`Not signed: besides ${p.method}, this would also authorize:\n  ${extra.join("\n  ")}`);
        }
        signed.push(this.signAccountEntry(entry, validUntil, p.account, p.keys, signers, p.sign));
      } else if (who === this.feePayer.publicKey()) {
        signed.push(await authorizeEntry(entry, this.feePayer, validUntil, this.net.passphrase));
      } else {
        throw new Error(`Transaction needs authorization from ${who}, which this client cannot sign for`);
      }
    }

    const withAuth = (await this.builder())
      .addOperation(Operation.invokeContractFunction({ contract: p.contract, function: p.method, args: p.args, auth: signed }))
      .build();
    // Simulate again with the real signatures, so the resources include the
    // account's __check_auth, the verifier calls and the guard.
    const enforced = await this.rpc.simulateTransaction(withAuth, undefined, "enforce");
    if (!rpc.Api.isSimulationSuccess(enforced)) throw simulationError(enforced, p.deployments);
    return this.submit(withAuth, { simulated: enforced });
  }

  /**
   * Sets which functions of `contract` the everyday key may call alone (an
   * empty list removes the approval). Signed with the ML-DSA key.
   */
  async setAllowedCalls(p: {
    account: string;
    keys: OwnerKeys;
    deployments: Deployments;
    contract: string;
    functions: string[];
  }): Promise<TxResult> {
    const token = p.functions.find((f) => TOKEN_FNS.includes(f));
    if (token) throw new Error(`"${token}" cannot be approved: the everyday key moves tokens within their allowance (see set_limit).`);
    const args = vec([addr(p.account), u32(0), addr(p.contract), vec(p.functions.map(sym))]);
    return this.invokeAsAccount({
      account: p.account,
      keys: p.keys,
      deployments: p.deployments,
      contract: p.account,
      method: "execute",
      args: [addr(p.deployments.guard), sym("set_allowed_calls"), args],
      sign: "both",
    });
  }

  /** Fills an account auth entry with an OpenZeppelin `AuthPayload`. */
  signAccountEntry(
    entry: xdr.SorobanAuthorizationEntry,
    validUntil: number,
    account: string,
    keys: OwnerKeys,
    signers: { classical: SignerSpec; pq: SignerSpec },
    mode: SignMode,
  ): xdr.SorobanAuthorizationEntry {
    const creds = addressCreds(entry);
    if (!creds) throw new Error("not an address-credentials entry");
    const preimage = buildAuthorizationEntryPreimage(entry, validUntil, this.net.passphrase);
    const payload = new Uint8Array(hash(preimage.toXDR()));
    const ruleIds = new Array(countInvocations(entry.rootInvocation)).fill(0);
    const digest = authDigest(account, payload, ruleIds);
    const sigs: [SignerSpec, Uint8Array][] = [];
    if (mode === "classical" || mode === "both") sigs.push([signers.classical, keys.classical.sign(digest)]);
    if (mode === "pq" || mode === "both") sigs.push([signers.pq, keys.pq.sigData(digest)]);
    return withCreds(
      entry,
      new xdr.SorobanAddressCredentials({
        address: creds.address,
        nonce: creds.nonce,
        signatureExpirationLedger: validUntil,
        signature: authPayloadScVal(sigs, ruleIds),
      }),
    );
  }

  /** Read-only call through simulation. */
  async view(contract: string, method: string, args: xdr.ScVal[] = []): Promise<unknown> {
    const sim = await this.rpc.simulateTransaction(this.viewTx(contract, method, args));
    if (!rpc.Api.isSimulationSuccess(sim)) throw simulationError(sim);
    return sim.result ? scValToNative(sim.result.retval) : undefined;
  }

  /** Same as `view` but returns the raw ScVal (or undefined on failure). */
  async tryViewRaw(contract: string, method: string, args: xdr.ScVal[] = []): Promise<xdr.ScVal | undefined> {
    try {
      const sim = await this.rpc.simulateTransaction(this.viewTx(contract, method, args));
      if (!rpc.Api.isSimulationSuccess(sim)) return undefined;
      return sim.result?.retval;
    } catch {
      return undefined;
    }
  }
}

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

function simulationError(s: rpc.Api.SimulateTransactionResponse, d?: Deployments): Error {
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

export function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}
