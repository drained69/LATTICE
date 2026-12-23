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
import { addressCreds, countInvocations, unrequestedCalls, withCreds } from "./auth.js";
import { OUTDATED_GUARD_HASHES, network as resolveNetwork, type NetworkConfig } from "./config.js";
import { simulationError } from "./errors.js";
import { fromHex, toHex, type MlDsaKey, type OwnerKeys, type SigningKeys } from "./keys.js";
import {
  addr,
  authDigest,
  authPayloadScVal,
  guardParamsScVal,
  i128,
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

/** A key registered on an account's rule 0. */
export interface AccountSigner {
  /** The account's ID for this signer, which `removeSigner` takes. */
  id: number;
  type: "ml-dsa" | "everyday";
  spec: SignerSpec;
}

const sameSigner = (a: SignerSpec, b: SignerSpec) => signerScVal(a).toXDR("base64") === signerScVal(b).toXDR("base64");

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

/** Function names the guard treats as token movements, governed by allowances. */
const TOKEN_FNS = ["transfer", "transfer_from", "approve", "burn", "burn_from"];

const MAX_STALE_RETRIES = 20;
const STALE_RETRY_MS = 1000;

export class LatticeClient {
  /** The ledger and fee payer sequence number of this client's latest transaction. */
  private seen = { ledger: 0, sequence: 0n };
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

  /**
   * Public RPC endpoints are several servers, and one may lag behind the
   * others. Asks again until the answer includes this client's own latest
   * transaction, so that a contract it just deployed is not "missing".
   */
  private async fresh<T>(ask: () => Promise<T>, isFresh: (answer: T) => boolean): Promise<T> {
    let answer = await ask();
    for (let i = 0; i < MAX_STALE_RETRIES && !isFresh(answer); i++) {
      await sleep(STALE_RETRY_MS);
      answer = await ask();
    }
    return answer;
  }

  private simulate(tx: Transaction, authMode?: rpc.Api.SimulationAuthMode): Promise<rpc.Api.SimulateTransactionResponse> {
    return this.fresh(
      () => this.rpc.simulateTransaction(tx, undefined, authMode),
      (s) => s.latestLedger >= this.seen.ledger,
    );
  }

  private async builder(): Promise<TransactionBuilder> {
    const source = await this.fresh(
      () => this.rpc.getAccount(this.feePayer.publicKey()),
      (a) => BigInt(a.sequenceNumber()) >= this.seen.sequence,
    );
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
      const s = await this.simulate(tx);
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
    this.seen = { ledger: res.ledger, sequence: BigInt(prepared.sequence) };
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

  signersFor(keys: OwnerKeys, d: Deployments): { classical: SignerSpec; pq: SignerSpec };
  signersFor(keys: SigningKeys, d: Deployments): { classical?: SignerSpec; pq: SignerSpec };
  signersFor(keys: SigningKeys, d: Deployments): { classical?: SignerSpec; pq: SignerSpec } {
    return {
      classical: keys.classical && { kind: "external", verifier: d.edVerifier, keyData: keys.classical.publicKey() },
      pq: this.pqSigner(keys.pq, d),
    };
  }

  private pqSigner(key: MlDsaKey, d: Deployments): SignerSpec {
    return { kind: "external", verifier: d.pqVerifier, keyData: key.keyData() };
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
    keys: SigningKeys;
    deployments: Deployments;
    contract: string;
    method: string;
    args: xdr.ScVal[];
    sign: SignMode;
    approveExtra?: (calls: string[]) => boolean | Promise<boolean>;
  }): Promise<TxResult> {
    const op = Operation.invokeContractFunction({ contract: p.contract, function: p.method, args: p.args });
    const draft = (await this.builder()).addOperation(op).build();
    const recorded = await this.simulate(draft);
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
    const enforced = await this.simulate(withAuth, "enforce");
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
    const args = [u32(0), addr(p.contract), vec(p.functions.map(sym))];
    return this.invokeGuard({ account: p.account, keys: p.keys, deployments: p.deployments, method: "set_allowed_calls", args, sign: "both" });
  }

  /** The keys registered on the account's rule 0, the only rule LATTICE accounts are created with. */
  async accountSigners(account: string, d: Deployments): Promise<AccountSigner[]> {
    const rule = (await this.view(account, "get_context_rule", [u32(0)])) as { signers: [string, string, Uint8Array?][]; signer_ids: number[] };
    return rule.signers.map(([kind, address, keyData], i) => ({
      id: rule.signer_ids[i],
      type: kind === "External" && address === d.pqVerifier ? "ml-dsa" : "everyday",
      spec: kind === "External" ? { kind: "external", verifier: address, keyData: new Uint8Array(keyData!) } : { kind: "delegated", address },
    }));
  }

  /**
   * Registers a second ML-DSA key, so that losing the first does not lock the
   * owner out. Either key can then act alone. Does nothing if `backup` is
   * already registered.
   */
  async addBackupKey(p: { account: string; keys: SigningKeys; deployments: Deployments; backup: MlDsaKey }): Promise<TxResult | undefined> {
    const spec = this.pqSigner(p.backup, p.deployments);
    if ((await this.accountSigners(p.account, p.deployments)).some((s) => sameSigner(s.spec, spec))) return undefined;
    return this.addSigner(p, spec);
  }

  /**
   * Takes back an account with a backup ML-DSA key: registers `newKeys`, then
   * removes every other key except the backup. The new keys go in first, so an
   * interrupted recovery never leaves the account without its owner; running
   * it again finishes the job.
   */
  async recoverAccount(p: {
    account: string;
    backup: MlDsaKey;
    newKeys: OwnerKeys;
    deployments: Deployments;
    /** Called once the new keys work, before the old ones are removed. */
    onAdded?: () => void;
  }): Promise<TxResult[]> {
    const { classical, pq } = this.signersFor(p.newKeys, p.deployments);
    const backup = this.pqSigner(p.backup, p.deployments);
    const before = await this.accountSigners(p.account, p.deployments);
    if (!before.some((s) => sameSigner(s.spec, backup))) throw new Error("This backup key is not registered on the account");
    const signing = { account: p.account, keys: { pq: p.backup }, deployments: p.deployments };
    const txs: TxResult[] = [];
    for (const k of [pq, classical]) {
      if (!before.some((s) => sameSigner(s.spec, k))) txs.push(await this.addSigner(signing, k));
    }
    p.onAdded?.();
    for (const s of before) {
      if (![classical, pq, backup].some((k) => sameSigner(s.spec, k))) txs.push(await this.removeSigner({ ...signing, id: s.id }));
    }
    return txs;
  }

  private addSigner(p: { account: string; keys: SigningKeys; deployments: Deployments }, spec: SignerSpec): Promise<TxResult> {
    return this.invokeAsAccount({
      account: p.account, keys: p.keys, deployments: p.deployments, contract: p.account,
      method: "add_signer", args: [u32(0), signerScVal(spec)], sign: "pq",
    });
  }

  /**
   * Removes a key from the account, signed with `keys.pq`. Refuses to remove
   * that key itself or the last ML-DSA key: the account could then never be
   * managed again, and the contracts do not prevent it.
   */
  async removeSigner(p: { account: string; keys: SigningKeys; deployments: Deployments; id: number }): Promise<TxResult> {
    const signers = await this.accountSigners(p.account, p.deployments);
    const target = signers.find((s) => s.id === p.id);
    if (!target) throw new Error("This key is not registered on the account");
    if (target.type === "ml-dsa" && signers.filter((s) => s.type === "ml-dsa").length < 2) {
      throw new Error("This is the account's only ML-DSA key. Removing it would lock the account for good.");
    }
    if (sameSigner(target.spec, this.pqSigner(p.keys.pq, p.deployments))) {
      throw new Error("This is the key that signs the removal. Use the other ML-DSA key to remove it.");
    }
    return this.invokeAsAccount({
      account: p.account, keys: p.keys, deployments: p.deployments, contract: p.account,
      method: "remove_signer", args: [u32(0), u32(p.id)], sign: "pq",
    });
  }

  /** Sends XLM from the fee payer, for example to fund a new account. */
  async sendFromFeePayer(to: string, amount: bigint): Promise<TxResult> {
    const args = [addr(this.feePayer.publicKey()), addr(to), i128(amount)];
    const op = Operation.invokeContractFunction({ contract: this.nativeAssetContract(), function: "transfer", args });
    return this.submit((await this.builder()).addOperation(op).build());
  }

  /**
   * Calls the guard through the account's own `execute`, as its owner. The
   * guard's functions all take the account as their first argument.
   */
  async invokeGuard(p: { account: string; keys: SigningKeys; deployments: Deployments; method: string; args?: xdr.ScVal[]; sign: SignMode }): Promise<TxResult> {
    return this.invokeAsAccount({
      account: p.account, keys: p.keys, deployments: p.deployments, contract: p.account, method: "execute",
      args: [addr(p.deployments.guard), sym(p.method), vec([addr(p.account), ...(p.args ?? [])])], sign: p.sign,
    });
  }

  /** Fills an account auth entry with an OpenZeppelin `AuthPayload`. */
  signAccountEntry(
    entry: xdr.SorobanAuthorizationEntry,
    validUntil: number,
    account: string,
    keys: SigningKeys,
    signers: { classical?: SignerSpec; pq: SignerSpec },
    mode: SignMode,
  ): xdr.SorobanAuthorizationEntry {
    const creds = addressCreds(entry);
    if (!creds) throw new Error("not an address-credentials entry");
    const preimage = buildAuthorizationEntryPreimage(entry, validUntil, this.net.passphrase);
    const payload = new Uint8Array(hash(preimage.toXDR()));
    const ruleIds = new Array(countInvocations(entry.rootInvocation)).fill(0);
    const digest = authDigest(account, payload, ruleIds);
    const sigs: [SignerSpec, Uint8Array][] = [];
    if (mode === "classical" || mode === "both") {
      if (!signers.classical || !keys.classical) throw new Error("The everyday key is needed for this signature");
      sigs.push([signers.classical, keys.classical.sign(digest)]);
    }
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
    const sim = await this.simulate(this.viewTx(contract, method, args));
    if (!rpc.Api.isSimulationSuccess(sim)) throw simulationError(sim);
    return sim.result ? scValToNative(sim.result.retval) : undefined;
  }

  /** Same as `view` but returns the raw ScVal (or undefined on failure). */
  async tryViewRaw(contract: string, method: string, args: xdr.ScVal[] = []): Promise<xdr.ScVal | undefined> {
    try {
      const sim = await this.simulate(this.viewTx(contract, method, args));
      if (!rpc.Api.isSimulationSuccess(sim)) return undefined;
      return sim.result?.retval;
    } catch {
      return undefined;
    }
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}
