/** The "use it, then attack it" section: keys, a real testnet account and its actions. */
import { Keypair, scValToNative, type xdr } from "@stellar/stellar-sdk";
import {
  LatticeClient, addr, bytes, fromBackupFile, fromHex, fromKeyFile, hasOutdatedGuard, i128, newOwnerKeys, sym, toBackupFile, toHex, toKeyFile, u32, vec,
  type BackupFile, type KeyFile, type OwnerKeys, type SignMode, type TxResult,
} from "lattice-sdk";
import { $, D, XLM, esc, explorer, kvRow, reader } from "./shared";

interface State {
  feePayer?: string;
  keys?: KeyFile;
  account?: string;
  protocol?: string;
  /** The backup ML-DSA key. A real owner keeps it offline, somewhere else. */
  backup?: BackupFile;
  /** New keys of a recovery that has not finished. */
  next?: KeyFile;
  /** The keys a recovery replaced, to show that they no longer work. */
  lost?: KeyFile;
}
const STORE = "lattice-demo-v2";
let state: State = JSON.parse(localStorage.getItem(STORE) ?? "{}");
const save = () => localStorage.setItem(STORE, JSON.stringify(state));

let owner: OwnerKeys | undefined = state.keys ? fromKeyFile(state.keys) : undefined;
const feePayer = () => {
  if (!state.feePayer) {
    state.feePayer = Keypair.random().secret();
    save();
  }
  return Keypair.fromSecret(state.feePayer);
};
// One client for the whole visit: it remembers its latest transaction, so later reads are never older.
let current: LatticeClient | undefined;
const client = () => (current ??= new LatticeClient({ feePayer: feePayer() }));

function log(kind: "ok" | "blocked" | "note" | "fail", text: string, sub?: string, tx?: TxResult) {
  const ul = $("log");
  ul.querySelector(".log-empty")?.remove();
  const li = document.createElement("li");
  li.className = kind;
  li.innerHTML = `<div>${esc(text)}${sub ? `<small>${esc(sub)}</small>` : ""}${
    tx ? `<a href="${tx.explorerUrl}" target="_blank" rel="noopener">${tx.hash.slice(0, 16)}… ↗</a>` : ""
  }</div>`;
  ul.prepend(li);
}

let busy = false;
/** How each action last ended, shown next to it. */
const results: Record<string, string> = {};

export function renderSteps() {
  const k = $("keys-out");
  if (owner) {
    k.innerHTML =
      kvRow("Everyday key", owner.classical.keypair.publicKey()) +
      kvRow("ML-DSA-44 key", `${owner.pq.publicKey.length}-byte public key`) +
      kvRow("On-chain commitment", toHex(owner.pq.keyData()));
  } else k.innerHTML = "";
  $("step-keys").classList.toggle("done", !!owner);
  $<HTMLButtonElement>("btn-keys").hidden = !!owner;

  const dep = $("deploy-out");
  dep.innerHTML = state.account
    ? kvRow("LATTICE account", state.account, explorer(`contract/${state.account}`)) +
      (state.protocol ? kvRow("Protocol you control", state.protocol, explorer(`contract/${state.protocol}`)) : "")
    : "";
  $("step-deploy").classList.toggle("done", !!state.protocol);
  $("step-deploy").classList.toggle("locked", !owner);
  $<HTMLButtonElement>("btn-deploy").disabled = !owner;
  $<HTMLButtonElement>("btn-deploy").hidden = !!state.protocol;
  $("step-play").classList.toggle("locked", !state.protocol);
  renderActions();
}

$("btn-keys").addEventListener("click", generateKeys);

function generateKeys() {
  owner = newOwnerKeys(44);
  state.keys = toKeyFile(owner);
  state.backup = toBackupFile(newOwnerKeys(44).pq, D.network, "");
  save();
  log("note", "Generated an everyday key, an ML-DSA-44 key and a backup in this browser");
  renderSteps();
}

$("btn-deploy").addEventListener("click", () => void deploy());

async function deploy() {
  if (!owner) return;
  if (hasOutdatedGuard(D)) {
    log("fail", "Deploying is paused", "The LATTICE guard on testnet is an outdated version and has to be redeployed first (lattice init).");
    return;
  }
  const btn = $<HTMLButtonElement>("btn-deploy");
  btn.disabled = true;
  const cl = client();
  try {
    btn.textContent = "Funding fee payer…";
    await cl.ensureFunded(cl.feePayer.publicKey());
    log("note", "Testnet fee payer funded by friendbot", cl.feePayer.publicKey());
    if (!state.account) {
      btn.textContent = "Deploying account…";
      const xlmSac = cl.nativeAssetContract();
      const { contractId, tx } = await cl.createAccount(owner, D, { limits: { [xlmSac]: 100n * XLM }, windowSecs: 86_400 });
      state.account = contractId;
      save();
      log("ok", "LATTICE account deployed", contractId, tx);
    }
    // Checked separately, so that a retry after a failure still funds it.
    if ((await cl.view(cl.nativeAssetContract(), "balance", [addr(state.account!)])) === 0n) {
      btn.textContent = "Funding account…";
      const fund = await cl.sendFromFeePayer(state.account!, 1_000n * XLM);
      log("ok", "Account funded with 1,000 XLM", undefined, fund);
    }
    if (state.backup) {
      btn.textContent = "Registering backup key…";
      const tx = await cl.addBackupKey({ account: state.account!, keys: owner, deployments: D, backup: fromBackupFile(state.backup) });
      if (tx) log("ok", "Backup ML-DSA key registered", "signed with the ML-DSA key", tx);
    }
    btn.textContent = "Deploying protocol…";
    const proto = await cl.deployContract(D.wasmHashes.demo_protocol, [addr(state.account!)]);
    log("ok", "Protocol deployed with your LATTICE account as admin", proto.contractId, proto.tx);
    btn.textContent = "Approving set_fee…";
    const allowed = await cl.setAllowedCalls({ account: state.account!, keys: owner, deployments: D, contract: proto.contractId, functions: ["set_fee"] });
    state.protocol = proto.contractId;
    save();
    log("ok", "set_fee approved for the everyday key", "signed with the ML-DSA key", allowed);
  } catch (e) {
    log("fail", "Deployment failed", (e as Error).message);
  } finally {
    btn.textContent = "Deploy (≈40 s)";
    renderSteps();
  }
}

interface Action {
  label: string;
  who: SignMode;
  expect: "allowed" | "blocked";
  attack?: boolean;
  /** Sign with these keys instead of the owner's. */
  keys?: OwnerKeys;
  run: () => { contract: string; method: string; args: xdr.ScVal[] } | Promise<TxResult>;
}

function actions(): { title: string; items: Action[] }[] {
  const acct = state.account!;
  const proto = state.protocol!;
  const xlm = reader.nativeAssetContract();
  const to = feePayer().publicKey();
  const attacker = Keypair.random().publicKey();
  const v2 = bytes(fromHex(D.wasmHashes.demo_protocol_v2));
  const guardCall = (m: string) => ({ contract: acct, method: "execute", args: [addr(D.guard), sym(m), vec([addr(acct)])] });
  const groups: { title: string; items: Action[] }[] = [
    {
      title: "Everyday use",
      items: [
        { label: "Pay 25 XLM", who: "classical", expect: "allowed", run: () => ({ contract: xlm, method: "transfer", args: [addr(acct), addr(to), i128(25n * XLM)] }) },
        { label: "Set protocol fee to 0.4%", who: "classical", expect: "allowed", run: () => ({ contract: proto, method: "set_fee", args: [u32(40)] }) },
      ],
    },
    {
      title: "Attacker with the stolen everyday key",
      items: [
        { label: "Drain 400 XLM", who: "classical", expect: "blocked", attack: true, run: () => ({ contract: xlm, method: "transfer", args: [addr(acct), addr(attacker), i128(400n * XLM)] }) },
        { label: "Upgrade protocol to malicious code", who: "classical", expect: "blocked", attack: true, run: () => ({ contract: proto, method: "upgrade", args: [v2] }) },
        { label: "Take over protocol admin", who: "classical", expect: "blocked", attack: true, run: () => ({ contract: proto, method: "set_admin", args: [addr(attacker)] }) },
        { label: "Remove the LATTICE guard", who: "classical", expect: "blocked", attack: true, run: () => ({ contract: acct, method: "remove_policy", args: [u32(0), u32(0)] }) },
      ],
    },
    {
      title: "Owner: panic button",
      items: [
        { label: "Pull lockdown", who: "classical", expect: "allowed", run: () => guardCall("lockdown") },
        { label: "Pay 1 XLM", who: "classical", expect: "allowed", run: () => ({ contract: xlm, method: "transfer", args: [addr(acct), addr(to), i128(XLM)] }) },
      ],
    },
    {
      title: "Owner with the ML-DSA key",
      items: [
        { label: "Lift lockdown", who: "both", expect: "allowed", run: () => guardCall("lift_lockdown") },
        { label: "Upgrade protocol to v2", who: "both", expect: "allowed", run: () => ({ contract: proto, method: "upgrade", args: [v2] }) },
        { label: "Send 400 XLM", who: "both", expect: "allowed", run: () => ({ contract: xlm, method: "transfer", args: [addr(acct), addr(to), i128(400n * XLM)] }) },
      ],
    },
  ];
  if (state.backup) {
    const items: Action[] = [{ label: "Recover with the backup key", who: "pq", expect: "allowed", run: recover }];
    if (state.lost) {
      const keys = fromKeyFile(state.lost);
      items.push({ label: "Pay 1 XLM with the lost keys", who: "both", expect: "blocked", attack: true, keys, run: () => ({ contract: xlm, method: "transfer", args: [addr(acct), addr(attacker), i128(XLM)] }) });
    }
    groups.push({ title: "Both keys lost: take the account back", items });
  }
  return groups;
}

function renderActions() {
  const box = $("actions");
  if (!state.protocol || !owner) {
    box.innerHTML = `<p class="empty-hint">Finish steps 1 and 2 to unlock the actions.</p>`;
    $("status").innerHTML = "";
    return;
  }
  box.innerHTML = "";
  for (const group of actions()) {
    const g = document.createElement("div");
    g.className = "group";
    g.innerHTML = `<h4>${esc(group.title)}</h4><div class="row"></div>`;
    const row = g.querySelector(".row")!;
    for (const a of group.items) {
      const b = document.createElement("button");
      b.className = `act${a.attack ? " attack" : ""}`;
      b.innerHTML = `<span>${esc(a.label)}</span><span class="who ${a.who}">${{ classical: "everyday key", both: "ML-DSA key", pq: "backup key" }[a.who]}</span><span class="result ${results[a.label] ?? ""}">${results[a.label] ?? "Run"}</span>`;
      b.dataset.label = a.label;
      b.disabled = busy;
      b.onclick = () => void perform(a, b);
      row.appendChild(b);
    }
    box.appendChild(g);
  }
  void refreshStatus();
}

/** Both keys are gone: registers new ones with the backup key and removes the lost ones. */
async function recover(): Promise<TxResult> {
  // Saved first, so that a recovery cut off halfway continues with the same keys.
  state.next ??= toKeyFile(newOwnerKeys(44));
  save();
  const newKeys = fromKeyFile(state.next);
  const txs = await client().recoverAccount({ account: state.account!, backup: fromBackupFile(state.backup!), newKeys, deployments: D });
  state.lost = state.keys;
  state.keys = state.next;
  state.next = undefined;
  owner = newKeys;
  save();
  return txs[txs.length - 1];
}

/** Runs one action and logs the result. Returns whether it ended as expected. */
async function perform(a: Action, btn: HTMLButtonElement): Promise<boolean> {
  if (busy || !owner) return false;
  busy = true;
  btn.classList.add("busy");
  document.querySelectorAll<HTMLButtonElement>(".act").forEach((b) => (b.disabled = true));
  const who = { classical: "the everyday key", both: "the everyday and ML-DSA keys", pq: "the backup ML-DSA key" }[a.who];
  let result = "failed";
  const cell = btn.querySelector(".result")!;
  cell.className = "result";
  cell.textContent = "running";
  try {
    const call = await a.run();
    const tx = "hash" in call ? call : await client().invokeAsAccount({ account: state.account!, keys: a.keys ?? owner, deployments: D, ...call, sign: a.who });
    result = "allowed";
    log(a.attack ? "fail" : "ok", `${a.label}: allowed`, `signed with ${who}`, tx);
  } catch (e) {
    const msg = (e as Error).message;
    const blocked = /LATTICE guard|Authorization rejected/.test(msg);
    if (blocked) result = "blocked";
    log(blocked ? "blocked" : "fail", `${a.label}: ${blocked ? "blocked" : "failed"}`, msg);
  } finally {
    results[a.label] = result;
    cell.className = `result ${result}`;
    cell.textContent = result;
    busy = false;
    btn.classList.remove("busy");
    document.querySelectorAll<HTMLButtonElement>(".act").forEach((b) => (b.disabled = false));
    if (a.run === recover) renderSteps();
    else void refreshStatus();
  }
  return result === a.expect;
}

/** The whole story in one click: keys, deployment, everyday use, attacks, lockdown and recovery. */
const STORY = [
  "Pay 25 XLM", "Set protocol fee to 0.4%", "Drain 400 XLM", "Upgrade protocol to malicious code", "Take over protocol admin",
  "Remove the LATTICE guard", "Pull lockdown", "Lift lockdown", "Upgrade protocol to v2", "Recover with the backup key", "Pay 1 XLM with the lost keys",
];
$("btn-story").addEventListener("click", async () => {
  const btn = $<HTMLButtonElement>("btn-story");
  const note = $("story-note");
  btn.disabled = true;
  btn.textContent = "Running…";
  const stop = (why: string) => { note.textContent = why; };
  try {
    if (!owner) generateKeys();
    if (!state.protocol) {
      note.textContent = "Deploying your account and protocol…";
      await deploy();
    }
    if (!state.protocol) return stop("The deployment did not finish. Run it again to continue.");
    for (const [i, label] of STORY.entries()) {
      const action = actions().flatMap((g) => g.items).find((a) => a.label === label);
      const button = document.querySelector<HTMLButtonElement>(`.act[data-label="${label}"]`);
      if (!action || !button) continue;
      note.textContent = `${i + 1} of ${STORY.length}: ${label}`;
      if (!(await perform(action, button))) return stop(`Stopped at “${label}”. The activity list shows why.`);
    }
    stop("Done. The attacks were blocked, and the owner got the account back.");
  } finally {
    btn.disabled = false;
    btn.textContent = "Run the whole story";
  }
});

async function refreshStatus() {
  if (!state.account || !state.protocol) return;
  const xlm = reader.nativeAssetContract();
  const view = async (c: string, m: string, args: xdr.ScVal[] = []) => {
    const raw = await client().tryViewRaw(c, m, args);
    return raw ? scValToNative(raw) : undefined;
  };
  const [bal, left, locked, version] = await Promise.all([
    view(xlm, "balance", [addr(state.account)]),
    view(D.guard, "remaining", [addr(state.account), u32(0), addr(xlm)]),
    view(D.guard, "is_locked", [addr(state.account)]),
    view(state.protocol, "version"),
  ]);
  const fmt = (v: unknown) => (typeof v === "bigint" ? (Number(v) / 1e7).toLocaleString(undefined, { maximumFractionDigits: 2 }) : "–");
  $("status").innerHTML = `
    <div><span>Balance</span><b>${fmt(bal)} XLM</b></div>
    <div><span>Everyday allowance left</span><b>${fmt(left)} XLM</b></div>
    <div><span>Lockdown</span><b class="${locked ? "red" : ""}">${locked ? "On" : "Off"}</b></div>
    <div><span>Protocol version</span><b class="${version === 2 ? "mint" : ""}">v${version ?? "?"}</b></div>`;
}

$("btn-reset").addEventListener("click", () => {
  if (busy || $<HTMLButtonElement>("btn-story").disabled) return;
  if (!confirm("Forget the keys and account made on this page?")) return;
  state = {};
  owner = undefined;
  current = undefined;
  for (const label in results) delete results[label];
  save();
  $("log").innerHTML = `<li class="log-empty">Transactions appear here, with links to the block explorer.</li>`;
  renderSteps();
});
