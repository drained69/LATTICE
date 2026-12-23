/** The "use it, then attack it" section: keys, a real testnet account and its actions. */
import { Keypair, scValToNative, type xdr } from "@stellar/stellar-sdk";
import {
  LatticeClient, addr, bytes, fromHex, fromKeyFile, hasOutdatedGuard, i128, newOwnerKeys, sym, toHex, toKeyFile, u32, vec,
  type KeyFile, type OwnerKeys, type SignMode, type TxResult,
} from "lattice-sdk";
import { $, D, XLM, esc, explorer, kvRow, reader } from "./shared";

interface State {
  feePayer?: string;
  keys?: KeyFile;
  account?: string;
  protocol?: string;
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
  const icon = { ok: "✓", blocked: "⛔", note: "•", fail: "!" }[kind];
  li.innerHTML = `<span class="icon">${icon}</span><div>${esc(text)}${sub ? `<small>${esc(sub)}</small>` : ""}${
    tx ? `<a href="${tx.explorerUrl}" target="_blank" rel="noopener">${tx.hash.slice(0, 16)}… ↗</a>` : ""
  }</div>`;
  ul.prepend(li);
}

export function renderSteps() {
  const k = $("keys-out");
  if (owner) {
    k.innerHTML =
      kvRow("everyday key", owner.classical.keypair.publicKey()) +
      kvRow("ML-DSA-44 key", `${owner.pq.publicKey.length}-byte public key`) +
      kvRow("on-chain commitment", toHex(owner.pq.keyData()));
  } else k.innerHTML = "";
  $("step-keys").classList.toggle("done", !!owner);
  $<HTMLButtonElement>("btn-keys").hidden = !!owner;

  const dep = $("deploy-out");
  dep.innerHTML = state.account
    ? kvRow("LATTICE account", state.account, explorer(`contract/${state.account}`)) +
      (state.protocol ? kvRow("protocol (admin = you)", state.protocol, explorer(`contract/${state.protocol}`)) : "")
    : "";
  $("step-deploy").classList.toggle("done", !!state.protocol);
  $("step-deploy").classList.toggle("locked", !owner);
  $<HTMLButtonElement>("btn-deploy").disabled = !owner;
  $<HTMLButtonElement>("btn-deploy").hidden = !!state.protocol;
  $("step-play").classList.toggle("locked", !state.protocol);
  renderActions();
}

$("btn-keys").addEventListener("click", () => {
  owner = newOwnerKeys(44);
  state.keys = toKeyFile(owner);
  save();
  log("note", "Generated an ed25519 key and an ML-DSA-44 key in this browser");
  renderSteps();
});

$("btn-deploy").addEventListener("click", async () => {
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
    btn.textContent = "Deploy (≈30 s)";
    renderSteps();
  }
});

interface Action {
  label: string;
  who: SignMode;
  expect: "allowed" | "blocked";
  attack?: boolean;
  run: () => { contract: string; method: string; args: xdr.ScVal[] };
}

function actions(): { title: string; items: Action[] }[] {
  const acct = state.account!;
  const proto = state.protocol!;
  const xlm = reader.nativeAssetContract();
  const to = feePayer().publicKey();
  const attacker = Keypair.random().publicKey();
  const v2 = bytes(fromHex(D.wasmHashes.demo_protocol_v2));
  const guardCall = (m: string) => ({ contract: acct, method: "execute", args: [addr(D.guard), sym(m), vec([addr(acct)])] });
  return [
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
      b.innerHTML = `<span class="who ${a.who === "classical" ? "classical" : "pq"}">${a.who === "classical" ? "EVERYDAY KEY" : "ML-DSA"}</span>${esc(a.label)}`;
      b.onclick = () => void perform(a, b);
      row.appendChild(b);
    }
    box.appendChild(g);
  }
  void refreshStatus();
}

let busy = false;
async function perform(a: Action, btn: HTMLButtonElement) {
  if (busy || !owner) return;
  busy = true;
  btn.classList.add("busy");
  document.querySelectorAll<HTMLButtonElement>(".act").forEach((b) => (b.disabled = true));
  const call = a.run();
  const who = a.who === "classical" ? "everyday key" : "everyday + ML-DSA keys";
  try {
    const tx = await client().invokeAsAccount({ account: state.account!, keys: owner, deployments: D, ...call, sign: a.who });
    log(a.attack ? "fail" : "ok", `${a.label}: allowed`, `signed with ${who}`, tx);
  } catch (e) {
    const msg = (e as Error).message;
    const blocked = /LATTICE guard|Authorization rejected/.test(msg);
    log(blocked ? "blocked" : "fail", `${a.label}: ${blocked ? "blocked" : "failed"}`, msg);
  } finally {
    busy = false;
    btn.classList.remove("busy");
    document.querySelectorAll<HTMLButtonElement>(".act").forEach((b) => (b.disabled = false));
    void refreshStatus();
  }
}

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
    <div><span>Lockdown</span><b class="${locked ? "red" : ""}">${locked ? "ENGAGED" : "off"}</b></div>
    <div><span>Protocol version</span><b class="${version === 2 ? "mint" : ""}">v${version ?? "?"}</b></div>`;
}

$("btn-reset").addEventListener("click", () => {
  if (!confirm("Forget the keys and account made on this page?")) return;
  state = {};
  owner = undefined;
  current = undefined;
  save();
  $("log").innerHTML = `<li class="log-empty">Transactions appear here, with links to the block explorer.</li>`;
  renderSteps();
});
