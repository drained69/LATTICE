import "./polyfill";
import { BASE_FEE, Keypair, Operation, TransactionBuilder, scValToNative, type xdr } from "@stellar/stellar-sdk";
import {
  LatticeClient,
  Scanner,
  addr,
  bytes,
  fromHex,
  fromKeyFile,
  hasOutdatedGuard,
  i128,
  newOwnerKeys,
  sym,
  toHex,
  toKeyFile,
  u32,
  vec,
  type Deployments,
  type KeyFile,
  type OwnerKeys,
  type ScanReport,
  type SignMode,
  type TxResult,
} from "lattice-sdk";
import deploymentsJson from "../../deployments/testnet.json";

const D = deploymentsJson as Deployments;
const XLM = 10_000_000n;
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;

// A read-only client for scanning. Views are simulations, which need no funded account.
const reader = new LatticeClient({ feePayer: Keypair.random() });
const explorer = (path: string) => `${reader.net.explorer}/${path}`;

// ------------------------------------------------------------------ scanner
const EXAMPLES: [string, string][] = [
  ["Demo protocol (LATTICE admin)", D.demo?.protocol ?? ""],
  ["Demo LATTICE account", D.demo?.account ?? ""],
  ["Testnet USDC", "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA"],
  ["USDC issuer account", "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"],
  ["Native XLM", reader.nativeAssetContract()],
];

function renderExamples() {
  const box = $("examples");
  box.innerHTML = `<span>Try:</span>`;
  for (const [label, address] of EXAMPLES) {
    if (!address) continue;
    const b = document.createElement("button");
    b.className = "chip";
    b.type = "button";
    b.textContent = label;
    b.onclick = () => {
      $<HTMLInputElement>("scan-input").value = address;
      void scan(address);
    };
    box.appendChild(b);
  }
}

function ringColor(score: number) {
  return score >= 90 ? "var(--mint)" : score >= 50 ? "var(--amber)" : "var(--red)";
}

function renderReport(r: ScanReport): string {
  const findings = r.findings
    .map((f) => `<li><span class="sev ${f.severity}">${f.severity === "good" ? "ok" : f.severity}</span><div><b>${esc(f.title)}</b><p>${esc(f.detail)}</p></div></li>`)
    .join("");
  const controllers = r.controllers.length
    ? `<div class="controllers"><h4>Controlled by</h4>${r.controllers
        .map(
          (c) => `<div class="ctl"><span class="tag ${c.quantumSafe ? "safe" : "unsafe"}">${c.quantumSafe ? "PQ-SAFE" : "CLASSICAL"}</span>
            <span>${esc(c.role)}</span>${c.address !== r.address ? `<a href="#" data-scan="${c.address}"><code>${short(c.address)}</code></a>` : ""}
            <span class="muted">${esc(c.summary)}</span></div>`,
        )
        .join("")}</div>`
    : "";
  return `<article class="report">
    <div class="report-top">
      <div class="ring" style="--p:${r.score};--c:${ringColor(r.score)}"><div><b>${r.grade}</b><small>${r.score}/100</small></div></div>
      <div>
        <p class="verdict">${esc(r.verdict)}</p>
        <div class="addr">${esc(r.address)}</div>
        <div class="badges"><span class="badge">${esc(r.kind)}</span>${r.xlmBalance && Number(r.xlmBalance) > 0 ? `<span class="badge">${Number(r.xlmBalance).toLocaleString()} XLM held</span>` : ""}<span class="badge">${esc(r.network)}</span></div>
      </div>
    </div>
    <ul class="findings">${findings}</ul>
    ${controllers}
    <div class="recommend"><h4>Recommendation</h4><p>${esc(r.recommendation)}</p></div>
    <div class="foot"><span>Scanned ${new Date(r.scannedAt).toLocaleTimeString()}</span><a href="${r.explorerUrl}" target="_blank" rel="noopener">View on explorer ↗</a></div>
  </article>`;
}

async function scan(address: string) {
  const out = $("scan-result");
  address = address.trim();
  if (!/^[GC][A-Z2-7]{55}$/.test(address)) {
    out.innerHTML = `<div class="error">That is not a Stellar G… or C… address.</div>`;
    return;
  }
  $<HTMLButtonElement>("scan-btn").disabled = true;
  out.innerHTML = `<div class="loading"><div class="spinner"></div>Tracing who controls ${short(address)}…</div>`;
  try {
    const report = await new Scanner(reader, D).scan(address);
    out.innerHTML = renderReport(report);
    out.querySelectorAll<HTMLAnchorElement>("[data-scan]").forEach((a) =>
      a.addEventListener("click", (e) => {
        e.preventDefault();
        $<HTMLInputElement>("scan-input").value = a.dataset.scan!;
        void scan(a.dataset.scan!);
      }),
    );
  } catch (e) {
    out.innerHTML = `<div class="error">Scan failed: ${esc((e as Error).message)}</div>`;
  } finally {
    $<HTMLButtonElement>("scan-btn").disabled = false;
  }
}

$("scan-form").addEventListener("submit", (e) => {
  e.preventDefault();
  void scan($<HTMLInputElement>("scan-input").value);
});

// ------------------------------------------------------------------ console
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
const client = () => new LatticeClient({ feePayer: feePayer() });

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

function kvRow(label: string, value: string, href?: string) {
  return `<div><span>${esc(label)}</span>${href ? `<a href="${href}" target="_blank" rel="noopener">${esc(value)}</a>` : `<code>${esc(value)}</code>`}</div>`;
}

function renderSteps() {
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
      const fund = await transferFromFeePayer(cl, state.account!, 1_000n * XLM);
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

async function transferFromFeePayer(cl: LatticeClient, to: string, amount: bigint): Promise<TxResult> {
  const source = await cl.rpc.getAccount(cl.feePayer.publicKey());
  const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: cl.net.passphrase })
    .addOperation(
      Operation.invokeContractFunction({
        contract: cl.nativeAssetContract(),
        function: "transfer",
        args: [addr(cl.feePayer.publicKey()), addr(to), i128(amount)],
      }),
    )
    .setTimeout(180)
    .build();
  return cl.submit(tx);
}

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
    const raw = await reader.tryViewRaw(c, m, args);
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
  save();
  $("log").innerHTML = `<li class="log-empty">Transactions appear here, with links to the block explorer.</li>`;
  renderSteps();
});

// ------------------------------------------------------------------ deployments
function renderDeployments() {
  const rows: [string, string][] = [
    ["lattice-verifier", D.pqVerifier],
    ["lattice-guard", D.guard],
    ["ed25519-verifier", D.edVerifier],
  ];
  if (D.demo?.account) rows.push(["demo LATTICE account", D.demo.account]);
  if (D.demo?.protocol) rows.push(["demo protocol", D.demo.protocol]);
  $("deployments").innerHTML = rows.map(([l, id]) => kvRow(l, id, explorer(`contract/${id}`))).join("");
}

renderExamples();
renderDeployments();
renderSteps();
