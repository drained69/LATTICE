/** The Quantum Readiness Scanner section. */
import { Scanner, type ScanReport } from "lattice-sdk";
import { $, D, esc, reader, short } from "./shared";

const EXAMPLES: [string, string][] = [
  ["Demo protocol (LATTICE admin)", D.demo?.protocol ?? ""],
  ["Demo LATTICE account", D.demo?.account ?? ""],
  ["Testnet USDC", "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA"],
  ["USDC issuer account", "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"],
  ["Native XLM", reader.nativeAssetContract()],
];

export function renderExamples() {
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

function gradeColors(score: number) {
  const name = score >= 90 ? "green" : score >= 50 ? "amber" : "red";
  return `--c:var(--${name});--c-tint:${name === "amber" ? "#fff6dc" : `var(--${name}-tint)`}`;
}

function renderReport(r: ScanReport): string {
  const findings = r.findings
    .map((f) => `<li><span class="sev ${f.severity}">${f.severity === "good" ? "ok" : f.severity}</span><div><b>${esc(f.title)}</b><p>${esc(f.detail)}</p></div></li>`)
    .join("");
  const controllers = r.controllers.length
    ? `<div class="controllers"><h4>Controlled by</h4>${r.controllers
        .map(
          (c) => `<div class="ctl"><span class="tag ${c.quantumSafe ? "safe" : "unsafe"}">${c.quantumSafe ? "Post-quantum" : "Classical only"}</span>
            <span>${esc(c.role)}</span>${c.address !== r.address ? `<a href="#" data-scan="${c.address}"><code>${short(c.address)}</code></a>` : ""}
            <span class="muted">${esc(c.summary)}</span></div>`,
        )
        .join("")}</div>`
    : "";
  return `<article class="report">
    <div class="report-top" style="${gradeColors(r.score)}">
      <div class="ring"><div><b>${r.grade}</b><small>${r.score}/100</small></div></div>
      <div>
        <p class="verdict">${esc(r.verdict)}</p>
        <div class="addr">${esc(r.address)}</div>
        <div class="badges"><span class="badge">${esc(r.kind.replace("-", " "))}</span>${r.xlmBalance && Number(r.xlmBalance) > 0 ? `<span class="badge">${Number(r.xlmBalance).toLocaleString()} XLM held</span>` : ""}<span class="badge">${esc(r.network)}</span></div>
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
    history.replaceState(null, "", `#scan=${address}`); // a link to this report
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

/** Opens the report named in a shared link (#scan=ADDRESS). */
export function scanFromLink() {
  const address = /^#scan=([GC][A-Z2-7]{55})$/.exec(location.hash)?.[1];
  if (!address) return;
  $<HTMLInputElement>("scan-input").value = address;
  $("scan").scrollIntoView();
  void scan(address);
}

$("scan-form").addEventListener("submit", (e) => {
  e.preventDefault();
  void scan($<HTMLInputElement>("scan-input").value);
});
