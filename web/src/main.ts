import "./polyfill";
import "@fontsource-variable/archivo/wdth.css";
import "@fontsource-variable/geist-mono";
import "./style.css";
import { renderSteps } from "./console";
import { renderExamples, scanFromLink } from "./scanner";
import { $, D, explorer, kvRow } from "./shared";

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
scanFromLink();
