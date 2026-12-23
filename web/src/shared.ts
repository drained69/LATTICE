/** Things both halves of the page use: the deployment, a read-only client and small DOM helpers. */
import { Keypair } from "@stellar/stellar-sdk";
import { LatticeClient, type Deployments } from "lattice-sdk";
import deploymentsJson from "../../deployments/testnet.json";

export const D = deploymentsJson as Deployments;
export const XLM = 10_000_000n;
export const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
export const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;

// A read-only client for scanning. Views are simulations, which need no funded account.
export const reader = new LatticeClient({ feePayer: Keypair.random() });
export const explorer = (path: string) => `${reader.net.explorer}/${path}`;

export function kvRow(label: string, value: string, href?: string) {
  return `<div><span>${esc(label)}</span>${href ? `<a href="${href}" target="_blank" rel="noopener">${esc(value)}</a>` : `<code>${esc(value)}</code>`}</div>`;
}
