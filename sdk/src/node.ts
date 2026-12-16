/** Node-only helpers: wasm files and deployment records on disk. */
import { readFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Deployments, WasmName } from "./client.js";

const here = dirname(fileURLToPath(import.meta.url));

/** Repository root, found by walking up to the folder that holds wasm/. */
export function repoRoot(): string {
  let d = here;
  for (let i = 0; i < 6; i++) {
    if (existsSync(join(d, "wasm", "lattice_verifier.wasm"))) return d;
    d = dirname(d);
  }
  return resolve(here, "..", "..");
}

export function readWasm(name: WasmName): Uint8Array {
  const p = join(repoRoot(), "wasm", `${name}.wasm`);
  if (!existsSync(p)) throw new Error(`Missing ${p}. Run ./scripts/build.sh first.`);
  return new Uint8Array(readFileSync(p));
}

export function deploymentsPath(net: string): string {
  return join(repoRoot(), "deployments", `${net}.json`);
}

export function loadDeployments(net: string): Deployments | undefined {
  const p = deploymentsPath(net);
  return existsSync(p) ? (JSON.parse(readFileSync(p, "utf8")) as Deployments) : undefined;
}

export function saveDeployments(d: Deployments): void {
  const p = deploymentsPath(d.network);
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, JSON.stringify(d, null, 2) + "\n");
}
