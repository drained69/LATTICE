/**
 * What the CLI keeps on disk, in `.lattice/` or `$LATTICE_HOME`: owner keys,
 * the fee payer and which key name owns which account. All files are 0600.
 */
import { Keypair } from "@stellar/stellar-sdk";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fromBackupFile, fromKeyFile, toKeyFile, type BackupFile, type KeyFile, type OwnerKeys } from "../keys.js";

const STATE_DIR = process.env.LATTICE_HOME ?? join(process.cwd(), ".lattice");

export function statePath(...p: string[]): string {
  return join(STATE_DIR, ...p);
}

export function writeSecretFile(path: string, data: unknown): void {
  mkdirSync(join(path, ".."), { recursive: true, mode: 0o700 });
  writeFileSync(path, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
  chmodSync(path, 0o600);
}

export function feePayer(): Keypair {
  const p = statePath("fee-payer.json");
  if (process.env.LATTICE_FEE_PAYER_SECRET) return Keypair.fromSecret(process.env.LATTICE_FEE_PAYER_SECRET);
  if (existsSync(p)) return Keypair.fromSecret(JSON.parse(readFileSync(p, "utf8")).secret);
  const kp = Keypair.random();
  writeSecretFile(p, { secret: kp.secret(), note: "Pays transaction fees only. Holds no LATTICE authority." });
  return kp;
}

export function loadKeys(name: string): OwnerKeys {
  const p = statePath("keys", `${name}.json`);
  if (!existsSync(p)) throw new Error(`No keys named "${name}". Run: lattice keygen --name ${name}`);
  return fromKeyFile(JSON.parse(readFileSync(p, "utf8")) as KeyFile);
}

export function saveKeys(name: string, keys: OwnerKeys): string {
  const p = statePath("keys", `${name}.json`);
  if (existsSync(p)) throw new Error(`Keys "${name}" already exist at ${p}`);
  writeSecretFile(p, toKeyFile(keys));
  return p;
}

interface AccountsFile {
  [network: string]: Record<string, string>;
}

export function accounts(): AccountsFile {
  const p = statePath("accounts.json");
  return existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : {};
}

export function saveAccount(net: string, name: string, id: string): void {
  const a = accounts();
  a[net] = { ...(a[net] ?? {}), [name]: id };
  writeSecretFile(statePath("accounts.json"), a);
}

/** Records that `name` now owns the account, in place of any earlier key name. */
export function moveAccount(net: string, name: string, id: string): void {
  const a = accounts();
  a[net] = { ...Object.fromEntries(Object.entries(a[net] ?? {}).filter(([, v]) => v !== id)), [name]: id };
  writeSecretFile(statePath("accounts.json"), a);
}

export function readBackup(path: string): BackupFile {
  if (!existsSync(path)) throw new Error(`No backup file at ${path}`);
  let f: BackupFile;
  try {
    f = JSON.parse(readFileSync(path, "utf8"));
  } catch {
    throw new Error(`${path} is not a LATTICE backup key file`);
  }
  fromBackupFile(f); // throws if it is something else
  return f;
}

export function accountId(net: string, nameOrId: string): string {
  if (/^C[A-Z2-7]{55}$/.test(nameOrId)) return nameOrId;
  const id = accounts()[net]?.[nameOrId];
  if (!id) throw new Error(`No LATTICE account "${nameOrId}" on ${net}. Run: lattice create --name ${nameOrId}`);
  return id;
}

/** The account and its keys, given its name or its address. */
export function openAccount(net: string, nameOrId: string): { id: string; keys: OwnerKeys } {
  const id = accountId(net, nameOrId);
  const name = id === nameOrId ? Object.entries(accounts()[net] ?? {}).find(([, v]) => v === id)?.[0] : nameOrId;
  if (!name) throw new Error(`No keys known for ${id}. Add its key name to ${statePath("accounts.json")}: {"${net}": {"<key name>": "${id}"}}`);
  return { id, keys: loadKeys(name) };
}
