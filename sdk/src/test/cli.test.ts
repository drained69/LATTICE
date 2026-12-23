import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkWindow } from "../index.js";

const CLI = fileURLToPath(new URL("../cli.js", import.meta.url));
const ACCOUNT = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";

/** Runs the CLI with a key named "a" and an unreachable RPC server, so nothing can be sent. */
function cli(recorded: Record<string, string>, ...args: string[]) {
  const home = mkdtempSync(join(tmpdir(), "lattice-test-"));
  const env = { ...process.env, LATTICE_HOME: home, LATTICE_NETWORK: "testnet", LATTICE_RPC_URL: "http://127.0.0.1:9", NO_COLOR: "1" };
  const run = (a: string[]) => {
    const r = spawnSync(process.execPath, [CLI, ...a], { env, encoding: "utf8" });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  try {
    assert.equal(run(["keygen", "--name", "a"]).code, 0);
    const file = join(home, "accounts.json");
    writeFileSync(file, JSON.stringify({ testnet: recorded }));
    return { ...run(args), recorded: JSON.parse(readFileSync(file, "utf8")).testnet };
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

test("create refuses to replace the record of an existing account", () => {
  const r = cli({ a: ACCOUNT }, "create", "--name", "a");
  assert.equal(r.code, 1);
  assert.match(r.out, new RegExp(`already has a LATTICE account on testnet: ${ACCOUNT}`));
  assert.deepEqual(r.recorded, { a: ACCOUNT });
});

test("create checks every option before deploying", () => {
  assert.match(cli({}, "create", "--name", "a", "--window", "60").out, /allowance window must be/);
  assert.match(cli({}, "create", "--name", "a", "--fund", "abc").out, /"abc" is not an amount/);
  assert.match(cli({}, "create", "--name", "a", "--xlm-limit", "x").out, /"x" is not an amount/);
});

test("--from accepts an account address and finds its keys", () => {
  // Getting as far as the unreachable server means the keys were found.
  const known = cli({ a: ACCOUNT }, "lockdown", "--from", ACCOUNT);
  assert.equal(known.code, 1);
  assert.doesNotMatch(known.out, /No keys/);
  assert.match(cli({}, "lockdown", "--from", ACCOUNT).out, /No keys known for C/);
});

test("the allowance window has the guard contract's limits", () => {
  assert.equal(checkWindow(3_600), 3_600);
  assert.equal(checkWindow(2_592_000), 2_592_000);
  for (const bad of [0, -5, 1.5, NaN, 3_599, 2_592_001]) assert.throws(() => checkWindow(bad), /1 hour/);
});
