/** What almost every command starts with: a client, the deployment and an account. */
import type { Command } from "commander";
import { LatticeClient, type Deployments } from "../client.js";
import type { OwnerKeys } from "../keys.js";
import { loadDeployments } from "../node.js";
import { info } from "./output.js";
import { feePayer, openAccount } from "./state.js";

export function client(program: Command): LatticeClient {
  return new LatticeClient({ network: program.opts().network, feePayer: feePayer(), log: info });
}

export function connect(program: Command): { cl: LatticeClient; d: Deployments } {
  const cl = client(program);
  const d = loadDeployments(cl.net.name);
  if (!d) throw new Error(`LATTICE is not deployed on ${cl.net.name}. Run: lattice init`);
  return { cl, d };
}

/** `connect`, plus the account named by `--from` and its keys. */
export function connectAs(program: Command, from: string): { cl: LatticeClient; d: Deployments; id: string; keys: OwnerKeys } {
  const { cl, d } = connect(program);
  return { cl, d, ...openAccount(cl.net.name, from) };
}
