/** Reading and checking Soroban authorization entries before they are signed. */
import { Address, scValToNative, xdr } from "@stellar/stellar-sdk";

/** Number of auth contexts an entry produces: one per invocation in its tree. */
export function countInvocations(inv: xdr.SorobanAuthorizedInvocation): number {
  return 1 + inv.subInvocations.reduce((n: number, s: xdr.SorobanAuthorizedInvocation) => n + countInvocations(s), 0);
}

/** Readable form of one authorized call, for confirmation prompts. */
function describeCall(fn: xdr.SorobanAuthorizedFunction): string {
  if (fn.type !== "sorobanAuthorizedFunctionTypeContractFn") return "deploy a contract";
  const c = fn.contractFn;
  const args = c.args.map((a) => {
    try {
      return JSON.stringify(scValToNative(a), (_k, v) => (typeof v === "bigint" ? v.toString() : v));
    } catch {
      return a.toXDR("base64");
    }
  });
  return `${Address.fromScAddress(c.contractAddress)}.${c.functionName}(${args.join(", ")})`;
}

/**
 * Every call an auth entry would authorize apart from the requested one. The
 * entry comes from the RPC server, which must not be able to choose what the
 * owner's keys sign.
 */
export function unrequestedCalls(
  root: xdr.SorobanAuthorizedInvocation,
  requested: { contract: string; method: string; args: xdr.ScVal[] },
): string[] {
  const out: string[] = [];
  const fn = root.function;
  const want = new xdr.InvokeContractArgs({
    contractAddress: Address.fromString(requested.contract).toScAddress(),
    functionName: requested.method,
    args: requested.args,
  });
  const isRequested =
    fn.type === "sorobanAuthorizedFunctionTypeContractFn" && fn.contractFn.toXDR("base64") === want.toXDR("base64");
  if (!isRequested) out.push(describeCall(fn));
  const walk = (inv: xdr.SorobanAuthorizedInvocation) => {
    for (const sub of inv.subInvocations) {
      out.push(describeCall(sub.function));
      walk(sub);
    }
  };
  walk(root);
  return out;
}

/** The address credentials of an entry, for both credential versions. */
export function addressCreds(entry: xdr.SorobanAuthorizationEntry): xdr.SorobanAddressCredentials | undefined {
  const c = entry.credentials;
  if (c.type === "sorobanCredentialsAddress") return c.address;
  if (c.type === "sorobanCredentialsAddressV2") return c.addressV2;
  return undefined;
}

export function withCreds(entry: xdr.SorobanAuthorizationEntry, creds: xdr.SorobanAddressCredentials): xdr.SorobanAuthorizationEntry {
  const credentials =
    entry.credentials.type === "sorobanCredentialsAddressV2"
      ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(creds)
      : xdr.SorobanCredentials.sorobanCredentialsAddress(creds);
  return new xdr.SorobanAuthorizationEntry({ credentials, rootInvocation: entry.rootInvocation });
}
