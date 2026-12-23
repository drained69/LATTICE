import { Networks } from "@stellar/stellar-sdk";

export type NetworkName = "testnet" | "mainnet" | "local";

export interface NetworkConfig {
  name: NetworkName;
  rpcUrl: string;
  horizonUrl: string;
  passphrase: string;
  friendbotUrl?: string;
  explorer: string;
}

export const NETWORKS: Record<NetworkName, NetworkConfig> = {
  testnet: {
    name: "testnet",
    rpcUrl: "https://soroban-testnet.stellar.org",
    horizonUrl: "https://horizon-testnet.stellar.org",
    passphrase: Networks.TESTNET,
    friendbotUrl: "https://friendbot.stellar.org",
    explorer: "https://stellar.expert/explorer/testnet",
  },
  mainnet: {
    name: "mainnet",
    rpcUrl: "https://mainnet.sorobanrpc.com",
    horizonUrl: "https://horizon.stellar.org",
    passphrase: Networks.PUBLIC,
    explorer: "https://stellar.expert/explorer/public",
  },
  local: {
    name: "local",
    rpcUrl: "http://localhost:8000/soroban/rpc",
    horizonUrl: "http://localhost:8000",
    passphrase: Networks.STANDALONE,
    friendbotUrl: "http://localhost:8000/friendbot",
    explorer: "",
  },
};

const env = (k: string): string | undefined =>
  typeof process !== "undefined" && process.env ? process.env[k] : undefined;

export function network(name?: string): NetworkConfig {
  const n = (name ?? env("LATTICE_NETWORK") ?? "testnet") as NetworkName;
  const cfg = NETWORKS[n];
  if (!cfg) throw new Error(`Unknown network "${n}". Use testnet, mainnet or local.`);
  return {
    ...cfg,
    rpcUrl: env("LATTICE_RPC_URL") ?? cfg.rpcUrl,
    horizonUrl: env("LATTICE_HORIZON_URL") ?? cfg.horizonUrl,
  };
}

/** FIPS 204 context string. Must match `ML_DSA_CONTEXT` in lattice-verifier. */
export const ML_DSA_CONTEXT = new TextEncoder().encode("stellar-lattice-v1");

/**
 * Wasm hashes of LATTICE guards with known weaknesses. Version 1.0.0 let the
 * everyday key call any function whose name was not on a fixed list (such as
 * a lending pool's `withdraw`) and spend almost twice its allowance per window.
 */
export const OUTDATED_GUARD_HASHES: ReadonlySet<string> = new Set([
  "fb2523cfcf818e6b1fff08429d804bb96ca837dc8b3c5cfde5463b5bcde42846",
]);
