import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { Keypair } from "@stellar/stellar-sdk";
import { ML_DSA_CONTEXT } from "./config.js";

export type MlDsaLevel = 44 | 65 | 87;

const IMPL = { 44: ml_dsa44, 65: ml_dsa65, 87: ml_dsa87 } as const;

export const ML_DSA_LENGTHS: Record<MlDsaLevel, { publicKey: number; signature: number }> = {
  44: { publicKey: 1312, signature: 2420 },
  65: { publicKey: 1952, signature: 3309 },
  87: { publicKey: 2592, signature: 4627 },
};

/**
 * A post-quantum ML-DSA key. Only the 32-byte seed needs to be stored: the
 * full key pair is re-derived from it (FIPS 204 ML-DSA.KeyGen_internal).
 */
export class MlDsaKey {
  readonly level: MlDsaLevel;
  readonly seed: Uint8Array;
  readonly publicKey: Uint8Array;
  private readonly secretKey: Uint8Array;

  constructor(level: MlDsaLevel, seed: Uint8Array) {
    if (seed.length !== 32) throw new Error("ML-DSA seed must be 32 bytes");
    if (!IMPL[level]) throw new Error(`Unsupported ML-DSA level ${level}`);
    this.level = level;
    this.seed = seed;
    const { publicKey, secretKey } = IMPL[level].keygen(seed);
    this.publicKey = publicKey;
    this.secretKey = secretKey;
  }

  static generate(level: MlDsaLevel = 44): MlDsaKey {
    return new MlDsaKey(level, randomBytes(32));
  }

  /** 33-byte key commitment stored in the smart account: level || sha256(pk). */
  keyData(): Uint8Array {
    return keyCommitment(this.level, this.publicKey);
  }

  /** `public_key || signature` over `message`, as the verifier expects. */
  sigData(message: Uint8Array): Uint8Array {
    const sig = IMPL[this.level].sign(message, this.secretKey, { context: ML_DSA_CONTEXT });
    return concat(this.publicKey, sig);
  }

  verify(message: Uint8Array, sigData: Uint8Array): boolean {
    const pkLen = ML_DSA_LENGTHS[this.level].publicKey;
    return IMPL[this.level].verify(sigData.slice(pkLen), message, this.publicKey, {
      context: ML_DSA_CONTEXT,
    });
  }
}

export function keyCommitment(level: MlDsaLevel, publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== ML_DSA_LENGTHS[level].publicKey) {
    throw new Error(`ML-DSA-${level} public key must be ${ML_DSA_LENGTHS[level].publicKey} bytes`);
  }
  return concat(new Uint8Array([level]), sha256(publicKey));
}

/** The classical, everyday key: a plain ed25519 key. */
export class ClassicalKey {
  readonly keypair: Keypair;
  constructor(keypair: Keypair) {
    this.keypair = keypair;
  }
  static generate(): ClassicalKey {
    return new ClassicalKey(Keypair.random());
  }
  static fromSecret(secret: string): ClassicalKey {
    return new ClassicalKey(Keypair.fromSecret(secret));
  }
  publicKey(): Uint8Array {
    return new Uint8Array(this.keypair.rawPublicKey());
  }
  sign(message: Uint8Array): Uint8Array {
    return new Uint8Array(this.keypair.sign(message as Buffer));
  }
}

/** Serializable key bundle for one LATTICE account owner. */
export interface KeyFile {
  version: 1;
  level: MlDsaLevel;
  mlDsaSeed: string; // hex
  classicalSecret: string; // Stellar S... secret
  createdAt: string;
}

export interface OwnerKeys {
  classical: ClassicalKey;
  pq: MlDsaKey;
}

/**
 * What signs for an account. The everyday key is missing when only a backup
 * ML-DSA key is at hand.
 */
export type SigningKeys = Pick<OwnerKeys, "pq"> & Partial<Pick<OwnerKeys, "classical">>;

/** A backup ML-DSA key for one account, kept apart from the owner's key file. */
export interface BackupFile {
  kind: "lattice-backup";
  version: 1;
  network: string;
  account: string;
  level: MlDsaLevel;
  mlDsaSeed: string; // hex
  createdAt: string;
}

export function toBackupFile(key: MlDsaKey, network: string, account: string): BackupFile {
  return { kind: "lattice-backup", version: 1, network, account, level: key.level, mlDsaSeed: toHex(key.seed), createdAt: new Date().toISOString() };
}

export function fromBackupFile(f: BackupFile): MlDsaKey {
  if (f?.kind !== "lattice-backup" || f.version !== 1) throw new Error("This is not a LATTICE backup key file");
  return new MlDsaKey(f.level, fromHex(f.mlDsaSeed));
}

export function newOwnerKeys(level: MlDsaLevel = 44): OwnerKeys {
  return { classical: ClassicalKey.generate(), pq: MlDsaKey.generate(level) };
}

export function toKeyFile(keys: OwnerKeys): KeyFile {
  return {
    version: 1,
    level: keys.pq.level,
    mlDsaSeed: toHex(keys.pq.seed),
    classicalSecret: keys.classical.keypair.secret(),
    createdAt: new Date().toISOString(),
  };
}

export function fromKeyFile(f: KeyFile): OwnerKeys {
  return {
    classical: ClassicalKey.fromSecret(f.classicalSecret),
    pq: new MlDsaKey(f.level, fromHex(f.mlDsaSeed)),
  };
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function toHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function fromHex(h: string): Uint8Array {
  if (h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error("invalid hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}
