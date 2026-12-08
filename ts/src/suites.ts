// UV-PQ v1 algorithm suites and policy (crypto-agility + downgrade protection).
//
// A suite id names a COMPLETE combination. There is no per-field negotiation:
// an object carries exactly one suite id per role, the id is bound into every
// key derivation and signature, and decoders refuse anything the active
// Policy does not allow. Unknown ids are errors, never "skip".

import { UvPqError } from './encoding.ts';

export const MAGIC = Buffer.from('UVPQ', 'ascii');
export const VERSION = 1;

/** Object kinds (one byte in every UV-PQ object header). */
export const Kind = {
  KemPublicKey: 0x01,
  KemSecretKey: 0x02,
  SigPublicKey: 0x03,
  SigSecretKey: 0x04,
  Envelope: 0x10,
  Signature: 0x20,
  RotationStatement: 0x30,
  ProtectedSecretKey: 0x40,
} as const;
export type KindId = (typeof Kind)[keyof typeof Kind];

/** KEM suites. */
export const KemSuite = {
  /** X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 (FIPS 203) + X25519, SHA3-256 combiner. */
  XWING: 0x0001,
  /**
   * MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3): ML-KEM-1024 (FIPS 203, category 5)
   * + P-384, CG framework, SHA3-256 C2PRI combiner. For long-lived data (Profile.LONG_LIVED).
   */
  MLKEM1024_P384: 0x0002,
} as const;

/** Signature suites (hybrid: BOTH component signatures must verify). */
export const SigSuite = {
  /** ML-DSA-65 (FIPS 204) + Ed25519. Default for tokens, messages, updates. */
  MLDSA65_ED25519: 0x0101,
  /** ML-DSA-87 (FIPS 204) + Ed25519. High-assurance identities. */
  MLDSA87_ED25519: 0x0102,
  /** SLH-DSA-SHA2-128s (FIPS 205, pure) + Ed25519. Long-lived roots, release signing. */
  SLHDSA128S_ED25519: 0x0103,
  /** SLH-DSA-SHA2-256s (FIPS 205, pure, category 5) + Ed25519. Roots of trust that must outlive everything else. */
  SLHDSA256S_ED25519: 0x0104,
} as const;

/** AEAD suites for payloads and key wrapping. */
export const AeadSuite = {
  /** AES-256-GCM, STREAM construction, 64 KiB chunks. */
  AES256GCM: 0x0201,
  /** RESERVED: XChaCha20-Poly1305 STREAM. Implemented by native backends later; refused here. */
  XCHACHA20POLY1305_RESERVED: 0x0202,
} as const;

export interface SigParams {
  readonly id: number;
  readonly name: string;
  /** node:crypto key type of the PQ component */
  readonly pqType: 'ml-dsa-65' | 'ml-dsa-87' | 'slh-dsa-sha2-128s' | 'slh-dsa-sha2-256s';
  readonly pqPublicKeyBytes: number;
  /** bytes stored for the PQ secret: ML-DSA = 32-byte seed xi, SLH-DSA = full 4n secret key */
  readonly pqSecretBytes: number;
  readonly pqSignatureBytes: number;
  /** PKCS#8/SPKI OID (dotted) of the PQ component */
  readonly pqOid: string;
}

export const SIG_PARAMS: ReadonlyMap<number, SigParams> = new Map<number, SigParams>([
  [SigSuite.MLDSA65_ED25519, {
    id: SigSuite.MLDSA65_ED25519, name: 'UVPQ-SIG-MLDSA65-ED25519', pqType: 'ml-dsa-65',
    pqPublicKeyBytes: 1952, pqSecretBytes: 32, pqSignatureBytes: 3309, pqOid: '2.16.840.1.101.3.4.3.18',
  }],
  [SigSuite.MLDSA87_ED25519, {
    id: SigSuite.MLDSA87_ED25519, name: 'UVPQ-SIG-MLDSA87-ED25519', pqType: 'ml-dsa-87',
    pqPublicKeyBytes: 2592, pqSecretBytes: 32, pqSignatureBytes: 4627, pqOid: '2.16.840.1.101.3.4.3.19',
  }],
  [SigSuite.SLHDSA128S_ED25519, {
    id: SigSuite.SLHDSA128S_ED25519, name: 'UVPQ-SIG-SLHDSA128S-ED25519', pqType: 'slh-dsa-sha2-128s',
    pqPublicKeyBytes: 32, pqSecretBytes: 64, pqSignatureBytes: 7856, pqOid: '2.16.840.1.101.3.4.3.20',
  }],
  [SigSuite.SLHDSA256S_ED25519, {
    id: SigSuite.SLHDSA256S_ED25519, name: 'UVPQ-SIG-SLHDSA256S-ED25519', pqType: 'slh-dsa-sha2-256s',
    pqPublicKeyBytes: 64, pqSecretBytes: 128, pqSignatureBytes: 29792, pqOid: '2.16.840.1.101.3.4.3.24',
  }],
]);

export const KEM_NAMES: ReadonlyMap<number, string> = new Map([
  [KemSuite.XWING, 'UVPQ-KEM-XWING'],
  [KemSuite.MLKEM1024_P384, 'UVPQ-KEM-MLKEM1024-P384'],
]);
export const AEAD_NAMES: ReadonlyMap<number, string> = new Map([[AeadSuite.AES256GCM, 'UVPQ-AEAD-AES256GCM-STREAM64K']]);

/**
 * Which suites a caller accepts. Decoding with a policy that does not list a
 * suite is an error (`POLICY`), even if the library implements it. This is
 * the downgrade guard: retiring a suite is a policy change, not a code change.
 */
export interface Policy {
  readonly kem: readonly number[];
  readonly sig: readonly number[];
  readonly aead: readonly number[];
}

export const DEFAULT_POLICY: Policy = Object.freeze({
  kem: Object.freeze([KemSuite.XWING, KemSuite.MLKEM1024_P384]),
  sig: Object.freeze([SigSuite.MLDSA65_ED25519, SigSuite.MLDSA87_ED25519, SigSuite.SLHDSA128S_ED25519, SigSuite.SLHDSA256S_ED25519]),
  aead: Object.freeze([AeadSuite.AES256GCM]),
});

/**
 * Category-5 policy (R-07, research/PQ_FRONTRUNNER_2026-12.md): accepts only NIST security
 * category 5 PQ components: ML-KEM-1024 + P-384 (0x0002), ML-DSA-87 + Ed25519 (0x0102) and
 * SLH-DSA-SHA2-256s + Ed25519 (0x0104). For regulated deployments that require the highest
 * parameter sets (ANSSI 2026, ASD ISM after 2030) and for UV long-lived data. Objects made with
 * X-Wing / ML-DSA-65 / SLH-DSA-128s are refused with code POLICY, never silently accepted.
 */
export const CAT5_POLICY: Policy = Object.freeze({
  kem: Object.freeze([KemSuite.MLKEM1024_P384]),
  sig: Object.freeze([SigSuite.MLDSA87_ED25519, SigSuite.SLHDSA256S_ED25519]),
  aead: Object.freeze([AeadSuite.AES256GCM]),
});

/**
 * Profiles name a whole choice of suites for a purpose, so callers pick "what is this key for"
 * instead of algorithms. Existing function defaults are unchanged (X-Wing / caller-chosen
 * signature suite); profiles are opt-in. See SPEC.md §3.1 and DEVELOPER_GUIDE.md.
 *
 * - LONG_LIVED: data at rest, backups, mail store, cloud objects, rotation statements,
 *   identity/authority keys. Category-5 components: ML-KEM-1024 + P-384 (0x0002) and
 *   ML-DSA-87 + Ed25519 (0x0102); roots of trust may use SLH-DSA-SHA2-256s + Ed25519 (0x0104).
 * - INTERACTIVE: sessions, chat messages, tokens, short-lived data: X-Wing (0x0001) and
 *   ML-DSA-65 + Ed25519 (0x0101).
 */
export const Profile = {
  INTERACTIVE: 'interactive',
  LONG_LIVED: 'long-lived',
} as const;
export type ProfileId = (typeof Profile)[keyof typeof Profile];

export interface ProfileSuites {
  readonly kem: number;
  readonly sig: number;
  /** Signature suite for roots of trust under this profile. */
  readonly rootSig: number;
}

export const PROFILE_SUITES: Readonly<Record<ProfileId, ProfileSuites>> = Object.freeze({
  [Profile.INTERACTIVE]: Object.freeze({ kem: KemSuite.XWING, sig: SigSuite.MLDSA65_ED25519, rootSig: SigSuite.MLDSA65_ED25519 }),
  [Profile.LONG_LIVED]: Object.freeze({ kem: KemSuite.MLKEM1024_P384, sig: SigSuite.MLDSA87_ED25519, rootSig: SigSuite.SLHDSA256S_ED25519 }),
});

export function profileSuites(profile: ProfileId): ProfileSuites {
  const p = PROFILE_SUITES[profile];
  if (!p) throw new UvPqError('SUITE', `unknown profile ${String(profile)}`);
  return p;
}

export function requireKem(policy: Policy, id: number): void {
  if (!KEM_NAMES.has(id)) throw new UvPqError('SUITE', `unknown/unsupported KEM suite 0x${id.toString(16)}`);
  if (!policy.kem.includes(id)) throw new UvPqError('POLICY', `KEM suite 0x${id.toString(16)} not allowed`);
}
export function requireSig(policy: Policy, id: number): SigParams {
  const p = SIG_PARAMS.get(id);
  if (!p) throw new UvPqError('SUITE', `unknown/unsupported signature suite 0x${id.toString(16)}`);
  if (!policy.sig.includes(id)) throw new UvPqError('POLICY', `signature suite 0x${id.toString(16)} not allowed`);
  return p;
}
export function requireAead(policy: Policy, id: number): void {
  if (!AEAD_NAMES.has(id)) throw new UvPqError('SUITE', `unknown/unsupported AEAD suite 0x${id.toString(16)}`);
  if (!policy.aead.includes(id)) throw new UvPqError('POLICY', `AEAD suite 0x${id.toString(16)} not allowed`);
}
