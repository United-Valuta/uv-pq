// United Valuta PQ (UV-PQ v1) — TypeScript/Node reference implementation.
// Built on NIST FIPS 203/204/205 via OpenSSL >= 3.5 (node:crypto). Not yet externally audited.

export { UvPqError } from './encoding.ts';
export { AeadSuite, DEFAULT_POLICY, Kind, KemSuite, SigSuite, VERSION } from './suites.ts';
export type { Policy } from './suites.ts';
export { assertBackend, backendInfo } from './primitives.ts';
export { xwingDecapsulate, xwingEncapsulate, xwingGenerate, xwingKeyPairDerand, XWING } from './kem.ts';
export type { PublicKey, SecretKey } from './objects.ts';
export {
  decodePublicKey, decodeSecretKey, encodePublicKey, encodeSecretKey, generateKemKey, generateSigKey,
  keyId, parseSignature, sign, verify,
} from './objects.ts';
export { open, recipients, rewrap, seal } from './envelope.ts';
export type { OpenOptions, Opened, RewrapOptions, SealOptions } from './envelope.ts';
export {
  DEFAULT_ARGON2, Keyring, ProtectMethod, RotationReason, issueRotation, protectSecretKey, unprotectSecretKey, verifyRotation,
} from './keys.ts';
export type { KeyState, Protector, Rotation } from './keys.ts';
