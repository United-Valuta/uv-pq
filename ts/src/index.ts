// United Valuta PQ (UV-PQ v1) — TypeScript/Node reference implementation.
// Built on NIST FIPS 203/204/205 via OpenSSL >= 3.5 (node:crypto). Not yet externally audited.

export { UvPqError } from './encoding.ts';
export { AeadSuite, CAT5_POLICY, CNSA2_POLICY, DEFAULT_POLICY, EU_STRICT_POLICY, Kind, KemSuite, PROFILE_SUITES, Profile, SigSuite, VERSION, profileSuites } from './suites.ts';
export type { Policy, ProfileId, ProfileSuites } from './suites.ts';
export { assertBackend, backendInfo } from './primitives.ts';
export { xwingDecapsulate, xwingEncapsulate, xwingGenerate, xwingKeyPairDerand, XWING } from './kem.ts';
export {
  MLKEM1024_P384, mlkem1024p384Decapsulate, mlkem1024p384Encapsulate, mlkem1024p384Generate, mlkem1024p384KeyPairDerand,
} from './kem.ts';
export type { PublicKey, SecretKey } from './objects.ts';
export {
  decodePublicKey, decodeSecretKey, encodePublicKey, encodeSecretKey, generateKemKey, generateKemKeyForProfile, generateSigKey,
  generateSigKeyForProfile,
  keyId, parseSignature, sign, verify, verifyMany, verifyQuorum, MAX_QUORUM_SIGNATURES,
} from './objects.ts';
export { EnvelopeVersion, MAX_DECAP_ATTEMPTS, envelopeVersion, open, openStream, recipients, rewrap, seal, sealStream } from './envelope.ts';
export type { ByteSource, EnvelopeVersionId, OpenOptions, Opened, RewrapOptions, SealOptions, StreamSealOptions } from './envelope.ts';
export { openFile, sealFile } from './file.ts';
export {
  DEFAULT_ARGON2, HwPlatform, Keyring, ProtectMethod, RotationReason, issueRotation, protectSecretKey, unprotectSecretKey, verifyRotation, issueRotationSequenced, verifyRotationSequenced, newRotationState, verifyRotationOrdered,
} from './keys.ts';
export type { HardwareWrap, KeyState, Protector, Rotation, RotationState, SequencedRotation } from './keys.ts';
export {
  COMPOSITE_PREFIX, MLDSA65_ED25519_SHA512, compositeGenerate, compositeKeyPairFromSecret, compositeMessageRepresentative, compositeSign,
  compositeVerify,
} from './composite.ts';
export type { CompositeAlgorithm, CompositeKeyPair } from './composite.ts';
export {
  CHECKPOINT_CONTEXT, GENESIS, MEDIA_CONTEXT, TOOL_CALL_CONTEXT, checkpointsConsistent, link, mediaManifest, signCheckpoint, signMedia, signToolCall, toolCall,
  verifyCheckpoint, verifyCheckpointChain, verifyMedia, verifyToolCall, verifyToolCallChain,
  SESSION_HEAD_CONTEXT, sessionHeadFor, signSessionHead, verifySessionHead, verifyToolCallChainWithHead, verifyToolCallLogOrdered,
  WALLET_INTENT_CONTEXT, WALLET_INTENT_MAX_WINDOW_MS, intentPayloadHash, signWalletIntent, verifyWalletIntent,
} from './provenance.ts';
export type { LogCheckpoint, MediaManifest, SessionHead, SessionHeadState, ToolCall, WalletIntent, WalletIntentExpect } from './provenance.ts';
export {
  PQ_TLS_CIPHERSUITES,
  PQ_TLS_CLASSICAL_FALLBACK, PQ_TLS_HYBRID_GROUPS, TLS_BINDING_CONTEXT, assertPqTls, checkPqTls, pqTlsClientOptions, pqTlsGroups, pqTlsInfo,
  pqTlsServerOptions, signTlsBinding, verifyTlsBinding,
} from './tls.ts';
export type { PqTlsInfo, PqTlsMode, TlsRole } from './tls.ts';
export { awsKms, azureKeyVault, gcpKms, kmsContainerInfo, kmsProtectSecretKey, kmsRewrapSecretKey, kmsUnprotectSecretKey, vaultTransit } from './kms.ts';
export type { KmsWrap } from './kms.ts';
export { coseKeyMlDsa, parseCoseKeyMlDsa, verifyAssertionMlDsa, MLDSA_COSE } from './webauthn.ts';
export type { MlDsaName, AssertionExpectation } from './webauthn.ts';
