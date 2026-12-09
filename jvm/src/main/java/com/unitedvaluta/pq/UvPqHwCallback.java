package com.unitedvaluta.pq;

/**
 * A non-exportable hardware key (Android Keystore StrongBox/TEE) that wraps a 32-byte DEK, for SPEC §8 method 3.
 * Called synchronously from native code on the calling thread. {@code wrap} must authenticate {@code aad}
 * (e.g. AES-256-GCM with aad); {@code unwrap} returns exactly 32 bytes. Throwing or returning null fails closed
 * (UvPqException KEY). The library wipes the arrays it passes and receives; wipe your own copies too.
 */
public interface UvPqHwCallback {
  byte[] wrap(byte[] dek, byte[] aad) throws Exception;

  byte[] unwrap(byte[] wrapped, byte[] aad) throws Exception;
}
