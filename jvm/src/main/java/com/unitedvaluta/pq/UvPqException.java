package com.unitedvaluta.pq;

/** Error with the same codes as the TypeScript, Rust and Dart cores. */
public final class UvPqException extends RuntimeException {
  private static final long serialVersionUID = 1L;
  private static final String[] NAMES = {
    "", "ENCODE", "DECODE", "VERSION", "SUITE", "POLICY", "CONTEXT", "NO_KEY", "AUTH", "TRUNCATED",
    "UNSIGNED", "SIGNER_UNKNOWN", "BAD_SIGNATURE", "KEY", "KEM", "BACKEND"};
  public final int status;
  public final String code;

  /** Thrown from native code: the message is the negative status. */
  public UvPqException(String status) {
    this(Integer.parseInt(status.trim()));
  }

  public UvPqException(int status) {
    super(name(status));
    this.status = status;
    this.code = name(status);
  }

  private static String name(int s) {
    if (s < 0 && -s < NAMES.length) return NAMES[-s];
    if (s == -20) return "NULL";
    if (s == -99) return "PANIC";
    return "UNKNOWN";
  }
}
