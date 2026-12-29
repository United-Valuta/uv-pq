package com.unitedvaluta.pq.jca;

import java.security.spec.AlgorithmParameterSpec;

/**
 * The UV-PQ signature context (domain separation, SPEC.md section 5.2), for example "uv-mail/body". Required: a UV-PQ
 * {@code Signature} refuses to sign or verify until a context is set with {@code setParameter}. There is no default,
 * so a signature made for one purpose cannot be replayed for another by forgetting to set it.
 */
public final class UvPqContextSpec implements AlgorithmParameterSpec {
  private final String context;

  public UvPqContextSpec(String context) {
    if (context == null || context.isEmpty()) throw new IllegalArgumentException("context must be non-empty");
    this.context = context;
  }

  public String getContext() {
    return context;
  }
}
