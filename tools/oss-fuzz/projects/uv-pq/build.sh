#!/bin/bash -eu
# ClusterFuzzLite / OSS-Fuzz build for UV-PQ: every cargo-fuzz target in rust/fuzz (parsers, decapsulation,
# signature verification, envelope/stream opening including the KEM combiners, differential RustCrypto-vs-libcrux),
# each with its seed corpus from rust/fuzz/corpus (generated from the shared vectors).
cd "$SRC/uv-pq/rust"
cargo fuzz build -O
FUZZ_OUT=fuzz/target/x86_64-unknown-linux-gnu/release
for t in $(cargo fuzz list); do
  cp "$FUZZ_OUT/$t" "$OUT/"
  if [ -d "fuzz/corpus/$t" ] && [ -n "$(ls -A "fuzz/corpus/$t")" ]; then
    (cd "fuzz/corpus/$t" && zip -q -r "$OUT/${t}_seed_corpus.zip" .)
  fi
done
