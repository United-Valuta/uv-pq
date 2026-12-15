FROM gcr.io/oss-fuzz-base/base-builder-rust
RUN apt-get update && apt-get install -y --no-install-recommends zip
# The image pins an older nightly in which core::arch::__cpuid is still unsafe; libcrux-platform needs a current
# one (the repo's own fuzz workflow uses the latest nightly too).
RUN rustup toolchain install nightly --profile minimal --component rust-src
ENV RUSTUP_TOOLCHAIN=nightly
COPY . $SRC/uv-pq
WORKDIR $SRC/uv-pq
COPY .clusterfuzzlite/build.sh $SRC/
