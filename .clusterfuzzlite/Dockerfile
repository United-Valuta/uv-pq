FROM gcr.io/oss-fuzz-base/base-builder-rust
RUN apt-get update && apt-get install -y --no-install-recommends zip
COPY . $SRC/uv-pq
WORKDIR $SRC/uv-pq
COPY .clusterfuzzlite/build.sh $SRC/
