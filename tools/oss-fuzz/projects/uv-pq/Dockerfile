# Copyright 2026 United Valuta
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################
FROM gcr.io/oss-fuzz-base/base-builder-rust
RUN apt-get update && apt-get install -y --no-install-recommends zip
# The image pins an older nightly in which core::arch::__cpuid is still unsafe; libcrux-platform needs a current
# one (the repo's own fuzz workflow uses the latest nightly too).
RUN rustup toolchain install nightly --profile minimal --component rust-src
ENV RUSTUP_TOOLCHAIN=nightly
RUN git clone --depth 1 https://github.com/United-Valuta/uv-pq uv-pq
WORKDIR $SRC/uv-pq
COPY build.sh $SRC/
