# Releasing UV-PQ (npm, crates.io, pub.dev, Maven Central)

Status 2026-12-09: **release-ready, nothing published.** Every package has complete metadata, one shared version,
SBOM generation and build provenance wired up. Publishing happens only after the maintainers' release approval.

| Ecosystem | Package | Manifest | Guard until "ja" |
|---|---|---|---|
| npm | `uvpq` | `ts/package.json` (`publishConfig.provenance`) | release workflow input + protected environment |
| crates.io | `uvpq`, `uvpq-ffi` | `rust/*/Cargo.toml` | `publish = false` |
| pub.dev | `uvpq` | `dart/uvpq/pubspec.yaml` | `publish_to: none` |
| Maven Central | `com.unitedvaluta:uvpq` | `jvm/pom.xml` | needs namespace + signing key; not configured |

## Checks
- `node ts/tools/check-release.ts` (also `ts/test/release.test.ts`): one version everywhere, metadata complete, no
  forbidden claims in descriptions, publish guards in place.
- `publish/workflows/release.yml` (manual trigger only; default **dry run**): `npm pack`, `cargo package`,
  `dart pub publish --dry-run`, `mvn package`; CycloneDX SBOMs (npm, Cargo, Maven) and a
  CBOM per shipped source tree (`uvpq-rust.cbom.json`, `uvpq-ts.cbom.json`, from `ts/tools/cbom.ts`; added 2026-12-27); `SHA256SUMS`; Sigstore build-provenance attestation (`actions/attest-build-provenance`) over all of it.

## Release steps (after the maintainers' release approval, in this order)
1. Version bump in all manifests (the check enforces they match), CHANGELOG entry, tag `uv-pq-v<version>`.
2. Release commit removes `publish = false` / `publish_to: none`; run the check with `UVPQ_RELEASE=1`.
3. Registry tokens as secrets of the protected `release` environment (required reviewer: a maintainer); never in
   the repo, chat or logs. pub.dev: automated publishing via GitHub OIDC. Maven Central: namespace
   `com.unitedvaluta` verified, GPG signing key outside the repo.
4. Run `release` with `publish: true`; approve the environment; verify the attestations (`gh attestation verify`).
5. Release statement signed with the k-of-n roots (DEVELOPER_GUIDE, "Release and update signing"), as for earlier previews.

Not part of this: Swift Package (needs a Mac), and the native binaries for Dart/JVM (shipped per platform with
the GitHub release, reproducible build `reproducible.yml`).
