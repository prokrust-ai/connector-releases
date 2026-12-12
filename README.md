# Prokrust connector releases

This repository contains the GitHub Actions release workflow for [Synthetic](https://github.com/prokrust-ai/connector-synthetic), [GCS](https://github.com/prokrust-ai/connector-gcs), [BigQuery](https://github.com/prokrust-ai/connector-bigquery), [S3](https://github.com/prokrust-ai/connector-s3), [Iceberg](https://github.com/prokrust-ai/connector-iceberg) and [Paimon](https://github.com/prokrust-ai/connector-paimon). Submit source changes to the provider. Shared Rust code and the provider protocol live in [connector-sdk](https://github.com/prokrust-ai/connector-sdk).

## Release one provider

1. Review the provider's protected main commit and its successful CI run. Choose its next independent version, such as `1.6.0-rc.2`. Check existing source tags and [published charts](https://github.com/prokrust-ai/helm-charts). Never reuse a version for different content.
2. Open [Build release](https://github.com/prokrust-ai/connector-releases/actions/workflows/build-release.yml) on main. Choose **verify**, the provider, its full 40-character SHA and the version without a leading v. Download the receipt. Verify mode checks publishing access and the delegated signatures in memory. It leaves the registry and charts unchanged.
3. A release administrator creates the protected annotated `vVERSION` tag on that exact provider commit. Run **publish** with the same inputs. Both jobs recheck protected main. The publisher requires the matching tag. If a branch advances, review the new source before dispatching again.
4. Check the final receipt, image index and both platform digests, signed chart digest and descriptor before upgrading an installation. Keep older proofs during rollout and rollback. An interrupted publication can resume from identical artifacts. Use **Re-run failed jobs** to keep the original build while it remains available. A conflicting registry tag or chart stops publication.

## Trust and access

Public pull requests run offline tests with read-only permissions. The [Linux AMD64 and ARM64 builds](BUILD.md) use only public source and dependencies. Both platform archives and the chart metadata are publicly downloadable for one day. A fresh publishing runner checks each artifact ID and SHA-256, then validates the source identity, chart files, image labels and OCI hashes. It never executes provider code.

Only the protected dispatch workflow can request short-lived access to the production environment's release credentials. The connector delegate signs the AMD64 and ARM64 runtime manifests and their shared OCI index. Public trust data in `ci/` verifies that delegation. The [central chart workflow](https://github.com/prokrust-ai/helm-charts/blob/main/.github/workflows/publish.yaml) signs the Helm chart separately. Harbor access for pulling runtime images is unchanged.

The identity provider pins the reviewed workflow revision. After merging an automation change, the release administrator must authorize its exact main SHA before dispatching. Keep workflow and environment protection enabled. Never store signing credentials in the repository, artifacts, logs or GitHub secrets.

Run `python3 -B -m unittest discover -s tests -v` with Python 3.12 or later and OpenSSL. See [BUILD.md](BUILD.md) for local builds.

## License

[Apache License 2.0](LICENSE)
