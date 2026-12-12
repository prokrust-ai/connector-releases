# Building a connector candidate

Run **Build release** on protected `main` in `prokrust-ai/connector-releases`.
Choose a provider, enter its current full commit SHA on protected `main`,
and supply a release version such as `1.2.3` or `1.2.3-rc.1`. The major
version and any release candidate number must be positive. Omit a leading
`v`. Both the original dispatcher and anyone rerunning the build need the
Maintain or Admin role in this repository.

The job checks the provider repository ID, branch protection and successful
`CI` check at that exact commit. It builds the runtime and debug symbols on a
GitHub-hosted ARM64 runner. It derives registry files from the provider's Helm
template and verifies the rendered descriptor and schema bytes. The builder
cannot publish or sign a release.

## Local checks

Use Python 3.11 or later, Git, Helm 3.19, OpenSSL and Docker Buildx with
Linux ARM64 and OCI directory export support.

```sh
python3 -I -B tests/test_build_release.py
python3 -I -B scripts/build_release.py synthetic "$SOURCE" "$VERSION" "$OUTPUT"
```

Set `SOURCE` and `VERSION` as above. Set `OUTPUT` to a new directory outside
the checkout. No registry login is required. The local command leaves the
candidate in that directory for inspection. Keep it out of source control.

## Handoff

The private temporary directory contains the following files.

- `runtime/` and `symbols/` are OCI layouts, each with one Linux ARM64 manifest.
- `release.json` binds the provider, source, SDK revision, version, input hashes,
  runtime index digest, ARM64 manifest digest, symbol manifest digest and descriptor.
- `descriptor.json`, `connection-v1.json` and `selector-v1.json` are the rendered registry data.
- `chart/` contains the prepared public chart with matching controller and runtime
  image digests, schemas and controller reference.

The build encrypts the complete archive to `ci/transport.pem` and uploads only
`candidate.cms` in the `connector-release-v1` artifact for one day. Download
the exact artifact ID from the build job and check the encrypted file against
the job's SHA-256 output before decryption. Treat the contents as untrusted
until the publishing job validates the source and digest bindings independently.
