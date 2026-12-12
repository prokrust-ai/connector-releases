# Building connector images

Use **Build release** on protected `main` in `prokrust-ai/connector-releases`.
Select a provider, its full protected main SHA and a version such as
`1.6.0-rc.2` without a leading `v`. The dispatcher and anyone rerunning a
build need the Maintain or Admin role.

GitHub Actions builds Linux AMD64 and ARM64 in parallel on native runners.
Each job checks the provider identity and CI result, builds the runtime and
debug symbols, and checks the architecture of the connector executable.
The symbols label identifies the matching runtime manifest. A separate
unprivileged job assembles the chart from the same source and both manifest
descriptors. Both chart roles pin one OCI index, ordered AMD64 then ARM64.

## Local checks

Use Python 3.12 or later, Git, Helm 3.19 and Docker Buildx with OCI directory
export. Run the tests from this repository.

```sh
python3 -B -m unittest discover -s tests -v
```

Set `SOURCE` and `VERSION` as above and `ARCH` to `amd64` or `arm64` on the
corresponding Linux host. Use a new directory outside the checkout for
`OUTPUT`. No registry login is required.

```sh
python3 -I -B scripts/build_release.py --arch "$ARCH" synthetic "$SOURCE" "$VERSION" "$OUTPUT/$ARCH" > "$OUTPUT/$ARCH.json"
```

After copying both JSON summaries to the same output directory, build the
chart and release metadata.

```sh
AMD64="$(cat "$OUTPUT/amd64.json")" ARM64="$(cat "$OUTPUT/arm64.json")" \
  python3 -I -B scripts/build_release.py --assemble synthetic "$SOURCE" "$VERSION" "$OUTPUT/metadata"
```

## Handoff

Use `--archive` with a new `.tar.gz` destination to package a job's output.
Each architecture archive contains a runtime and a symbols OCI layout.
The metadata archive contains the prepared chart, descriptor, schemas
and a version 2 release record with the source, SDK revision, input hashes,
index digest and both runtime and symbol digests under `platforms`.

All three unsigned archives are public for one day. The isolated publisher
downloads the exact artifact IDs, checks each archive SHA-256, rebuilds the
index from the validated platform records and checks the chart against the
source before requesting release credentials. It never runs provider code.
Debug symbols use separate `VERSION-amd64-symbols` and `VERSION-arm64-symbols`
tags. Keep credentials and private data out of the build.
