#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build an unsigned, content-addressed connector candidate from public source."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.request

PROVIDERS = {
    "synthetic": 1494093232,
    "gcs": 1494093285,
    "bigquery": 1494093337,
    "s3": 1494093401,
    "iceberg": 1494093451,
    "paimon": 1494093506,
}
ORG = "prokrust-ai"
SDK = f"https://github.com/{ORG}/connector-sdk"
SHA = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"[1-9][0-9]*\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-rc\.[1-9][0-9]*)?")
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
ARCHES = ("amd64", "arm64")
REGISTRY = "ar.prokrust.io/prokrust/"
FILES = {"descriptor.json", "connection-v1.json", "selector-v1.json"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def hex_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def digest(path):
    return "sha256:" + hex_sha(path)


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def validate(slug, source, version):
    require(slug in PROVIDERS, "Unknown provider")
    require(SHA.fullmatch(source) and source != "0" * 40, "Use a full lowercase Git commit SHA")
    require(
        VERSION.fullmatch(version) and all(len(f"{version}-{arch}-symbols") <= 128 for arch in ARCHES),
        "Expected MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-rc.N with positive major and RC number",
    )


def build_layout(src, destination, version, labels, arch, runtime=None):
    require(arch in ARCHES, "Unsupported platform")
    target = "debug-symbols" if runtime else "runtime"
    if runtime:
        labels = {
            **labels,
            "io.prokrust.artifact.kind": "debug-symbols",
            "io.prokrust.runtime.digest": runtime,
        }
    epoch = run("git", "show", "-s", "--format=%ct", "HEAD", cwd=src)
    require(epoch.isdecimal(), "Missing source date")
    options = [option for key, value in labels.items() for option in ("--label", key + "=" + value)]
    subprocess.run(
        [
            "docker",
            "buildx",
            "build",
            "--platform",
            f"linux/{arch}",
            "--target",
            target,
            "--build-arg",
            "PROKRUST_BUILD_VERSION=" + version,
            "--build-arg",
            "SOURCE_DATE_EPOCH=" + epoch,
            "--provenance=false",
            "--sbom=false",
            *options,
            "--output",
            f"type=oci,tar=false,oci-mediatypes=true,rewrite-timestamp=true,dest={destination}",
            ".",
        ],
        cwd=src,
        check=True,
    )
    return finalize_layout(destination, labels, arch)


def finalize_layout(directory, labels, arch):
    """Keep exactly one platform and only the blobs reachable from that manifest."""

    def read(descriptor, media_type):
        hexdigest = descriptor["digest"].removeprefix("sha256:")
        require(
            descriptor["mediaType"] == media_type
            and re.fullmatch("[a-f0-9]{64}", hexdigest)
            and not {"urls", "data"} & descriptor.keys(),
            "Unexpected OCI descriptor",
        )
        path = blobs / hexdigest
        require(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_size == descriptor["size"]
            and digest(path) == descriptor["digest"],
            "Invalid OCI blob",
        )
        expected.add(path)
        if media_type != LAYER:
            return json.loads(path.read_bytes())

    blobs = directory / "blobs/sha256"
    index = directory / "index.json"
    layout = directory / "oci-layout"
    expected = {layout, index}
    require(json.loads(layout.read_bytes()) == {"imageLayoutVersion": "1.0.0"}, "Invalid OCI layout")
    raw = json.loads(index.read_bytes())
    require(raw["schemaVersion"] == 2 and raw["mediaType"] == INDEX, "Expected an OCI image index")
    (leaf,) = raw["manifests"]
    platform = {"architecture": arch, "os": "linux"}
    require(arch in ARCHES and leaf["platform"] == platform, f"Expected Linux {arch}")
    manifest = read(leaf, MANIFEST)
    require(
        manifest["schemaVersion"] == 2 and manifest["mediaType"] == MANIFEST and manifest["layers"],
        "Invalid OCI manifest",
    )
    config = read(manifest["config"], CONFIG)
    require(
        all(config[k] == v for k, v in platform.items())
        and all(config["config"]["Labels"].get(k) == v for k, v in labels.items()),
        "Unexpected image identity",
    )
    for layer in manifest["layers"]:
        read(layer, LAYER)
    require(
        all(not p.is_symlink() for p in directory.rglob("*"))
        and {p for p in directory.rglob("*") if not p.is_dir()} == expected,
        "Unexpected OCI files",
    )
    # Drop transient exporter annotations before computing the published index digest.
    entry = {key: leaf[key] for key in ("mediaType", "digest", "size", "platform")}
    index.write_bytes(compact({"schemaVersion": 2, "mediaType": INDEX, "manifests": [entry]}))
    return entry


def check_binary(directory, entry):
    """Check the newest connector executable, allowing later layers such as licenses."""
    blobs = directory / "blobs/sha256"
    manifest = json.loads((blobs / entry["digest"][7:]).read_bytes())
    target = "usr/local/bin/connector"
    for layer in reversed(manifest["layers"]):
        with tarfile.open(blobs / layer["digest"][7:], "r:gz") as archive:
            # These scratch images only COPY files. Never fall back through a
            # whiteout to an executable that the runtime cannot see.
            require(not any(Path(m.name).name.startswith(".wh.") for m in archive), "Unexpected whiteout")
            try:
                binary = archive.getmember(target)
            except KeyError:
                continue
            require(binary.isfile() and binary.mode & 0o111, "Invalid connector executable")
            header = archive.extractfile(binary).read(20)
            break
    else:
        raise ValueError("Missing connector executable")
    machine = {"amd64": 62, "arm64": 183}[entry["platform"]["architecture"]]
    require(len(header) == 20 and header[:6] == b"\x7fELF\x02\x01"
            and int.from_bytes(header[18:20], "little") == machine, "Wrong connector ELF architecture")


def image_index(platforms):
    """Use stable platform order regardless of which runner finished first."""
    require(set(platforms) == set(ARCHES), "Expected both Linux platforms")
    manifests = []
    for arch in ARCHES:
        item = platforms[arch]
        require(set(item) == {"digest", "size", "symbolsDigest"}
                and all(re.fullmatch("sha256:[0-9a-f]{64}", item[k]) for k in ("digest", "symbolsDigest"))
                and type(item["size"]) is int and item["size"] > 0, "Invalid platform descriptor")
        manifests.append({"mediaType": MANIFEST, "platform": {"architecture": arch, "os": "linux"},
                          "digest": item["digest"], "size": item["size"]})
    require(len({m["digest"] for m in manifests}) == len(ARCHES), "Duplicate platform manifest")
    return compact({"schemaVersion": 2, "mediaType": INDEX, "manifests": manifests})


def sdk_pin(src):
    dep = tomllib.loads((src / "Cargo.toml").read_text())["dependencies"]["prokrust-connector-sdk"]
    revision = dep["rev"]
    require(dep["git"] == SDK and SHA.fullmatch(revision), "Expected pinned public SDK")
    source = f"git+{SDK}?rev={revision}#{revision}"
    packages = tomllib.loads((src / "Cargo.lock").read_text())["package"]
    for crate in ("prokrust-connector-sdk", "prokrust-connector-proto"):
        (package,) = (p for p in packages if p["name"] == crate)
        require(package["source"] == source, "SDK and protocol must use the same Git revision")
    return revision


def substitute(path, old, replacement):
    content = path.read_text()
    require(content.count(old) == 1, "Unexpected source placeholder in " + path.name)
    path.write_text(content.replace(old, replacement))


def rendered_file(text, filename):
    field = "  " + filename + ": "
    (line,) = (line for line in text.splitlines() if line.startswith(field))
    return json.loads(line.removeprefix(field)).encode()


def descriptor(chart):
    # Render the public registry template as data. No provider scripts run on the host.
    with tempfile.TemporaryDirectory() as temp:
        fixture = Path(temp)
        shutil.copytree(chart / "files/registry", fixture / "files/registry")
        for name in ("Chart.yaml", "values.yaml"):
            shutil.copyfile(chart / name, fixture / name)
        (fixture / "templates").mkdir()
        (fixture / "templates/descriptor.yaml").write_text(r"""apiVersion: v1
kind: ConfigMap
metadata:
  name: descriptor
data:
  descriptor.json: {{ printf "%s\n" (tpl (.Files.Get "files/registry/descriptor.json.tpl") . | mustFromJson | mustToRawJson) | quote }}
""")
        return rendered_file(run("helm", "template", "registry", fixture), "descriptor.json")


def prepare_chart(src, out, slug, version, image):
    name = "connector-" + slug
    chart = out / "chart"
    shutil.copytree(src / "charts" / name, chart)
    definition = chart / "Chart.yaml"
    values = chart / "values.yaml"
    url = "https://github.com/prokrust-ai/helm-charts/tree/main/charts/" + name
    substitute(definition, "version: 1.0.0\n", f"version: {version}\n")
    substitute(definition, 'appVersion: "1.0.0"\n', f'appVersion: "{version}"\n')
    with definition.open("a") as f:
        f.write(f"home: {url}\nsources:\n- {url}\n")
    for key in ("controllerImage", "runtimeImage"):
        substitute(values, f'{key}: ""\n', f"{key}: {image}\n")
    raw = descriptor(chart)
    doc = json.loads(raw)
    runtime = [{"role": role, "digest": image.split("@")[1]} for role in ("runtime", "controller")]
    require(
        doc["providerId"] == "prokrust.ai/" + slug
        and doc["release"] == version
        and doc["runtimeImages"] == runtime,
        "Descriptor identity mismatch",
    )
    (reference,) = (chart / "files/reference").glob("*.json")
    catalog = json.loads(reference.read_bytes())
    sdk = catalog.pop("sdk")
    (kind,) = doc["connectionKinds"]
    for field in ("apiVersion", "kind"):
        require(catalog.pop(field) == kind[field], "Status reference identity mismatch")
    payload = (json.dumps(catalog, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()
    require(
        sdk["repository"] == SDK
        and sdk["revision"] == sdk_pin(src)
        and sdk["catalogSha256"] == hashlib.sha256(payload).hexdigest(),
        "Wrong SDK status reference",
    )
    (out / "descriptor.json").write_bytes(raw)
    for schema in (kind["schema"], *doc["selectorSchemas"]):
        file = schema["file"]
        require(
            file in FILES - {"descriptor.json"} and digest(src / "descriptor" / file) == schema["sha256"],
            "Wrong schema or digest",
        )
        shutil.copyfile(src / "descriptor" / file, out / file)
    sha = digest(out / "descriptor.json")
    substitute(values, 'descriptorDigest: ""\n', f"descriptorDigest: {sha}\n")
    run("helm", "lint", chart, "--strict")
    registry = run("helm", "template", name, chart, "--show-only", "templates/registry.yaml")
    require(
        all(rendered_file(registry, key) == (out / key).read_bytes() for key in FILES),
        "Packaged chart and descriptor disagree",
    )
    registration = json.loads(rendered_file(registry, "registration.json"))
    require(
        registration["id"] == doc["providerId"]
        and registration["release"] == version
        and registration["descriptor"] == {"file": "descriptor.json", "sha256": sha},
        "Chart registration mismatch",
    )
    return sha


def public_api(path):
    # Only unauthenticated, public endpoints are used to read provider inputs.
    request = urllib.request.Request(
        "https://api.github.com/repos/" + ORG + "/" + path,
        headers={"Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def verify_provider(slug, source):
    name = "connector-" + slug
    full_name = ORG + "/" + name
    repo = public_api(name)
    require(
        repo["id"] == PROVIDERS[slug]
        and repo["full_name"] == full_name
        and repo["visibility"] == "public"
        and repo["default_branch"] == "main",
        "Unexpected provider identity",
    )
    branch = public_api(name + "/branches/main")
    require(
        branch["name"] == "main" and branch["protected"] is True and branch["commit"]["sha"] == source,
        "Use the current protected main commit",
    )
    runs = public_api(name + "/actions/workflows/ci.yml/runs?branch=main&event=push&head_sha=" + source)
    run_info = max(runs["workflow_runs"], key=lambda candidate: candidate["run_number"])
    require(
        run_info["head_sha"] == source
        and run_info["event"] == "push"
        and run_info["head_branch"] == "main"
        and run_info["name"] == "CI"
        and run_info["path"] == ".github/workflows/ci.yml"
        and run_info["head_repository"]["id"] == PROVIDERS[slug]
        and run_info["status"] == "completed"
        and run_info["conclusion"] == "success",
        "Expected successful CI on this provider commit",
    )
    jobs = public_api(f"{name}/actions/runs/{run_info['id']}/attempts/{run_info['run_attempt']}/jobs")
    (check,) = (job for job in jobs["jobs"] if job["name"] == "check")
    require(
        check["run_id"] == run_info["id"]
        and check["run_attempt"] == run_info["run_attempt"]
        and check["head_sha"] == source
        and check["status"] == "completed"
        and check["conclusion"] == "success",
        "Missing successful provider check",
    )
    return branch["commit"]["commit"]["tree"]["sha"]


def checkout(slug, source, target):
    tree = verify_provider(slug, source)
    repo = f"https://github.com/{ORG}/connector-{slug}"
    run(
        "git",
        "clone",
        "--quiet",
        "--no-tags",
        "--no-checkout",
        "--single-branch",
        "--branch",
        "main",
        "--depth=1",
        repo + ".git",
        target,
    )
    require(
        run("git", "rev-parse", "HEAD", cwd=target) == source
        and run("git", "rev-parse", "HEAD^{tree}", cwd=target) == tree,
        "Provider moved during checkout",
    )
    entries = run("git", "ls-tree", "-r", "-z", "HEAD", cwd=target).split("\0")
    require(
        all(entry.startswith(("100644 blob ", "100755 blob ")) for entry in entries if entry),
        "Only regular files may enter the build",
    )
    run("git", "checkout", "--quiet", "--detach", source, cwd=target)
    return repo


def build(slug, source, version, destination, arch=None, platforms=None):
    validate(slug, source, version)
    out = destination.resolve()
    name = "connector-" + slug
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / name
        repo = checkout(slug, source, src)
        sdk = sdk_pin(src)
        out.mkdir(mode=0o700)
        labels = {
            "org.opencontainers.image.source": repo,
            "org.opencontainers.image.revision": source,
            "org.opencontainers.image.version": version,
        }
        if arch:
            runtime = build_layout(src, out / "runtime", version, labels, arch)
            check_binary(out / "runtime", runtime)
            symbols = build_layout(src, out / "symbols", version, labels, arch, runtime["digest"])
            receipt = {"digest": runtime["digest"], "size": runtime["size"], "symbolsDigest": symbols["digest"]}
        else:
            index = image_index(platforms)
            image = REGISTRY + name + "@sha256:" + hashlib.sha256(index).hexdigest()
            receipt = {
                "schemaVersion": 2,
                "name": name,
                "repository": repo,
                "sourceCommit": source,
                "version": version,
                "sdkCommit": sdk,
                "image": image,
                "platforms": platforms,
                "descriptorDigest": prepare_chart(src, out, slug, version, image),
                "cargoLockSha256": hex_sha(src / "Cargo.lock"),
                "rustToolchainSha256": hex_sha(src / "rust-toolchain.toml"),
            }
            (out / "release.json").write_bytes(compact(receipt) + b"\n")
        require(not run("git", "status", "--porcelain", cwd=src), "Provider changed during build")
        require(
            public_api(name + "/branches/main")["commit"]["sha"] == source, "Provider advanced during build"
        )
        return receipt


def pack(source, destination):
    """Send only regular files, without runner-specific permissions or owner names."""
    with tarfile.open(destination, "x:gz", format=tarfile.USTAR_FORMAT, compresslevel=1) as archive:
        for path in sorted(source.rglob("*")):
            require(not path.is_symlink(), "Symlink in release bundle")
            if path.is_dir():
                continue
            require(path.is_file() and path.stat().st_nlink == 1, "Expected a single regular file")
            entry = tarfile.TarInfo(path.relative_to(source).as_posix())
            entry.size = path.stat().st_size
            with path.open("rb") as data:
                archive.addfile(entry, data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("provider", choices=PROVIDERS)
    parser.add_argument("source")
    parser.add_argument("version")
    parser.add_argument("destination", type=Path)
    parser.add_argument("--archive", action="store_true", help="Write the candidate as a new .tar.gz file")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--arch", choices=ARCHES, help="Build a native runtime and its symbols")
    mode.add_argument("--assemble", action="store_true", help="Prepare the chart using AMD64 and ARM64 JSON inputs")
    args = parser.parse_args()
    os.umask(0o022)
    platforms = {a: json.loads(os.environ[a.upper()]) for a in ARCHES} if args.assemble else None
    with tempfile.TemporaryDirectory() as tmp:
        candidate = Path(tmp) / "candidate" if args.archive else args.destination
        receipt = build(args.provider, args.source, args.version, candidate, args.arch, platforms)
        if args.archive:
            pack(candidate, args.destination)
        if args.arch:
            print(compact(receipt).decode())
