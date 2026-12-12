# SPDX-License-Identifier: Apache-2.0
"""Release a checked public connector without running its code in this job."""
import base64
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ci import chart, registry
from ci.registry import require
from scripts import build_release as build

REPOSITORY = "prokrust-ai/connector-releases"
WORKFLOW = REPOSITORY + "/.github/workflows/build-release.yml@refs/heads/main"
LIMIT = 1536 << 20


def identity():
    expected = {
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REPOSITORY_ID": "1494293567",
        "GITHUB_REPOSITORY_OWNER_ID": "352750190",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_REF_PROTECTED": "true",
        "GITHUB_WORKFLOW_REF": WORKFLOW,
        "RUNNER_ENVIRONMENT": "github-hosted",
    }
    require(all(os.environ.get(k) == v for k, v in expected.items()), "Untrusted release job")
    head = build.public_api("connector-releases/branches/main")
    require(head["protected"] and head["commit"]["sha"] == os.environ["GITHUB_SHA"], "Release branch advanced")


def token():
    """Exchange the job's OIDC token for short-lived direct Secret Manager access."""
    target = os.environ["FEDERATION_PROVIDER"]
    require(re.fullmatch(r"projects/[0-9]+/locations/global/workloadIdentityPools/connector-releases/providers/github",
                         target), "Wrong workload identity provider")
    audience = "//iam.googleapis.com/" + target
    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
    parts = urllib.parse.urlsplit(url)
    require(parts.scheme == "https" and parts.hostname.endswith(".actions.githubusercontent.com"),
            "Unexpected OIDC endpoint")
    separator = "&" if "?" in url else "?"
    _, data, _ = registry.call(url + separator + urllib.parse.urlencode({"audience": "https:" + audience}),
                               headers={"Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
    payload = {"audience": audience, "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
               "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
               "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
               "subjectToken": registry.decode(data)["value"], "scope": "https://www.googleapis.com/auth/cloud-platform"}
    _, reply, _ = registry.call("https://sts.googleapis.com/v1/token", "POST", {"Content-Type": "application/json"},
                                registry.canonical(payload))
    return registry.decode(reply)["access_token"]


def secret(access, name, version="latest"):
    project = os.environ["FEDERATION_PROVIDER"].split("/")[1]
    url = f"https://secretmanager.googleapis.com/v1/projects/{project}/secrets/{name}/versions/{version}:access"
    _, raw, _ = registry.call(url, headers={"Authorization": "Bearer " + access})
    return base64.b64decode(registry.decode(raw)["payload"]["data"], validate=True)


def extract(path, destination, expected, *, platform=False):
    """Check the build digest, then accept only bounded, unique, regular files."""
    require(registry.HEX.fullmatch(expected) and path.is_file() and not path.is_symlink()
            and 0 < path.stat().st_size <= LIMIT and build.hex_sha(path) == expected,
            "Release archive differs from the build output")
    seen = set()
    size = 0
    with tarfile.open(path, mode="r|gz") as bundle:
        for entry in bundle:
            name = entry.name
            relative = PurePosixPath(name)
            size += entry.size
            require(entry.type == tarfile.REGTYPE and not entry.pax_headers and not entry.linkname
                    and re.fullmatch(r"[A-Za-z0-9._/-]{1,240}", name)
                    and relative.as_posix() == name and not relative.is_absolute()
                    and all(p not in {".", "..", ".git", ".github"} for p in relative.parts)
                    and name not in seen and len(seen) < 192 and 0 <= entry.size <= LIMIT and size <= LIMIT,
                    "Invalid release archive entry")
            seen.add(name)
            if platform:
                require(re.fullmatch(r"(runtime|symbols)/(index\.json|oci-layout|blobs/sha256/[0-9a-f]{64})", name),
                        "Unexpected platform file")
            else:
                require(name in {"release.json", *build.FILES} or name.startswith("chart/"),
                        "Unexpected release file")
            if "/blobs/sha256/" not in name:
                require(entry.size <= registry.MAX_JSON, "Oversized release metadata")
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as output:
                shutil.copyfileobj(bundle.extractfile(entry), output)
            require(target.stat().st_size == entry.size, "Truncated artifact")


def check_tag(slug, source, version):
    repo = "connector-" + slug
    tag = build.public_api(repo + "/git/ref/tags/v" + version)
    require(tag["ref"] == "refs/tags/v" + version, "Incorrect version tag")
    ref = tag["object"]
    if ref["type"] == "tag":
        require(build.SHA.fullmatch(ref["sha"]), "Invalid tag")
        annotation = build.public_api(repo + "/git/tags/" + ref["sha"])
        require(annotation["tag"] == "v" + version and annotation["sha"] == ref["sha"], "Tag identity mismatch")
        ref = annotation["object"]
    require(ref["type"] == "commit" and ref["sha"] == source, "Release tag is not at the approved commit")


def validate(root, slug, source, version):
    record = registry.decode((root / "release.json").read_bytes())
    require(set(record) == {"schemaVersion", "name", "repository", "sourceCommit", "version", "sdkCommit",
                            "image", "platforms", "descriptorDigest", "cargoLockSha256",
                            "rustToolchainSha256"} and record["schemaVersion"] == 2
            and record["name"] == "connector-" + slug and record["sourceCommit"] == source
            and record["version"] == version and record["repository"] == "https://github.com/prokrust-ai/connector-" + slug
            and registry.digest((root / "descriptor.json").read_bytes()) == record["descriptorDigest"],
            "Release does not match dispatch inputs")
    for path, field in [("Cargo.lock", "cargoLockSha256"), ("rust-toolchain.toml", "rustToolchainSha256")]:
        link = f"https://raw.githubusercontent.com/prokrust-ai/connector-{slug}/{source}/{path}"
        _, data, _ = registry.call(link)
        require(record[field] == registry.digest(data)[7:], "Provider toolchain or dependency mismatch")
    images = registry.layouts(root, record)
    chart.validate(root, record)
    return record, images


def main():
    os.umask(0o077)
    slug, source, version = [os.environ[k] for k in ("PROVIDER", "SOURCE", "VERSION")]
    build.validate(slug, source, version)
    mode = os.environ["MODE"]
    require(mode in ("verify", "publish"), "Invalid dispatch mode")
    dry = mode == "verify"
    identity()
    build.verify_provider(slug, source)
    if not dry:
        check_tag(slug, source, version)
    print("Validated publisher and provider identities", flush=True)
    temp = Path(os.environ["RUNNER_TEMP"])
    with tempfile.TemporaryDirectory(dir=temp) as work:
        scratch = Path(work)
        root = scratch / "unpacked"
        download = temp / "download"
        extract(download / "metadata.tar.gz", root, os.environ["METADATA_SHA256"])
        for arch in build.ARCHES:
            extract(download / f"{arch}.tar.gz", root / arch, os.environ[arch.upper() + "_SHA256"], platform=True)
        record, images = validate(root, slug, source, version)
        print("Verified image layouts, chart, descriptor and schema hashes", flush=True)
        access = token()
        app = secret(access, "ci-github-chart-exporter")
        chart_info = chart.publish(root, record, app, dry_run=True)
        auth = registry.decode(secret(access, "ci-" + record["name"] + "-final-harbor-publisher"))
        target = registry.Registry(record["name"], auth, dry)
        print("Verified chart export and registry access", flush=True)
        identity()
        build.verify_provider(slug, source)
        if not dry:
            check_tag(slug, source, version)
        target.publish(record, images, secret(access, "prokrust-release-connector-private-key", "1"))
        print("Verified delegated signatures on AMD64 and ARM64 manifests and the index", flush=True)
        if not dry:
            chart_info = chart.publish(root, record, app, dry_run=False)
        result = dict(record, chart=chart_info, signingKeyId=registry.KEY_ID, mode=mode,
                      workflowCommit=os.environ["GITHUB_SHA"], runId=os.environ["GITHUB_RUN_ID"])
        output = temp / "receipt"
        output.mkdir()
        (output / "release.json").write_bytes(registry.canonical(result) + b"\n")
        for file in build.FILES:
            shutil.copyfile(root / file, output / file)
        print("Verified", result["image"], "for", version, mode, flush=True)


if __name__ == "__main__":
    main()
