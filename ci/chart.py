# SPDX-License-Identifier: Apache-2.0
"""Export a single verified connector chart, then verify its signed OCI package."""

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.request


CHARTS = "helm-charts"
ORG = "prokrust-ai"
ORG_ID = 352750190
CHARTS_ID = 1459373167
PROVIDERS = {
    "connector-synthetic": 1494093232,
    "connector-gcs": 1494093285,
    "connector-bigquery": 1494093337,
    "connector-s3": 1494093401,
    "connector-iceberg": 1494093451,
    "connector-paimon": 1494093506,
}
BOT = "prokrust-chart-exporter"
BOT_ID = 357178958
REPO = f"/repos/{ORG}/{CHARTS}"
GITHUB = f"https://github.com/{ORG}/"
WORKFLOW = ".github/workflows/publish.yaml"
REGISTRY = "ar.prokrust.io"
EMPTY_PINS = b'controllerImage: ""\nruntimeImage: ""\ndescriptorDigest: ""\n'
SHA = re.compile(r"[a-f0-9]{40}")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
MAX_SIZE = 8 << 20


def _check(condition, message):
    if not condition:
        raise ValueError(message)


def _version(version):
    number = "(0|[1-9][0-9]{0,8})"
    match = re.fullmatch(r"\.".join([number] * 3) + r"(?:-rc\.([1-9][0-9]{0,8}))?", version)
    _check(match, "Expected a stable or release candidate version")
    major, minor, patch, rc = match.groups()
    return int(major), int(minor), int(patch), rc is None, int(rc or 0)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _request(url, *, token=None, body=None, method="GET", missing=False):
    headers = {"User-Agent": "prokrust-connector-releases", "Accept": "application/json"}
    if token:
        _check(url.startswith("https://api.github.com/"), "Invalid GitHub API origin")
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        headers["Content-Type"] = "application/json"
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.build_opener(_NoRedirect()).open(request, timeout=45) as response:
            raw = response.read(MAX_SIZE + 1)
            _check(len(raw) <= MAX_SIZE, "Chart service response too large")
            return json.loads(raw)
    except urllib.error.HTTPError as error:
        if missing and error.code == 404:
            return None
        raise RuntimeError(f"Chart service returned HTTP {error.code}") from None
    except (OSError, ValueError):
        raise RuntimeError("Invalid chart service response") from None


def _api(path, **kwargs):
    return _request("https://api.github.com" + path, **kwargs)


def _repository(name, repo_id):
    repo = _api(f"/repos/{ORG}/{name}")
    _check(repo["id"] == repo_id and repo["owner"]["id"] == ORG_ID
           and repo["full_name"] == f"{ORG}/{name}" and repo["default_branch"] == "main"
           and not repo["private"] and not repo["archived"], "Unrecognized GitHub repository")


def _path(path):
    _check(len(path) <= 256 and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", p)
                                   for p in path.split("/")), "Unsafe chart path")
    return path


def _tree(repo, commit, name):
    listing = _api(f"/repos/{ORG}/{repo}/git/trees/{commit}?recursive=1")
    _check(listing["truncated"] is False, "Incomplete Git tree")
    prefix = f"charts/{name}/"
    files = {}
    for item in listing["tree"]:
        if not item["path"].startswith(prefix) or item["type"] == "tree":
            continue
        path = _path(item["path"][len(prefix):])
        _check(path not in files and item["type"] == "blob" and item["mode"] == "100644"
               and SHA.fullmatch(item["sha"]), "Unsafe chart tree entry")
        files[path] = item["sha"]
    _check(0 < len(files) <= 128, "Missing or oversized connector chart")
    return files


def _hashes(files):
    # GitHub's Git Trees API identifies each blob by the hash of its framed bytes.
    return {path: hashlib.sha1(f"blob {len(body)}\0".encode() + body).hexdigest()
            for path, body in files.items()}


def _file(path):
    info = path.lstat()
    _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_SIZE
           and not info.st_mode & 0o111, "Unsafe chart file")
    return path.read_bytes()


def _files(directory):
    _check(not directory.is_symlink() and directory.is_dir(), "Expected a bundle directory")
    root = directory / "chart"
    _check(not root.is_symlink() and root.is_dir(), "Expected a chart directory")
    files = {}
    total = 0
    for item in root.rglob("*"):
        path = _path(item.relative_to(root).as_posix())
        _check(not item.is_symlink(), "Chart symlink rejected")
        if not item.is_dir():
            raw = _file(item)
            total += len(raw)
            _check(total <= MAX_SIZE and len(files) < 128, "Oversized chart")
            raw.decode("utf-8")
            files[path] = raw
    return files


def _definition(name, version, *, packaged=False):
    link = f"{GITHUB}{CHARTS}/tree/main/charts/{name}"
    if packaged:
        return (f"apiVersion: v2\nappVersion: {version}\nhome: {link}\nname: {name}\n"
                f"sources:\n- {link}\ntype: application\nversion: {version}\n").encode()
    return (f'apiVersion: v2\nname: {name}\nversion: {version}\nappVersion: "{version}"\n'
            f'type: application\nhome: {link}\nsources:\n- {link}\n').encode()


def _descriptor(directory, record, files):
    # Only these literal expressions are part of the public descriptor contract.
    # No template, executable or script from the candidate runs in the publisher.
    version = record["version"]
    digest = record["image"].split("@")[1]
    template = files["files/registry/descriptor.json.tpl"].decode()
    replacements = {
        '{{ first (splitList "." .Chart.AppVersion) | int }}': version.split(".")[0],
        "{{ .Chart.AppVersion }}": version,
        '{{ last (splitList "@" .Values.controllerImage) }}': digest,
        '{{ last (splitList "@" .Values.runtimeImage) }}': digest,
    }
    for schema in ("connection-v1.json", "selector-v1.json"):
        data = _file(directory / schema)
        _check(data == files["files/registry/" + schema], "Schema differs from chart")
        replacements['{{ .Files.Get "files/registry/' + schema + '" | sha256sum }}'] = hashlib.sha256(data).hexdigest()
    for expression, value in replacements.items():
        _check(template.count(expression) == 1, "Unexpected descriptor template")
        template = template.replace(expression, value)
    descriptor = json.loads(template)
    images = [{"role": role, "digest": digest} for role in ("runtime", "controller")]
    _check(descriptor["providerId"] == "prokrust.ai/" + record["name"].removeprefix("connector-")
           and descriptor["release"] == version and descriptor["runtimeImages"] == images,
           "Descriptor identity or image mismatch")
    canonical = (json.dumps(descriptor, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
    _check(canonical == _file(directory / "descriptor.json")
           and "sha256:" + hashlib.sha256(canonical).hexdigest() == record["descriptorDigest"],
           "Descriptor content or digest mismatch")


def validate(directory: Path, record: dict) -> dict:
    """Compare every byte with the approved Git tree before any credential is needed."""
    name, version, source = record["name"], record["version"], record["sourceCommit"]
    _version(version)
    _check(name in PROVIDERS and record["repository"] == GITHUB + name and SHA.fullmatch(source)
           and SHA.fullmatch(record["sdkCommit"]), "Unrecognized connector source")
    image = record["image"]
    _check(image.startswith(f"{REGISTRY}/prokrust/{name}@")
           and DIGEST.fullmatch(image.partition("@")[2]) and DIGEST.fullmatch(record["descriptorDigest"]),
           "Expected an immutable provider image and descriptor")
    files = _files(directory)
    _check(files["Chart.yaml"] == _definition(name, version), "Incorrect chart metadata")
    pins = (f'controllerImage: {image}\nruntimeImage: {image}\n'
            f'descriptorDigest: {record["descriptorDigest"]}\n').encode()
    values = files["values.yaml"]
    _check(values.startswith(pins) and not re.search(
        rb"(?m)^(?:runtimeImage|controllerImage|descriptorDigest)\s*:", values[len(pins):]),
        "Incorrect chart image or descriptor pins")
    status, = (json.loads(data) for path, data in files.items() if path.startswith("files/reference/"))
    _check(status["sdk"]["repository"] == GITHUB + "connector-sdk"
           and status["sdk"]["revision"] == record["sdkCommit"], "Wrong controller SDK")
    _descriptor(directory, record, files)
    # Undo the two allowed preparation steps, then match the complete source inventory.
    original = files.copy()
    original["Chart.yaml"] = (f'apiVersion: v2\nname: {name}\nversion: 1.0.0\n'
                              'appVersion: "1.0.0"\ntype: application\n').encode()
    original["values.yaml"] = EMPTY_PINS + values[len(pins):]
    _repository(name, PROVIDERS[name])
    _check(_hashes(original) == _tree(name, source, name), "Provider chart differs from source commit")
    return files


def _jwt(pem, app_id):
    """Use separate pipes for the signing input and key. Neither belongs in argv or on disk."""
    def encode(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")
    now = int(time.time())
    claims = json.dumps({"iat": now - 60, "exp": now + 480, "iss": app_id}).encode()
    data = encode(b'{"alg":"RS256","typ":"JWT"}') + b"." + encode(claims)
    read, write = os.pipe()
    try:
        with os.fdopen(write, "wb") as pipe:
            pipe.write(data)
        result = subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", "/dev/stdin", f"/dev/fd/{read}"],
                                input=pem, pass_fds=(read,), env={"PATH": os.defpath}, cwd="/",
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    finally:
        os.close(read)
    _check(result.returncode == 0 and result.stdout, "Chart exporter signing failed")
    return (data + b"." + encode(result.stdout)).decode()


def _installation(pem):
    app_id, installation = os.environ["GH_CHART_APP_ID"], os.environ["GH_CHART_INSTALLATION"]
    _check(all(re.fullmatch("[1-9][0-9]{0,19}", value) for value in (app_id, installation)),
           "Invalid chart exporter IDs")
    jwt = _jwt(pem, app_id)
    info = _api(REPO + "/installation", token=jwt)
    _check(info["app_slug"] == BOT and info["app_id"] == int(app_id)
           and info["id"] == int(installation) and info["account"]["id"] == ORG_ID
           and info["account"]["login"] == ORG and info["permissions"]["contents"] == "write"
           and info.get("suspended_at") is None, "Unexpected chart exporter installation")
    return jwt, installation


def _state(record):
    name = record["name"]
    _repository(CHARTS, CHARTS_ID)
    head = _api(REPO + "/commits?sha=main&per_page=1")[0]
    commit, tree = head["sha"], head["commit"]["tree"]["sha"]
    _check(SHA.fullmatch(commit) and SHA.fullmatch(tree), "Invalid chart main revision")
    files = _tree(CHARTS, tree, name)
    metadata = _api(REPO + f"/contents/charts/{name}/Chart.yaml?ref={commit}")
    raw = base64.b64decode(metadata["content"])
    version, = re.findall(r"(?m)^version: (.+)$", raw.decode())
    _version(version)
    expected = _definition(name, version)
    _check(raw in (expected, expected.replace(f'appVersion: "{version}"'.encode(), f"appVersion: {version}".encode()))
           and _hashes({"Chart.yaml": raw})["Chart.yaml"] == files["Chart.yaml"],
           "Invalid previous release metadata")
    return commit, tree, files, version


def _message(record):
    return (f'chore(charts): publish {record["name"]} {record["version"]}\n\n'
            f'Source: {record["repository"]}/commit/{record["sourceCommit"]}\n'
            f'Descriptor: {record["descriptorDigest"]}')


def _resume(record, commit, files, current):
    _check(_hashes(files) == current, "Chart version already contains different bytes")
    name = record["name"]
    last = _api(REPO + f"/commits?sha={commit}&path=charts/{name}&per_page=1")[0]
    _check(last["author"]["id"] == BOT_ID and last["author"]["login"] == BOT + "[bot]"
           and last["commit"]["message"].strip() == _message(record) and SHA.fullmatch(last["sha"]),
           "Published chart source identity differs")
    return last["sha"]


def _export(record, files, head, base, current, jwt, installation):
    grant = _api(f"/app/installations/{installation}/access_tokens", token=jwt, method="POST",
                 body={"repository_ids": [CHARTS_ID], "permissions": {"contents": "write"}})
    _check(grant["permissions"]["contents"] == "write" and grant["token"]
           and set(grant["permissions"]) <= {"contents", "metadata"}, "Invalid exporter grant")
    token = grant["token"]
    scope = _api("/installation/repositories?per_page=2", token=token)
    _check(scope["total_count"] == 1 and [repo["id"] for repo in scope["repositories"]] == [CHARTS_ID],
           "Chart exporter token must be limited to the chart repository")
    prefix = "charts/" + record["name"] + "/"
    changes = []
    for path in sorted(files.keys() | current.keys()):
        change = {"path": prefix + _path(path), "mode": "100644", "type": "blob"}
        if path in files:
            change["content"] = files[path].decode()
        else:
            change["sha"] = None
        changes.append(change)
    tree = _api(REPO + "/git/trees", method="POST", token=token,
                body={"base_tree": base, "tree": changes})["sha"]
    _check(SHA.fullmatch(tree) and tree != base, "Invalid chart export tree")
    commit = _api(REPO + "/git/commits", method="POST", token=token,
                  body={"message": _message(record), "tree": tree, "parents": [head]})["sha"]
    _check(SHA.fullmatch(commit), "Invalid chart export commit")
    # A concurrent export must fail fast-forward, never replace another commit.
    update = _api(REPO + "/git/refs/heads/main", method="PATCH", token=token,
                  body={"sha": commit, "force": False})
    _check(update["object"]["sha"] == commit, "Chart fast-forward was not confirmed")
    return commit


def _published_digest(name, version):
    response = _request(f"https://{REGISTRY}/api/v2.0/projects/charts/repositories/{name}/artifacts/{version}",
                        missing=True)
    if response is None:
        return None
    _check(DIGEST.fullmatch(response["digest"]), "Invalid registry digest")
    return response["digest"]


def _await_run(commit):
    deadline = time.monotonic() + 22 * 60
    while time.monotonic() < deadline:
        endpoint = REPO + "/actions/workflows/publish.yaml/runs?event=push&branch=main&head_sha=" + commit
        runs = _api(endpoint)["workflow_runs"]
        if runs:
            run, = runs
            _check(run["head_sha"] == commit and run["event"] == "push" and run["head_branch"] == "main"
                   and run["path"] == WORKFLOW and run["actor"]["id"] == BOT_ID
                   and run["actor"]["login"] == BOT + "[bot]" and run["head_repository"]["id"] == CHARTS_ID
                   and run["repository"]["id"] == CHARTS_ID, "Untrusted chart publication workflow")
            if run["status"] == "completed":
                _check(run["conclusion"] == "success", "Chart publication workflow failed")
                return
        time.sleep(30)
    raise TimeoutError("Waiting for the chart publication workflow timed out")


def _archive(raw, name, version, files):
    _check(len(raw) <= MAX_SIZE, "Oversized chart archive")
    expected = files.copy()
    expected["Chart.yaml"] = _definition(name, version, packaged=True)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for entry in archive:
            root, _, path = entry.name.partition("/")
            _check(root == name and entry.isfile() and path in expected and entry.size == len(expected[path])
                   and archive.extractfile(entry).read() == expected.pop(path), "Unexpected chart archive entry")
    _check(not expected, "Incomplete chart archive")
    return hashlib.sha256(raw).hexdigest()


def _run(directory, *args):
    result = subprocess.run(args, cwd=directory, env={"HOME": directory, "PATH": os.environ["PATH"]},
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT if args[0] == "helm"
                            else subprocess.DEVNULL, timeout=180)
    _check(result.returncode == 0, f"Public chart {args[0]} verification failed")
    return result.stdout


def _verify(name, version, commit, files):
    target = f"{REGISTRY}/charts/{name}"
    with tempfile.TemporaryDirectory() as temp:
        output = _run(temp, "helm", "pull", "oci://" + target, "--version", version)
        digest, = re.findall(r"(?m)^Digest: (sha256:[a-f0-9]{64})$", output.decode())
        reference = target + "@" + digest
        claims = json.loads(_run(
            temp, "cosign", "verify", "--certificate-identity", GITHUB + CHARTS + "/" + WORKFLOW + "@refs/heads/main",
            "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
            "--certificate-github-workflow-sha", commit, "-a", "sourceCommit=" + commit, reference))
        _check(claims and all(entry["critical"]["image"]["docker-manifest-digest"] == digest
                              and entry["critical"]["identity"]["docker-reference"] in (target, reference)
                              and entry["optional"]["sourceCommit"] == commit for entry in claims),
               "Chart signature does not match export")
        raw = _file(Path(temp) / f"{name}-{version}.tgz")
        checksum = _archive(raw, name, version, files)
    _check(_published_digest(name, version) == digest, "Chart OCI version moved")
    return {"name": name, "version": version, "ociDigest": digest,
            "archiveSha256": checksum, "exportCommit": commit}


def publish(directory: Path, record: dict, app_pem: bytes, *, dry_run: bool) -> dict:
    """Check a candidate or publish it once. Resume a matching export without another push."""
    files = validate(directory, record)
    name, version = record["name"], record["version"]
    jwt, installation = _installation(app_pem)
    head, base, current, previous = _state(record)
    _check(_version(version) >= _version(previous), "Refusing a stale connector version")
    if version == previous:
        commit = _resume(record, head, files, current)
    else:
        _check(_published_digest(name, version) is None, "Chart OCI version already exists")
        commit = None
    if dry_run:
        return {"name": name, "version": version, "dryRun": True,
                "previousVersion": previous, "exportCommit": commit}
    if commit is None:
        commit = _export(record, files, head, base, current, jwt, installation)
    _await_run(commit)
    return _verify(name, version, commit, files)
