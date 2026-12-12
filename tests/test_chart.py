# SPDX-License-Identifier: Apache-2.0
"""Offline tests for the connector chart exporter. No cloud or registry access."""

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
import urllib.error

from ci import chart


NAME = "connector-synthetic"
VERSION = "1.6.0-rc.2"
HEAD, BASE, SOURCE, SDK, TREE, EXPORT = [c * 40 for c in "abcdef"]
IMAGE = "sha256:" + "1" * 64
DIGEST = "sha256:" + "2" * 64
TEMPLATE = b'''{
  "providerId": "prokrust.ai/synthetic",
  "providerMajor": {{ first (splitList "." .Chart.AppVersion) | int }},
  "release": "{{ .Chart.AppVersion }}",
  "connection": "sha256:{{ .Files.Get "files/registry/connection-v1.json" | sha256sum }}",
  "selector": "sha256:{{ .Files.Get "files/registry/selector-v1.json" | sha256sum }}",
  "runtimeImages": [
    {"role":"runtime","digest":"{{ last (splitList "@" .Values.runtimeImage) }}"},
    {"role":"controller","digest":"{{ last (splitList "@" .Values.controllerImage) }}"}
  ]
}'''


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def archive(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as package:
        for path, data in files.items():
            entry = tarfile.TarInfo(NAME + "/" + path)
            entry.size = len(data)
            package.addfile(entry, io.BytesIO(data))
    return stream.getvalue()


class ChartTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.root = self.directory / "chart"
        schema = b"{}\n"
        descriptor = {"providerId": "prokrust.ai/synthetic", "providerMajor": 1,
                      "release": VERSION, "selector": digest(schema), "connection": digest(schema),
                      "runtimeImages": [{"role": role, "digest": IMAGE} for role in ("runtime", "controller")]}
        canonical = (json.dumps(descriptor, separators=(",", ":"), sort_keys=True) + "\n").encode()
        (self.directory / "descriptor.json").write_bytes(canonical)
        image = f"ar.prokrust.io/prokrust/{NAME}@{IMAGE}"
        self.record = dict(name=NAME, version=VERSION, repository=chart.GITHUB + NAME, sourceCommit=SOURCE,
                           sdkCommit=SDK, image=image, descriptorDigest=digest(canonical))
        self.files = {
            "Chart.yaml": chart._definition(NAME, VERSION),
            "values.yaml": (f"controllerImage: {image}\nruntimeImage: {image}\n"
                            f"descriptorDigest: {digest(canonical)}\nreplicas: 2\n").encode(),
            "files/reference/status.json": json.dumps({
                "sdk": {"repository": chart.GITHUB + "connector-sdk", "revision": SDK}}).encode(),
            "templates/registry.yaml": b"apiVersion: v1\n",
            "files/registry/descriptor.json.tpl": TEMPLATE,
        }
        for name in ("connection-v1.json", "selector-v1.json"):
            (self.directory / name).write_bytes(schema)
            self.files["files/registry/" + name] = schema
        for path, body in self.files.items():
            (self.root / path).parent.mkdir(exist_ok=True, parents=True)
            (self.root / path).write_bytes(body)
        original = dict(self.files)
        original["Chart.yaml"] = (b"apiVersion: v2\nname: connector-synthetic\nversion: 1.0.0\n"
                                  b'appVersion: "1.0.0"\ntype: application\n')
        original["values.yaml"] = chart.EMPTY_PINS + b"replicas: 2\n"
        self.blobs = chart._hashes(original)
        self.current = {"Chart.yaml": HEAD, "old.yaml": BASE}
        self.previous = "1.6.0-rc.1"
        self.api = self.enterContext(mock.patch.object(chart, "_api", side_effect=self.api_call))
        self.enterContext(mock.patch.object(chart, "_published_digest", return_value=None))
        self.enterContext(mock.patch.object(chart, "_jwt", return_value="dummy"))
        self.enterContext(mock.patch.dict(os.environ, GH_CHART_APP_ID="123", GH_CHART_INSTALLATION="456"))
        self.enterContext(mock.patch.object(chart, "_state", side_effect=lambda record:
                                           (HEAD, BASE, self.current, self.previous)))
        self.granted = [chart.CHARTS_ID]
        self.actor_id = chart.BOT_ID
        self.export_message = chart._message(self.record)
        self.pushes = []

    def api_call(self, path, **kwargs):
        if path == f"/repos/{chart.ORG}/{NAME}":
            return {"id": chart.PROVIDERS[NAME], "owner": {"id": chart.ORG_ID},
                    "full_name": f"{chart.ORG}/{NAME}", "private": False, "archived": False,
                    "default_branch": "main"}
        if path == f"/repos/{chart.ORG}/{NAME}/git/trees/{SOURCE}?recursive=1":
            return {"truncated": False, "tree": [
                {"type": "blob", "mode": "100644", "path": f"charts/{NAME}/{key}", "sha": sha}
                for key, sha in self.blobs.items()]}
        if path == chart.REPO + "/installation":
            return {"app_slug": chart.BOT, "id": 456, "app_id": 123, "permissions": {"contents": "write"},
                    "account": {"id": chart.ORG_ID, "login": chart.ORG}}
        if path == "/app/installations/456/access_tokens":
            self.assertEqual(kwargs["body"], {"repository_ids": [chart.CHARTS_ID], "permissions": {"contents": "write"}})
            return {"token": "temporary", "permissions": {"contents": "write"}}
        if path.startswith("/installation/repositories?"):
            return {"total_count": len(self.granted), "repositories": [{"id": i} for i in self.granted]}
        if path == chart.REPO + "/git/trees":
            self.assertEqual(kwargs["body"]["base_tree"], BASE)
            changes = kwargs["body"]["tree"]
            self.assertEqual({row["path"] for row in changes},
                             {f"charts/{NAME}/{key}" for key in self.current.keys() | self.files.keys()})
            for row in changes:
                name = row["path"].split("/", 2)[-1]
                if name in self.files:
                    self.assertEqual(row["content"].encode(), self.files[name])
                else:
                    self.assertIsNone(row["sha"])
            return {"sha": TREE}
        if path == chart.REPO + "/git/commits":
            self.assertEqual(kwargs["body"], {"message": self.export_message, "tree": TREE, "parents": [HEAD]})
            return {"sha": EXPORT}
        if path == chart.REPO + "/git/refs/heads/main":
            self.assertEqual(kwargs["method"], "PATCH")
            self.assertEqual(kwargs["body"], {"sha": EXPORT, "force": False})
            self.pushes.append(EXPORT)
            return {"object": {"sha": EXPORT}}
        actor = {"id": self.actor_id, "login": chart.BOT + "[bot]"}
        if path.startswith(chart.REPO + "/commits?"):
            return [{"sha": EXPORT, "author": actor, "commit": {"message": self.export_message}}]
        if path.startswith(chart.REPO + "/actions/workflows/publish.yaml/"):
            return {"workflow_runs": [{"head_sha": EXPORT, "head_branch": "main", "event": "push",
                                       "path": chart.WORKFLOW, "actor": actor,
                                       "repository": {"id": chart.CHARTS_ID}, "head_repository": {"id": chart.CHARTS_ID},
                                       "status": "completed", "conclusion": "success"}]}
        self.fail("Unexpected API call")

    def publish(self, dry_run=False):
        return chart.publish(self.directory, self.record, b"", dry_run=dry_run)

    def test_dry_run_only_reads(self):
        result = self.publish(dry_run=True)
        self.assertEqual(result["previousVersion"], self.previous)
        self.assertTrue(result["dryRun"])
        self.assertTrue(all(call.kwargs.get("method", "GET") == "GET" for call in self.api.call_args_list))

    def test_new_export_and_restart(self):
        packaged = {**self.files, "Chart.yaml": chart._definition(NAME, VERSION, packaged=True)}
        raw = archive(packaged)
        def run(directory, program, *args):
            if program == "helm":
                (Path(directory) / f"{NAME}-{VERSION}.tgz").write_bytes(raw)
                return ("Digest: " + DIGEST + "\n").encode()
            self.assertEqual(program, "cosign")
            self.assertIn("sourceCommit=" + EXPORT, args)
            self.assertIn(chart.GITHUB + "helm-charts/" + chart.WORKFLOW + "@refs/heads/main", args)
            return json.dumps([{"critical": {"image": {"docker-manifest-digest": DIGEST},
                                            "identity": {"docker-reference": args[-1]}},
                               "optional": {"sourceCommit": EXPORT}}]).encode()
        with mock.patch.object(chart, "_run", side_effect=run):
            chart._published_digest.side_effect = [None, DIGEST, DIGEST]
            result = self.publish()
            self.assertEqual(result, dict(name=NAME, version=VERSION, exportCommit=EXPORT,
                                          archiveSha256=hashlib.sha256(raw).hexdigest(), ociDigest=DIGEST))
            self.previous, self.current = VERSION, chart._hashes(self.files)
            self.assertEqual(self.publish(), result)
            self.assertEqual(self.pushes, [EXPORT])

    def test_source_and_chart_mutations(self):
        for path in self.files:
            with self.subTest(path=path):
                (self.root / path).write_bytes(self.files[path] + b" ")
                with self.assertRaises(ValueError):
                    self.publish()
                (self.root / path).write_bytes(self.files[path])
        (self.root / "alien.yaml").symlink_to(self.directory / "descriptor.json")
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.publish()

    def test_mismatched_descriptor_and_schema(self):
        for name in ["connection-v1.json", "selector-v1.json", "descriptor.json"]:
            path = self.directory / name
            old = path.read_bytes()
            path.write_bytes(b"{}")
            with self.assertRaises(ValueError):
                self.publish()
            path.write_bytes(old)
        for field, value in [("name", "prokrust-system"), ("version", "1.0.0\nfoo: x"),
                             ("sdkCommit", "f"*40), ("image", self.record["image"].replace("synthetic", "s3"))]:
            with mock.patch.dict(self.record, {field: value}), self.assertRaises(ValueError):
                self.publish()

    def test_stale_conflicting_and_wrong_source(self):
        self.previous = "1.6.0"
        with self.assertRaisesRegex(ValueError, "stale"):
            self.publish()
        self.previous = VERSION
        with self.assertRaisesRegex(ValueError, "different bytes"):
            self.publish()
        self.current = chart._hashes(self.files)
        self.export_message += "other"
        with self.assertRaisesRegex(ValueError, "identity"):
            self.publish()
        self.assertFalse(self.pushes)

    def test_wrong_token_scope_or_existing_oci_tag(self):
        self.granted.append(1234567)
        with self.assertRaisesRegex(ValueError, "limited"):
            self.publish()
        chart._published_digest.return_value = DIGEST
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.publish()
        self.assertFalse(self.pushes)

    def test_forged_workflow_or_modified_archive(self):
        self.actor_id = 1234567
        with self.assertRaisesRegex(ValueError, "Untrusted"):
            chart._await_run(EXPORT)
        with self.assertRaisesRegex(ValueError, "archive"):
            chart._archive(archive({"../Chart.yaml": b"x"}), NAME, VERSION, self.files)
        with self.assertRaisesRegex(ValueError, "archive"):
            chart._archive(archive({"values.yaml": b"x"}), NAME, VERSION, self.files)


class TransportTest(unittest.TestCase):
    def test_redacted_error(self):
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.HTTPError("", 403, "sensitive", {}, None)
        with mock.patch("urllib.request.build_opener", return_value=opener):
            with self.assertRaisesRegex(RuntimeError, "^Chart service returned HTTP 403$"):
                chart._api("/installation", token="sensitive")

    def test_ephemeral_jwt(self):
        key = subprocess.check_output(["/usr/bin/openssl", "genrsa", "2048"], stderr=subprocess.DEVNULL)
        signed, signature = chart._jwt(key, "123").rsplit(".", 1)
        claims = json.loads(base64.urlsafe_b64decode(signed.split(".")[-1] + "=="))
        self.assertEqual(claims["iss"], "123")
        with tempfile.TemporaryDirectory() as directory:
            public, sig = Path(directory) / "pub.pem", Path(directory) / "sig"
            public.write_bytes(subprocess.check_output(["/usr/bin/openssl", "rsa", "-pubout"],
                                                       input=key, stderr=subprocess.DEVNULL))
            sig.write_bytes(base64.urlsafe_b64decode(signature + "=="))
            subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-verify", public, "-signature", sig],
                           input=signed.encode(), check=True, stdout=subprocess.DEVNULL)
