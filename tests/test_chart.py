# SPDX-License-Identifier: Apache-2.0
"""Offline checks for direct publication and recovery from interrupted signing."""

import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from ci import chart
from ci.registry import canonical, digest


RELEASE_REF = "prokrust-ai/github-workflows/.github/workflows/publish.yml@refs/tags/v1.0.5"


class Charts(unittest.TestCase):
    def test_signer_follows_only_the_tagged_release_workflow(self):
        for tag in ("v1.0.5", "v2.14.10"):
            ref = RELEASE_REF.replace("v1.0.5", tag)
            with patch.dict(os.environ, WORKFLOW_REF=ref):
                self.assertEqual(chart.signer_identity(), "https://github.com/" + ref)
        for ref in (RELEASE_REF.replace("github-workflows", "connector-releases"),
                    RELEASE_REF.replace("prokrust-ai", "other"), RELEASE_REF.replace("publish", "promote"),
                    RELEASE_REF.replace("tags", "heads"), RELEASE_REF + "/extra", RELEASE_REF.replace("v1.0.5", "v1")):
            with patch.dict(os.environ, WORKFLOW_REF=ref), self.assertRaises(ValueError):
                chart.signer_identity()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.record = dict(name="web-api", repository="https://github.com/prokrust-ai/web-api",
                           sourceCommit="a"*40, workflowCommit="b"*40, version="0.39.0-rc.1",
                           image="ar.prokrust.io/prokrust/web-api@sha256:"+"c"*64)
        self.archive = self.root / "web-api-0.39.0-rc.1.tgz"
        self.archive.write_bytes(b"approved archive")
        self.config = canonical(dict(name="web-api", home=self.record["repository"],
                                     sources=[self.record["repository"]], version=self.record["version"],
                                     appVersion=self.record["version"]))
        self.manifest = canonical(dict(schemaVersion=2,
            config=dict(mediaType="application/vnd.cncf.helm.config.v1+json", digest=digest(self.config),
                        size=len(self.config)),
            layers=[dict(mediaType="application/vnd.cncf.helm.chart.content.v1.tar+gzip",
                         digest=digest(self.archive.read_bytes()), size=self.archive.stat().st_size)]))

    def test_provider_descriptor_and_pins(self):
        rec = dict(self.record, name="connector-s3", version="1.6.0-rc.3", sdkCommit="d"*40,
                   repository="https://github.com/prokrust-ai/connector-s3",
                   image="ar.prokrust.io/prokrust/connector-s3@sha256:"+"f"*64)
        root = self.root / "charts/connector-s3"
        files = root / "files"
        (files / "registry").mkdir(parents=True)
        (files / "reference").mkdir()
        (self.root / "descriptor").mkdir()
        (root / "Chart.yaml").write_text('name: connector-s3\nversion: 1.0.0\nappVersion: "1.0.0"\n')
        (root / "values.yaml").write_text('controllerImage: ""\nruntimeImage: ""\ndescriptorDigest: ""\n')
        data = {"sdk": {"repository": chart.SDK, "revision": rec["sdkCommit"],
                        "catalogSha256": hashlib.sha256(b"{}\n").hexdigest()},
                "apiVersion": "v1", "kind": "S3Connection"}
        (files / "reference/status.json").write_bytes(canonical(data))
        for name in ("connection-v1.json", "selector-v1.json"):
            (self.root / "descriptor" / name).write_text("{}")
            (files / "registry" / name).write_text("{}")
        (files / "registry/descriptor.json.tpl").write_text('''{
          "providerId":"prokrust.ai/s3","release":"{{ .Chart.AppVersion }}",
          "providerMajor":{{ first (splitList "." .Chart.AppVersion) | int }},
          "connectionKinds":[{"apiVersion":"v1","kind":"S3Connection"}],
          "connection":"{{ .Files.Get "files/registry/connection-v1.json" | sha256sum }}",
          "selector":"{{ .Files.Get "files/registry/selector-v1.json" | sha256sum }}",
          "runtimeImages":[
            {"role":"runtime","digest":"{{ last (splitList "@" .Values.runtimeImage) }}"},
            {"role":"controller","digest":"{{ last (splitList "@" .Values.controllerImage) }}"}
          ]}''')
        rec["descriptorDigest"] = chart.descriptor(self.root, rec, self.root)
        self.assertEqual(rec["descriptorDigest"], digest((self.root/"descriptor.json").read_bytes()))
        chart.prepare(self.root, rec)
        self.assertEqual((root / "values.yaml").read_text().count(rec["image"]), 2)
        self.assertIn(rec["descriptorDigest"], (root / "values.yaml").read_text())
        self.assertIn('appVersion: "1.6.0-rc.3"', (root / "Chart.yaml").read_text())
        (files / "registry/selector-v1.json").write_text("changed")
        with self.assertRaisesRegex(ValueError, "Schema"):
            chart.descriptor(self.root, rec, self.root)

    def test_web_pins(self):
        root = self.root / "charts/web-api"
        root.mkdir(parents=True)
        url = self.record["repository"] + "/tree/main/charts/web-api"
        (root / "Chart.yaml").write_text(f"name: web-api\nversion: 0.1.0\nappVersion: 0.1.0\nhome: {url}\nsources:\n- {url}\n")
        (root / "values.yaml").write_text("images:\n  webApi:\n    repository: ar.prokrust.io/prokrust/web-api\n"
                                         + "    digest: sha256:" + "0"*64 + "\n")
        chart.prepare(self.root, self.record)
        self.assertIn(self.record["image"].split("@")[1], (root/"values.yaml").read_text())
        self.assertEqual((root/"Chart.yaml").read_text().count(self.record["version"]), 2)
        self.assertNotIn("/tree/", (root/"Chart.yaml").read_text())

    def test_stable_archive(self):
        hashes = set()
        for timestamp in (123, 9999999):
            with tarfile.open(self.archive, "w:gz") as output:
                entry = tarfile.TarInfo("web-api/Chart.yaml")
                entry.mtime = timestamp
                entry.size = 2
                output.addfile(entry, io.BytesIO(b"{}"))
            chart.normalize(self.archive)
            hashes.add(digest(self.archive.read_bytes()))
        self.assertEqual(len(hashes), 1)

    @patch.object(chart.registry, "Registry")
    @patch.object(chart.subprocess, "run")
    @patch.dict(os.environ, WORKFLOW_REF=RELEASE_REF)
    def test_retry_reuses_chart_and_existing_signature(self, command, reg):
        stored = {digest(self.config): self.config, digest(self.archive.read_bytes()): self.archive.read_bytes()}
        reg.return_value.get.side_effect = lambda ref, **kw: stored.get(ref)
        signed = False
        def execute(args, **kwargs):
            nonlocal signed
            if args[:2] == ["helm", "push"]:
                stored[self.record["version"]] = self.manifest
            elif args[:2] == ["cosign", "sign"]:
                signed = True
            elif args[:2] == ["cosign", "verify"]:
                self.assertEqual(args[args.index("--certificate-identity") + 1], "https://github.com/" + RELEASE_REF)
                self.assertIn("prokrust-ai/web-api", args)
                self.assertIn("refs/tags/v0.39.0-rc.1", args)
                self.assertIn("receiptSha256="+"e"*64, args)
                self.assertIn("sourceCommit="+"a"*40, args)
                self.assertIn("workflowCommit="+"b"*40, args)
                self.assertIn("imageDigest=sha256:"+"c"*64, args)
                self.assertTrue(args[-1].endswith("@"+digest(self.manifest)))
                if not signed:
                    return subprocess.CompletedProcess(args, 1)
            else:
                self.fail(str(args[:2]))
            return subprocess.CompletedProcess(args, 0)
        command.side_effect = execute
        def publish():
            return chart.publish(self.archive, self.record, "e"*64, {"username":"test", "password":"test"})
        first = publish()
        self.assertEqual(first["ociDigest"], digest(self.manifest))
        self.assertEqual(first, publish())
        self.assertEqual([call.args[0][1] for call in command.call_args_list], ["push", "verify", "sign", "verify", "verify"])
        self.archive.write_bytes(b"mutated")
        with self.assertRaisesRegex(ValueError, "conflict"):
            publish()
        self.assertEqual(command.call_count, 5)
