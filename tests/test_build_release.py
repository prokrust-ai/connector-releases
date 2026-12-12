# SPDX-License-Identifier: Apache-2.0
"""Offline checks for the public native builds and archive."""

from pathlib import Path
import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_release as build


class Selection(unittest.TestCase):
    def test_inputs(self):
        for provider in build.PROVIDERS:
            for version in ("1.0.0", "12.3.10-rc.11"):
                build.validate(provider, "a" * 40, version)
        for version in (
            "v1.2.3",
            "0.1.0",
            "1.02.3",
            "1.2.3-rc.0",
            "1.2.3-rc.03",
            "1.2.3+dev",
            "latest",
            "../other",
            "1.2.3\n",
            "1.2.3;id",
            "9" * 130 + ".1.2",
        ):
            with self.assertRaises(ValueError):
                build.validate("synthetic", "b" * 40, version)
        for source in ("main", "a" * 7, "0" * 40, "f" * 40 + "\n"):
            with self.assertRaises(ValueError):
                build.validate("synthetic", source, "1.0.0")
        with self.assertRaises(ValueError):
            build.validate("../other", "a" * 40, "1.0.0")

    def test_branch_and_ci(self):
        source = "a" * 40
        repo = dict(
            id=build.PROVIDERS["synthetic"],
            full_name="prokrust-ai/connector-synthetic",
            visibility="public",
            default_branch="main",
        )
        branch = dict(
            name="main", protected=True, commit=dict(sha=source, commit=dict(tree=dict(sha="c" * 40)))
        )
        run = dict(
            id=1,
            run_number=1,
            run_attempt=2,
            status="completed",
            conclusion="success",
            head_branch="main",
            head_sha=source,
            name="CI",
            head_repository=repo,
            path=".github/workflows/ci.yml",
            event="push",
        )
        check = dict(
            name="check", run_id=1, run_attempt=2, head_sha=source, status="completed", conclusion="success"
        )

        def validate():
            response = [repo, branch, {"workflow_runs": [run]}, {"jobs": [check]}]
            with patch.object(build, "public_api", side_effect=response):
                return build.verify_provider("synthetic", source)

        self.assertEqual(validate(), "c" * 40)
        for obj, field, value in (
            (repo, "id", 1),
            (repo, "visibility", "private"),
            (branch, "protected", False),
            (branch["commit"], "sha", "d" * 40),
            (run, "event", "pull_request"),
            (run, "conclusion", "failure"),
            (run, "head_branch", "dev"),
            (check, "run_attempt", 1),
            (check, "conclusion", "skipped"),
        ):
            with patch.dict(obj, {field: value}), self.assertRaises(ValueError):
                validate()


class Layout(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.blobs = self.root / "blobs/sha256"
        self.blobs.mkdir(parents=True)
        self.labels = {"org.opencontainers.image.version": "1.2.3"}
        self.layer = self.blob(build.LAYER, b"layer bytes")
        platform = {"os": "linux", "architecture": "arm64"}
        config = self.blob(
            build.CONFIG, build.compact({**platform, "config": {"Labels": self.labels}})
        )
        manifest = dict(schemaVersion=2, mediaType=build.MANIFEST, config=config, layers=[self.layer])
        self.leaf = dict(self.blob(build.MANIFEST, build.compact(manifest)), platform=platform)
        (self.root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
        self.index = self.root / "index.json"
        self.write_index([dict(self.leaf, annotations={"org.opencontainers.image.ref.name": "latest"})])

    def blob(self, media, data):
        digest = hashlib.sha256(data).hexdigest()
        (self.blobs / digest).write_bytes(data)
        return dict(mediaType=media, size=len(data), digest="sha256:" + digest)

    def write_index(self, entries):
        self.index.write_bytes(
            build.compact(dict(schemaVersion=2, mediaType=build.INDEX, manifests=entries))
        )

    def test_index_identity(self):
        self.assertEqual(build.finalize_layout(self.root, self.labels, "arm64"), self.leaf)
        self.assertEqual(json.loads(self.index.read_bytes())["manifests"], [self.leaf])
        with self.assertRaises(ValueError):
            build.finalize_layout(self.root, {"org.opencontainers.image.version": "1.2.4"}, "arm64")

    def test_reject_extra_files_and_altered_layers(self):
        extra = self.blobs / ("5" * 64)
        extra.write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            build.finalize_layout(self.root, self.labels, "arm64")
        extra.unlink()
        (self.blobs / self.layer["digest"][7:]).write_bytes(b"wrong bytes")
        with self.assertRaises(ValueError):
            build.finalize_layout(self.root, self.labels, "arm64")

    def test_reject_mixed_or_wrong_platform(self):
        for entries in (
            [self.leaf, self.leaf],
            [dict(self.leaf, platform=dict(os="linux", architecture="amd64"))],
        ):
            self.write_index(entries)
            with self.assertRaises(ValueError):
                build.finalize_layout(self.root, self.labels, "arm64")

    def layer_file(self, path, body=b""):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz") as layer:
            file = tarfile.TarInfo(path)
            file.mode = 0o555
            file.size = len(body)
            layer.addfile(file, io.BytesIO(body))
        return self.blob(build.LAYER, data.getvalue())

    def executable(self, machine):
        header = b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little")
        return self.layer_file("usr/local/bin/connector", header)

    def check_layers(self, arch, *layers):
        descriptor = self.blob(build.MANIFEST, build.compact({"layers": layers}))
        build.check_binary(self.root, dict(descriptor, platform={"architecture": arch}))

    def test_linux_machine_types(self):
        for arch, machine in [("arm64", 183), ("amd64", 62)]:
            self.check_layers(arch, self.executable(machine))
            with self.assertRaisesRegex(ValueError, "ELF architecture"):
                self.check_layers(arch, self.executable(machine), self.executable(245))

    def test_paimon_license_follows_binary(self):
        license = self.layer_file("usr/share/licenses/openssl/LICENSE.txt", b"license")
        for arch, machine in [("arm64", 183), ("amd64", 62)]:
            self.check_layers(arch, self.executable(machine), license)
        with self.assertRaisesRegex(ValueError, "Missing connector"):
            self.check_layers("amd64", license)
        with self.assertRaisesRegex(ValueError, "whiteout"):
            self.check_layers("amd64", self.executable(62), self.layer_file("usr/local/bin/.wh.connector"))


class Handoff(unittest.TestCase):
    def test_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            (source / "chart").mkdir(parents=True)
            (source / "chart/Chart.yaml").write_bytes(b"name: example\n")
            (source / "release.json").write_bytes(b"{}\n")
            bundle = root / "candidate.tar.gz"
            build.pack(source, bundle)
            with tarfile.open(bundle, "r:gz") as archive:
                self.assertEqual(archive.getnames(), ["chart/Chart.yaml", "release.json"])
                for member in archive:
                    self.assertTrue(member.isfile())
                    self.assertEqual(
                        archive.extractfile(member).read(), (source / member.name).read_bytes()
                    )
            with self.assertRaises(FileExistsError):
                build.pack(source, bundle)
            (source / "link").symlink_to(bundle)
            with self.assertRaises(ValueError):
                build.pack(source, root / "other.tar.gz")


if __name__ == "__main__":
    unittest.main()
