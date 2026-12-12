# SPDX-License-Identifier: Apache-2.0
"""Test the privilege boundary using ephemeral keys and an in-memory registry."""
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from ci import publish, registry as r


class MemoryRegistry(r.Registry):
    def __init__(self):
        self.repo = "ar.prokrust.io/prokrust/connector-synthetic"
        self.items = {}
        self.write = True

    def get(self, ref, blob=False):
        return self.items.get(ref)

    def put_blob(self, sha, data):
        if not isinstance(data, bytes):
            data = data.read_bytes()
        assert r.digest(data) == sha
        self.items[sha] = data

    def put(self, ref, data, media):
        assert ref not in self.items or self.items[ref] == data
        self.items[ref] = data


class Publishing(unittest.TestCase):
    def test_production_root(self):
        self.assertEqual(len(r.public_key()), 91)

    def test_claim(self):
        repo = "ar.prokrust.io/prokrust/connector-s3"
        sha = r.digest(b"oci")
        doc = r.image_claim(repo, sha)
        self.assertEqual(r.decode(doc)["critical"]["image"], {"docker-manifest-digest": sha})
        self.assertTrue(doc.endswith(b"\n"))
        for wrong in (repo.replace("connector-s3", "operator"), repo + "/connector-s3", repo + ":latest"):
            with self.assertRaises(ValueError):
                r.image_claim(wrong, sha)

    def test_sign_readback_and_conflict(self):
        pem = subprocess.check_output(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout"])
        public = r.openssl("pkey", "-pubout", "-outform", "DER", data=pem)
        repo = MemoryRegistry()
        manifests = {"arm64": b"arm", "amd64": b"x86"}
        symbols = {"arm64": b"arm-debug", "amd64": b"x86-debug"}
        platforms = {a: dict(digest=r.digest(m), size=len(m), symbolsDigest=r.digest(symbols[a]))
                     for a, m in manifests.items()}
        index = r.image_index(platforms)
        self.assertEqual([entry["platform"]["architecture"] for entry in r.decode(index)["manifests"]],
                         ["amd64", "arm64"])
        record = dict(version="1.2.0", image=repo.repo + "@" + r.digest(index), platforms=platforms)
        images = (index, manifests, symbols, {})
        with patch.object(r, "public_key", return_value=public):
            repo.write = False
            repo.publish(record, images, pem)
            self.assertEqual(repo.items, {})
            repo.write = True
            repo.publish(record, images, pem)
            before = dict(repo.items)
            repo.publish(record, images, pem)
            self.assertEqual(repo.items, before)
            self.assertEqual(len([k for k in before if k.endswith(".sig")]), 3)
            for arch in manifests:
                self.assertEqual(before["1.2.0-" + arch + "-symbols"], symbols[arch])
                self.assertIn(r.digest(manifests[arch]).replace(":", "-") + ".sig", before)
            for ref in ("1.2.0-amd64-symbols", "1.2.0-arm64-symbols"):
                repo.items = {ref: b"previous"}
                with self.assertRaisesRegex(ValueError, "already bound"):
                    repo.publish(record, images, pem)
                self.assertEqual(repo.items, {ref: b"previous"})
            repo.items[record["version"]] = b"old version"
            with self.assertRaises(ValueError):
                repo.publish(record, images, pem)
            repo.items = before
            tag = r.digest(b"x86").replace(":", "-") + ".sig"
            repo.items[tag] = repo.items[r.digest(index).replace(":", "-") + ".sig"]
            with self.assertRaises(ValueError):
                repo.publish(record, images, pem)

    def test_layouts_and_bound_symbols(self):
        def layout(arch, runtime=None, *, machine=None, binding=None):
            base = root / arch / ("symbols" if runtime else "runtime")
            blobs = base / "blobs/sha256"
            blobs.mkdir(parents=True, exist_ok=True)

            def blob(media, data):
                sha = r.digest(data)
                (blobs / sha[7:]).write_bytes(data)
                return dict(mediaType=media, digest=sha, size=len(data))

            labels = {"org.opencontainers.image.source": record["repository"],
                      "org.opencontainers.image.revision": record["sourceCommit"],
                      "org.opencontainers.image.version": record["version"]}
            if runtime:
                labels.update({"io.prokrust.artifact.kind": "debug-symbols",
                               "io.prokrust.runtime.digest": binding or runtime["digest"]})
            config = blob(r.CONFIG, r.canonical(dict(os="linux", architecture=machine or arch,
                                                     config=dict(Labels=labels))))
            manifest = blob(r.MANIFEST, r.canonical(dict(mediaType=r.MANIFEST, schemaVersion=2,
                            config=config, layers=[blob(r.LAYER, b"layer")])))
            manifest["platform"] = dict(os="linux", architecture=arch)
            (base / "index.json").write_bytes(r.canonical(dict(schemaVersion=2, mediaType=r.INDEX,
                                                               manifests=[manifest])))
            (base / "oci-layout").write_bytes(b'{"imageLayoutVersion":"1.0.0"}')
            return manifest

        for fault in ("none", "swapped", "size", "foreign", "missing", "extra", "duplicate", "index"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                record = dict(repository="https://github.com/prokrust-ai/connector-s3", sourceCommit="a"*40,
                              version="1.6.0", name="connector-s3")
                pins = {}
                for arch in ("arm64", "amd64"):
                    runtime = layout(arch, machine="s390x" if fault == "foreign" and arch == "amd64" else None)
                    debug = layout(arch, runtime, binding=pins["arm64"]["digest"]
                                   if fault == "swapped" and arch == "amd64" else None)
                    pins[arch] = dict(digest=runtime["digest"], size=runtime["size"], symbolsDigest=debug["digest"])
                if fault == "size":
                    pins["amd64"]["size"] += 1
                record["image"] = "ar.prokrust.io/prokrust/connector-s3@" + r.digest(r.image_index(pins))
                record["platforms"] = pins
                if fault == "none":
                    index, manifests, debug, blobs = r.layouts(root, record)
                    self.assertEqual(set(manifests), {"amd64", "arm64"})
                    self.assertEqual(set(debug), set(manifests))
                    self.assertEqual(len(blobs), 5)  # Four configs plus one shared layer.
                    self.assertTrue(record["image"].endswith(r.digest(index)))
                    continue
                if fault == "missing":
                    del pins["amd64"]
                if fault == "extra":
                    pins["other"] = pins["amd64"]
                if fault == "duplicate":
                    pins["amd64"] = pins["arm64"]
                if fault == "index":
                    record["image"] = record["image"].split("@")[0] + "@" + pins["arm64"]["digest"]
                with self.assertRaises(ValueError):
                    r.layouts(root, record)

    def test_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "release.json").write_bytes(b"{}")
            bundle = root / "candidate.tar.gz"
            publish.build.pack(source, bundle)
            expected = publish.build.hex_sha(bundle)
            publish.extract(bundle, root / "unpacked", expected)
            self.assertEqual((root / "unpacked/release.json").read_bytes(), b"{}")
            with bundle.open("ab") as changed:
                changed.write(b"changed")
            with self.assertRaisesRegex(ValueError, "differs from the build output"):
                publish.extract(bundle, root / "changed", expected)
            self.assertFalse((root / "changed").exists())

    def test_archive_roles_are_separate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, platform in (("runtime/index.json", True), ("chart/values.yaml", False)):
                source = root / name.split("/")[0]
                (source / name).parent.mkdir(parents=True)
                (source / name).write_bytes(b"{}")
                archive = source.with_suffix(".tar.gz")
                publish.build.pack(source, archive)
                expected = publish.build.hex_sha(archive)
                with self.assertRaises(ValueError):
                    publish.extract(archive, root / "bad", expected, platform=not platform)
                publish.extract(archive, root / "good", expected, platform=platform)
                self.assertEqual((root / "good" / name).read_bytes(), b"{}")

    def test_invalid_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidate"
            for name in ("../escape", "/etc/test", "chart/../secret", "chart/.git/config",
                         "extra.py", "runtime/not-an-oci-layout"):
                with tarfile.open(path, "w:gz") as tf:
                    entry = tarfile.TarInfo(name)
                    entry.size = 1
                    tf.addfile(entry, io.BytesIO(b"a"))
                with self.assertRaises(ValueError):
                    publish.extract(path, Path(tmp) / "scratch", publish.build.hex_sha(path))

    def test_dispatch(self):
        for event in ("pull_request", "pull_request_target", "push", "workflow_call"):
            with patch.dict(os.environ, {"GITHUB_EVENT_NAME": event}), self.assertRaises(ValueError):
                publish.identity()

    def test_mismatched_tag(self):
        ref = {"ref": "refs/tags/v1.2.3", "object": {"sha": "f" * 40, "type": "commit"}}
        with patch.object(publish.build, "public_api", return_value=ref), self.assertRaises(ValueError):
            publish.check_tag("s3", "e" * 40, "1.2.3")
