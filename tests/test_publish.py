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
        record = dict(version="1.2.0", image=repo.repo + "@" + r.digest(b"index"),
                      arm64Digest=r.digest(b"arm"), symbolsDigest=r.digest(b"debug"))
        runtime, symbols = (b"index", b"arm", {}), (b"", b"debug", {})
        with patch.object(r, "public_key", return_value=public):
            repo.write = False
            repo.publish(record, runtime, symbols, pem)
            self.assertEqual(repo.items, {})
            repo.write = True
            repo.publish(record, runtime, symbols, pem)
            before = dict(repo.items)
            repo.publish(record, runtime, symbols, pem)
            self.assertEqual(repo.items, before)
            self.assertEqual(len([k for k in before if k.endswith(".sig")]), 2)
            repo.items[record["version"]] = b"old version"
            with self.assertRaises(ValueError):
                repo.publish(record, runtime, symbols, pem)
            repo.items = before
            tag = r.digest(b"arm").replace(":", "-") + ".sig"
            repo.items[tag] = repo.items[r.digest(b"index").replace(":", "-") + ".sig"]
            with self.assertRaises(ValueError):
                repo.publish(record, runtime, symbols, pem)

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
