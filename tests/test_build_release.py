# SPDX-License-Identifier: Apache-2.0
"""Offline checks for the public native builds and archive."""

from pathlib import Path
import hashlib
import os
import json
import subprocess
import sys
import tomllib
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_release as build


class Selection(unittest.TestCase):
    def test_protocol_sources(self):
        rev, pin = "a" * 40, "b" * 40
        sdk = f"git+{build.SDK}?rev={rev}#{rev}"
        proto = f"git+https://github.com/prokrust-ai/connector-proto?rev={pin}#{pin}"
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            (src / "Cargo.toml").write_text(
                f'[dependencies.prokrust-connector-sdk]\ngit="{build.SDK}"\nrev="{rev}"\n')

            def check(sdk_source, proto_source):
                (src / "Cargo.lock").write_text(
                    f'[[package]]\nname="prokrust-connector-sdk"\nsource="{sdk_source}"\n'
                    f'[[package]]\nname="prokrust-connector-proto"\nsource="{proto_source}"\n')
                return build.sdk_pin(src)

            for valid in (sdk, proto):
                self.assertEqual(check(sdk, valid), rev)
            for bad in (sdk.replace(rev, pin), proto.replace(pin, "main", 1),
                        proto.replace("prokrust-ai", "other"), proto.replace("#" + pin, "#" + rev)):
                with self.assertRaises(ValueError):
                    check(sdk, bad)
            with self.assertRaises(ValueError):
                check(proto, sdk)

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
                build.validate("connector-synthetic", "b" * 40, version)
        for source in ("main", "a" * 7, "0" * 40, "f" * 40 + "\n"):
            with self.assertRaises(ValueError):
                build.validate("connector-synthetic", source, "1.0.0")
        with self.assertRaises(ValueError):
            build.validate("../other", "a" * 40, "1.0.0")

    def test_web_release_and_isolated_caches(self):
        build.validate("web-api", "a" * 40, "0.39.0-rc.1")
        info = dict(name="web-api", version="0.39.0-rc.1", repository="https://github.com/prokrust-ai/web-api",
                    sourceCommit="c"*40, cargoLockSha256="d"*64, rustToolchainSha256="e"*64)
        own = "ar.prokrust.io/ci-cache-web-api/build:arm64"
        shared = "ar.prokrust.io/ci-public-cache/rust:1.97.1-arm64"
        with patch.dict(os.environ, CACHE_FROM=shared + "\n" + own, CACHE_TO=own):
            targets = build.bake(info, "arm64")["target"]
            self.assertEqual(targets["runtime"]["target"], "web-api")
            self.assertEqual(targets["symbols"]["target"], "debug-symbols")
            self.assertEqual(targets["runtime"]["args"], targets["symbols"]["args"])
            self.assertEqual(targets["runtime"]["args"]["PROKRUST_BUILD_VERSION"], info["version"])
            self.assertEqual(targets["runtime"]["args"]["SOURCE_DATE_EPOCH"], "0")
            self.assertEqual(set(targets["runtime"]["args"]), {"PROKRUST_BUILD_VERSION", "SOURCE_DATE_EPOCH"})
            self.assertEqual(targets["runtime"]["cache-to"][0]["ref"], own)
            self.assertNotIn("cache-to", targets["symbols"])
            self.assertEqual(len(targets["runtime"]["cache-from"]), 2)
            for field, ref in [("CACHE_FROM", "bad.example/image:arm64"),
                               ("CACHE_FROM", own.replace("web-api", "connector-s3")),
                               ("CACHE_TO", shared), ("CACHE_TO", own.replace("arm64", "amd64"))]:
                with patch.dict(os.environ, {field: ref}), self.assertRaisesRegex(ValueError, "cache"):
                    build.bake(info, "arm64")

    def test_only_local_version_changes(self):
        for name in ("connector-synthetic", "web-api"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                src = Path(tmp)
                section = "package"
                if name == "web-api":
                    section = "workspace.package"
                    app = src / "crates/web-api"
                    app.mkdir(parents=True)
                    (app / "Cargo.toml").write_text('[package]\nname = "prokrust-web-api"\nversion.workspace = true\n')
                manifest = src / "Cargo.toml"
                manifest.write_text(f'[{section}]\nname = "prokrust-{name}"\nversion = "1.0.0"\n')
                dep = '[[package]]\nname = "dep"\nversion = "1.0.0"\nsource = "registry+https://example.test"\n'
                lock = src / "Cargo.lock"
                lock.write_text(dep + f'[[package]]\nname = "prokrust-{name}"\nversion = "1.0.0"\n')
                build.version_cargo(src, name, "1.2.3-rc.1")
                self.assertTrue(lock.read_text().startswith(dep))
                self.assertEqual(tomllib.loads(lock.read_text())["package"][1]["version"], "1.2.3-rc.1")
                self.assertIn('version = "1.2.3-rc.1"', manifest.read_text())
                lock.write_text(lock.read_text().replace("1.2.3-rc.1", "2.0.0"))
                with self.assertRaisesRegex(ValueError, "Stale"):
                    build.version_cargo(src, name, "1.2.4")

    def test_snapshot_reads_commit_without_touching_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            def git(*args):
                return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()
            git("init", "-q")
            source = repo / "Cargo.toml"
            source.write_text("released")
            git("add", "Cargo.toml")
            git("-c", "user.email=test@example.invalid", "-c", "user.name=Fixture",
                "-c", "commit.gpgsign=false", "commit", "-qm", "test: add release fixture")
            source.write_text("dirty")
            out = repo / "snapshot"
            build.snapshot(repo, git("rev-parse", "HEAD"), out)
            self.assertEqual((out / source.name).read_text(), "released")
            self.assertEqual(source.read_text(), "dirty")
            with self.assertRaisesRegex(ValueError, "source"):
                build.snapshot(repo, "a"*40, out)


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

    def test_symbol_digest_is_bound_after_export(self):
        runtime = "sha256:" + "f"*64
        leaf = build.finalize_layout(self.root, self.labels, "arm64", runtime)
        self.assertNotEqual(leaf["digest"], self.leaf["digest"])
        manifest = json.loads((self.blobs / leaf["digest"][7:]).read_bytes())
        config = json.loads((self.blobs / manifest["config"]["digest"][7:]).read_bytes())
        self.assertEqual(config["config"]["Labels"]["io.prokrust.runtime.digest"], runtime)
        self.assertFalse((self.blobs / self.leaf["digest"][7:]).exists())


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
