#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Encrypt the unsigned release bundle for the separate publishing job."""

import argparse
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile


def encrypt(source, destination, certificate):
    if not source.is_dir() or source.is_symlink() or destination.exists() or destination.is_symlink():
        raise ValueError("Require a regular candidate directory and a new output file")
    with tempfile.TemporaryDirectory() as tmp:
        bundle = Path(tmp) / "candidate.tar.gz"
        with tarfile.open(bundle, "w:gz", format=tarfile.USTAR_FORMAT, compresslevel=1) as archive:
            for path in sorted(source.rglob("*")):
                if path.is_symlink():
                    raise ValueError("Symlink in release bundle")
                if path.is_dir():
                    continue
                if not path.is_file() or path.stat().st_nlink != 1:
                    raise ValueError("Expected a single regular file")
                entry = tarfile.TarInfo(path.relative_to(source).as_posix())
                entry.size = path.stat().st_size
                with path.open("rb") as data:
                    archive.addfile(entry, data)
        subprocess.run(
            [
                "openssl",
                "cms",
                "-encrypt",
                "-binary",
                "-aes-256-cbc",
                "-outform",
                "DER",
                "-in",
                bundle,
                "-out",
                destination,
                certificate,
            ],
            check=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("certificate", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    encrypt(args.source, args.destination, args.certificate)
