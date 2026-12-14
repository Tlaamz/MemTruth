"""Check the sample preparation path with inert files. No network or RAM required."""
import errno
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

if not __name__.startswith("volatility3.plugins"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tools import fetch_linux, prepare_sample as prep


def digest(data):
    return hashlib.sha256(data).hexdigest()


class PrepareSampleTests(unittest.TestCase):
    def testLinuxSampleWithoutHardLinks(self):
        data = b"verified bytes"
        error = OSError(errno.ENOTSUP, "no hard links")
        with patch.object(fetch_linux.os, "link", side_effect=error), patch("builtins.print"):
            fetch_linux.verified(self.output, digest(data), len(data), lambda: io.BytesIO(data))
            self.assertEqual(self.output.read_bytes(), data)

    def testLinuxSampleNeverReplacesConcurrentFile(self):
        def other_writer():
            self.output.write_bytes(b"other")
            return io.BytesIO(b"verified")

        with patch.object(fetch_linux.os, "link", side_effect=OSError(errno.ENOTSUP, "no links")):
            with self.assertRaises(FileExistsError):
                fetch_linux.verified(self.output, digest(b"verified"), 10, other_writer)
        self.assertEqual(self.output.read_bytes(), b"other")

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        home = self.home = Path(folder.name)
        self.output = home / "output"
        image = b"reference sample"
        compressed = gzip.compress(image)
        member = "linux/selected.json.xz"
        (home / "example.bin.gz").write_bytes(compressed)
        with zipfile.ZipFile(home / "symbols.zip", "w") as z:
            z.writestr(member, b"one")
            z.writestr("linux/other.json.xz", b"two")
        archive = (home / "symbols.zip").read_bytes()
        self.spec = dict(key="example", base="https://example.invalid/", image_digest=digest(compressed),
                         compressed_size=len(compressed), symbols="https://example.invalid/symbols.zip",
                         symbol_size=len(archive), symbol_digest=digest(archive),
                         member=member, file_digest=digest(b"one"))
        data = {"inputs": {"example": {"file": "example.bin", "size": len(image), "sha256": digest(image)}}}
        (home / "docs/data").mkdir(parents=True)
        (home / "docs/data/EVIDENCE.json").write_text(json.dumps(data), encoding="utf-8")
        for item in (patch.object(prep, "ROOT", home), patch.dict(prep.SAMPLES, {"linux": self.spec}),
                     patch.object(sys, "stdout", io.StringIO())):
            item.start()
            self.addCleanup(item.stop)

    def testOfflinePathSelectsOneSymbolAndPreservesExistingFiles(self):
        with patch.object(prep, "urlopen", side_effect=AssertionError("Unexpected network request")):
            prep.prepare("linux", self.home, self.output)
            with self.assertRaises(FileExistsError):
                prep.prepare("linux", self.home, self.output)
        self.assertEqual((self.output / "example.bin").read_bytes(), b"reference sample")
        self.assertEqual((self.output / "symbols/linux/selected.json.xz").read_bytes(), b"one")
        self.assertFalse((self.output / "symbols/linux/other.json.xz").exists())

    def testMismatchedDigestAndTruncationLeaveNoOutput(self):
        for key, wrong in (("compressed_size", 1), ("image_digest", "0" * 64),
                           ("symbol_digest", "0" * 64), ("file_digest", "0" * 64)):
            with self.subTest(field=key), patch.dict(self.spec, {key: wrong}), self.assertRaises(ValueError):
                prep.prepare("linux", self.home, self.output)
            self.assertFalse(self.output.exists())
        (self.home / "example.bin.gz").write_bytes(b"short")
        with self.assertRaises(ValueError):
            prep.prepare("linux", self.home, self.output)
        self.assertFalse(self.output.exists())

    def testWindowsUsesThePdbSymbolDirectory(self):
        with patch.dict(prep.SAMPLES, {"windows": self.spec}):
            prep.prepare("windows", self.home, self.output)
        symbol = self.output / "symbols/windows/ntkrnlmp.pdb/selected.json.xz"
        self.assertEqual(symbol.read_bytes(), b"one")
        self.assertEqual((self.output / "example.bin").read_bytes(), b"reference sample")
        self.assertEqual([f for f in (self.output / "symbols").rglob("*") if f.is_file()], [symbol])

    def testValidGzipWithUnexpectedUncompressedDigestLeavesNoOutput(self):
        manifest = self.home / "docs/data/EVIDENCE.json"
        evidence = json.loads(manifest.read_text(encoding="utf-8"))
        evidence["inputs"]["example"]["sha256"] = "f" * 64
        manifest.write_text(json.dumps(evidence), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "example.bin differs"):
            prep.prepare("linux", self.home, self.output)
        self.assertFalse(self.output.exists())

    def testDownloadUsesSameDigestChecksAsLocalCopies(self):
        def fetch(url, timeout):
            return io.BytesIO((self.home / url.rsplit("/", 1)[1]).read_bytes())
        with patch.object(prep, "urlopen", side_effect=fetch) as mock:
            prep.prepare("linux", None, self.output)
        self.assertEqual(mock.call_count, 2)
        self.assertEqual((self.output / "example.bin").read_bytes(), b"reference sample")

