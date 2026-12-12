"""Regression checks for the supplementary benchmark, without any dump files."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import unittest


def module(name):
    path = Path(__file__).resolve().parents[1] / "tools" / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    instance = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(instance)
    return instance


if not __name__.startswith("volatility3.plugins"):
    scorer = module("score_linux")
    fetcher = module("fetch_linux")


class LinuxEvidenceTests(unittest.TestCase):
    def testExactMarkerKeys(self):
        row = dict(Component="$version", PID=1, Offset=4096, Rule="MemTruthPublicStrings",
                   Value=b"GLIBC_2.".hex())
        self.assertEqual(scorer.decode(json.dumps([row])), {("$version", 4096)})
        for invalid in ([row, row], [dict(row, PID=2)], [dict(row, Value="00")],
                        [dict(row, Component="$negative", Value=scorer.LITERALS["$negative"].hex())]):
            with self.assertRaises(ValueError):
                scorer.decode(json.dumps(invalid))

    def testCrossPageEvidence(self):
        stream = io.BytesIO(b"X" * 4094 + b"GL" + b"IBC_2." + bytes(4090))
        table = [(0x4000, 0x5000, 0), (0x8000, 0x9000, 4096)]
        scorer.read_literal(stream, table, {0: 4, 4096: 8}, 4094, b"GLIBC_2.")
        for mapping in ({0: 4}, {0: 4, 4096: 4}, {0: 4, 4096: 5}):
            with self.assertRaises(ValueError):
                scorer.read_literal(stream, table, mapping, 4094, b"GLIBC_2.")
        with self.assertRaises(ValueError):
            scorer.read_literal(stream, table * 2, {0: 4}, 4094, b"GL")

    def testFileBackedSegmentOnly(self):
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<Q", header, 32, 64)
        struct.pack_into("<HH", header, 54, 56, 1)
        header.extend(struct.pack("<IIQQQQQQ", 1, 0, 120, 0, 4096, 2, 4096, 0))
        self.assertEqual(scorer.segments(io.BytesIO(header + b"GL")), [(4096, 4098, 120)])

    def testProviderPathComponent(self):
        for path in ("../outside", ".", "c:win", "sub\\nested", ""):
            with self.assertRaises(ValueError):
                fetcher.filename({"name": path})
        self.assertEqual(fetcher.filename({"name": "kernel.json.xz"}), "kernel.json.xz")


    def testSampleVsFullWalk(self):
        """Compare the two visibility measures for the same image and PID."""
        data = Path(__file__).resolve().parents[1] / "docs/data"
        scores = json.loads((data / "Score-Results.json").read_bytes())
        walks = json.loads((data / "Peer-Results.json").read_bytes())
        cases = {(scores["image_sha256"][s["image"]], s["pid"]): s["inputs"]
                 for s in scores["cases"] if s["pid"] == 1}
        self.assertEqual(len(walks), 7)
        for numerator, missing, expected in (
            ("stock_exec_ok", "missing", (10.18, 12.29, 11.49)),
            ("unblind_exec_ok", "missing_after_fallback", (0.0, 2.72, 2.02)),
        ):
            gaps = []
            for walk in walks.values():
                sample = cases[walk["sha256"], walk["pid"]]
                self.assertEqual(walk["missing"] - walk["predicted"], walk["missing_after_fallback"])
                full_rate = (walk["examined"] - walk[missing]) / walk["examined"]
                gaps.append(100 * (sample[numerator] / sample["total_exec_pages"] - full_rate))
            self.assertEqual(tuple(round(x, 2) for x in
                                   (min(gaps), max(gaps), sum(gaps) / len(gaps))), expected)


if __name__ == "__main__":
    unittest.main()

