"""Test peer evidence and byte verification with small, inert data."""
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

if not __name__.startswith("volatility3.plugins"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tools import audit_pages as audit
    from tools import peer_check as peers
    from tools import verify


class EvidenceTests(unittest.TestCase):
    def testDifferentFramesAndConflictingPeersAreSeparate(self):
        one, two, three = [1, "aa"], [2, "aa"], [3, "bb"]
        for observations, prediction, outcome in (
            ([one, one], one, "same_frame_and_bytes"),
            ([one], two, "same_bytes_other_frame"),
            ([one], three, "different_bytes"),
            ([one, two], two, "peers_disagree"),
            ([], None, "no_peer"),
            ([], one, "no_peer"),
            ([one], None, "no_prediction"),
        ):
            with self.subTest(outcome=outcome):
                self.assertEqual(peers.classify(observations, prediction), outcome)
        with self.assertRaisesRegex(ValueError, "Different bytes"):
            peers.classify([one], [1, "bb"])

    def testPeerOutcomesCountVirtualPagesOnce(self):
        ref = [1, "identical"]
        stock = dict(volatility="test", counts={}, examined=9, targets={"a": [ref] * 7, "b": []})
        scored = peers.summarize(stock, {"a": ref, "b": ref})
        self.assertEqual(scored["missing"], 2)
        self.assertEqual(scored["predicted_without_peer"], 1)
        self.assertEqual(scored["missing_after_fallback"], 0)
        self.assertEqual(scored["outcomes"], {"same_frame_and_bytes": 1, "no_peer": 1})
        with self.assertRaisesRegex(ValueError, "Missing"):
            peers.summarize(stock, {"a": ref})

    def testPhysicalReadCanSpanTwoNoncontiguousFrames(self):
        def rec(page, frame):
            return json.dumps(dict(pid=1, os="Linux", layer="test", va_page=hex(page),
                                   resolved_pfn=hex(frame), provenance="fixture"))

        log = [rec(0, 2), rec(4096, 0)]
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder) / "fixture.bin"
            image.write_bytes(b"B" + bytes(3 * 4096 - 2) + b"A")
            result = audit.trace(image, "linux", 1, {4095}, "AB", log)
            self.assertEqual((result["matches"], result["pages"]), (1, 2))
            self.assertEqual([p["file_offset"] for p in result["traces"][0]["parts"]], ["0x2fff", "0x0"])
            for incomplete in (log[:1], log + log, [rec(0, 5), log[1]], [rec(0, 0), log[1]]):
                with self.assertRaises(ValueError):
                    audit.trace(image, "linux", 1, {4095}, "AB", incomplete)

    def testCompressedBitmapIndexIsNotAPhysicalOffset(self):
        header = bytearray(12288 + 2 * 4096)
        header[8192:8200] = b"FDMPDUMP"
        struct.pack_into("<QQQ", header, 8192 + 32, 12288, 2, 8)
        header[8192 + 56] = 0b10000100
        file_pos = audit.file_offset(io.BytesIO(header), "windows")
        self.assertEqual((file_pos(2), file_pos(7)), (12288, 16384))
        with self.assertRaisesRegex(ValueError, "absent"):
            file_pos(3)
        header[8192 + 56] = 0b10000000
        with self.assertRaisesRegex(ValueError, "bitmap"):
            audit.file_offset(io.BytesIO(header), "windows")

    def testMatchingCountAtDifferentAddressesIsNotEnough(self):
        with self.assertRaisesRegex(ValueError, "offsets changed"):
            audit.check_offsets("linux", dict(stock=set(range(29))))

    def testAuditRequiresReferenceImageAndFreshDirectory(self):
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()):
            for flags in ([], ["--foundation-ci", "--linux-dump", __file__,
                               "--out-dir", str(Path(__file__).parent)]):
                with self.assertRaises(SystemExit):
                    verify.Arguments(["--vol-py", __file__, "--audit-pages", *flags])

