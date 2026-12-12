"""Synthetic controls for the Foundation Windows peer comparison."""
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock

if not __name__.startswith("volatility3.plugins"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tools import peer_windows as peers


class WindowsPeerTests(unittest.TestCase):
    def testOneNewMarkerPerPage(self):
        self.assertEqual(peers.marker_pages({30}, {30, 4096 + 78}), {4096: 78})
        for offsets in ({30}, {78}, {30, 40, 90}, {30, 4090}):
            with self.assertRaises(ValueError):
                peers.marker_pages({30}, offsets)

    def testSectionIdentity(self):
        vad = MagicMock()
        vad.get_private_memory.return_value = False
        sub = vad.Subsection
        sub.__int__.return_value = 101
        sub.ControlArea.__int__.return_value = 201
        sub.StartingSector = 0
        sub.SubsectionBase = vad.FirstPrototypePte = 301
        sub.ControlArea.u.Flags.File = sub.ControlArea.u.Flags.Image = 1
        self.assertEqual(peers.section(vad), (101, 201, 301, 1))
        self.assertIsNone(peers.section(vad, {102}))
        sub.StartingSector = 1
        self.assertIsNone(peers.section(vad))
        sub.StartingSector = 0
        vad.FirstPrototypePte += 8
        self.assertIsNone(peers.section(vad))
        vad.get_file_name.assert_not_called()

    def testNoMajorityVote(self):
        frame = [1, "a"]
        observations = {"a": dict(image=1, peers=[frame, frame, [2, "b"]]),
                        "b": dict(image=1, peers=[]), "c": dict(image=0, peers=[frame])}
        stock = dict(volatility="fixture", targets=observations, counts={})
        predicted = {k: dict(frame=frame, source="subsection_cache") for k in observations}
        result = peers.summarize(stock, predicted)
        self.assertEqual(result["outcomes"]["image"], dict(peers_disagree=1, no_peer=1))
        self.assertEqual(result["outcomes"]["other_file"], dict(same_frame_and_bytes=1))
        self.assertEqual(result["disagreements"], [dict(total=3, matching=2, distinct_digests=2)])
        del predicted["b"]
        with self.assertRaises(ValueError):
            peers.summarize(stock, predicted)

    def testInconsistentDigestsForOnePhysicalFrame(self):
        one, other = [1, "first"], [2, "second"]
        with self.assertRaisesRegex(ValueError, "Different bytes"):
            peers.classify([one, [1, "changed"], other], one)
        with self.assertRaisesRegex(ValueError, "Different bytes"):
            peers.classify([one, other], [1, "changed"])
        stock = dict(volatility="fixture", counts={}, targets={
            "a": dict(image=1, peers=[one]), "b": dict(image=0, peers=[])})
        predictions = {"a": None, "b": dict(frame=[1, "changed"], source="subsection_cache")}
        with self.assertRaisesRegex(ValueError, "Different bytes"):
            peers.summarize(stock, predictions)

    def testPerPageDigestBindsPredictionsAndRepeatedPeers(self):
        a, b = [3, "a"], [4, "b"]
        stock = {"8192": [a, b, a], "4096": []}
        predicted = {"8192": a, "4096": b}
        digest = peers.ledger_digest(stock, predicted)
        ordered = {"4096": [], "8192": [b, a, a]}
        self.assertEqual(digest, peers.ledger_digest(ordered, predicted))
        changed = {"4096": [], "8192": [a, b]}
        self.assertNotEqual(digest, peers.ledger_digest(changed, predicted))
        self.assertNotEqual(digest, peers.ledger_digest(stock, {"4096": a, "8192": b}))
        views = {"4096": dict(image=1, peers=[a])}
        fallback = {"4096": dict(frame=a, source="subsection_cache")}
        digest = peers.ledger_digest(views, fallback)
        views["4096"]["image"] = 0
        self.assertNotEqual(digest, peers.ledger_digest(views, fallback))
        views["4096"]["image"] = 1
        fallback["4096"]["source"] = "prototype_l1tf"
        self.assertNotEqual(digest, peers.ledger_digest(views, fallback))

    def testMissingPredictionNeverCountsAsAgreement(self):
        stock = dict(volatility="fixture", counts={}, targets={
            "a": dict(image=1, peers=[]), "b": dict(image=1, peers=[[1, "a"]]),
            "c": dict(image=1, peers=[[1, "a"], [2, "b"]])})
        result = peers.summarize(stock, {"a": None, "b": None, "c": None})
        self.assertEqual(result["predicted"], 0)
        self.assertEqual(result["outcomes"]["image"], dict(no_peer=1, no_prediction=1, peers_disagree=1))
        self.assertEqual(result["disagreements"][0]["matching"], 0)
