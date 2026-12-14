"""Offline controls for byte comparison, coverage and row selection."""
from collections import Counter
from copy import deepcopy
import hashlib
from io import BytesIO
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

if not __name__.startswith("volatility3.plugins"):
    from memtruth.linux import cowdiff
    from tools import check_win11, compare_linux, held_out, held_windows
    from tools import peer_bytes as peer, score_controls as controls


class VolatilityLauncherTests(unittest.TestCase):
    def test_installed_default_and_checkout_override(self):
        default = Path(__file__).resolve().parents[1] / "tools" / "vol_cli.py"
        override = Path(__file__).resolve()
        cases = (
            (check_win11, ["--image", "test.mem", "--symbols", "symbols", "--out", "out"]),
            (compare_linux, ["--images", "lab", "--out", "out"]),
            (controls, ["--case", "linCI", "--image", "test.mem", "--cache-path", "cache"]),
        )
        for tool, flags in cases:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(tool.arguments(flags).vol_py, default)
                args = tool.arguments([*flags, "--vol-py", str(override)])
                self.assertEqual(args.vol_py, override)


class ImageDigestTests(unittest.TestCase):
    def test_digest_across_chunk_boundary(self):
        data = bytes(1024 * 1024) + b"last byte"
        image = MagicMock()
        image.open.return_value = BytesIO(data)
        self.assertEqual(peer.digest(image), hashlib.sha256(data).hexdigest())

    def test_wrong_image_stops_before_workers(self):
        for tool in (held_out, held_windows):
            with self.subTest(tool=tool.__name__), patch.object(tool, "Run") as worker:
                image = MagicMock()
                image.open.return_value = BytesIO(b"wrong image")
                with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                    tool.Summarize(SimpleNamespace(image=image, sha256="0" * 64))
                worker.assert_not_called()


class ByteComparisonTests(unittest.TestCase):
    def compare(self, edits, strict=False, readable=True):
        # The test supplies ownership and frame lookups. Only plain data reaches the byte loop.
        page = bytearray(b"A" * 4096)
        for pos in edits:
            page[pos] = ord("B")
        vma = SimpleNamespace(vm_start=4096, vm_end=8192, vm_flags=4, vm_file=1, vm_pgoff=0,
                              get_name=lambda *args: "fixture")
        task = MagicMock(pid=1)
        task.mm.get_vma_iter.return_value = [vma]
        task.comm.cast.return_value = "fixture"
        engine = MagicMock(o_as_ipages=0)
        engine.kl._translate.return_value = (0, None, None)
        engine.get_file_mapping.return_value = 1
        engine.walk_hw_pte.return_value = (0x2001, False, 12)
        engine.xarray_lookup.return_value = 3
        engine.verify_divergent_exec_page.return_value = (
            cowdiff.TriangleVerdict.TRUE_COW_MODIFICATION, "fixture")
        engine.phys.read.side_effect = [bytes(page), b"A" * 4096] if readable else OSError()
        plugin = SimpleNamespace(context=None, config={"kernel": "test", "unbacked_only": strict},
                                 _progress_callback=None)
        counts = Counter()
        with patch.object(cowdiff.pslist.PsList, "list_tasks", return_value=[task]), \
             patch.object(cowdiff, "LinuxMMUEngine", return_value=engine), \
             patch.object(cowdiff, "align_hunk_instruction_start", side_effect=lambda a, b, i, *args, **kw: i), \
             patch.object(cowdiff, "disassemble_snippet", return_value=""), \
             patch.object(cowdiff, "classify_patch_target", return_value=""):
            rows = list(cowdiff.CoWDiff._generator(plugin, counts))
        return counts, [(row[4] - vma.vm_start, row[6]) for _, row in rows]

    def test_changed_and_unchanged_data(self):
        cases = [
            ([], []),
            ([0], [(0, 1)]),
            ([4095], [(4095, 1)]),
            ([12, 20, 29], [(12, 2), (29, 1)]),
            (range(4096), [(0, 4096)]),
        ]
        for changes, expected in cases:
            with self.subTest(size=len(changes)):
                counts, rows = self.compare(changes)
                self.assertEqual(counts["compared_pairs"], 1)
                self.assertEqual(counts["emitted_rows"], len(expected))
                self.assertEqual(rows, expected)

    def test_unreadable_is_not_a_negative(self):
        counts, rows = self.compare([], readable=False)
        self.assertEqual((counts["unreadable_pairs"], counts["compared_pairs"], rows), (1, 0, []))

    def test_strict_removes_unresolved_ranges(self):
        counts, rows = self.compare([0, 128], strict=True)
        self.assertEqual((counts["compared_pairs"], counts["target_filtered_hunks"], rows), (1, 2, []))


class ControlScoringTests(unittest.TestCase):
    def report(self, strict=False):
        rows = [dict(PID=1, PatchVA=40, BytesChanged=2, Verdict="TRUE_COW_MODIFICATION", TargetKind=kind)
                for kind in ("anonymous", "unknown")]
        if strict:
            rows.pop()
        counts = dict.fromkeys(controls.COVERAGE, 0)
        counts.update(compared_pairs=1, selected_tasks=1, emitted_rows=len(rows),
                      cli_filtered_rows=0, target_filtered_hunks=int(strict))
        return {"records": rows, "record_count": len(rows),
                "interpretation": {"report": "cowdiff", "status": "rows_reported", "counts": counts,
                                   "options": {"include_smear": False, "pid_filter": True,
                                               "unbacked_only": strict}}}

    def test_selection(self):
        rows = [{"PID": i, "COMM": name} for i, name in enumerate(
            ("systemd", "systemd-logind", "systemdX"), 1)]
        self.assertEqual(controls.select_pids(controls.LAB[0], rows), [1, 2])
        for bad in ([], rows[1:], rows + rows):
            with self.assertRaises(ValueError):
                controls.select_pids(controls.LAB[0], bad)

    def test_whole_image_selections(self):
        rows = [{"PID": 0}, {"PID": 555}, {"PID": 4}]
        self.assertEqual(controls.select_pids("win11-cohort", rows), [4, 555])
        self.assertEqual(controls.select_pids("linCI-cohort", [{"PID": 27}, {"PID": 1}]), [1, 27])
        with self.assertRaises(ValueError):
            controls.select_pids("linCI-cohort", [{"PID": 27}, {"PID": 2}])
        with self.assertRaises(ValueError):
            controls.select_pids("win11-cohort", rows + [{"PID": 555}])

    def test_published_cohorts(self):
        data = json.loads(controls.RESULTS.read_bytes())
        cases = {x["case"]: x for x in data["cases"]}
        self.assertEqual(len(cases), len(data["cases"]))
        self.assertEqual({key for key in cases if key.endswith("-cohort")}, set(data["cohorts"]))
        for key, meta in data["cohorts"].items():
            row = cases[key]
            with self.subTest(case=key):
                self.assertRegex(controls.expected_digest(key), r"^[0-9a-f]{64}$")
                self.assertIn(meta["system"], ("linux", "windows"))
                self.assertGreater(row["coverage"]["selected_tasks"], 1)
                self.assertEqual(row["default_rows"], sum(row["targets"].values()))
                self.assertEqual(row["strict_rows"], sum(row["targets"].get(k, 0)
                                                         for k in ("private", "anonymous")))
                if row["default_rows"]:
                    self.assertGreater(row["coverage"]["compared_pairs"], 0)
                elif not row["coverage"]["compared_pairs"]:
                    self.assertEqual(row["default_status"], "insufficient_evidence")
                else:
                    self.assertEqual(row["default_status"], "no_difference_observed")
        self.assertEqual(cases["cs2-cohort"]["strict_rows"], 1)
        self.assertEqual(cases["fortrace-cohort"]["default_status"], "no_difference_observed")

    def test_exact_subset(self):
        result = controls.score("linCI", [1], self.report(), self.report(True))
        self.assertEqual((result["default_rows"], result["strict_rows"]), (2, 1))
        self.assertNotIn("PatchVA", str(result))
        for field, value in (("PID", 2), ("PatchVA", 54), ("BytesChanged", 1), ("TargetKind", "unknown")):
            strict = self.report(True)
            strict["records"][0][field] = value
            with self.assertRaises(ValueError):
                controls.score("linCI", [1], self.report(), strict)

    def test_coverage_must_match(self):
        for k in ("selected_tasks", "compared_pairs", "same_frame_pages", "target_filtered_hunks"):
            strict = self.report(True)
            strict["interpretation"]["counts"][k] += 1
            with self.assertRaises(ValueError):
                controls.score("linCI", [1], self.report(), strict)

    def test_missing_comparisons_stay_visible(self):
        empty = self.report()
        empty.update(record_count=0, records=[])
        meta = empty["interpretation"]
        meta["counts"].update(compared_pairs=0, emitted_rows=0)
        meta["status"] = "insufficient_evidence"
        strict = deepcopy(empty)
        strict["interpretation"]["options"]["unbacked_only"] = True
        result = controls.score("linCI", [1], empty, strict)
        self.assertEqual(result["default_status"], "insufficient_evidence")
        meta["status"] = "no_difference_observed"
        with self.assertRaises(ValueError):
            controls.score("linCI", [1], empty, strict)


class IndependentReaderTests(unittest.TestCase):
    def setUp(self):
        self.read = {7: bytes(98) + b"xyz" + bytes(peer.PAGE - 101), 8: bytes(peer.PAGE)}.get
        self.views = {1: ("section", 7, 3), 2: ("section", 8, 4),
                      3: ("section", 8, 5), 4: ("other", 9, 6)}
        self.row = dict(PatchVA=peer.PAGE + 98, BytesChanged=3,
                        OwnershipEvidence="_MMPFN[0x7].u4.PteFrame=0x3")

    def test_majority_excludes_target_and_other_sections(self):
        self.assertEqual(peer.verify_page(self.read, self.views, 1, [self.row]), (2, 2, 3))
        for other in [("section", 9, 3), ("other", 8, 4)]:
            with self.assertRaises(ValueError):
                peer.majority({**self.views, 3: other}, 1)

    def test_refuse_ties_or_same_frame(self):
        with self.assertRaises(ValueError):
            peer.majority({**self.views, 1: ("section", 8, 3)}, 1)
        with self.assertRaises(ValueError):
            peer.majority({**self.views, 5: ("section", 9, 6), 6: ("section", 9, 7)}, 1)

    def test_wrong_range_or_frame(self):
        for change in (dict(PatchVA=peer.PAGE + 97), dict(BytesChanged=2),
                       dict(OwnershipEvidence="_MMPFN[0x9].u4.PteFrame=0x3"),
                       dict(OwnershipEvidence="_MMPFN[0x7].u4.PteFrame=0x1")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                peer.verify_page(self.read, self.views, 1, [dict(self.row, **change)])

    def test_unreported_difference(self):
        read = {7: self.read(7)[:-1] + b"a", 8: self.read(8)}.get
        with self.assertRaises(ValueError):
            peer.verify_page(read, self.views, 1, [self.row])

    def test_contiguous_at_page_boundaries(self):
        blank = bytes(peer.PAGE)
        self.assertEqual(peer.contiguous(blank, blank), [])
        self.assertEqual(peer.contiguous(blank, b"ab" + bytes(peer.PAGE - 3) + b"z"),
                         [(0, 2), (peer.PAGE - 1, 1)])
        self.assertEqual(peer.contiguous(blank, b"x" * peer.PAGE), [(0, peer.PAGE)])
        with self.assertRaises(ValueError):
            peer.contiguous(blank, blank[:-1])
