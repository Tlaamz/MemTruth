"""Offline controls for byte comparison, coverage and row selection."""
from collections import Counter
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

if not __name__.startswith("volatility3.plugins"):
    from memtruth.linux import cowdiff

    path = Path(__file__).resolve().parents[1] / "tools" / "score_controls.py"
    spec = importlib.util.spec_from_file_location("score_controls", path)
    controls = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(controls)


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
