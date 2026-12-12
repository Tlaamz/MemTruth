"""Synthetic controls and recorded inputs for the Observability heuristic."""
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

if not __name__.startswith("volatility3.plugins"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from memtruth.core.grading import compute_trust_scorecard, grade_from_score, score_rows, coverage, display_pct


def score(**changes):
    inputs = dict(os_name="Windows", smear_frames=0, checked_frames=1000,
                  list_breaks=0, fd_conflicts=0, meta_observed=10, meta_total=10,
                  stock_exec_ok=1000, unblind_exec_ok=1000, total_exec_pages=1000,
                  smear_clock_sec=0.0)
    inputs.update(changes)
    return compute_trust_scorecard(**inputs)


class ScoreTests(unittest.TestCase):
    def testOneMissingPageCannotRoundToFullCoverage(self):
        card = score(total_exec_pages=1000000, stock_exec_ok=1, unblind_exec_ok=999999)
        self.assertEqual(display_pct(card.stock_exec_obs_pct), "<0.001%")
        self.assertEqual(display_pct(card.unblind_exec_obs_pct), ">99.999%")
        self.assertEqual(coverage(1, 100000), "1 / 100000 (<0.01%)")
        self.assertEqual(coverage(99999, 100000), "99999 / 100000 (>99.99%)")
        self.assertEqual(coverage(100000, 100000), "100000 / 100000 (100.00%)")
        self.assertEqual(coverage(0, 100000), "0 / 100000 (0.00%)")

    def testPenaltySensitivityAndCaps(self):
        for field, values, expected in (
            ("smear_frames", [0, 1, 10, 33, 1000], [100, 95.2, 88, 70, 70]),
            ("list_breaks", [0, 1, 2, 3, 4], [100, 95, 90, 85, 85]),
            ("fd_conflicts", [0, 1, 7, 8, 9], [100, 98, 86, 85, 85]),
            ("smear_clock_sec", [0, 0.5, 1, 37.5, 60], [100, 100, 99.6, 85, 85]),
        ):
            with self.subTest(field=field):
                observed = [score(**{field: v}).stock_score_100 for v in values]
                self.assertEqual(observed, expected)
                self.assertEqual(observed, sorted(observed, reverse=True))
        self.assertEqual(score(list_breaks=2, fd_conflicts=5).penalties["symmetry"], 15)

    def testVisibilityOnlyMovesOneComponent(self):
        series = [score(checked_frames=100, stock_exec_ok=100, unblind_exec_ok=pages)
                  for pages in range(100, 1001, 100)]
        self.assertEqual([s.unblinded_score_100 for s in series], [75 + 2.5 * i for i in range(1, 11)])
        self.assertEqual({s.integrity_subscore_60 for s in series}, {60})
        self.assertEqual({s.stock_score_100 for s in series}, {77.5})
        self.assertEqual([score(meta_observed=i).stock_score_100 for i in range(11)],
                         [85 + 1.5 * i for i in range(11)])

    def testGradeBoundaries(self):
        for threshold, above, below in ((95, "A+", "A"), (88, "A", "B"), (78, "B", "C"),
                                        (65, "C", "D"), (50, "D", "F")):
            self.assertEqual(grade_from_score(threshold), above)
            self.assertEqual(grade_from_score(threshold - 0.01), below)

    def testTooFewAssessmentsPreservesCoverageAndWithholdsBothGrades(self):
        small = score(checked_frames=1)
        self.assertEqual(small.acquisition_class, "INSUFFICIENT_SAMPLE_TOO_FEW_MMU_COMPARISONS")
        rows = {k: (v, d) for k, v, d in score_rows(small, 1000, 1000, 1000, candidates=100)}
        for key in ("Stock Vol3 Trust Grade", "MemTruth Unblinded Grade", "Acquisition Integrity Subscore"):
            self.assertEqual(rows[key][0], "N/A")
        self.assertIn("Uncalibrated", rows["Stock Vol3 Trust Grade"][1])
        self.assertEqual(rows["MMU assessment coverage"][0], "1 / 100 (1.00%)")
        self.assertIn("Unresolved 99", rows["MMU assessment coverage"][1])
        self.assertIn("1 / 1000 (0.10%)", rows["MMU assessment coverage"][1])
        self.assertIn("31", rows["MMU assessment coverage"][1])

    def testSingleConflictSaturationBoundary(self):
        for checked in (1, 30):
            for conflicts in (0, 1):
                with self.subTest(checked=checked, conflicts=conflicts):
                    card = score(checked_frames=checked, smear_frames=conflicts)
                    self.assertEqual((card.stock_grade, card.unblinded_grade), ("N/A", "N/A"))
                    self.assertEqual((card.integrity_subscore_60, card.stock_score_100,
                                      card.unblinded_score_100, card.memtruth_lift_pts), (0, 0, 0, 0))
                    self.assertEqual(card.smear_rate_pct, round(100 * conflicts / checked, 3))
                    self.assertEqual(card.penalties["mmu_mismatch"], 30 if conflicts else 0)
        first = score(checked_frames=31, smear_frames=1)
        self.assertEqual(first.penalties["mmu_mismatch"], 29.81)
        self.assertEqual((first.stock_score_100, first.stock_grade), (70.19, "C"))
        self.assertEqual(score(checked_frames=31).stock_grade, "A+")

    def testRecordedLinuxAssessmentCountsRetainThePublishedScores(self):
        for assessed, pages, enhanced, metadata, expected in (
            (77, 185, 148, 0, (70.41, 80.0)),
            (605, 917, 847, 1, (91.49, 98.09)),
            (607, 917, 847, 1, (91.55, 98.09)),
        ):
            with self.subTest(assessed=assessed):
                card = score(os_name="Linux", checked_frames=assessed, smear_clock_sec=None,
                             total_exec_pages=pages, stock_exec_ok=assessed, unblind_exec_ok=enhanced,
                             meta_total=1, meta_observed=metadata)
                self.assertEqual((card.stock_score_100, card.unblinded_score_100), expected)

    def testMissingDenominatorsAndMeasuredZero(self):
        for changes, missing in (
            (dict(checked_frames=0), "NO_MMU_COMPARISONS"),
            (dict(meta_total=0, meta_observed=0), "NO_METADATA"),
            (dict(checked_frames=0, total_exec_pages=0, stock_exec_ok=0, unblind_exec_ok=0),
             "NO_USERSPACE_PAGES"),
        ):
            card = score(**changes)
            self.assertTrue(card.acquisition_class.endswith(missing))
            self.assertEqual((card.stock_grade, card.unblinded_grade), ("N/A", "N/A"))
        self.assertEqual(score(meta_observed=0).stock_score_100, 85)
        rows = {k: v for k, v, _ in score_rows(card, 0, 0, 0, candidates=0)}
        self.assertEqual(rows["MMU assessment coverage"], "0 / 0 (N/A)")
        self.assertEqual(rows["Stock Vol3 Trust Grade"], "N/A")
        no_backing = score(checked_frames=0)
        rows = {k: v for k, v, _ in score_rows(no_backing, 1000, 1000, 1000, candidates=100)}
        self.assertEqual(rows["MMU assessment coverage"], "0 / 100 (0.00%)")
        self.assertIsNone(no_backing.smear_rate_pct)
        self.assertEqual(rows["Stock Vol3 Trust Grade"], "N/A")

    def testImpossibleInputs(self):
        for count in (999, 1001):
            with self.assertRaises(ValueError):
                list(score_rows(score(), 1000, 1000, 1000, candidates=count))
        for bad in (float("nan"), float("inf"), -1):
            for field in ("smear_clock_sec", "checked_frames", "list_breaks", "total_exec_pages"):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    score(**{field: bad})

    def testMissingLinuxChecks(self):
        from memtruth.linux import observability as obs
        ctx = SimpleNamespace(context=object(), config={"kernel": "kernel"}, _progress_callback=None)
        task = SimpleNamespace(mm=0, files=0)
        with patch.object(obs, "LinuxMMUEngine") as engine, \
             patch.object(obs.pslist.PsList, "list_tasks", return_value=[task]):
            engine.return_value.o_frame_mapping = engine.return_value.o_frame_index = None
            rows = {k: v for _, (k, v, _) in obs.Observability._generator(ctx)}
        self.assertEqual(rows["Task link checks"], "0 / 1 (0.00%)")
        self.assertEqual(rows["FD table checks"], "0 / 1 (0.00%)")
        self.assertEqual(rows["Stock Vol3 Trust Grade"], "N/A")

    def testPartialWindowsLinkRead(self):
        from memtruth.windows import observability as obs
        ctx = SimpleNamespace(context=object(), config={"kernel": "kernel"}, _progress_callback=None)
        process = MagicMock()
        process.UniqueProcessId = 4
        links = process.ActiveProcessLinks
        links.Flink = links.Blink = 0xffff800000001000
        links.vol.offset = 0xffff800000002000
        with patch.object(obs, "WindowsMMUEngine") as engine, \
             patch.object(obs.vadinfo.VadInfo, "protect_values"), \
             patch.object(obs.pslist.PsList, "list_processes", return_value=[process]):
            engine.return_value.inv_mask = 0
            engine.return_value.kl.read.side_effect = [
                bytes(12), struct.pack("<Q", links.vol.offset), IOError("unreadable")]
            rows = {k: v for _, (k, v, _) in obs.Observability._generator(ctx)}
        self.assertEqual(rows["Process link checks"], "1 / 2 (50.00%)")
        self.assertEqual(rows["Stock Vol3 Trust Grade"], "N/A")


class RecordedScoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = Path(__file__).resolve().parents[1] / "docs" / "data"
        cls.study = json.loads((cls.data / "Score-Results.json").read_bytes())

    def testRecordedInputsAndWeightSensitivity(self):
        cases = self.study["cases"]
        self.assertEqual(len({(r["image"], r["pid"]) for r in cases}), 18)
        self.assertEqual(len({r["image"] for r in cases}), 13)
        changed = {15: 0, 35: 0}
        graded = 0
        for row in cases:
            with self.subTest(image=row["image"], pid=row["pid"]):
                x = row["inputs"]
                card = compute_trust_scorecard(**x)
                self.assertEqual(card.acquisition_class, row["current_status"])
                self.assertLessEqual(row["distinct_pfns"], x["checked_frames"])
                self.assertLessEqual(x["checked_frames"], row["candidates"])
                self.assertLessEqual(row["candidates"], x["total_exec_pages"])
                if card.stock_grade == "N/A":
                    self.assertEqual(row["reported"], [[None, "N/A"], [None, "N/A"]])
                    continue
                graded += 1
                expected = [[card.stock_score_100, card.stock_grade],
                            [card.unblinded_score_100, card.unblinded_grade]]
                self.assertEqual(row["reported"], expected)

                # These captures have no structure or clock penalties. Rescale
                # consistency before rounding so a cutoff cannot move by 0.01.
                self.assertEqual(x["list_breaks"] + x["fd_conflicts"], 0)
                self.assertIn(x["smear_clock_sec"], (0, None))
                available = 45 if x["smear_clock_sec"] is None else 60
                conflicts = x["smear_frames"]
                loss = min(30, 4 + 800 * conflicts / x["checked_frames"]) if conflicts else 0
                consistency = (available - loss) / available
                metadata = 15 * x["meta_observed"] / x["meta_total"]
                for weight in changed:
                    base = (85 - weight) * consistency + metadata
                    labels = [grade_from_score(round(base + weight * count / x["total_exec_pages"], 2))
                              for count in (x["stock_exec_ok"], x["unblind_exec_ok"])]
                    if labels != [card.stock_grade, card.unblinded_grade]:
                        changed[weight] += 1
        self.assertEqual(graded, 17)
        self.assertEqual(changed, {15: 9, 35: 8})

    def testExactMatchesUseTheSameImageAndPid(self):
        def read(name):
            return json.loads((self.data / name).read_bytes())

        evidence = read("EVIDENCE.json")
        hashes = {key: value["sha256"] for key, value in evidence["inputs"].items()}
        hashes.update({item["name"]: item["sha256"] for item in read("Linux-Inputs.json")["images"]})
        win11 = read("Windows-11-Results.json")
        hashes["win11"] = win11["local_sha256"]["Win11Dump.mem"]
        self.assertEqual(hashes, self.study["image_sha256"])
        matches = {(r["image"], r["pid"]): [r["stock"]["literal_exact"], r["mem"]["literal_exact"]]
                   for r in evidence["cases"] if r["mode"] == "mem"}
        scanner = win11["scans"]["windows.vadyarascan"]
        matches["win11", win11["pid"]] = [scanner[k]["unique"] for k in ("stock", "default")]
        for row in read("Linux-Results.json"):
            matches[Path(row["image"]).stem, row["pid"]] = [row[k]["exact"] for k in ("stock", "default")]
        for case in self.study["cases"]:
            self.assertEqual(matches.get((case["image"], case["pid"])), case["exact_matches"])

    def testDebianThresholdReplay(self):
        study = self.study["debian_threshold_check"]
        rows = study["cases"]
        self.assertEqual(len({row["pid"] for row in rows}), 20)
        withheld = {}
        for row in rows:
            with self.subTest(pid=row["pid"]):
                x = row["inputs"]
                self.assertEqual(x["smear_frames"] + x["list_breaks"] + x["fd_conflicts"], 0)
                self.assertIsNone(x["smear_clock_sec"])
                previous = []
                for count in (x["stock_exec_ok"], x["unblind_exec_ok"]):
                    total = 60 + 15 * x["meta_observed"] / x["meta_total"]
                    value = round(total + 25 * count / x["total_exec_pages"], 2)
                    previous.append([value, grade_from_score(value)])
                self.assertEqual(row["reported"], previous)
                card = compute_trust_scorecard(**x)
                self.assertEqual(card.acquisition_class, row["current_status"])
                if x["checked_frames"] < 31:
                    withheld[row["pid"]] = x["checked_frames"]
                    self.assertEqual((card.stock_grade, card.unblinded_grade), ("N/A", "N/A"))
                else:
                    self.assertEqual(previous, [[card.stock_score_100, card.stock_grade],
                                                [card.unblinded_score_100, card.unblinded_grade]])
        self.assertEqual(withheld, {1798: 27, 2344: 13})
