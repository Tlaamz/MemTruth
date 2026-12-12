"""check evidence labels and per-context state."""
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

if not __name__.startswith("volatility3.plugins"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from volatility3.framework import contexts
    from memtruth.automagic import unblind
    from memtruth.core.symbols import include_target
    from memtruth.renderers.memtruth_renderers import MemTruthHtmlRenderer


class EvidenceTests(unittest.TestCase):
    def testUnbackedRequiresAPositiveMapping(self):
        for kind in ("unknown", "file_mapping", "unmapped", "private", "anonymous"):
            self.assertTrue(include_target(kind, False))
            self.assertEqual(include_target(kind, True), kind in ("private", "anonymous"))

    def testContextSeparationAndOptOut(self):
        left, right = contexts.Context(), contexts.Context()
        self.assertIsNone(unblind._state(right))
        a = unblind._context_settings(left, True, True, "")
        b = unblind._context_settings(right, True, False, "")
        a["windows_cache"]["nt"] = 25
        self.assertNotIn("nt", b["windows_cache"])
        self.assertIsNot(a["log"], b["log"])
        self.assertTrue(a["windows"]["heal_smear"])
        self.assertFalse(b["windows"]["heal_smear"])
        unblind._context_settings(left, False, False, "")
        self.assertFalse(a["windows"]["enabled"])
        self.assertTrue(b["linux"]["enabled"])

    def testLinuxExecOnlyRefusesUnknownFlags(self):
        class Vma:
            vm_flags = 5
        self.assertTrue(unblind._linux_exec_status(Vma()))
        self.assertIsNone(unblind._linux_exec_status(object()))
        self.assertIsNone(unblind._linux_refusal(True, True))
        self.assertEqual(unblind._linux_refusal(True, False), "linux_nonexec_refused")
        self.assertEqual(unblind._linux_refusal(True, None), "linux_flags_unknown_refused")
        for flags in (True, False, None):
            self.assertIsNone(unblind._linux_refusal(False, flags))

    def testExecOnlyIsLocalAndOptional(self):
        left, right = contexts.Context(), contexts.Context()
        a = unblind._context_settings(left, True, False, "", linux_exec_only=True)
        b = unblind._context_settings(right, True, False, "")
        self.assertTrue(a["linux"]["exec_only"])
        self.assertFalse(b["linux"]["exec_only"])
        self.assertNotIn("exec_only", a["windows"])
        unblind._context_settings(left, True, False, "")
        self.assertFalse(a["linux"]["exec_only"])

    def testUnknownEntryIsNotZero(self):
        def Failed(_):
            raise IOError("unavailable")
        self.assertEqual(unblind._entry_evidence(Failed, 0, 0, 0), (4, None, "unreadable_entry"))
        self.assertEqual(unblind._entry_evidence(lambda _: 0, 0, 0, 0), (4, 0, "nonpresent_entry"))

    def testDirectoryEvidenceKeepsRealEntry(self):
        reads = iter((0x1001, 0x2001, 0x50880))
        self.assertEqual(unblind._entry_evidence(lambda _: next(reads), 0, 0, 0xfffff000),
                         (2, 0x50880, "nonpresent_entry"))

    def testPreserveExistingLogAndMissingEvidence(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "run.jsonl"
            state = {}
            unblind._configure_prov_log(str(path), state)
            try:
                unblind._emit_prov_jsonl("Windows", 12, "layer", 4096, None, None,
                                         "invalid_mapping_refused", state=state,
                                         original_pfn="0x42", entry_level=3)
            finally:
                unblind._close_prov_log(state)
            before = path.read_bytes()
            self.assertIsNone(json.loads(before)["raw_pte"])
            self.assertEqual(json.loads(before)["original_pfn"], "0x42")
            with self.assertRaises(FileExistsError):
                unblind._configure_prov_log(str(path), state)
            self.assertEqual(path.read_bytes(), before)

    def testIncompleteLogWriteReportsFailure(self):
        broken = io.StringIO()
        broken.close()
        with self.assertLogs(unblind.__name__, level="ERROR"):
            with self.assertRaises(ValueError):
                unblind._emit_prov_jsonl("Linux", 1, "task", 0, 0, 7, "xarray_cache",
                                         state={"fh": broken, "count": 0})

    def testRendererCombinesNewStates(self):
        cells = [{"Metric": "PTE Anatomy: " + k, "Value": "3"}
                 for k in ("PRESENT_UNCHECKED", "SMEAR_FRAME_MISMATCH",
                           "PRESENT_COW_PRIVATE", "UNREADABLE")]
        out = MemTruthHtmlRenderer()._build_pte_chart_svg(cells)
        self.assertIn("12 sampled", out)
        self.assertIn("Mapping mismatch", out)


if __name__ == "__main__":
    unittest.main()
