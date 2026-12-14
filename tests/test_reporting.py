"""Check reporting boundaries with one synthetic mapping and no external data."""
import io
import json
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

if not __name__.startswith("volatility3.plugins"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tools.verify import CheckDashboard
    from volatility3.cli import text_filter, text_renderer
    from volatility3.framework import renderers
    from memtruth import __version__
    from memtruth.core.types import TriangleVerdict
    from memtruth.linux import cowdiff as linux
    from memtruth.windows import cowdiff as windows
    from memtruth.renderers.memtruth_renderers import MemTruthHtmlRenderer, MemTruthJsonRenderer


def sample_grid(module, *, reference=8, changed=False, verdict=None, read_error=False, **options):
    """Run the real generator over a mocked task with a single 4 KiB page."""
    source = SimpleNamespace(context=None, config={"kernel": "kernel", **options}, _progress_callback=None)
    source._generator = module.CoWDiff._generator.__get__(source)
    task = MagicMock(pid=12, UniqueProcessId=12)
    task.comm.cast.return_value = task.ImageFileName.cast.return_value = "sample"
    mapping = MagicMock(vm_start=4096, vm_end=8192, vm_flags=4, vm_file=5, vm_pgoff=0)
    index = MagicMock(is_64bit=True)
    index.resolve.return_value = "sample"
    engine = MagicMock(pfn_mask=0xffff, o_as_ipages=0)
    engine.verify_divergent_exec_page.return_value = (verdict or TriangleVerdict.TRUE_COW_MODIFICATION, "test")
    page = bytes(4096)
    engine.phys.read.side_effect = OSError() if read_error else [page, b"A" + page[1:] if changed else page]
    with ExitStack() as stack:
        def stub(obj, attr, value):
            stack.enter_context(patch.object(obj, attr, return_value=value))

        if module is linux:
            task.mm.get_vma_iter.return_value = [mapping]
            mapping.get_name.return_value = "sample"
            engine.kl._translate.return_value = (1, 0, 0)
            engine.get_file_mapping.return_value = 1
            engine.walk_hw_pte.return_value = (0x7001, False, 12)
            engine.xarray_lookup.return_value = reference
            engine.get_elf_dynsym_index.return_value = index
            stub(module, "LinuxMMUEngine", engine)
            stub(module.pslist.PsList, "list_tasks", [task])
        else:
            task.get_vad_root.return_value.traverse.return_value = [mapping]
            mapping.get_start.return_value = mapping.vm_start
            mapping.get_end.return_value = mapping.vm_end - 1
            mapping.get_private_memory.return_value = False
            mapping.get_protection.return_value = "EXECUTE"
            mapping.get_file_name.return_value = "sample"
            engine.get_subsection_chain.return_value = [(1, 0, 0)]
            engine.walk_hw_pte.return_value = (0x7001, 1, False, 12)
            engine.lookup_subsection_entry.return_value = (reference, 0)
            engine.get_pe_export_index.return_value = index
            stub(module, "WindowsMMUEngine", engine)
            stub(module.vadinfo.VadInfo, "protect_values", [])
            stub(module.pslist.PsList, "list_processes", [task])
        stub(module, "align_hunk_instruction_start", 0)
        stub(module, "classify_patch_target", "unresolved")
        stub(module, "disassemble_snippet", "sample")
        grid = module.CoWDiff.run(source)
        grid.populate()
        return grid


def render(renderer, grid, filters=()):
    renderer.filter = text_filter.CLIFilter(grid, filters)
    with redirect_stdout(io.StringIO()) as stream:
        renderer.render(grid)
    return stream.getvalue()


class ReportingTests(unittest.TestCase):
    def testEvidenceBoundaries(self):
        for module in (windows, linux):
            for options, key, status in (
                ({"reference": None}, "missing_reference_pages", "insufficient_evidence"),
                ({"reference": 7}, "same_frame_pages", "insufficient_evidence"),
                ({"read_error": True}, "unreadable_pairs", "insufficient_evidence"),
                ({"verdict": TriangleVerdict.UNVERIFIABLE}, "withheld_pages", "insufficient_evidence"),
                ({"unbacked_only": True}, "compared_pairs", "no_difference_observed"),
                ({"changed": True, "unbacked_only": True}, "target_filtered_hunks", "filtered"),
            ):
                with self.subTest(os=module.__name__, key=key):
                    grid = sample_grid(module, **options)
                    doc = json.loads(render(MemTruthJsonRenderer(), grid))
                    info = doc["interpretation"]
                    self.assertEqual((doc["records"], doc["record_count"]), ([], 0))
                    self.assertEqual(info["status"], status)
                    self.assertEqual(info["counts"][key], 1)
                    self.assertEqual(info["counts"]["compared_pairs"], int(status != "insufficient_evidence"))
                    page = render(MemTruthHtmlRenderer(), grid)
                    self.assertEqual(CheckDashboard(page.encode(), "cowdiff"), 0)
                    with self.assertRaisesRegex(ValueError, "CoWDiff status"):
                        CheckDashboard(page.replace(f'data-status="{status}"', 'data-status="rows_reported"').encode(),
                                       "cowdiff")
                    self.assertIn(info["message"], page)
                    self.assertIn(f'data-status="{status}"', page)
                    self.assertIn(status.replace("_", " ").capitalize(), page)
                    self.assertEqual(json.loads(render(text_renderer.JsonRenderer(), grid)), [])

    def testSummaryGroupsPageCountsAndPreservesRawTableData(self):
        rows = [
            ("Acquisition Class", "INCONSISTENCY_OBSERVED"),
            ("Sampled virtual pages", "1216703"),
            ("MMU assessment coverage", "165668 / 165708 (99.98%)"),
            ("MMU conflicts / assessed", "306 / 165668 (0.185%)"),
        ]
        grid = renderers.TreeGrid([("Metric", str), ("Value", str)], ((0, row) for row in rows))
        summary, table = render(MemTruthHtmlRenderer(), grid).split('<table id="grid"')
        self.assertIn("1,216,703", summary)
        self.assertIn("165,668 / 165,708 (99.98%)", summary)
        self.assertIn("306 / 165,668 (0.185%)", summary)
        for _, value in rows:
            self.assertIn(f"<td>{value}</td>", table)

    def testEmptyReportsKeepTheirTitlesWithoutInventingTotals(self):
        for labels, title in (
            (["Category", "ProcessPFN"], "Mapping and time checks"),
            (["Metric", "Value", "Evidence / Detail"], "Executable page coverage"),
        ):
            with self.subTest(title=title):
                grid = renderers.TreeGrid([(label, str) for label in labels], iter(()))
                page = render(MemTruthHtmlRenderer(), grid)
                self.assertIn(f"<h1>{title}</h1>", page)
                self.assertIn("Coverage is unknown", page)
                self.assertNotIn('<div class="tel-cell">', page)

    def testDashboardVerifierAcceptsOnlyExplainedZeroRows(self):
        grid = renderers.TreeGrid([("Context", str)], iter(()))
        raw = render(MemTruthHtmlRenderer(), grid).encode()
        self.assertEqual(CheckDashboard(raw, "smearaudit"), 0)
        for plugin in ("observability", "cowdiff"):
            with self.assertRaises(ValueError):
                CheckDashboard(raw, plugin)
        with self.assertRaisesRegex(ValueError, "coverage notice"):
            CheckDashboard(raw.replace(b"Zero findings reported", b""), "smearaudit")
        with self.assertRaisesRegex(ValueError, "empty table"):
            CheckDashboard(raw.replace(b"0 / 0 shown", b"0 / 1 shown"), "smearaudit")
        page = render(MemTruthHtmlRenderer(), sample_grid(windows, changed=True)).encode()
        self.assertEqual(CheckDashboard(page, "cowdiff"), 1)
        with self.assertRaisesRegex(ValueError, "CoWDiff status"):
            CheckDashboard(page.replace(b"rows_reported", b"filtered"), "cowdiff")

    def testSameRowsAndCliFilters(self):
        for module in (windows, linux):
            grid = sample_grid(module, changed=True, pid=[12])
            stock = json.loads(render(text_renderer.JsonRenderer(), grid))
            renderer = MemTruthJsonRenderer()
            doc = json.loads(render(renderer, grid))
            self.assertEqual((doc["record_count"], doc["records"]), (1, stock))
            self.assertEqual(doc["schema_version"], "1.2.2")
            self.assertEqual(doc["release_version"], __version__)
            self.assertEqual(doc["tool"], "MemTruth: Auditable process memory views for Volatility 3")
            self.assertEqual(doc["interpretation"]["status"], "rows_reported")
            self.assertTrue(doc["interpretation"]["options"]["pid_filter"])
            self.assertEqual(stock[0]["BytesChanged"], 1)
            self.assertEqual(len(stock[0]), 13)  # 12 columns and __children
            filtered = json.loads(render(renderer, grid, ["+Process,absent"]))
            self.assertEqual(filtered["records"], [])
            info = filtered["interpretation"]
            self.assertEqual(info["status"], "filtered")
            self.assertEqual(info["counts"]["emitted_rows"], 1)
            self.assertEqual(info["counts"]["cli_filtered_rows"], 1)
            self.assertEqual(info["counts"]["target_filtered_hunks"], 0)
            page = render(MemTruthHtmlRenderer(), grid, ["+Process,absent"])
            self.assertIn('data-status="filtered"', page)
            self.assertIn('Ranges filtered</span><span class="tel-v ">1', page)
            self.assertNotIn("unresolved", page)

            other = renderers.TreeGrid([("PID", int)], iter([]))
            self.assertEqual(json.loads(render(renderer, other))["interpretation"]["status"], "unknown_coverage")

    def testUnconfirmedRowStaysUnconfirmed(self):
        for module in (windows, linux):
            grid = sample_grid(module, changed=True, include_smear=True, verdict=TriangleVerdict.UNVERIFIABLE)
            doc = json.loads(render(MemTruthJsonRenderer(), grid))
            self.assertEqual(doc["records"][0]["Verdict"], "UNVERIFIABLE")
            self.assertEqual(doc["interpretation"]["counts"]["withheld_pages"], 0)
            self.assertTrue(doc["interpretation"]["options"]["include_smear"])
            page = render(MemTruthHtmlRenderer(), grid)
            self.assertIn('CoW candidate rows</span><span class="tel-v zero">0', page)

    def testGradesAndMissingValues(self):
        rows = [
            ("Acquisition Class", "INSUFFICIENT_SAMPLE_NO_MMU_COMPARISONS"),
            ("Stock Vol3 Trust Grade", "N/A"),
            ("MemTruth Unblinded Grade", "N/A"),
            ("PTE Anatomy: UNREADABLE", "5"),
        ]
        grid = renderers.TreeGrid([("Metric", str), ("Value", str)], ((0, row) for row in rows))
        page = render(MemTruthHtmlRenderer(), grid)
        self.assertIn("Grade withheld", page)
        self.assertIn("heuristic", page)
        self.assertIn("<td>N/A</td>", page)
        self.assertIn('<td colspan="2" class="empty-cell">', page)
        self.assertIn("5 sampled virtual pages", page)
        self.assertNotIn("5 sampled virtual pages", render(MemTruthHtmlRenderer(), grid, ["+Metric,PTE Anatomy"]))
        doc = json.loads(render(MemTruthJsonRenderer(), grid))
        self.assertEqual(doc["interpretation"]["status"], "insufficient_evidence")
        self.assertEqual(doc["records"][1]["Value"], "N/A")

    def testHiddenFieldsDoNotBecomeZeros(self):
        grid = renderers.TreeGrid(
            [("Category", str), ("ProcessPFN", int), ("ReferencePreview", str)],
            iter([(0, ("MMU_OMITTED_CATEGORY", 4, "omitted-preview"))]),
        )
        for field, value, label in [
            ("Category", "MMU_OMITTED_CATEGORY", "Mapping observations"),
            ("ReferencePreview", "omitted-preview", "Reference previews"),
        ]:
            html, structured = MemTruthHtmlRenderer(), MemTruthJsonRenderer()
            html.column_hide_list = structured.column_hide_list = [field]
            page = render(html, grid)
            doc = render(structured, grid)
            self.assertNotIn(value, page)
            self.assertNotIn(value, doc)
            self.assertNotIn(field, json.loads(doc)["records"][0])
            self.assertIn(label + '</span><span class="tel-v ">N/A', page)
            self.assertIn("Hidden rows remain in this HTML file", page)
            if field == "Category":
                self.assertNotIn('data-filter="warn"', page)
                self.assertIn('Time and acquisition records</span><span class="tel-v ">N/A', page)


if __name__ == "__main__":
    unittest.main()
