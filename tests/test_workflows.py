"""Exercise the short judge path and the local case workflow with inert fixtures."""
from contextlib import redirect_stdout, redirect_stderr
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if not __name__.startswith("volatility3.plugins"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from sample import quickstart
    from tools import verify


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.work = Path(folder.name)
        self.image = self.work / "image"
        self.image.write_bytes(b"sample")
        self.out = self.work / "reports"
        self.args = ["--linux-dump", str(self.image), "--case-pid", "1", "--out-dir", str(self.out)]

    def testChildPythonKeepsSelectedCheckoutAndRelativePaths(self):
        launcher = self.work / "source tree" / "vol.py"
        original = os.pathsep.join(("custom library", str(launcher.parent), ""))
        with patch.dict(os.environ, PYTHONPATH=original):
            env = verify.VolatilityEnv(launcher)
            self.assertEqual(env["PYTHONPATH"].split(os.pathsep),
                             [str(launcher.parent.resolve()), os.path.abspath("custom library")])
            self.assertEqual(os.environ["PYTHONPATH"], original)

    def testSampleLauncherFindsToolsOutsideTheRepository(self):
        launcher = Path(__file__).resolve().parents[1] / "sample/quickstart.py"
        run = subprocess.run([sys.executable, "-B", "-E", str(launcher), "--help"],
                             cwd=self.work, capture_output=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn(b"--download", run.stdout)

    def testNoImplicitDownloadOrSilentReplacement(self):
        with patch.object(quickstart.prepare_sample, "prepare") as prepare, redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "--download"):
                quickstart.inputs("linux", self.out, None, False)
            self.out.mkdir()
            with self.assertRaisesRegex(ValueError, "Incomplete"):
                quickstart.inputs("linux", self.out, None, True)
            prepare.assert_not_called()

    def testWindowsUsesSiblingOnlyWithoutAnExplicitSource(self):
        bundled = self.work / "Rule-5-Windows"
        alternate = self.work / "other"
        with patch.object(quickstart, "ROOT", self.work / "package"), \
                patch.object(quickstart.prepare_sample, "prepare", side_effect=RuntimeError("stop")) as prepare, \
                redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "--archives"):
                quickstart.inputs("windows", self.out, None, False)
            bundled.mkdir()
            with self.assertRaisesRegex(ValueError, "--archives"):
                quickstart.inputs("linux", self.out, None, False)
            prepare.assert_not_called()
            for archives, download, expected in ((None, False, bundled), (alternate, False, alternate),
                                                 (None, True, None)):
                with self.subTest(source=expected), self.assertRaisesRegex(RuntimeError, "stop"):
                    quickstart.inputs("windows", self.out, archives, download)
                prepare.assert_called_once_with("windows", expected, self.out)
                prepare.reset_mock()

    def testMissingArchiveNamesTheFileAndRecoveryOptions(self):
        missing = FileNotFoundError(2, "missing", "symbols.zip")
        with patch.object(quickstart.prepare_sample, "prepare", side_effect=missing), \
                redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "symbols.zip.*--archives.*--download"):
            quickstart.inputs("windows", self.out, self.work, False)

    def testProgressKeepsVerifierOutputAndReportsCompletedScansOnly(self):
        log = self.work / "run.log"
        output = (b"[DATA] linux.vmayarascan PID 1 stock  rows=2 exact_matches=2  3.0s\n"
                  b"[DATA] linux stock vs stock  retained=2 added=0 lost=0\n"
                  b"[NOTICE] fixture warning\n")
        with redirect_stdout(io.StringIO()) as report:
            quickstart.run_checks([sys.executable, "-B", "-c", f"import sys; sys.stdout.buffer.write({output!r})"],
                                  log, "linux")
        self.assertEqual(log.read_bytes(), output)
        self.assertIn("Scan 1 of 3 complete", report.getvalue())
        self.assertNotIn("Scan 2", report.getvalue())
        self.assertIn("[NOTICE]", report.getvalue())

    def testFailureKeepsDiagnosticDetailsInLog(self):
        log = self.work / "run.log"
        command = [sys.executable, "-B", "-c", "import sys; print('detail'); sys.exit('[FAIL] Missing plugin')"]
        with redirect_stdout(io.StringIO()), self.assertRaises(ValueError) as error:
            quickstart.run_checks(command, log, "windows")
        self.assertIn("Missing plugin", str(error.exception))
        self.assertIn(str(log), str(error.exception))
        self.assertNotIn("detail\n", str(error.exception))
        self.assertIn("detail", log.read_text(encoding="utf-8"))

    def testPreparedSymbolDigestAndOfflineReuse(self):
        for system, subdir in (("linux", "linux"), ("windows", "windows/ntkrnlmp.pdb")):
            folder = self.work / system
            spec = quickstart.prepare_sample.SAMPLES[system]
            symbol = folder / "symbols" / subdir / Path(spec["member"]).name
            symbol.parent.mkdir(parents=True)
            symbol.write_bytes(b"matching")
            image = folder / verify.ReferenceImage(system)["file"]
            image.touch()
            with patch.dict(spec, file_digest=sha256(b"matching").hexdigest()), \
                    patch.object(quickstart.prepare_sample, "prepare") as prepare, redirect_stdout(io.StringIO()):
                self.assertEqual(quickstart.inputs(system, folder, None, True), image)
                symbol.write_bytes(b"unexpected")
                with self.assertRaisesRegex(ValueError, "unexpected symbols"):
                    quickstart.inputs(system, folder, None, True)
                prepare.assert_not_called()

    def testSummaryReadsObservedAddresses(self):
        def write(mode, offsets):
            rows = [dict(PID=9, Value="41", Offset=value) for value in offsets]
            (self.work / f"linux_9_{mode}.json").write_text(json.dumps(rows), encoding="utf-8")
        audit = dict(pid=9, query="A", matches=2, pages=1)
        (self.work / "linux-audit.json").write_text(json.dumps(audit), encoding="utf-8")
        write("stock", [4])
        write("default", [4, 6, 8])
        with redirect_stdout(io.StringIO()) as report:
            quickstart.summarize(self.work, "linux")
        self.assertIn("Stock 1   MemTruth 3   Retained 1   Added 2   Lost 0", report.getvalue())
        write("stock", [5])
        with self.assertRaisesRegex(ValueError, "disagree"):
            quickstart.summarize(self.work, "linux")

    def testRejectIncompatibleOrAmbiguousCaseInputs(self):
        args = verify.Arguments(self.args)
        self.assertTrue(args.offline)
        self.assertTrue(args.vol_py.is_file())
        for extra in (["--win-dump", str(self.image)], ["--foundation-ci"], ["--bench-only"],
                      ["--benchmark-multiplier"], ["--case-pid", "0"], ["--win-sym-dir", str(self.work)],
                      ["--out-dir", str(self.work)], ["--scan-usn-clock"], ["--bench-linux-pid", "1"]):
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                verify.Arguments(self.args + extra)
        self.assertEqual(self.image.read_bytes(), b"sample")

    def testNoActiveProcessDoesNotProduceCleanReports(self):
        for rows in (b"[]", b'[{"PID":"1"}]', b'[{"PID":true}]', b'[{"PID":2}]'):
            with self.subTest(rows=rows), patch.object(verify, "run_cli", return_value=(rows, 0)), \
                    self.assertRaisesRegex(ValueError, "No active"):
                verify.CheckProcess([], {}, "linux", 1)

    def testChangingImagePreventsCompletionRecord(self):
        args = verify.Arguments(self.args)
        self.out.mkdir()
        before = verify.ImageDigest(self.image)
        self.image.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Image SHA-256 changed"):
            verify.SaveCase(args, "linux", self.image, before, {}, {})
        self.assertFalse((self.out / "case.json").exists())

    def testOrdinaryDashboardNeedsNoTestsOrReferenceFiles(self):
        argv = ["verify", "--vol-py", __file__, "--linux-dump", str(self.image),
                "--offline", "--out-dir", str(self.out)]
        with patch.object(sys, "argv", argv), patch.object(verify, "ROOT", self.work), \
                patch.object(verify, "run_tests") as tests, patch.object(verify, "discover", return_value=[]), \
                patch.object(verify, "run_cli", return_value=(b"report", 0)) as cli, \
                patch.object(verify, "CheckDashboard", return_value=1), redirect_stdout(io.StringIO()):
            verify.main()
        tests.assert_not_called()
        self.assertEqual(len(list(self.out.glob("*.html"))), 3)
        for call in cli.call_args_list:
            self.assertNotIn("--pid", call.args[0])
            self.assertNotIn("--yara-string", call.args[0])

    def testCustomBenchmarkUsesRequestedPidWithoutReferenceFilesOrTests(self):
        image = self.work / "linux-sample-1.bin"
        image.write_bytes(b"unrelated capture")
        argv = ["verify", "--vol-py", __file__, "--linux-dump", str(image), "--bench-only",
                "--bench-linux-pid", "73", "--offline", "--out-dir", str(self.out)]
        scanner = b"    linux.vmayarascan.VmaYaraScan"
        rows = b'[{"PID":73,"Offset":8,"Value":"47 4c 49 42 43 5f 32 2e"}]'
        responses = [(scanner, 0), (scanner, 0), (b'[{"PID":73}]', 0)] + [(rows, 0)] * 3
        with patch.object(sys, "argv", argv), patch.object(verify, "ROOT", self.work), \
                patch.object(verify, "run_tests") as tests, patch.object(verify, "discover", return_value=[]), \
                patch.object(verify, "run_cli", side_effect=responses) as cli, redirect_stdout(io.StringIO()):
            verify.main()
        tests.assert_not_called()
        for call in cli.call_args_list[2:]:
            cmd = call.args[0]
            self.assertEqual(cmd[cmd.index("--pid") + 1], "73")
        self.assertEqual((self.out / "linux_73_default.json").read_bytes(), rows)

    def testCaseChecksPidAndEveryReportHash(self):
        result = b'<section class="scope" data-status="insufficient_evidence">'
        responses = [(b"", 0), (b'[{"PID":1}]', 0), (b"metrics", 1), (b"clock", 2), (result, 3)]
        with patch.object(sys, "argv", ["verify", *self.args, "--vol-py", __file__]), \
                patch.object(verify, "ROOT", self.work), patch.object(verify, "run_tests") as tests, \
                patch.object(verify, "run_cli", side_effect=responses) as cli, \
                patch.object(verify, "discover", return_value=verify.PLUGINS), \
                patch.object(verify, "CheckDashboard", side_effect=[3, 1, 0]), \
                patch.object(verify.subprocess, "check_output", return_value="2.28.2"), \
                redirect_stdout(io.StringIO()):
            verify.main()
        tests.assert_not_called()
        for call in cli.call_args_list[1:]:
            cmd = call.args[0]
            self.assertIn("--offline", cmd)
            self.assertEqual(cmd[cmd.index("--pid") + 1], "1")
        record = json.loads((self.out / "case.json").read_bytes())
        self.assertEqual(record["image_sha256"], verify.ImageDigest(self.image))
        self.assertTrue(record["pslist_confirmed"])
        self.assertEqual(record["reports"]["cowdiff"]["status"], "insufficient_evidence")
        for report in record["reports"].values():
            self.assertEqual(report["sha256"], verify.ImageDigest(self.out / report["file"]))

