"""exercise the release tools with local fixtures."""
import contextlib
import io
import json
import os
from pathlib import Path
import posixpath
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

if not __name__.startswith("volatility3.plugins"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tools import package_release as release
    from tools import verify


def guide_commands(*guides):
    """Read examples from code blocks and inline commands without executing them."""
    root = Path(__file__).resolve().parents[1]
    for guide in guides or ("README.md", "docs/USAGE.md"):
        text = (root / guide).read_text(encoding="utf-8")
        for line in re.findall(r"(?m)(?:^|`)[ \t]*((?:vol|py|python[\d.]*|cd|Set-Location)[ \t]+[^`\n]+)", text):
            yield shlex.split(line.replace("\\", "/"), comments=True)


class ReleaseTests(unittest.TestCase):
    def testBothLaunchersUseThePluginParentAndAcceptAnImage(self):
        launchers = set()
        images = set()
        for args in guide_commands():
            if "-p" not in args:
                continue
            directory = posixpath.normpath(args[args.index("-p") + 1])
            help_command = "-h" in args or "--help" in args
            if (help_command or "-f" in args) and directory == "MemTruth":
                if args[0] == "vol":
                    launchers.add("installed")
                if any(posixpath.normpath(arg) == "vol.py" for arg in args):
                    launchers.add("checkout")
            if help_command:
                continue
            for plugin in (arg for arg in args if arg.startswith("memtruth.")):
                self.assertIn("-f", args)
                image = args.index("-f") + 1
                self.assertLess(image, args.index(plugin), args)
                self.assertTrue(args[image] and not args[image].startswith("-"), args)
                images.add(plugin.split(".")[1])
        self.assertEqual(launchers, {"installed", "checkout"})
        self.assertEqual(images, {"windows", "linux"})

    def testExamplesRunFromTheWorkingDirectory(self):
        samples = []
        for args in guide_commands("README.md", "docs/USAGE.md", "sample/README.md"):
            for arg in args:
                self.assertNotIn("..", arg.split("/"), args)
                if posixpath.basename(arg) == "quickstart.py":
                    samples.append(posixpath.normpath(arg))
        self.assertIn("MemTruth/sample/quickstart.py", samples)

    def testOrdinaryInstallDoesNotPinPackageVersions(self):
        root = Path(__file__).resolve().parents[1]
        installs = [" ".join(args) for args in guide_commands()
                    if "pip" in args and "install" in args and "-r" in args
                    and posixpath.normpath(args[args.index("-r") + 1]) == "MemTruth/requirements.txt"]
        self.assertTrue(installs, "Show how to install MemTruth/requirements.txt")
        for line in installs + (root / "requirements.txt").read_text(encoding="utf-8").splitlines():
            self.assertNotIn("==", line.partition("#")[0], line)

    def testPublishedGuidesLinkOnlyToPackagedFiles(self):
        root = Path(__file__).resolve().parents[1]
        files = set(release.RELEASE_FILES)
        self.assertEqual("MemTruth/", release.PREFIX)
        self.assertTrue({
            "docs/USAGE.md", "docs/TECHNICAL_DETAILS.md", "tools/verify.py", "docs/README.md",
            "sample/quickstart.py", "sample/README.md", "sample/VALIDATION.md", "sample/RESULTS.md",
            "sample/SHA256SUMS"
        } <= files)
        self.assertFalse(any(Path(name).suffix.lower() in {".pdf", ".typ"} for name in files))
        self.assertEqual({name.split("/")[0] for name in files},
                         {"README.md", "LICENSE", "requirements.txt",
                          "memtruth", "docs", "sample", "tools", "tests"})
        for name in sorted(files):
            if not name.endswith(".md"):
                continue
            doc = (root / name).read_text(encoding="utf-8")
            for target in re.findall(r"\]\(([^)\s]+)\)", doc):
                path = target.partition("#")[0]
                if not path or ":" in path:
                    continue
                key = posixpath.normpath(posixpath.join(posixpath.dirname(name), path))
                if path.endswith("/"):
                    self.assertTrue(any(f.startswith(key + "/") for f in files), (name, path))
                else:
                    self.assertIn(key, files, (name, path))

    def testStableArchiveIgnoresLocalMaterialAndMtime(self):
        with tempfile.TemporaryDirectory() as staging:
            root = Path(staging)
            for name in release.RELEASE_FILES:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode())
            (root / "ICLA_signed.pdf").write_bytes(b"private")
            (root / "docs" / "case.json").write_bytes(b"local result")
            (root / "tests" / "scratch.py").write_bytes(b"local")
            first = release.build_release_zip(root, root / "a.zip")
            os.utime(root / "README.md", (1000000000, 1000000000))
            second = release.build_release_zip(root, root / "b.zip")
            self.assertEqual(first, second)
            with zipfile.ZipFile(root / "a.zip") as archive:
                self.assertEqual(archive.namelist(), [release.PREFIX + f for f in release.RELEASE_FILES])
                self.assertTrue(all(i.date_time == (1980, 1, 1, 0, 0, 0) for i in archive.infolist()))

    def testOnlyTheRequestedPaperDiffersBetweenPackages(self):
        with tempfile.TemporaryDirectory() as staging:
            root = Path(staging)
            for name in release.RELEASE_FILES:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode())
            paper = root / "docs/MemTruth.pdf"
            with self.assertRaisesRegex(ValueError, "MemTruth.pdf"):
                release.build_release_zip(root, root / "entry.zip", include_paper=True)
            paper.write_bytes(b"local paper")
            release.build_release_zip(root, root / "public.zip")
            release.build_release_zip(root, root / "entry.zip", include_paper=True)
            with zipfile.ZipFile(root / "public.zip") as public, zipfile.ZipFile(root / "entry.zip") as entry:
                extra = release.PREFIX + "docs/MemTruth.pdf"
                self.assertNotIn(extra, public.namelist())
                self.assertEqual(entry.namelist(), public.namelist() + [extra])
                self.assertEqual(entry.read(extra), paper.read_bytes())
                for name in public.namelist():
                    self.assertEqual(public.read(name), entry.read(name))

    def testIncompleteReleaseCannotReplaceExistingZip(self):
        with tempfile.TemporaryDirectory() as staging:
            out = Path(staging) / "release.zip"
            out.write_bytes(b"original")
            with self.assertRaises(ValueError):
                release.build_release_zip(staging, out)
            self.assertEqual(out.read_bytes(), b"original")

    def testBenchmarkRequiresAnAvailableScannerForTheRequestedPlatform(self):
        # Volatility may also list an unavailable plugin in its import diagnostics.
        help_text = (b"    windows.vadyarascan.VadYaraScan\n"
                     b"Could not load volatility3.plugins.linux.vmayarascan.VmaYaraScan\n")
        verify.check_scanner(help_text, "windows")
        with self.assertRaisesRegex(ValueError, r"linux\.vmayarascan.*YARA"):
            verify.check_scanner(help_text, "linux")
        verify.check_scanner(b"\tlinux.vmayarascan.VmaYaraScan  Scan\n", "linux")
        with self.assertRaisesRegex(ValueError, "windows.vadyarascan"):
            verify.check_scanner(b"    windows.vadyarascan_extra.Other", "windows")

    def testBenchmarkRejectsMemTruthInDefaultPluginPathsBeforeReadingImages(self):
        for flag, marker in (("--benchmark-multiplier", b"  --memtruth-no-unblind"),
                             ("--foundation-ci", b"    memtruth.linux.cowdiff.CoWDiff"),
                             ("--bench-only", b"  -r {json,memtruth_html,memtruth_json}")):
            argv = ["verify", "--vol-py", __file__, "--linux-dump", __file__, "--offline", flag]
            if flag != "--foundation-ci":
                argv += ["--bench-linux-pid", "77"]
            with self.subTest(flag=flag), patch.object(sys, "argv", argv), patch.object(verify, "run_tests"), \
                    patch.object(verify, "run_cli", return_value=(marker, 0)) as cli, \
                    self.assertRaisesRegex(ValueError, "MemTruth.*without -p.*clean Volatility"):
                verify.main()
            cli.assert_called_once()
            cmd = cli.call_args.args[0]
            self.assertEqual(cmd[-2:], ["--offline", "-h"])
            self.assertNotIn("-p", cmd)
            self.assertNotIn("-f", cmd)

    def testBenchmarkOnlyUsesStandardVolatilityOutput(self):
        flags = ["--memtruth-no-unblind", "--memtruth-provenance-log",
                 "--memtruth-heal-smear", "--memtruth-linux-exec-only"]
        raw = "\n".join(sorted(verify.PLUGINS) + flags).encode()
        self.assertEqual(verify.discover(raw, require_reports=False), sorted(verify.PLUGINS))
        with self.assertRaisesRegex(ValueError, "memtruth_json"):
            verify.discover(raw)
        with self.assertRaisesRegex(ValueError, "memtruth-no-unblind"):
            verify.discover(raw.replace(flags[0].encode(), b""), require_reports=False)

    def testDiscoveryRequiresAllSixPluginsAndOptions(self):
        partial = "\n".join(sorted(verify.PLUGINS)[:-1]).encode()
        with self.assertRaisesRegex(ValueError, "Missing"):
            verify.discover(partial)
        with self.assertRaisesRegex(ValueError, "memtruth_json"):
            verify.discover("\n".join(verify.PLUGINS).encode())

        notice = (b"<sys>:0: ResourceWarning: unclosed database in <sqlite3.Connection object at 0x1a>\n"
                  b"ResourceWarning: Enable tracemalloc to get the object allocation traceback\n")
        cmd = ["vol.py", "--offline", "-p", ".", "-h"]
        result = subprocess.CompletedProcess(cmd, 0, b"help", notice)
        clean = subprocess.CompletedProcess(cmd, 0, b"help", b"")
        with patch.object(subprocess, "run", side_effect=[result, result]) as run, \
                contextlib.redirect_stderr(io.StringIO()) as messages:
            self.assertEqual(verify.run_cli(cmd, {}, "Discovery")[0], b"help")
            self.assertIn("ResourceWarning", messages.getvalue())
            self.assertEqual(run.call_args.args[0], ["vol.py", "--offline", "-h"])
        with patch.object(subprocess, "run", side_effect=[result, clean]):
            with self.assertRaisesRegex(ValueError, "diagnostic"):
                verify.run_cli(cmd, {}, "Discovery")
        result.stderr += b"UserWarning: additional unexpected message\n"
        with patch.object(subprocess, "run", return_value=result) as run:
            with self.assertRaisesRegex(ValueError, "diagnostic"):
                verify.run_cli(cmd, {}, "Discovery")
            run.assert_called_once()

    def testOptOutSameCountDifferentBytes(self):
        with self.assertRaisesRegex(ValueError, "Opt-out"):
            verify.VerifyParity(b'[{"Offset": 1}]', b'[{"Offset": 2}]')

    def testYaraCountsActualValuesAndRejectsMalformedRows(self):
        rows = [{"PID": 1, "Value": "41 42", "Offset": 16}, {"PID": 1, "Value": "20 20", "Offset": 32}]
        self.assertEqual(verify.CheckHits(json.dumps(rows), 1, "AB"), (2, {16}))
        for invalid in ([rows[0], rows[0]], [{}], {"key": "value"}, [{"PID": 1, "Value": None, "Offset": 16}]):
            with self.assertRaises(ValueError):
                verify.CheckHits(json.dumps(invalid), 1, "AB")
        with self.assertRaisesRegex(ValueError, "PID"):
            verify.CheckHits(json.dumps(rows), 3248, "AB")

    def testFailedCliAndInvalidHtmlAreFailures(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 2, b"[]", b"bad")):
            with self.assertRaisesRegex(ValueError, "exited 2"):
                verify.run_cli([], {}, "probe")
        with self.assertRaisesRegex(ValueError, "HTML"):
            verify.CheckDashboard(b"[]", "observability")

    def testBenchmarkRejectsMissingPid(self):
        with patch.object(verify, "run_cli", return_value=(b"[]", 1)) as cli:
            args = verify.Arguments(["--bench-only", "--bench-win-pid", "3248", "--win-dump", __file__])
            with self.assertRaisesRegex(ValueError, "No active windows PID 3248"):
                verify.Benchmark(args, [], {}, "windows")
            cli.assert_called_once()

    def testNoImageRequestNeverClaimsIntegrationSuccess(self):
        with patch.object(sys, "argv", ["verify", "--vol-py", __file__, "--scan-usn-clock"]), \
                contextlib.redirect_stderr(io.StringIO()) as messages, self.assertRaises(SystemExit):
            verify.Arguments()
        self.assertIn("requires --win-dump", messages.getvalue())
        with patch.object(sys, "argv", ["verify", "--vol-py", __file__]), \
                patch.object(verify, "run_tests") as tests, patch.object(verify, "run_cli", return_value=(b"", 0)) as cli, \
                patch.object(verify, "discover", return_value=[]), contextlib.redirect_stdout(io.StringIO()) as output:
            verify.main()
            tests.assert_called_once()
            cli.assert_called_once()
            self.assertIn("-p", cli.call_args.args[0])
            self.assertIn("[SMOKE ONLY]", output.getvalue())
            self.assertEqual(output.getvalue().count("[SKIP]"), 2)

    def testSampleNamesDoNotActivateReferenceChecks(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            win, linux = root / "win-10_19041-2025_03.dmp", root / "linux-sample-1.bin"
            for image in (win, linux):
                image.write_bytes(b"unrelated capture")
            flags = ["--vol-py", __file__, "--win-dump", str(win), "--linux-dump", str(linux)]
            with patch.object(verify, "ROOT", root):
                ordinary = verify.Arguments(flags)
                self.assertIsNone(ordinary.bench_win_pid)
                self.assertIsNone(ordinary.bench_linux_pid)
                custom = verify.Arguments(flags + ["--bench-only", "--bench-win-pid", "3952",
                                                    "--bench-linux-pid", "1", "--expect-linux-hits", "7"])
                self.assertFalse(custom.foundation_ci)
                with self.assertRaises(FileNotFoundError):
                    verify.CheckReferenceImage("linux", linux)

    def testOnlyExplicitReferenceModeSuppliesPidsAndChecksRenamedInputs(self):
        args = verify.Arguments(["--foundation-ci", "--win-dump", __file__, "--linux-dump", __file__])
        self.assertEqual((args.bench_win_pid, args.bench_linux_pid), (3952, 1))
        for system in ("windows", "linux"):
            with self.subTest(system=system), self.assertRaisesRegex(ValueError, "Wrong size"):
                verify.Benchmark(args, [], {}, system)

    def testCustomBenchmarkRequiresEachMatchingPositivePid(self):
        for prefix in ("win", "linux"):
            pid = f"--bench-{prefix}-pid"
            image = [f"--{prefix}-dump", __file__]
            for flags in (["--bench-only", *image], [*image, pid, "7"],
                          ["--bench-only", *image, pid, "0"], ["--bench-only", *image, pid, "-1"],
                          ["--foundation-ci", *image, pid, "7"]):
                with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()) as err, \
                        self.assertRaises(SystemExit):
                    verify.Arguments(flags)
                self.assertIn("PID" if "--foundation-ci" in flags else pid, err.getvalue())
        both = ["--win-dump", __file__, "--linux-dump", __file__, "--benchmark-multiplier"]
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            verify.Arguments(both + ["--bench-linux-pid", "73"])
        args = verify.Arguments(both + ["--bench-linux-pid", "73", "--bench-win-pid", "99"])
        self.assertEqual((args.bench_win_pid, args.bench_linux_pid), (99, 73))

    def testReferenceChecksEveryModeAndExactRetention(self):
        for system, counts in (("windows", (49, 49, 160, 160)), ("linux", (29, 29, 33))):
            totals = dict(zip(verify.MODES[system], counts))
            matches = {mode: set(range(n)) for mode, n in totals.items()}
            changes = verify.ValidateModes(system, matches, totals, reference=True)
            self.assertEqual(changes["default"], (counts[0], counts[2] - counts[0], 0))
            for mode in totals:
                with self.subTest(system=system, mode=mode):
                    fewer = {**matches, mode: matches[mode] - {0}}
                    with self.assertRaisesRegex(ValueError, mode + " expected"):
                        verify.ValidateModes(system, fewer, totals, reference=True)
                    extra = {**totals, mode: totals[mode] + 1}
                    with self.assertRaisesRegex(ValueError, "literal bytes"):
                        verify.ValidateModes(system, matches, extra, reference=True)
                    if mode != "stock":
                        shifted = {**fewer, mode: fewer[mode] | {9999}}
                        with self.assertRaisesRegex(ValueError, mode + " lost"):
                            verify.ValidateModes(system, shifted, totals, reference=True)

    def testCustomCorporaDistinguishRowsFromMatchesAndAllowKnownLoss(self):
        matches = {"stock": {7}, "off": {7}, "default": {7, 8}, "heal": {8, 9}}
        totals = {"stock": 2, "off": 2, "default": 3, "heal": 2}
        result = verify.ValidateModes("windows", matches, totals, counts=[1, 1, 2, 2], final_hits=2)
        self.assertEqual(result["heal"], (0, 2, 1))
        with self.assertRaisesRegex(ValueError, "lost"):
            verify.ValidateModes("windows", matches, totals, retain=True)
        with self.assertRaisesRegex(ValueError, "default expected"):
            verify.ValidateModes("windows", matches, totals, counts=[1, 1, 3, 2])
        empty = {mode: set() for mode in verify.MODES["linux"]}
        zero = {mode: 0 for mode in empty}
        with self.assertRaisesRegex(ValueError, "zero"):
            verify.ValidateModes("linux", empty, zero)
        verify.ValidateModes("linux", empty, zero, final_hits=0)

    def testReferenceImageRejectsWrongSizeAndDigest(self):
        sample = Path(__file__)
        self.assertEqual(len(verify.ImageDigest(sample)), 64)
        with self.assertRaisesRegex(ValueError, "Wrong size"):
            verify.CheckReferenceImage("linux", sample)
        metadata = {"size": sample.stat().st_size, "file": sample.name, "sha256": "0" * 64}
        with patch.object(verify, "ReferenceImage", return_value=metadata), \
                self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            verify.CheckReferenceImage("linux", sample)

    def testInvalidBenchmarkOptionsExitNonzero(self):
        for flags in (["--foundation-ci"], ["--bench-only"], ["--require-retention"],
                      ["--bench-only", "--win-dump", __file__, "--scan-usn-clock"],
                      ["--bench-only", "--linux-dump", __file__, "--bench-linux-pid", "43",
                       "--expect-linux-counts", "1", "1", "-1"],
                      ["--foundation-ci", "--win-dump", __file__, "--expect-win-hits", "159"]):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as error:
                verify.Arguments(["--vol-py", __file__, *flags])
            self.assertNotEqual(error.exception.code, 0)

    def testBenchOnlyRunsLinuxModesWithoutDashboards(self):
        def rows(n):
            return json.dumps([{"PID": 1, "Offset": i, "Value": "47 4c 49 42 43 5f 32 2e"}
                               for i in range(n)]).encode()

        with tempfile.TemporaryDirectory() as directory:
            argv = ["verify", "--vol-py", __file__, "--linux-dump", __file__, "--foundation-ci",
                    "--bench-only", "--out-dir", directory]
            scanner = b"    linux.vmayarascan.VmaYaraScan"
            results = [(scanner, 0), (scanner + b"\n  --memtruth-no-unblind", 0), (b'[{"PID":1}]', 0),
                       (rows(29), 0), (rows(29), 0), (rows(33), 0)]
            with patch.object(sys, "argv", argv), patch.object(verify, "run_tests") as tests, \
                    patch.object(verify, "run_cli", side_effect=results) as cli, \
                    patch.object(verify, "discover", return_value=verify.PLUGINS), \
                    patch.object(verify, "CheckReferenceImage") as check, \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                verify.main()
            tests.assert_called_once()
            check.assert_called_once_with("linux", Path(__file__))
            self.assertEqual(cli.call_count, 6)
            self.assertIn("rows=33 exact_matches=33", output.getvalue())
            self.assertIn("retained=29 added=4 lost=0", output.getvalue())
            self.assertIn("Dashboards skipped", output.getvalue())
            self.assertEqual(len(list(Path(directory).glob("*.json"))), 3)


if __name__ == "__main__":
    unittest.main()
