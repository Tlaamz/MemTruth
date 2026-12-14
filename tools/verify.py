#!/usr/bin/env python3
"""Generate reports for local images. Without images, run tests and plugin discovery.
Optional YARA benchmarks compare distinct addresses for "This program cannot be run"
on Windows and "GLIBC_2." on Linux."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
PLUGINS = {
    f"memtruth.{system}.{name.lower()}.{name}"
    for system in ("windows", "linux")
    for name in ("Observability", "SmearAudit", "CoWDiff")
}
MODES = {"windows": ("stock", "off", "default", "heal"), "linux": ("stock", "off", "default")}
FOUNDATION = {
    "windows": ("winCI", 3952, (49, 49, 160, 160)),
    "linux": ("linCI", 1, (29, 29, 33)),
}


def Check(condition, message):
    if not condition:
        raise ValueError(message)


def discover(raw, *, require_reports=True):
    text = raw.decode("utf-8")
    found = set(re.findall(r"(?m)^\s*(memtruth\.\w+\.\w+\.\w+)\b", text))
    Check(found == PLUGINS, f"Unexpected plugin list. Missing {PLUGINS - found}, extra {found - PLUGINS}")
    if require_reports:
        for name in ("memtruth_json", "memtruth_html"):
            Check(name in text, f"Discovery missing {name}. External report renderers require "
                  "Volatility 3 v2.27 or newer. Check the launcher and plugin directory.")
    for token in ("--memtruth-no-unblind",
                  "--memtruth-provenance-log", "--memtruth-heal-smear", "--memtruth-linux-exec-only"):
        Check(token in text, f"Discovery missing {token}")
    return sorted(found)


def benchmark_plugin(system):
    return {"windows": "windows.vadyarascan", "linux": "linux.vmayarascan"}[system]


def check_stock_help(raw):
    markers = rb"(?m)^[ \t]*memtruth\.\w+\.|--memtruth-[\w-]+|\bmemtruth_(?:html|json)\b"
    Check(not re.search(markers, raw),
          "Volatility already loads MemTruth without -p. This invalidates the stock baseline. "
          "Run the benchmark in a clean Volatility environment with MemTruth outside both "
          "volatility3/plugins and volatility3/framework/plugins.")


def check_scanner(help_text, system):
    plugin = benchmark_plugin(system)
    entry = rf"(?m)^[ \t]*{re.escape(plugin)}\.\w+\b"
    Check(re.search(entry, help_text.decode("utf-8")),
          f"Volatility did not load {plugin}. Check the YARA dependency in this Python "
          f"environment ({sys.executable}). See MemTruth/requirements.txt and run your Volatility command with -vv -h "
          "for import details. Omit the benchmark flags to run only the dashboards.")


def ParseRows(raw):
    rows = json.loads(raw)
    Check(isinstance(rows, list) and all(isinstance(r, dict) for r in rows), "Expected a JSON array of rows")
    return rows


def CheckHits(raw, pid, literal):
    rows = ParseRows(raw)
    hits = set()
    offsets = set()
    for row in rows:
        Check(type(row.get("PID")) is int and row["PID"] == pid, f"Unexpected PID for {pid}")
        offset = row.get("Offset")
        Check(type(offset) is int and offset >= 0 and offset not in offsets, "Missing or repeated hit offset")
        offsets.add(offset)
        Check(isinstance(row.get("Value"), str) and row["Value"].strip(), "Missing YARA Value")
        if bytes.fromhex(row["Value"]) == literal.encode("ascii"):
            hits.add(offset)
    return len(rows), hits


def VerifyParity(stock, off):
    Check(stock == off, "Opt-out JSON differs from stock, including ordering or whitespace")
    return hashlib.sha256(stock).hexdigest()


def CoWDiffStatus(raw):
    status = re.findall(rb'<section class="scope"[^>]* data-status="([^"]+)">', raw)
    Check(len(status) == 1, "Missing or inconsistent CoWDiff status")
    return status[0].decode("ascii")


def CheckDashboard(raw, name):
    text = raw.decode("utf-8").strip()
    Check(text.lower().startswith("<!doctype html>") and text.lower().endswith("</html>")
          and "MemTruth" in text and '<table id="grid"' in text,
          f"Missing or incomplete {name} HTML dashboard")
    count = text.count("<tr data-sev=")
    if name == "observability":
        Check(count > 0 and "Metric" in text, "Empty observability dashboard")
    elif name == "cowdiff":
        status = CoWDiffStatus(raw)
        expected = {"rows_reported"} if count else {
            "insufficient_evidence", "no_difference_observed", "filtered"
        }
        Check(status in expected, "Missing or inconsistent CoWDiff status")
    elif not count:
        Check('<p class="scope">Zero findings reported' in text, f"Missing {name} coverage notice")
    # The hidden empty-row element is only a placeholder for browser-side filters.
    if not count:
        Check('<tbody></tbody>' in text and 'id="visCount" role="status">0 / 0 shown' in text,
              f"Inconsistent {name} empty table")
    return count


def VolatilityEnv(launcher):
    """Keep the selected checkout and Python import paths when a child changes directory."""
    env = os.environ.copy()
    paths = [str(Path(launcher).resolve().parent)]
    paths.extend(os.path.abspath(entry) for entry in env.get("PYTHONPATH", "").split(os.pathsep) if entry)
    env["PYTHONPATH"] = os.pathsep.join(dict.fromkeys(paths))
    return env


def ImageDigest(image):
    digest = hashlib.sha256()
    with image.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ReferenceImage(system):
    key = FOUNDATION[system][0]
    evidence = json.loads((ROOT / "docs" / "data" / "EVIDENCE.json").read_bytes())
    return evidence["inputs"][key]


def Arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vol-py", type=Path, default=ROOT / "tools/vol_cli.py",
                        help="Use a checkout's vol.py instead of the installed Volatility package")
    parser.add_argument("--case-pid", type=int,
                        help="Offline reports for one active PID on one local image. Use a fresh --out-dir.")
    parser.add_argument("--vol-cache", type=Path, help="Optional cache directory")
    parser.add_argument("--offline", action="store_true", help="Use local symbols only")
    parser.add_argument("--scan-usn-clock", action="store_true", help="Also scan Windows memory for journal time hints")
    parser.add_argument("--win-dump", type=Path)
    parser.add_argument("--win-sym-dir", type=Path, help="Symbol root containing windows/ntkrnlmp.pdb/")
    parser.add_argument("--linux-dump", type=Path)
    parser.add_argument("--linux-sym-dir", type=Path)
    parser.add_argument("--out-dir", type=Path, default=Path("judge_outputs"))
    parser.add_argument("--benchmark-multiplier", action="store_true",
                        help="Also check built-in YARA scans, literal agreement and byte-exact opt-out parity")
    parser.add_argument("--audit-pages", action="store_true",
                        help="With --foundation-ci, verify address sets and read added hits from the image")
    parser.add_argument("--foundation-ci", action="store_true",
                        help="Run release tests, verify Foundation image hashes and check all reference counts")
    parser.add_argument("--bench-only", action="store_true",
                        help="Run the benchmarks and skip the HTML dashboards")
    parser.add_argument("--bench-win-pid", type=int,
                        help="Active PID for a Windows benchmark. Required except with --foundation-ci")
    parser.add_argument("--bench-linux-pid", type=int,
                        help="Active PID for a Linux benchmark. Required except with --foundation-ci")
    parser.add_argument("--expect-win-counts", type=int, nargs=4, metavar=("STOCK", "OFF", "DEFAULT", "HEAL"),
                        help="Expected exact Windows byte matches in each mode")
    parser.add_argument("--expect-linux-counts", type=int, nargs=3, metavar=("STOCK", "OFF", "DEFAULT"),
                        help="Expected exact Linux byte matches in each mode")
    parser.add_argument("--require-retention", action="store_true",
                        help="Fail if any mode loses an exact stock address. Implicit for Foundation CI.")
    parser.add_argument("--expect-win-hits", type=int, help="Expected literal matches after Windows heal")
    parser.add_argument("--expect-linux-hits", type=int, help="Expected literal matches in Linux default mode")
    args = parser.parse_args(argv)
    if args.case_pid is not None:
        if args.case_pid <= 0 or bool(args.win_dump) == bool(args.linux_dump):
            parser.error("--case-pid needs a positive PID and one image")
        if (args.foundation_ci or args.bench_only or args.benchmark_multiplier or args.audit_pages
                or args.scan_usn_clock or args.bench_win_pid is not None or args.bench_linux_pid is not None):
            parser.error("Run the case separately from benchmarks and global USN collection")
        if (args.win_sym_dir and not args.win_dump) or (args.linux_sym_dir and not args.linux_dump):
            parser.error("Choose the symbol directory for the supplied OS")
        if args.out_dir.exists() and (not args.out_dir.is_dir() or any(args.out_dir.iterdir())):
            parser.error("--case-pid needs an empty or new output directory")
        args.offline = True
    if args.audit_pages:
        if not args.foundation_ci:
            parser.error("--audit-pages requires --foundation-ci")
        if args.out_dir.exists() and (not args.out_dir.is_dir() or any(args.out_dir.iterdir())):
            parser.error("--audit-pages needs an empty or new output directory")
    args.benchmark_multiplier |= args.foundation_ci or args.bench_only
    for path in (args.vol_py, args.win_dump, args.linux_dump):
        if path is not None and not path.is_file():
            parser.error(f"File not found: {path}")
    for path in (args.win_sym_dir, args.linux_sym_dir):
        if path and not path.is_dir():
            parser.error(f"Symbol directory not found: {path}")
    if args.scan_usn_clock and not args.win_dump:
        parser.error("--scan-usn-clock requires --win-dump")
    if args.bench_only and args.scan_usn_clock:
        parser.error("--scan-usn-clock needs the dashboards. Remove --bench-only.")
    if args.benchmark_multiplier and not (args.win_dump or args.linux_dump):
        parser.error("Benchmarking requires at least one image")
    if args.require_retention and not args.benchmark_multiplier:
        parser.error("--require-retention needs a benchmark")
    for system, prefix, image, counts, final in (
            ("windows", "win", args.win_dump, args.expect_win_counts, args.expect_win_hits),
            ("linux", "linux", args.linux_dump, args.expect_linux_counts, args.expect_linux_hits)):
        option = f"--bench-{prefix}-pid"
        attr = f"bench_{prefix}_pid"
        selected = getattr(args, attr)
        if selected is not None and (selected < 1 or not image or not args.benchmark_multiplier):
            parser.error(f"{option} needs a positive PID, --{prefix}-dump and a benchmark")
        expected = list(counts or []) + ([] if final is None else [final])
        if expected and (min(expected) < 0 or not image or not args.benchmark_multiplier):
            parser.error(f"Expected {system} counts need nonnegative values, a matching image and a benchmark")
        if counts and final is not None and counts[-1] != final:
            parser.error(f"Conflicting final {system} counts")
        if not image or not args.benchmark_multiplier:
            continue
        if not args.foundation_ci:
            if selected is None:
                parser.error(f"Choose an active PID with {option} for the {system} benchmark")
            continue
        _, pid, baseline = FOUNDATION[system]
        if selected not in (None, pid):
            parser.error(f"--foundation-ci requires {system} PID {pid}")
        if (counts and tuple(counts) != baseline) or (final is not None and final != baseline[-1]):
            parser.error(f"{system} Foundation counts must be {baseline}")
        setattr(args, attr, pid)
    return args


def run_tests(env):
    command = [sys.executable, "-B", "-W", "error", "-m", "unittest", "discover", "-s", str(ROOT / "tests")]
    result = subprocess.run(command, env=env, cwd=ROOT, capture_output=True)
    report = (result.stdout + result.stderr).decode("utf-8", errors="replace")
    count = re.search(r"Ran ([1-9]\d*) tests? in ", report)
    if result.returncode or not count or not report.rstrip().endswith("OK"):
        details = "\n".join(line[:350] for line in report.splitlines() if line.strip())
        raise ValueError("Test suite failed, empty or skipped\n" + details)
    print(f"[PASS] {count.group(1)} tests under -B -W error", flush=True)


def StockSqliteNotice(cmd, env, err):
    # compare the shutdown warning with a run without the plugin directory
    if len(cmd) < 3 or cmd[-3] != "-p" or cmd[-1] != "-h":
        return False
    pattern = (r"(?m)^<sys>:0: ResourceWarning: unclosed database in "
               r"<sqlite3\.Connection object at 0x[0-9a-fA-F]+>\r?\n"
               r"ResourceWarning: Enable tracemalloc to get the object allocation traceback\r?$")
    remaining, count = re.subn(pattern, "", err)
    if not count or re.search(r"\w+Warning:", remaining):
        return False
    control = subprocess.run([*cmd[:-3], "-h"], env=env, capture_output=True)
    baseline = control.stderr.decode("utf-8", errors="replace")
    return (control.returncode == 0 and len(re.findall(pattern, baseline)) == count
            and not re.search(r"\b(?:WARNING|ERROR|CRITICAL)\b|Traceback", baseline))


def run_cli(cmd, env, label):
    started = time.monotonic()
    result = subprocess.run(cmd, env=env, capture_output=True)
    err = result.stderr.decode("utf-8", errors="replace")
    if result.returncode or "Traceback (most recent call last)" in err:
        raise ValueError(f"{label} exited {result.returncode}\n{err[-1400:]}\n"
                         + result.stdout[-300:].decode("utf-8", errors="replace"))
    # dependency warnings can accompany valid image results
    if re.search(r"\b(?:ERROR|CRITICAL)\b", err):
        raise ValueError(f"{label} emitted an error\n{err[-1400:]}")
    if re.search(r"\bWARNING\b|\w+Warning:", err):
        if "WARNING" in err or (label == "Discovery" and not StockSqliteNotice(cmd, env, err)):
            raise ValueError(f"{label} emitted a diagnostic\n{err[-1400:]}")
        print(f"[NOTICE] {label} emitted Python warnings. Review before relying on the result.\n{err}",
              file=sys.stderr)
    return result.stdout, time.monotonic() - started


def ValidateModes(system, matches, totals, counts=None, final_hits=None, reference=False, retain=False):
    """Compare exact addresses to stock within one image, PID and query."""
    modes = MODES[system]
    if reference:
        counts = FOUNDATION[system][2]
    before = matches["stock"]
    final = modes[-1]
    expected = dict(zip(modes, counts)) if counts else {}
    if final_hits is not None:
        expected[final] = final_hits
    changes = {}
    for mode in modes:
        label = f"{system} {mode}"
        exact = matches[mode]
        if mode in expected:
            Check(len(exact) == expected[mode],
                  f"{label} expected {expected[mode]} exact matches, observed {len(exact)}")
        if reference or mode == final:
            Check(len(exact) == totals[mode],
                  f"{label} returned {totals[mode]} rows but only {len(exact)} match the literal bytes")
        lost = before - exact
        if (reference or retain) and lost:
            raise ValueError(f"{label} lost {len(lost)} exact stock addresses, first {min(lost):#x}")
        changes[mode] = (len(before & exact), len(exact - before), len(lost))
    Check(matches[final] or expected.get(final) == 0,
          f"{system} {final} yielded no exact matches. Use an explicit expected count for zero.")
    return changes


def CheckReferenceImage(system, image):
    reference = ReferenceImage(system)
    Check(image.stat().st_size == reference["size"],
          f"Wrong size for {system} Foundation image. Supply the decompressed {reference['file']}.")
    digest = ImageDigest(image)
    Check(digest == reference["sha256"], f"{system} Foundation image SHA-256 mismatch: {digest}")
    print(f"[PASS] {system} Foundation image SHA-256 {digest}", flush=True)


def CheckProcess(cli, env, system, pid):
    plugin = system + ".pslist"
    raw, _ = run_cli(cli + ["-r", "json", plugin, "--pid", str(pid)], env, plugin)
    Check(any(type(r.get("PID")) is int and r["PID"] == pid for r in ParseRows(raw)),
          f"No active {system} PID {pid} in stock pslist. Check the image, PID and symbols.")


def SaveCase(args, system, image, digest, reports, env):
    from memtruth import __version__
    Check(ImageDigest(image) == digest, "Image SHA-256 changed. Discard these reports.")
    version = subprocess.check_output(
        [sys.executable, "-B", "-c", "from volatility3.framework import constants; print(constants.PACKAGE_VERSION)"],
        env=env, text=True).strip()
    receipt = dict(system=system, pid=args.case_pid, image_sha256=digest,
                   memtruth=__version__, volatility=version, python=sys.version.split()[0],
                   offline=True, pslist_confirmed=True, max_mmu_findings=25, reports=reports,
                   scope="Active PID only. System clocks may be global. Row counts are not a verdict.")
    path = args.out_dir / "case.json"
    with path.open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
        stream.write("\n")
    print(f"[PASS] Image SHA-256 unchanged. Report digests and scope in {path}", flush=True)


def Benchmark(args, cli, env, system):
    win = system == "windows"
    pid = args.bench_win_pid if win else args.bench_linux_pid
    plugin = benchmark_plugin(system)
    literal = "This program cannot be run" if win else "GLIBC_2."
    reference = args.foundation_ci
    if reference:
        CheckReferenceImage(system, args.win_dump if win else args.linux_dump)
    query = ["--pid", str(pid)]
    CheckProcess(cli, env, system, pid)
    flags = ["-p", str(ROOT)]
    modes = {"stock": [], "off": flags + ["--memtruth-no-unblind"], "default": flags}
    if win:
        modes["heal"] = flags + ["--memtruth-heal-smear"]
    if args.audit_pages:
        log = args.out_dir / f"{system}-default.jsonl"
        modes["default"] = flags + ["--memtruth-provenance-log", str(log.resolve())]
    outputs = {}
    matches = {}
    totals = {}
    for mode in MODES[system]:
        label = f"{plugin} PID {pid} {mode}"
        cmd = cli + modes[mode] + ["-r", "json", plugin] + query + ["--yara-string", literal]
        raw, elapsed = run_cli(cmd, env, label)
        totals[mode], matches[mode] = CheckHits(raw, pid, literal)
        outputs[mode] = raw
        print(f"[DATA] {label}  rows={totals[mode]} exact_matches={len(matches[mode])}  {elapsed:.1f}s",
              flush=True)
    digest = VerifyParity(outputs["stock"], outputs["off"])
    changes = ValidateModes(system, matches, totals,
                            args.expect_win_counts if win else args.expect_linux_counts,
                            args.expect_win_hits if win else args.expect_linux_hits,
                            reference, args.require_retention)
    for mode, raw in outputs.items():
        (args.out_dir / f"{system}_{pid}_{mode}.json").write_bytes(raw)
        retained, added, lost = changes[mode]
        print(f"[DATA] {system} {mode} vs stock  retained={retained} added={added} lost={lost}")
    if args.audit_pages:
        from tools.audit_pages import audit
        image = args.win_dump if win else args.linux_dump
        report = audit(image, system, pid, matches, literal, log, args.out_dir / f"{system}-audit.json")
        print(f"[PASS] {system} pinned address sets. Re-read {report['matches']} new default matches "
              f"on {report['pages']} virtual pages at logged physical frames.", flush=True)
    print(f"[PASS] {plugin}  stock and opt-out JSON SHA-256 {digest}", flush=True)


def main():
    args = Arguments()
    env = VolatilityEnv(args.vol_py)
    env.update(PYTHONIOENCODING="utf-8", PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    env["PYTHONPATH"] += os.pathsep + str(ROOT)
    cli = [sys.executable, "-B", "-W", "default", str(args.vol_py.resolve()), "-q"]
    if args.vol_cache:
        args.vol_cache.mkdir(parents=True, exist_ok=True)
        cli += ["--cache-path", str(args.vol_cache.resolve())]
    if args.offline:
        cli.append("--offline")

    if args.benchmark_multiplier:
        stock_help, _ = run_cli(cli + ["-h"], env, "Stock discovery")
        check_stock_help(stock_help)

    if args.foundation_ci or not (args.win_dump or args.linux_dump):
        run_tests(env)
    help_text, _ = run_cli(cli + ["-p", str(ROOT), "-h"], env, "Discovery")
    names = discover(help_text, require_reports=not args.bench_only)
    renderers = "" if args.bench_only else ", 2 renderers"
    print(f"[PASS] {len(names)} plugins{renderers} and 4 automagic options\n  " + "\n  ".join(names))
    if args.benchmark_multiplier:
        for system, image in (("windows", args.win_dump), ("linux", args.linux_dump)):
            if image is not None:
                check_scanner(stock_help, system)
                check_scanner(help_text, system)
    completed = []
    for system, image, prefix in (("windows", args.win_dump, "win"), ("linux", args.linux_dump, "linux")):
        if image is None:
            print(f"[SKIP] {system} image tests, no image supplied")
            continue
        args.out_dir.mkdir(parents=True, exist_ok=True)
        local = cli + ["-f", str(image.resolve())]
        symbols = args.win_sym_dir if system == "windows" else args.linux_sym_dir
        if symbols:
            local += ["-s", str(symbols.resolve())]
        if args.benchmark_multiplier:
            Benchmark(args, local, env, system)
        if args.bench_only:
            completed.append(system)
            continue
        if args.case_pid is not None:
            print(f"[RUN] Hashing image and checking stock {system}.pslist for PID {args.case_pid}", flush=True)
            digest = ImageDigest(image)
            CheckProcess(local, env, system, args.case_pid)
            reports = {}
        for name in ("observability", "smearaudit", "cowdiff"):
            plugin = f"memtruth.{system}.{name}"
            cmd = local + ["-p", str(ROOT), "-r", "memtruth_html", plugin]
            if args.case_pid is not None:
                cmd += ["--pid", str(args.case_pid)]
            if name == "smearaudit":
                cmd += ["--max-mmu-findings", "25"]
                if system == "windows" and args.scan_usn_clock:
                    cmd.append("--scan-usn-clock")
            print(f"[RUN] {plugin}", flush=True)
            raw, elapsed = run_cli(cmd, env, plugin)
            count = CheckDashboard(raw, name)
            dest = args.out_dir / f"{prefix}_{name}.html"
            if args.case_pid is None:
                dest.write_bytes(raw)
            else:
                with dest.open("xb") as stream:
                    stream.write(raw)
                report_hash = hashlib.sha256(raw).hexdigest()
                Check(ImageDigest(dest) == report_hash, f"Report changed during write: {dest}")
                reports[name] = dict(file=dest.name, rows=count, sha256=report_hash)
                if name == "cowdiff":
                    reports[name]["status"] = CoWDiffStatus(raw)
                    print(f"[DATA] CoWDiff status {reports[name]['status']}")
            print(f"[PASS] {plugin}  {count} rows  {elapsed:.1f}s  {dest}", flush=True)
        if args.case_pid is not None:
            SaveCase(args, system, image, digest, reports, env)
        completed.append(system)
    if not completed:
        print("[SMOKE ONLY] Tests and discovery passed. No memory images were evaluated.")
    elif args.bench_only:
        print("[PASS] YARA comparisons for " + ", ".join(completed) + ". Dashboards skipped (--bench-only).")
    else:
        if not args.benchmark_multiplier:
            print("[SKIP] YARA and parity checks. Enable --benchmark-multiplier to run these checks.")
        print("[PASS] Generated dashboards for " + ", ".join(completed))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"[FAIL] {exc}")
