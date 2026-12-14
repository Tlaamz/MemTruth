"""Check one offline CoWDiff control against its strict rerun. Print aggregates only."""
import argparse
from collections import Counter
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

if __package__:
    from .verify import ImageDigest, VolatilityEnv
else:
    from verify import ImageDigest, VolatilityEnv

ROOT = Path(__file__).resolve().parents[1]
LAB = ("deb12-6.1.190-default", "deb12-6.6.162-default")
RESULTS = ROOT / "docs/data/Control-Results.json"
COHORT = "winCI-cohort"
PIDS = {"winCI": 3952, "linCI": 1, "win11": 3244, "cs2": 3248}
COVERAGE = ("selected_tasks", "unreadable_roots", "mapping_read_errors",
            "missing_mapping_references", "unreadable_walks", "missing_reference_pages",
            "same_frame_pages", "shared_mapping_pages", "withheld_pages",
            "unreadable_pairs", "compared_pairs")


@lru_cache(maxsize=1)
def cohort_inputs():
    """Read the predeclared study inputs. No image is selected by a reported hit."""
    return json.loads(RESULTS.read_bytes())["cohorts"]


def all_linux_tasks(case):
    return case.endswith("-cohort") and cohort_inputs()[case]["system"] == "linux"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def expected_digest(case):
    docs = ROOT / "docs" / "data"
    if case.endswith("-cohort"):
        return cohort_inputs()[case]["sha256"]
    if case in LAB:
        data = json.loads((docs / "Linux-Inputs.json").read_bytes())
        return next(r["sha256"] for r in data["images"] if r["name"] == case)
    if case == "win11":
        data = json.loads((docs / "Windows-11-Results.json").read_bytes())
        return data["local_sha256"]["Win11Dump.mem"]
    data = json.loads((docs / "EVIDENCE.json").read_bytes())
    return data["inputs"][case]["sha256"]


def select_pids(case, rows):
    require(isinstance(rows, list) and all(isinstance(r, dict) for r in rows), "Invalid pslist")
    if case in LAB:
        rows = [r for r in rows if r["COMM"] == "systemd" or r["COMM"].startswith("systemd-")]
    if case.endswith("-cohort") and not all_linux_tasks(case):
        rows = [r for r in rows if r["PID"] != 0]
    pids = [r["PID"] for r in rows]
    require(all(type(pid) is int and pid > 0 for pid in pids), "Invalid process ID")
    require(len(set(pids)) == len(pids), "Repeated process ID")
    if case in LAB:
        require(1 in pids, "Missing init task")
    elif case.endswith("-cohort"):
        require(len(pids) > 1, "Incomplete process list")
        if all_linux_tasks(case):
            require(1 in pids, "Missing init task")
        elif case == COHORT:
            require(PIDS["winCI"] in pids, "Missing Foundation example PID")
    else:
        require(pids == [PIDS[case]], "Expected PID missing or extra PID")
    return sorted(pids)


def parse_report(report, pids, strict, *, pid_filter=True):
    require(isinstance(report, dict) and isinstance(report.get("interpretation"), dict), "No diagnostics")
    rows = report["records"]
    meta = report["interpretation"]
    counts = meta["counts"]
    require(meta["report"] == "cowdiff", "Expected a CoWDiff report")
    require(meta["options"]["pid_filter"] is pid_filter and meta["options"]["include_smear"] is False
            and meta["options"]["unbacked_only"] is strict, "Unexpected scan options")
    for key in (*COVERAGE, "cli_filtered_rows", "target_filtered_hunks", "emitted_rows"):
        require(type(counts[key]) is int and counts[key] >= 0, "Invalid count: " + key)
    require(counts["selected_tasks"] == len(pids) and not counts["cli_filtered_rows"],
            "Different task selection or renderer filtering")
    require(isinstance(rows, list) and type(report["record_count"]) is int
            and len(rows) == report["record_count"] == counts["emitted_rows"], "Row count mismatch")
    for row in rows:
        require(type(row["PID"]) is int and row["PID"] in pids, "Unexpected PID")
        require(type(row["PatchVA"]) is int and row["PatchVA"] >= 0, "Invalid address")
        require(type(row["BytesChanged"]) is int and 0 < row["BytesChanged"] <= 4096, "Invalid hunk")
        require(row["TargetKind"] in ("anonymous", "private", "file_mapping", "unknown", "unmapped"),
                "Unknown target label")
        require(row["Verdict"] == "TRUE_COW_MODIFICATION", "Unexpected verdict")
    if rows or counts["target_filtered_hunks"]:
        require(counts["compared_pairs"] > 0, "Hunks without a compared pair")
        status = "rows_reported" if rows else "filtered"
    else:
        status = "no_difference_observed" if counts["compared_pairs"] else "insufficient_evidence"
    require(meta["status"] == status, "Unexpected interpretation")
    return rows, counts, status


def score(case, pids, default, strict):
    require(pids and len(pids) == len(set(pids)), "Invalid PID selection")
    filtered_pids = not all_linux_tasks(case)
    rows, counts, status = parse_report(default, pids, False, pid_filter=filtered_pids)
    kept, filtered, strict_status = parse_report(strict, pids, True, pid_filter=filtered_pids)
    require(all(counts[key] == filtered[key] for key in COVERAGE), "Page coverage changed")
    require(counts["target_filtered_hunks"] == 0, "Default scan applied target filtering")
    expected = [r for r in rows if r["TargetKind"] in ("private", "anonymous")]

    def bag(items):
        return Counter(json.dumps(r, sort_keys=True) for r in items)

    require(bag(expected) == bag(kept), "Strict rows differ from the expected multiset")
    require(filtered["target_filtered_hunks"] == len(rows) - len(kept), "Incorrect removal count")
    selection = pids
    if case.endswith("-cohort"):
        selection = "all pslist tasks" if not filtered_pids else "all positive pslist PIDs"
    return {"case": case, "pids": selection,
            "coverage": {k: counts[k] for k in COVERAGE},
            "default_tasks_with_rows": len({r["PID"] for r in rows}),
            "strict_tasks_with_rows": len({r["PID"] for r in kept}),
            "default_rows": len(rows), "strict_rows": len(kept), "default_status": status,
            "strict_status": strict_status, "targets": dict(Counter(r["TargetKind"] for r in rows)),
            "default_changed_bytes": sum(r["BytesChanged"] for r in rows),
            "strict_changed_bytes": sum(r["BytesChanged"] for r in kept)}


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail on a change from the published case")
    parser.add_argument("--case", required=True, choices=(*LAB, *cohort_inputs(), *PIDS))
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--vol-py", type=Path, default=ROOT / "tools/vol_cli.py",
                        help="Use a checkout's vol.py instead of the installed Volatility package")
    parser.add_argument("--cache-path", required=True, type=Path)
    parser.add_argument("--symbols", type=Path)
    args = parser.parse_args(argv)
    args.vol_py = args.vol_py.resolve()
    if not args.vol_py.is_file():
        parser.error(f"File not found: {args.vol_py}")
    return args


def main():
    args = arguments()
    digest = ImageDigest(args.image)
    require(digest == expected_digest(args.case), "Image SHA-256 mismatch")
    args.cache_path.mkdir(parents=True, exist_ok=True)
    env = VolatilityEnv(args.vol_py)
    env.update(PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    env.pop("VOLATILITY3_DIR", None)
    cli = [sys.executable, "-B", str(args.vol_py), "--offline", "-q",
           "--cache-path", str(args.cache_path.resolve())]
    if args.symbols:
        cli += ["-s", str(args.symbols.resolve())]
    cli += ["-f", str(args.image.resolve())]

    def run(command):
        result = subprocess.run(cli + command, capture_output=True, env=env)
        require(not result.returncode and not re.search(rb"\b(ERROR|CRITICAL|WARNING)\b|Traceback", result.stderr),
                "Volatility reported a diagnostic. Check the framework, symbols and image.")
        return json.loads(result.stdout)

    case = args.case
    system = "linux" if case in LAB or case == "linCI" or all_linux_tasks(case) else "windows"
    query = ["--pid", str(PIDS[case])] if case in PIDS else []
    pids = select_pids(case, run(["-r", "json", system + ".pslist"] + query))
    command = ["-p", str(ROOT), "-r", "memtruth_json", f"memtruth.{system}.cowdiff"]
    if not all_linux_tasks(case):
        command += ["--pid", *map(str, pids)]
    report = score(args.case, pids, run(command), run(command + ["--unbacked-only"]))
    require(ImageDigest(args.image) == digest, "Image changed during check")
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.check:
        reference = json.loads(RESULTS.read_bytes())
        if case in reference["cohorts"]:
            wanted = reference["cohorts"][case].get("selection_sha256")
            if wanted:
                key = json.dumps(pids) if all_linux_tasks(case) else " ".join(map(str, pids))
                require(hashlib.sha256(key.encode("ascii")).hexdigest() == wanted, "PID set changed")
        matching = [item for item in reference["cases"] if item["case"] == args.case]
        require(matching == [report], f"{args.case} differs from the published reference")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, TypeError, ValueError, OSError) as exc:
        sys.exit(f"Control failed: {exc}")
