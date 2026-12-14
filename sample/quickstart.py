"""Reproduce one public comparison. For your own image see the case guide in docs/USAGE.md. Downloads require --download."""
import argparse
from contextlib import contextmanager
import json
from importlib.metadata import version
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Event, Thread
from time import monotonic
import zipfile

if not __name__.startswith("volatility3.plugins"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tools import prepare_sample
    from tools.verify import CheckHits, ImageDigest, MODES, ReferenceImage, ROOT


@contextmanager
def progress(task):
    """Give feedback even while a download or a cold symbol lookup is quiet."""
    done = Event()
    started = monotonic()

    def update():
        while not done.wait(15):
            print(f"{task} ({monotonic() - started:.0f}s elapsed)", flush=True)

    timer = Thread(target=update, daemon=True)
    timer.start()
    try:
        yield
    finally:
        done.set()
        timer.join()


def inputs(system, folder, archives, download):
    spec = prepare_sample.SAMPLES[system]
    sample = ReferenceImage(system)
    image = folder / sample["file"]
    subdir = "windows/ntkrnlmp.pdb" if system == "windows" else "linux"
    symbol = folder / "symbols" / subdir / Path(spec["member"]).name
    if not folder.exists():
        if system == "windows" and archives is None and not download:
            bundled = ROOT.parent / "Rule-5-Windows"
            if bundled.is_dir():
                archives = bundled
        if not archives and not download:
            raise ValueError("No local sample. Run again with --archives DIR or --download.")
        print(f"Preparing the sample from {archives or 'the Volatility Foundation'}.", flush=True)
        try:
            with progress("Preparing the sample"):
                prepare_sample.prepare(system, archives, folder)
        except FileNotFoundError as exc:
            if not archives:
                raise
            raise ValueError(f"Missing {exc.filename}. Check --archives DIR or use --download.") from exc
    else:
        print(f"Reusing {folder} offline. The verifier will check the image SHA-256.", flush=True)
    # The verifier hashes the image before running pslist or a scan.
    for path in (image, symbol):
        if not path.is_file():
            raise ValueError(f"Incomplete sample. Missing {path}. Use --work with a new directory.")
    if ImageDigest(symbol) != spec["file_digest"]:
        raise ValueError(f"Found unexpected symbols in {symbol}. Use --work with a new directory.")
    return image


def run_checks(cmd, log, system):
    total = len(MODES[system])
    print(f"Running tests and {total} offline scans. Log saved to {log}", flush=True)
    completed = 0
    with log.open("xb") as stream, progress("Running offline checks"):
        with subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
            for line in process.stdout:
                stream.write(line)
                stream.flush()
                if line.startswith(b"[DATA] ") and b" exact_matches=" in line:
                    completed += 1
                    print(f"Scan {completed} of {total} complete.", flush=True)
    lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
    if process.returncode:
        reason = next((line[7:] for line in lines if line.startswith("[FAIL] ")),
                      f"Verifier exited with code {process.returncode}.")
        raise ValueError(f"{reason}\nSee {log} for details.")
    if any(line.startswith("[NOTICE]") for line in lines):
        print("[NOTICE] Review the framework warnings in run.log.")


def summarize(output, system):
    audit = json.loads((output / f"{system}-audit.json").read_bytes())
    pid = audit["pid"]
    def offsets(mode):
        raw = (output / f"{system}_{pid}_{mode}.json").read_bytes()
        return CheckHits(raw, pid, audit["query"])[1]
    stock, enhanced = offsets("stock"), offsets("default")
    added, lost = enhanced - stock, stock - enhanced
    if lost or not added or audit["matches"] != len(added):
        raise ValueError("The scan and the physical audit disagree.")
    print(f"[PASS] {system} PID {pid} | {audit['query']!r}")
    print(f"Stock {len(stock)}   MemTruth {len(enhanced)}   Retained {len(stock & enhanced)}   "
          f"Added {len(added)}   Lost {len(lost)}")
    print(f"Opt-out JSON matched stock byte for byte. Physical reads confirmed {len(added)} added "
          f"matches. Virtual pages checked {audit['pages']}.")
    print("Frame contents alone cannot establish process ownership.")
    print(f"Open {output / (system + '-audit.json')} for the addresses. See run.log for all checks.")


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    source = cli.add_mutually_exclusive_group()
    source.add_argument("--download", action="store_true", help="Fetch missing public archives once")
    source.add_argument("--archives", type=Path, help="Use local gzip and symbol ZIP files")
    cli.add_argument("--windows", action="store_true", help="Use Windows 10. Without an archive option, look for Rule-5-Windows beside MemTruth")
    cli.add_argument("--work", type=Path, help="Sample directory. Defaults to ci (Debian) or ci-win (Windows) beside MemTruth")
    cli.add_argument("--vol-py", type=Path, help="Use a specific Volatility checkout instead of the installed package")
    args = cli.parse_args(argv)
    system, flag = ("windows", "win") if args.windows else ("linux", "linux")
    folder = (args.work or ROOT.parent / ("ci-win" if args.windows else "ci")).resolve()
    vol = (args.vol_py or ROOT / "tools/vol_cli.py").resolve()
    if not vol.is_file():
        cli.error(f"Missing Volatility launcher at {vol}")
    if args.vol_py:
        sys.path.insert(0, str(vol.parent))
    try:
        import capstone
        import yara
        import volatility3.cli
        from volatility3.framework import constants
    except (ImportError, OSError) as exc:
        install = f'"{sys.executable}" -m pip install -r "{ROOT / "requirements.txt"}"'
        raise ValueError(f"{exc}. Install the dependencies with {install}") from exc
    print(f"Volatility {constants.PACKAGE_VERSION} | Python {sys.version.split()[0]} | "
          f"YARA {yara.__version__} | Capstone package {version('capstone')}", flush=True)
    image = inputs(system, folder, args.archives, args.download)
    run = Path(tempfile.mkdtemp(dir=folder, prefix="run-"))
    log = run / "run.log"
    out = run / "results"
    cmd = [sys.executable, "-B", "-u", str(ROOT / "tools/verify.py"), "--vol-py", str(vol),
           "--offline", "--foundation-ci", "--audit-pages", "--bench-only",
           "--vol-cache", str(folder / "cache"), f"--{flag}-dump", str(image),
           f"--{flag}-sym-dir", str(folder / "symbols"), "--out-dir", str(out)]
    run_checks(cmd, log, system)
    summarize(out, system)


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, EOFError, ValueError, zipfile.BadZipFile) as exc:
        sys.exit(f"[FAIL] {exc}")
