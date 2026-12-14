"""Run the supplementary Linux comparison using installed Volatility or a checkout."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import time

if __package__:
    from .score_linux import score
    from .verify import ImageDigest, VolatilityEnv
else:
    from score_linux import score
    from verify import ImageDigest, VolatilityEnv

ROOT = Path(__file__).resolve().parents[1]


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vol-py", type=Path, default=ROOT / "tools/vol_cli.py",
                        help="Use a checkout's vol.py instead of the installed Volatility package")
    parser.add_argument("--images", type=Path, required=True, help="Directory with ELF files and symbols/linux")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cache-path", type=Path, help="Existing local Volatility cache to reuse")
    parser.add_argument("--only", help="One image stem from the manifest")
    args = parser.parse_args(argv)
    args.vol_py = args.vol_py.resolve()
    if not args.vol_py.is_file():
        parser.error(f"File not found: {args.vol_py}")
    return args


def main():
    args = arguments()
    out = args.out.resolve()
    data = args.images.resolve()
    manifest = json.loads((ROOT / "docs" / "data" / "Linux-Inputs.json").read_bytes())
    selected = [r for r in manifest["images"] if args.only in (None, r["name"])]
    if not selected:
        raise SystemExit(f"Unknown image name: {args.only}")
    out.mkdir(parents=True, exist_ok=False)
    cache = (args.cache_path or out / "cache").resolve()
    cache.mkdir(parents=True, exist_ok=True)
    expected = {r["image"]: r for r in json.loads((ROOT / "docs" / "data" / "Linux-Results.json").read_bytes())}
    results = []
    for sym in manifest["symbols"]:
        if ImageDigest(data / "symbols" / "linux" / sym["name"]) != sym["sha256"]:
            raise ValueError("Symbol mismatch: " + sym["name"])
    env = VolatilityEnv(args.vol_py)
    env.update(PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    env.pop("VOLATILITY3_DIR", None)
    cli = [sys.executable, "-B", str(args.vol_py), "-q", "--offline",
           "--cache-path", str(cache), "-s", str(data / "symbols"), "-r", "json"]
    for entry in selected:
        name = entry["name"]
        dump = data / (name + ".elf")
        if ImageDigest(dump) != entry["sha256"]:
            raise ValueError("Image mismatch: " + name)
        case = out / name
        case.mkdir()
        print(name, flush=True)
        plugin = ["-p", str(ROOT)]
        query = ["linux.vmayarascan", "--pid", "1", "--yara-file", str(ROOT / "tools" / "Public-Strings.yar")]
        modes = {"stock": query,
                 "off": plugin + ["--memtruth-no-unblind"] + query,
                 "default": plugin + ["--memtruth-provenance-log", str(case / "pages.jsonl")] + query,
                 "observability": plugin + ["memtruth.linux.observability.Observability", "--pid", "1"]}
        timing = {}
        for key, opts in modes.items():
            start = time.perf_counter()
            proc = subprocess.run(cli + ["-f", str(dump)] + opts, env=env, capture_output=True,
                                  cwd=out, timeout=480)
            timing[key] = round(time.perf_counter() - start, 3)
            (case / (key + ".stderr")).write_bytes(proc.stderr)
            (case / (key + ".json")).write_bytes(proc.stdout)
            proc.check_returncode()
            if any(token in proc.stderr for token in (b"ERROR", b"CRITICAL", b"Traceback", b"WARNING")):
                raise ValueError(f"{name}: inspect {key}.stderr before accepting this run")
            rows = json.loads(proc.stdout)
            if not isinstance(rows, list) or not rows:
                raise ValueError(f"{name}: no data in {key}")
            print(key, len(rows), timing[key], flush=True)
        (case / "seconds.json").write_text(json.dumps(timing, indent=2) + "\n", encoding="utf-8")
        result = score(case, dump)
        results.append(result)
        (out / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        if result != expected[dump.name]:
            raise ValueError(f"{name}: results differ from the release. Compare results.json with Linux-Results.json.")
        print("Verified", dump.name, result["sampled_exec"], flush=True)


if __name__ == "__main__":
    main()
