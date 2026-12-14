"""Repeat the two built-in scans on the PassMark x64 image, without network access."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

if __package__:
    from .verify import ImageDigest, VolatilityEnv
else:
    from verify import ImageDigest, VolatilityEnv

ROOT = Path(__file__).resolve().parents[1]
PID = 3244


def check(condition, message):
    if not condition:
        raise ValueError(message)


def arguments(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--vol-py", type=Path, default=ROOT / "tools/vol_cli.py",
                     help="Use a checkout's vol.py instead of the installed Volatility package")
    for name in ("image", "symbols", "out"):
        cli.add_argument("--" + name, type=Path, required=True)
    cli.add_argument("--cache-path", type=Path)
    args = cli.parse_args(argv)
    args.vol_py = args.vol_py.resolve()
    if not args.vol_py.is_file():
        cli.error(f"File not found: {args.vol_py}")
    return args


def main():
    args = arguments()
    reference = json.loads((ROOT / "docs" / "data" / "Windows-11-Results.json").read_bytes())
    check(ImageDigest(args.image) == reference["local_sha256"]["Win11Dump.mem"],
          "Input SHA-256 mismatch")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    cache = (args.cache_path or out / "cache").resolve()
    cache.mkdir(parents=True, exist_ok=True)
    env = VolatilityEnv(args.vol_py)
    env.update(PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    env.pop("VOLATILITY3_DIR", None)
    cmd = [sys.executable, "-B", str(args.vol_py), "--offline", "-q", "-r", "json",
           "--cache-path", str(cache), "-s", str(args.symbols.resolve()), "-f", str(args.image.resolve())]
    plugin = ["-p", str(ROOT)]
    modes = {"stock": [], "off": plugin + ["--memtruth-no-unblind"],
             "default": plugin, "heal": plugin + ["--memtruth-heal-smear"]}
    literal = "This program cannot be run"
    added = {}
    log = out / "ldr.jsonl"
    for name, expected in reference["scans"].items():
        ldr = name == "windows.malware.ldrmodules"
        args_scan = [name, "--pid", str(PID)] + ([] if ldr else ["--yara-string", literal])
        for mode, flags in modes.items():
            if ldr and mode == "default":
                flags = flags + ["--memtruth-provenance-log", str(log)]
            result = subprocess.run(cmd + flags + args_scan, cwd=out, env=env, capture_output=True, timeout=600)
            (out / f"{name}-{mode}.stderr").write_bytes(result.stderr)
            (out / f"{name}-{mode}.json").write_bytes(result.stdout)
            result.check_returncode()
            check(not any(t in result.stderr for t in (b"ERROR", b"Traceback", b"CRITICAL", b"WARNING")),
                  f"{name} {mode}: inspect stderr")
            rows = json.loads(result.stdout)
            check(all(x["Pid" if ldr else "PID"] == PID for x in rows), "Unexpected process")
            positions = {x["Base" if ldr else "Offset"] for x in rows}
            check(len(positions) == len(rows) == expected[mode]["unique"], "Duplicate or unexpected count")
            if ldr:
                check(sum(x["InLoad"] is True for x in rows) == expected[mode]["inload"], "InLoad count")
            else:
                check(all(bytes.fromhex(x["Value"]) == literal.encode("ascii") for x in rows), "Literal mismatch")
            if mode == "stock":
                raw, stock = result.stdout, positions
            if mode == "off":
                check(raw == result.stdout, "Opt-out changed output")
            if mode == "default":
                added[name] = positions - stock
            digest = hashlib.sha256("".join(f"{v:x}\n" for v in sorted(positions)).encode()).hexdigest()
            check(digest == expected[mode]["addresses_sha256"], "Address set differs from reference")
            print(name, mode, len(positions), "added", len(positions - stock), "lost", len(stock - positions), flush=True)

    bases = added["windows.malware.ldrmodules"]
    check({b + 0x4e for b in bases} == added["windows.vadyarascan"], "Different changes across scans")
    frames = {}
    for line in log.read_bytes().splitlines():
        row = json.loads(line)
        page = int(row["va_page"], 16)
        if row["pid"] == PID and page in bases and row["resolved_pfn"]:
            check(page not in frames, "Ambiguous frame")
            frames[page] = int(row["resolved_pfn"], 16)
    confirmed, pe = 0, 0
    with args.image.open("rb") as f:
        for va, pfn in sorted(frames.items()):
            f.seek(pfn * 4096)
            page = f.read(4096)
            check(len(page) == 4096, "Short page")
            if page[0x4e:].startswith(literal.encode()) and page.startswith(b"MZ"):
                confirmed += 1
                start = struct.unpack_from("<I", page, 0x3C)[0]
                pe += page[start:start + 4] == b"PE\0\0"
    print("Added bases", len(bases), "logged", len(frames), "MZ + literal", confirmed, "PE signature", pe)
    check(confirmed == pe == len(bases), "Physical checks incomplete")


if __name__ == "__main__":
    main()

