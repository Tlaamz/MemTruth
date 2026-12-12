"""Prepare one public Foundation sample and its matching symbols for an offline run."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
from urllib.request import urlopen
import zipfile


ROOT = Path(__file__).resolve().parents[1]
WINDOWS = "https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1/"
LINUX = "https://downloads.volatilityfoundation.org/volatility3/"
SAMPLES = {
    "linux": dict(
        key="linCI", base=LINUX + "images/",
        image_digest="910f272e5eeecdbf229e648d7b136a6722a11a5000f3995647364339417dfddd",
        compressed_size=143967523,
        symbols=LINUX + "symbols/linux.zip",
        symbol_size=2980184,
        symbol_digest="58bb7da2ed1e491ce922d04a59881d201e233b5605c9fd5a7f0c08ee528253c6",
        member="linux/Debian_3.2.57-3+deb7u2_3.2.0-4-amd64_x64.json.xz",
        file_digest="c145cf7760899485869ae8981d9498ef950be0cc248f973f7f8eeb5c53a63f61",
    ),
    "windows": dict(
        key="winCI", base=WINDOWS,
        image_digest="b377ecd13bf40c90f59a8c41ffc8bc81166462627a7800ec82a67a73520c7f9d",
        compressed_size=693221397,
        symbols=WINDOWS + "symbols_win-10_19041-2025_03.zip",
        symbol_size=789065,
        symbol_digest="abd6500fba6a59c9a7c21f2c4b8a4d7edc2da417ec3161311a19a0e0beffd94e",
        member="167FE94B5641C005AC3036212A01F8DC-1.json",
        file_digest="17fcda47d3dc232b1ef4a56e255c737f57954191d54ec301acd348096b92c5ce",
    ),
}


def checked_copy(stream, target, size, expected):
    sha = hashlib.sha256()
    total = 0
    with target.open("xb") as out:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            total += len(chunk)
            if total > size:
                raise ValueError(f"{target.name} exceeds its published length")
            sha.update(chunk)
            out.write(chunk)
    if total != size or sha.hexdigest() != expected:
        raise ValueError(f"{target.name} differs from the pinned sample. Check the source and version.")
    print(f"[PASS] {target.name}  {expected}", flush=True)


def prepare(system, archives, destination):
    if destination.exists():
        raise FileExistsError(f"Choose a new output directory. Preserved {destination}")
    spec = SAMPLES[system]
    image = json.loads((ROOT / "docs/data/EVIDENCE.json").read_bytes())["inputs"][spec["key"]]
    destination.parent.mkdir(parents=True, exist_ok=True)
    needed = image["size"] + spec["compressed_size"] + spec["symbol_size"] + 16 * 1024**2
    if shutil.disk_usage(destination.parent).free < needed:
        raise OSError(f"Need at least {needed:,} bytes of temporary free space")
    with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
        work = Path(directory)
        export = work / "ready"
        export.mkdir()

        def obtain(url, size, digest):
            target = work / url.rsplit("/", 1)[1]
            stream = (archives / target.name).open("rb") if archives else urlopen(url, timeout=90)
            with stream:
                checked_copy(stream, target, size, digest)
            return target

        sym = obtain(spec["symbols"], spec["symbol_size"], spec["symbol_digest"])
        with zipfile.ZipFile(sym) as archive:
            info = archive.getinfo(spec["member"])
            subdir = "windows/ntkrnlmp.pdb" if system == "windows" else "linux"
            output = export / "symbols" / subdir / Path(info.filename).name
            output.parent.mkdir(parents=True)
            with archive.open(info) as stream:
                checked_copy(stream, output, info.file_size, spec["file_digest"])
        compressed = obtain(spec["base"] + image["file"] + ".gz",
                            spec["compressed_size"], spec["image_digest"])
        with gzip.open(compressed, "rb") as stream:
            checked_copy(stream, export / image["file"], image["size"], image["sha256"])
        export.rename(destination)
    print(f"[READY] Image in {destination}. Pass {destination / 'symbols'} as the symbol root.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("system", choices=SAMPLES)
    cli.add_argument("--out", type=Path, required=True, help="New directory for the image and symbols")
    source = cli.add_mutually_exclusive_group(required=True)
    source.add_argument("--archives", type=Path, help="Use a local directory with both archives, offline")
    source.add_argument("--download", action="store_true", help="Fetch both archives from the Foundation")
    args = cli.parse_args()
    prepare(args.system, args.archives, args.out)


if __name__ == "__main__":
    try:
        main()
    except (OSError, EOFError, KeyError, ValueError, zipfile.BadZipFile) as exc:
        sys.exit(f"[FAIL] {exc}")

