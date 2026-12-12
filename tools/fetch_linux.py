"""Fetch public lab data explicitly. Never overwrite an existing image or symbol."""
import argparse
import json
import lzma
from pathlib import Path
import shutil
import tempfile
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]


def verified(path, sha, limit, source):
    from compare_linux import digest
    if path.exists():
        if path.is_file() and not path.is_symlink() and digest(path) == sha:
            print("Verified existing", path.name)
            return
        raise ValueError(f"Existing path does not match the manifest: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        temp = Path(folder) / "part"
        with source() as stream, temp.open("xb") as dst:
            while chunk := stream.read(1024 * 1024):
                if dst.tell() + len(chunk) > limit:
                    raise ValueError(f"Source exceeds size limit: {path.name}")
                dst.write(chunk)
        if digest(temp) != sha:
            raise ValueError(f"Checksum mismatch: {path.name}")
        # Keep an existing result even if another process created it mid-transfer.
        path.hardlink_to(temp)
    print("Verified new", path.name)


def fetch(path, url, sha, limit):
    if not url.startswith(("https://github.com/danitzhaki/linux-altview-samples/releases/download/v1.0/",
                           "https://raw.githubusercontent.com/danitzhaki/linux-altview-samples/")):
        raise ValueError("Unexpected data provider")
    verified(path, sha, limit, lambda: urlopen(url, timeout=90))


def filename(entry):
    name = entry["name"]
    if not name or any(ch in name for ch in "/\\:") or name in (".", ".."):
        raise ValueError("Expected a single local filename")
    return name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, required=True, help="Local folder on NTFS or another hard-link capable volume")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--only", help="One image stem, for example deb12-6.6.162-default")
    group.add_argument("--all", action="store_true", help="Download all six images (allow about 14 GiB free)")
    args = parser.parse_args()
    manifest = json.loads((ROOT / "docs" / "data" / "Linux-Inputs.json").read_bytes())
    chosen = [row for row in manifest["images"] if args.all or row["name"] == args.only]
    if not chosen:
        parser.error("Unknown image name")
    root = args.images.resolve()
    root.mkdir(parents=True, exist_ok=True)
    for symbol in manifest["symbols"]:
        fetch(root / "symbols" / "linux" / filename(symbol), symbol["url"], symbol["sha256"], 8 * 1024**2)
    for row in chosen:
        elf = root / (filename(row) + ".elf")
        archive = elf.with_suffix(".elf.xz")
        if not elf.exists() and shutil.disk_usage(root).free < row["bytes"] + 300 * 1024**2:
            raise OSError("Not enough free space for " + elf.name)
        fetch(archive, row["url"], row["compressed_sha256"], 256 * 1024**2)
        verified(elf, row["sha256"], row["bytes"], lambda: lzma.open(archive))


if __name__ == "__main__":
    main()

