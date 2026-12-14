"""check source hashes or build the public or contest archive."""
import argparse
import hashlib
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
import zipfile


VERSION = "1.2.3"
PREFIX = "MemTruth/"
RELEASE_FILES = tuple(sorted("""
LICENSE
README.md
docs/CONTEST.md
docs/Observability.png
docs/SOURCE.sha256
docs/USAGE.md
docs/README.md
docs/Reading-Reports.md
docs/TECHNICAL_DETAILS.md
docs/data/Control-Results.json
docs/data/EVIDENCE.json
docs/data/Held-Out-Results.json
docs/data/Linux-Inputs.json
docs/data/Linux-Results.json
docs/data/Peer-Results.json
docs/data/Score-Results.json
docs/data/Windows-11-Results.json
docs/data/Windows-Peers.json
docs/validation/Control-Study.md
docs/validation/Develop-Check.md
docs/validation/Held-Out.md
docs/validation/Linux-Extension.md
docs/validation/Peer-Bytes.md
docs/validation/Peer-Checks.md
docs/validation/Score-Checks.md
docs/validation/Upstream-Notes.md
docs/validation/Windows-11.md
docs/validation/Windows-Peers.md
memtruth/__init__.py
memtruth/automagic/__init__.py
memtruth/automagic/unblind.py
memtruth/core/__init__.py
memtruth/core/grading.py
memtruth/core/isf_utils.py
memtruth/core/symbols.py
memtruth/core/types.py
memtruth/linux/__init__.py
memtruth/linux/cowdiff.py
memtruth/linux/mmu_engine.py
memtruth/linux/observability.py
memtruth/linux/smearaudit.py
memtruth/renderers/__init__.py
memtruth/renderers/memtruth_renderers.py
memtruth/windows/__init__.py
memtruth/windows/cowdiff.py
memtruth/windows/mmu_engine.py
memtruth/windows/observability.py
memtruth/windows/smearaudit.py
requirements.txt
sample/README.md
sample/quickstart.py
sample/RESULTS.md
sample/SHA256SUMS
sample/VALIDATION.md
tests/test_audit.py
tests/test_controls.py
tests/test_grading.py
tests/test_linux_evidence.py
tests/test_memtruth.py
tests/test_page_checks.py
tests/test_release.py
tests/test_reporting.py
tests/test_sample_prep.py
tests/test_windows_peers.py
tests/test_workflows.py
tools/Public-Strings.yar
tools/audit_pages.py
tools/check_win11.py
tools/compare_linux.py
tools/fetch_linux.py
tools/held_out.py
tools/held_windows.py
tools/package_release.py
tools/peer_bytes.py
tools/peer_check.py
tools/peer_windows.py
tools/prepare_sample.py
tools/score_controls.py
tools/score_linux.py
tools/verify.ps1
tools/verify.py
tools/vol_cli.py
""".split()))

SOURCE_MANIFEST = "docs/SOURCE.sha256"
SOURCE_FILES = tuple(
    name for name in RELEASE_FILES
    if name in ("requirements.txt", "sample/quickstart.py")
    or (name.startswith(("memtruth/", "tests/")) and name.endswith(".py"))
    or (name.startswith("tools/") and name.endswith((".py", ".ps1", ".yar")))
)


def ReleasePath(root, name):
    path = root / name
    if not path.is_file() or path.resolve() != path:
        raise ValueError(f"Missing or redirected release file: {name}")
    return path


def SourceRows(root):
    for name in SOURCE_FILES:
        digest = hashlib.sha256(ReleasePath(root, name).read_bytes()).hexdigest()
        yield name, f"{digest}  {name}".encode("ascii")


def SourceManifest(root_dir):
    """return entries in sha256sum format."""
    return b"".join(row + b"\n" for _, row in SourceRows(Path(root_dir).resolve()))


def CheckSources(root_dir):
    """compare whole lines so the manifest never selects which paths to open."""
    root = Path(root_dir).resolve()
    rows = ReleasePath(root, SOURCE_MANIFEST).read_bytes().splitlines()
    if len(rows) != len(SOURCE_FILES):
        raise ValueError(f"Expected {len(SOURCE_FILES)} entries in {SOURCE_MANIFEST}, found {len(rows)}")
    recorded = set(rows)
    for name, row in SourceRows(root):
        if row not in recorded:
            raise ValueError(f"Missing or incorrect SHA-256 entry for {name}")
    return len(SOURCE_FILES)


def build_release_zip(root_dir, out_zip, *, include_paper=False):
    files = RELEASE_FILES + (("docs/MemTruth.pdf",) if include_paper else ())
    root = Path(root_dir).resolve()
    out = Path(out_zip).absolute()
    if out.suffix.lower() != ".zip":
        raise ValueError("The destination must be a .zip file")
    for name in files:
        ReleasePath(root, name)
    out.parent.mkdir(parents=True, exist_ok=True)
    # fixed metadata makes repeated builds byte-identical
    with NamedTemporaryFile(dir=out.parent, delete=False) as stream:
        temp = Path(stream.name)
    try:
        with zipfile.ZipFile(temp, "w") as archive:
            for name in files:
                entry = zipfile.ZipInfo(PREFIX + name, date_time=(1980, 1, 1, 0, 0, 0))
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                archive.writestr(entry, (root / name).read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        with zipfile.ZipFile(temp) as archive:
            if archive.testzip() is not None or archive.namelist() != [PREFIX + n for n in files]:
                raise ValueError("Archive verification failed")
        digest = hashlib.sha256(temp.read_bytes()).hexdigest()
        os.replace(temp, out)
    finally:
        temp.unlink(missing_ok=True)
    return len(files), out.stat().st_size, digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="Check distributed source files against docs/SOURCE.sha256 without building a ZIP")
    parser.add_argument("--out", help="Output ZIP path (default: ./dist/MemTruth.zip)")
    parser.add_argument("--include-paper", action="store_true", help="Include the local contest paper from docs/MemTruth.pdf")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    if args.check:
        if args.out is not None or args.include_paper:
            parser.error("--check cannot be combined with --out or --include-paper")
        try:
            count = CheckSources(root)
        except (OSError, ValueError) as exc:
            parser.exit(1, f"[FAIL] {exc}\n")
        print(f"[PASS] {count} source files match {SOURCE_MANIFEST}")
    else:
        out = args.out or "./dist/MemTruth.zip"
        count, size, sha256 = build_release_zip(root, out, include_paper=args.include_paper)
        print(f"Packaged {count} files -> {out} ({size:,} bytes)")
        print(f"SHA-256: {sha256}")
