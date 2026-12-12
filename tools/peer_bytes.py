"""Recheck reported Windows CoWDiff ranges using other processes in two public captures.

Volatility identifies process roots and image sections. A separate x64 page walk reads
the capture directly. Only present 4 KiB entries qualify. The reader does not load MemTruth.
"""
import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
from tempfile import TemporaryDirectory

PAGE = 4096
FRAME = 0x000FFFFFFFFFF000
# Input digests also appear in docs/data/EVIDENCE.json. Only these layouts are supported.
IMAGES = {
    "ef92b50aa2ba2f830e3f816eb55ed8d15b0658fdfff0ab7af8adb68f2c8da460": "winCI",
    "4847e71fad6b5682c552c1195be3eab613b672b8ef604c7b935e73d05ee06115": "cs2",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def page_reader(stream, case):
    """Translate a physical frame to a file slot in the bitmap dump or the raw image."""
    length = stream.seek(0, 2)
    if case == "winCI":
        stream.seek(0)
        require(stream.read(8) == b"PAGEDU64", "Unexpected dump format")
        stream.seek(2 * PAGE)
        header = stream.read(56)
        require(header[:8] == b"FDMPDUMP", "Missing page bitmap")
        first, count, total = struct.unpack_from("<3Q", header, 32)
        size = (total + 7) // 8
        require(0 < count <= total and stream.tell() + size <= first <= length - count * PAGE,
                "Invalid dump bounds")
        bits = stream.read(size)
        prefix = [0]
        for byte in bits:
            prefix.append(prefix[-1] + byte.bit_count())
        require(prefix[-1] == count, "Wrong number of stored pages")

    @lru_cache(maxsize=2048)
    def read(pfn):
        if case == "winCI":
            byte, bit = divmod(pfn, 8)
            if pfn >= total or not bits[byte] & (1 << bit):
                return None
            preceding = prefix[byte] + (bits[byte] & ((1 << bit) - 1)).bit_count()
            pos = first + preceding * PAGE
        else:
            pos = pfn * PAGE
            if pos + PAGE > length:
                return None
        stream.seek(pos)
        data = stream.read(PAGE)
        require(len(data) == PAGE, "Short page read")
        return data

    return read


def walk(read, root, va):
    frame = root >> 12
    for shift in (39, 30, 21, 12):
        table = read(frame)
        if table is None:
            return None
        entry = struct.unpack_from("<Q", table, ((va >> shift) & 511) * 8)[0]
        if not entry & 1 or (shift > 12 and entry & 128):
            return None
        leaf_table, frame = frame, (entry & FRAME) >> 12
    if read(frame) is not None:
        return frame, leaf_table
    return None


def processes(path, symbols):
    import volatility3.plugins
    import volatility3.symbols
    from volatility3 import framework
    from volatility3.framework import automagic, constants, contexts, plugins
    from volatility3.framework.automagic import stacker
    from volatility3.plugins.windows.pslist import PsList

    constants.OFFLINE = True
    if symbols:
        volatility3.symbols.__path__ = [str(symbols.resolve())] + constants.SYMBOL_BASEPATHS
    framework.import_files(volatility3.plugins, True)
    require(not any("memtruth" in key.lower() for key in sys.modules), "Use a clean Volatility installation")
    ctx = contexts.Context()
    ctx.config["automagic.LayerStacker.single_location"] = path.resolve().as_uri()
    steps = automagic.choose_automagic(automagic.available(ctx), PsList)
    ctx.config["automagic.LayerStacker.stackers"] = stacker.choose_os_stackers(PsList)
    plugin = plugins.construct_plugin(ctx, steps, PsList, "plugins", None, None)
    return constants.PACKAGE_VERSION, list(PsList.list_processes(ctx, plugin.config["kernel"]))


def section(proc, va):
    """Follow one VAD tree branch. Match kernel section identity and relative image offset."""
    from volatility3.framework import exceptions
    try:
        node = proc.get_vad_root()
        for _ in range(100):
            node = node.cast("_MMVAD_SHORT")
            start = node.get_start()
            if start <= va <= node.get_end():
                tag = node.get_tag()
                if not tag or not tag.startswith("Vad") or tag in ("VadS", "VadF"):
                    return None
                vad = node.cast("_MMVAD")
                if vad.get_private_memory() or not vad.has_member("Subsection"):
                    return None
                sub = vad.Subsection
                if not int(sub) or not int(sub.ControlArea) or not int(vad.FirstPrototypePte):
                    return None
                flags = sub.ControlArea.u.Flags
                if int(flags.File) and int(flags.Image):
                    return int(sub), int(sub.ControlArea), int(vad.FirstPrototypePte), va - start
                return None
            link = node.get_left_child() if va < start else node.get_right_child()
            if not link:
                return None
            node = link.dereference()
    except exceptions.InvalidAddressException:
        return None
    return None


def mappings(tasks, read, va):
    seen = set()
    found = {}
    for proc in tasks:
        pid = int(proc.UniqueProcessId)
        root = int(proc.Pcb.DirectoryTableBase) & FRAME
        if not root or root in seen:
            continue
        seen.add(root)
        pair = walk(read, root, va)
        if pair is not None:
            key = section(proc, va)
            if key is not None:
                require(pid not in found, "Duplicate PID")
                found[pid] = (key, *pair)
    return found


def majority(found, pid):
    require(pid in found, f"No present target mapping for PID {pid}")
    key, frame, table = found[pid]
    votes = Counter(pfn for other, (identity, pfn, _) in found.items() if other != pid and identity == key)
    require(votes, "No peer at the same image offset")
    reference, count = votes.most_common(1)[0]
    require(count >= 2 and 2 * count > votes.total(), "No peer majority")
    require(reference != frame, "Target already shares the majority frame")
    return frame, table, reference, count, votes.total()


def contiguous(left, right):
    """All changed runs in these controls are contiguous. No gap merging or instruction alignment."""
    require(len(left) == len(right) == PAGE, "Expected complete pages")
    spans = []
    start = None
    for i, (a, b) in enumerate(zip(left, right)):
        if a != b and start is None:
            start = i
        elif a == b and start is not None:
            spans.append((start, i - start))
            start = None
    if start is not None:
        spans.append((start, PAGE - start))
    return spans


def selected_pages(report, case):
    info = report["interpretation"]
    counts = info["counts"]
    require(info["report"] == "cowdiff" and info["status"] == "rows_reported", "Expected CoWDiff rows")
    require(not info["options"]["include_smear"] and not info["options"]["unbacked_only"]
            and not counts["cli_filtered_rows"] and not counts["target_filtered_hunks"],
            "Use the unfiltered default report")
    # These three selections have one or more changed ranges in every compared pair.
    if case == "cs2":
        pid, tasks, pairs, n = 3248, 1, 1, 1
    elif counts["selected_tasks"] == 1:
        pid, tasks, pairs, n = 3952, 1, 1, 1
    else:
        pid, tasks, pairs, n = 3952, 120, 20, 153
    require(counts["selected_tasks"] == tasks and counts["compared_pairs"] == pairs, "Unexpected selection")
    require(report["record_count"] == counts["emitted_rows"] == len(report["records"]) == n,
            "Unexpected row count")
    groups = defaultdict(list)
    for row in report["records"]:
        va = row["PatchVA"]
        require(type(va) is int and 0 < va < 1 << 47 and type(row["PID"]) is int and row["PID"] > 0,
                "Invalid PID or user virtual address")
        require(type(row["BytesChanged"]) is int and 0 < row["BytesChanged"] <= PAGE, "Invalid byte count")
        groups[row["PID"], va & -PAGE].append(row)
    require(len(groups) == pairs and any(p == pid for p, _ in groups), "Unexpected pages or missing PID")
    return groups


def verify_page(read, found, pid, rows):
    frame, table, reference, votes, peers = majority(found, pid)
    actual = contiguous(read(frame), read(reference))
    # Read reported frame and ranges only after choosing the comparison frame.
    expected = sorted((row["PatchVA"] % PAGE, row["BytesChanged"]) for row in rows)
    require(actual == expected, f"Changed ranges differ for PID {pid}")
    for row in rows:
        match = re.search(r"_MMPFN\[(0x[0-9a-f]+)\].*?PteFrame=(0x[0-9a-f]+)", row["OwnershipEvidence"])
        require(match and tuple(int(x, 16) for x in match.groups()) == (frame, table),
                f"Reported process frame or page-table frame differs for PID {pid}")
    return votes, peers, sum(size for _, size in actual)


def check(image, report, symbols):
    code = digest(image)
    require(code in IMAGES, "Expected the uncompressed Foundation Windows 10 or CS2 image")
    case = IMAGES[code]
    groups = selected_pages(json.loads(report.read_bytes()), case)
    version, tasks = processes(image, symbols)
    support = Counter()
    byte_count = 0
    with image.open("rb") as stream:
        read = page_reader(stream, case)
        for va in sorted({page for _, page in groups}):
            found = mappings(tasks, read, va)
            for (pid, page), rows in groups.items():
                if page == va:
                    votes, peers, changed = verify_page(read, found, pid, rows)
                    support[votes, peers] += 1
                    byte_count += changed
    require(digest(image) == code, "Image hash changed during verification")
    require(not any("memtruth" in key.lower() for key in sys.modules), "Unexpected plugin import")
    return dict(image=case, sha256=code, volatility=version, processes=len({p for p, _ in groups}),
                compared_pages=len(groups), exact_ranges=sum(len(rows) for rows in groups.values()),
                changed_bytes=byte_count, peer_support=[
                    dict(same_reference=yes, eligible=total, comparisons=count)
                    for (yes, total), count in sorted(support.items())])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True, help="Unfiltered -r memtruth_json report")
    parser.add_argument("--symbols", type=Path, help="Parent of windows/ containing the matching local ISF")
    args = parser.parse_args()
    with TemporaryDirectory() as cache:
        os.environ.update(APPDATA=cache, XDG_CACHE_HOME=cache, PYTHONDONTWRITEBYTECODE="1")
        result = check(args.image, args.report, args.symbols)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, TypeError, AttributeError) as exc:
        sys.exit(f"[FAIL] {exc}")
