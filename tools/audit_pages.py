"""Direct byte checks for the two SHA-256-pinned Foundation samples.

All coordinates are supplied by the benchmark and its log. No framework
translation is used to read the selected physical frames.
"""
import hashlib
import json
import os
import struct


PAGE = 4096
# Hash sorted decimal offsets in JSON using the default Python separators.
# Recorded before the audit option was added, against Volatility 3 v2.28.2.
REFERENCE = {
    "linux": (
        "8c93c012a529d7b22fdb902e35a2cb17c84ff4cec57d31455b1c2062918721ac",
        "b7caaf8b11130b505f9edda8867aa72d9a6ad40e43f8dc9ce21f6d1f53aab0eb",
    ),
    "windows": (
        "8547d2dcc04b044d1ffc2e19bf028ae392767a2566b4c2a41738bee516ccaaa2",
        "6cfa67fe0fa8c3c3a9b3b09463f0304e0a8711c0cabd31be5f405e3d5ecf0f34",
    ),
}


def check_offsets(system, matches):
    digests = {}
    for mode, offsets in matches.items():
        payload = json.dumps(sorted(offsets)).encode("ascii")
        digests[mode] = hashlib.sha256(payload).hexdigest()
        expected = REFERENCE[system][int(mode in ("default", "heal"))]
        if digests[mode] != expected:
            raise ValueError(f"{system} {mode}: offsets changed relative to the pinned scan")
    return digests


def file_offset(stream, system):
    length = stream.seek(0, os.SEEK_END)
    if system == "linux":
        def raw(pfn):
            if not 0 <= pfn < length // PAGE:
                raise ValueError("PFN outside the raw file")
            return pfn * PAGE
        return raw

    if system != "windows":
        raise ValueError("Unknown reference format")
    stream.seek(8192)
    header = stream.read(56)
    if len(header) != 56 or header[:8] != b"FDMPDUMP":
        raise ValueError("Expected a Windows bitmap dump")
    start, present, bits = struct.unpack_from("<QQQ", header, 32)
    size = (bits + 7) // 8
    if not 0 < present <= bits or not stream.tell() + size <= start <= length - present * PAGE:
        raise ValueError("Invalid page bitmap bounds")
    bitmap = int.from_bytes(stream.read(size), "little")
    if bitmap.bit_length() > bits or bitmap.bit_count() != present:
        raise ValueError("Inconsistent page bitmap")

    def location(pfn):
        if not 0 <= pfn < bits or not (bitmap >> pfn) & 1:
            raise ValueError("Logged PFN absent from bitmap dump")
        return start + (bitmap & ((1 << pfn) - 1)).bit_count() * PAGE
    return location


def trace(image, system, pid, added, literal, records):
    """Require one unambiguous logged mapping per page used by an added match."""
    query = literal.encode("ascii")
    pages = {(va + i) & -PAGE for va in added for i in range(len(query))}
    chosen = {}
    for line in records:
        row = json.loads(line)
        if row["pid"] != pid or row["os"].lower() != system:
            continue
        page = int(row["va_page"], 16)
        if page in pages:
            if page in chosen or row["resolved_pfn"] is None:
                raise ValueError(f"Ambiguous or refused page {page:#x}")
            chosen[page] = row
    missing = pages - chosen.keys()
    if missing:
        raise ValueError(f"Missing provenance for {min(missing):#x}")
    if len({r["layer"] for r in chosen.values()}) > 1:
        raise ValueError("Expected a single process layer")
    results = []
    with image.open("rb") as stream:
        translate = file_offset(stream, system)
        for va in sorted(added):
            parts = []
            index = 0
            while index < len(query):
                page, displacement = divmod(va + index, PAGE)
                row = chosen[page * PAGE]
                pfn = int(row["resolved_pfn"], 16)
                pos = translate(pfn) + displacement
                size = min(len(query) - index, PAGE - displacement)
                stream.seek(pos)
                if stream.read(size) != query[index:index + size]:
                    raise ValueError(f"Physical bytes differ at file offset {pos:#x}")
                parts.append(dict(page=hex(page * PAGE), pfn=hex(pfn), file_offset=hex(pos),
                                  bytes=size, source=row["provenance"]))
                index += size
            results.append(dict(address=hex(va), parts=parts))
    return dict(matches=len(added), pages=len(pages), traces=results)


def audit(image, system, pid, matches, literal, log, output):
    digests = check_offsets(system, matches)
    added = matches["default"] - matches["stock"]
    with log.open("rb") as records:
        result = trace(image, system, pid, added, literal, records)
    result.update(system=system, pid=pid, query=literal, offset_sha256=digests,
                  scope="New default hits. A physical read confirms content at the logged frame only.")
    with output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    return result

