"""Check output values, address retention and page-cache bytes for the Linux lab."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct

LITERALS = {"$version": b"GLIBC_2.", "$soname": b"libc.so.6", "$start": b"__libc_start_main",
            "$negative": b"MemTruth.Negative.0a64b035375e43f8"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode(raw):
    hits = set()
    rows = json.loads(raw)
    require(isinstance(rows, list) and rows, "Expected a nonempty array of hits")
    for row in rows:
        name, va = row["Component"], row["Offset"]
        require(row["Rule"] == "MemTruthPublicStrings" and name in LITERALS, "Unexpected marker")
        require(type(row["PID"]) is int and row["PID"] == 1, "Wrong PID")
        require(type(va) is int and va >= 0 and (name, va) not in hits, "Invalid or repeated address")
        require(bytes.fromhex(row["Value"]) == LITERALS[name], "Returned bytes differ from search")
        require(name != "$negative", "Negative control returned a hit")
        hits.add((name, va))
    return hits


def segments(f):
    # Read the ELF64 PT_LOAD physical ranges without importing Volatility.
    header = f.read(64)
    require(header[:6] == b"\x7fELF\x02\x01", "Expected little-endian ELF64")
    pos = struct.unpack_from("<Q", header, 32)[0]
    stride, count = struct.unpack_from("<HH", header, 54)
    require(stride >= 56 and 0 < count < 65535, "Unsupported ELF segment layout")
    table = []
    for index in range(count):
        f.seek(pos + index * stride)
        kind, _, off, _, pa, size = struct.unpack("<IIQQQQ", f.read(40))
        if kind == 1 and size:
            table.append((pa, pa + size, off))
    require(table, "No file-backed load segments")
    return table


def read_literal(f, table, pfns, va, expected):
    part = 0
    while part < len(expected):
        page = va & ~4095
        require(page in pfns, "No recorded frame for at least one byte")
        pa = (pfns[page] << 12) + (va - page)
        size = min(len(expected) - part, 4096 - (va - page))
        locations = [start + pa - base for base, end, start in table if base <= pa and pa + size <= end]
        require(len(locations) == 1, "Unmapped or ambiguous physical address")
        f.seek(locations[0])
        require(f.read(size) == expected[part:part + size], "Physical bytes differ")
        part += size
        va += size


def score(case, image):
    stock = (case / "stock.json").read_bytes()
    require(stock == (case / "off.json").read_bytes(), "Opt-out differs from stock")
    initial, final = decode(stock), decode((case / "default.json").read_bytes())
    extra = final - initial
    pfns = {}
    for line in (case / "pages.jsonl").read_bytes().splitlines():
        row = json.loads(line)
        require(row["pid"] == 1 and row["os"] == "Linux", "Unexpected process log")
        if row["provenance"] == "xarray_cache":
            page = int(row["va_page"], 16)
            require(page not in pfns and not page % 4096, "Repeated or unaligned provenance")
            pfns[page] = int(row["resolved_pfn"], 16)
    with image.open("rb") as f:
        table = segments(f)
        for name, va in sorted(extra):
            read_literal(f, table, pfns, va, LITERALS[name])
    metrics = {row["Metric"]: row for row in json.loads((case / "observability.json").read_bytes())}
    sample = metrics["Sampled virtual pages"]
    match = re.match(r"Baseline (\d+), enhanced (\d+)\.", sample["Evidence / Detail"])
    require(match, "Unknown observability format")
    base, enhanced = map(int, match.groups())
    total = int(sample["Value"])
    require(0 <= base <= total and 0 <= enhanced <= total and total, "Invalid denominator")

    def summarize(hits):
        counts = Counter(key for key, _ in hits)
        canonical = "".join(f"{k} {va:x}\n" for k, va in sorted(hits)).encode("ascii")
        return dict(exact=len(hits), by_marker={k: counts[k] for k in LITERALS},
                    addresses_sha256=hashlib.sha256(canonical).hexdigest())

    return dict(image=image.name, pid=1, stock=summarize(initial), default=summarize(final),
                opt_out_byte_identical=True, added=len(extra), physical_checked=len(extra),
                lost=len(initial - final), fallback_pages=len(pfns),
                sampled_exec=dict(total=total, baseline=base, enhanced=enhanced))

