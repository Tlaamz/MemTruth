"""Check additional Foundation Windows marker pages against stock mappings in other processes."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

if __package__:
    from .held_windows import Check, DEFAULT_PID, LoadWindows, PAGE, ROOT
    from .peer_check import classify, ledger_digest
else:
    from held_windows import Check, DEFAULT_PID, LoadWindows, PAGE, ROOT
    from peer_check import classify, ledger_digest


MARKER = b"This program cannot be run"


def section(vad, wanted=None):
    """Identify the first page of the same section object, without using names."""
    if vad.get_private_memory() or not vad.has_member("Subsection"):
        return None
    sub = vad.Subsection
    if not int(sub) or (wanted is not None and int(sub) not in wanted):
        return None
    first = int(sub.SubsectionBase)
    area = sub.ControlArea
    if not first or first != int(vad.FirstPrototypePte) or int(sub.StartingSector) != 0:
        return None
    if not int(area) or not int(area.u.Flags.File):
        return None
    return int(sub), int(area), first, int(area.u.Flags.Image)


def baseline(proc, layer, physical, kernel, pages):
    from volatility3.framework import constants, exceptions
    from volatility3.plugins.windows.pslist import PsList

    Check(not any(m.startswith("memtruth.") for m in sys.modules), "MemTruth loaded in stock worker")
    targets, wanted = {}, defaultdict(list)
    wanted_pages = set(pages)
    for vad in proc.get_vad_root().traverse():
        va = vad.get_start()
        if va not in wanted_pages:
            continue
        Check(va not in targets, "Repeated VAD base")
        try:
            layer._translate(va)
        except exceptions.PagedInvalidAddressException:
            pass
        else:
            raise ValueError("Stock already translates the target")
        key = section(vad)
        Check(key is not None, "Target lacks a file section at offset zero")
        targets[va] = dict(image=key[-1], peers=[])
        wanted[key].append(va)
    Check(targets.keys() == wanted_pages, "Missing section base")

    subs = {k[0] for k in wanted}
    ctx = proc._context
    counts = Counter()
    seen = {int(layer.config["page_map_offset"]) & ~0xfff}
    for other in PsList.list_processes(ctx, kernel):
        root = int(other.Pcb.DirectoryTableBase) & ~0xfff
        if not root or root in seen or int(other.UniqueProcessId) == DEFAULT_PID:
            continue
        seen.add(root)
        counts["other_address_spaces"] += 1
        peer = None
        for vad in other.get_vad_root().traverse():
            key = section(vad, subs)
            if key not in wanted:
                continue
            if peer is None:
                peer = ctx.layers[other.add_process_layer()]
                Check(not getattr(peer, "_memtruth_unblind_wrapped", False), "Unexpected peer layer")
                Check((int(peer.config["page_map_offset"]) & ~0xfff) == root, "Unexpected peer DTB")
            va = vad.get_start()
            try:
                entry, position = peer._translate_entry(va)
            except exceptions.PagedInvalidAddressException:
                counts["no_leaf"] += 1
                continue
            if not entry & 1 or position != 11:
                counts["not_present_4k"] += 1
                continue
            pa, size, name = peer._translate(va)
            Check(size == PAGE and name == physical.name and pa == entry & 0x000FFFFFFFFFF000,
                  "Peer leaf disagrees with stock translation")
            data = physical.read(pa, PAGE, pad=False)
            Check(len(data) == PAGE, "Short peer read")
            observation = [pa // PAGE, hashlib.sha256(data).hexdigest()]
            for target in wanted[key]:
                targets[target]["peers"].append(observation)
            counts["present_4k"] += 1
    Check(not any(m.startswith("memtruth.") for m in sys.modules), "Stock worker imported MemTruth")
    return dict(volatility=constants.PACKAGE_VERSION, targets=targets, counts=counts)


def predict(layer, physical, pages):
    from volatility3.framework.exceptions import PagedInvalidAddressException

    result = {}
    for key, marker_offset in pages.items():
        va = int(key)
        try:
            pa, size, name = layer._translate(va)
        except PagedInvalidAddressException:
            result[key] = None
            continue
        Check(name == physical.name and size == PAGE and pa % PAGE == 0, "Unexpected prediction")
        source = layer.get_memtruth_provenance(va)
        Check(source in ("prototype_l1tf", "subsection_cache"), "Unexpected fallback provenance")
        data = layer.read(va, PAGE, pad=False)
        Check(len(data) == PAGE and data == physical.read(pa, PAGE, pad=False), "Frame bytes differ")
        Check(data[marker_offset:marker_offset + len(MARKER)] == MARKER, "Missing marker at reported offset")
        result[key] = dict(source=source, frame=[pa // PAGE, hashlib.sha256(data).hexdigest()])
    return result


def summarize(stock, predictions):
    targets = stock["targets"]
    Check(targets.keys() == predictions.keys(), "Missing or unexpected prediction")
    outcomes = {"image": Counter(), "other_file": Counter()}
    sources, mixed, frame_hashes = Counter(), [], {}
    for key, target in targets.items():
        prediction = predictions[key]
        frame = None
        if prediction is not None:
            sources[prediction["source"]] += 1
            frame = prediction["frame"]
        label = classify(target["peers"], frame, frame_hashes)
        if label == "peers_disagree":
            peers = target["peers"]
            mixed.append(dict(total=len(peers), matching=peers.count(frame),
                              distinct_digests=len({digest for _, digest in peers})))
        outcomes["image" if target["image"] else "other_file"][label] += 1
    return dict(pid=DEFAULT_PID, volatility=stock["volatility"], added_pages=len(targets),
                predicted=sum(sources.values()), sources=sources, **stock["counts"], outcomes=outcomes,
                disagreements=sorted(mixed, key=lambda r: (r["total"], r["matching"], r["distinct_digests"])))


def marker_pages(stock, default):
    Check(stock < default, "Expected full stock retention and at least one addition")
    pages = {}
    for va in sorted(default - stock):
        base, offset = divmod(va, PAGE)
        Check(offset + len(MARKER) <= PAGE and base * PAGE not in pages,
              "Expected one complete new marker per page")
        pages[base * PAGE] = offset
    return pages


def evaluate(args):
    sys.path.insert(0, str(ROOT))
    from tools.verify import CheckHits, ImageDigest, ReferenceImage

    digest = ImageDigest(args.image)
    Check(digest == ReferenceImage("windows")["sha256"], "Expected the Foundation Windows CI dump")

    def hits(mode, count):
        raw = (args.benchmark / f"windows_{DEFAULT_PID}_{mode}.json").read_bytes()
        total, exact = CheckHits(raw, DEFAULT_PID, MARKER.decode("ascii"))
        Check(total == len(exact) == count, f"Unexpected {mode} marker results")
        return exact

    baseline_hits, default_hits = hits("stock", 49), hits("default", 160)
    if args.check:
        from tools.audit_pages import check_offsets
        check_offsets("windows", {"stock": baseline_hits, "default": default_hits})
    pages = marker_pages(baseline_hits, default_hits)

    def worker(kind, request):
        cmd = [sys.executable, "-B", __file__, "--worker", kind, "--image", args.image]
        if args.symbols:
            cmd.extend(["--symbols", args.symbols])
        result = subprocess.run(cmd, input=json.dumps(request), text=True,
                                stdout=subprocess.PIPE, check=True)
        return json.loads(result.stdout)

    stock = worker("stock", list(pages))
    predictions = worker("fallback", pages)
    Check(ImageDigest(args.image) == digest, "Input image changed")
    canonical = "".join(f"{base + delta:x}\n" for base, delta in pages.items()).encode("ascii")
    report = dict(image_sha256=digest, marker_offsets_sha256=hashlib.sha256(canonical).hexdigest(),
                  ledger_sha256=ledger_digest(stock["targets"], predictions),
                  **summarize(stock, predictions))
    print(json.dumps(report, indent=2))
    if args.ledger:
        with args.ledger.open("x", encoding="utf-8") as out:
            json.dump(dict(summary=report, observations=stock["targets"], predictions=predictions), out)
    if args.check:
        reference = json.loads((ROOT / "docs/data/Windows-Peers.json").read_bytes())
        Check(report == reference, "Report differs from the published Windows peer check")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--image", type=Path, required=True)
    cli.add_argument("--symbols", type=Path, help="Local symbol root containing windows/")
    cli.add_argument("--benchmark", type=Path, help="Foundation benchmark output directory")
    cli.add_argument("--ledger", type=Path, help="New file for private per-page results")
    cli.add_argument("--check", action="store_true", help="Verify the published counts, offsets and per-page digest")
    cli.add_argument("--worker", choices=("stock", "fallback"), help=argparse.SUPPRESS)
    args = cli.parse_args()
    args.pid = DEFAULT_PID
    if args.worker:
        proc, layer, physical, kernel = LoadWindows(args)
        request = json.load(sys.stdin)
        if args.worker == "stock":
            result = baseline(proc, layer, physical, kernel, request)
        else:
            result = predict(layer, physical, request)
        print(json.dumps(result))
    else:
        if not args.benchmark:
            cli.error("--benchmark is required")
        with TemporaryDirectory() as cache:
            os.environ.update(APPDATA=cache, XDG_CACHE_HOME=cache, PYTHONDONTWRITEBYTECODE="1")
            evaluate(args)


if __name__ == "__main__":
    main()
