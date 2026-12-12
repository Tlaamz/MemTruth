"""hide present leaf entries and score pid 1 recovery against stock translations."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
PAGE = 4096


def Check(ok, message):
    if not ok:
        raise ValueError(message)


def LoadLayer(args):
    if (ROOT.parent / "volatility3/volatility3/__init__.py").is_file():
        sys.path.insert(0, str(ROOT.parent / "volatility3"))
    import volatility3.plugins
    import volatility3.symbols
    from volatility3 import framework
    from volatility3.framework import automagic, constants, contexts, plugins
    from volatility3.framework.automagic import stacker
    from volatility3.plugins.linux.pslist import PsList

    constants.OFFLINE = True
    volatility3.symbols.__path__ = [str(args.symbols.resolve())] + constants.SYMBOL_BASEPATHS
    framework.import_files(volatility3.plugins, True)
    enabled = args.worker in ("fallback", "nonzero", "exec_only")
    if enabled:
        sys.path.insert(0, str(ROOT))
        from memtruth.automagic import unblind  # register the release automagic

    ctx = contexts.Context()
    ctx.config["automagic.LayerStacker.single_location"] = args.image.resolve().as_uri()
    if args.worker == "exec_only":
        ctx.config["automagic.MemTruthUnblindAutomagic.memtruth_linux_exec_only"] = True
    auto = automagic.choose_automagic(automagic.available(ctx), PsList)
    ctx.config["automagic.LayerStacker.stackers"] = stacker.choose_os_stackers(PsList)
    plugin = plugins.construct_plugin(ctx, auto, PsList, "plugins", None, None)
    task, = PsList.list_tasks(ctx, plugin.config["kernel"], filter_func=PsList.create_pid_filter([1]))
    layer = ctx.layers[task.add_process_layer()]
    Check(bool(getattr(layer, "_memtruth_linux_unblind_wrapped", False)) == enabled,
          "unexpected process layer configuration")
    return task, layer, ctx.layers[layer.config["memory_layer"]]


def Digest(layer, va):
    page = layer.read(va, PAGE, pad=False)
    Check(len(page) == PAGE, "short page read")
    return hashlib.sha256(page).hexdigest()


def Baseline(task, layer, physical):
    from volatility3.framework import constants
    from volatility3.framework.exceptions import PagedInvalidAddressException

    # trace the stock walk so the scorer never needs its own page table decoder
    tables = []
    original = layer._get_valid_table

    def Trace(base):
        tables.append(base)
        return original(base)

    layer._get_valid_table = Trace
    pages, examined, large = {}, Counter(), Counter()
    for vma in task.mm.get_vma_iter():
        group = "file_exec" if int(vma.vm_flags) & 4 else "file_other"
        if not int(vma.vm_file):
            group = "anonymous"
        for va in range(vma.vm_start, vma.vm_end, PAGE):
            examined[group] += 1
            tables.clear()
            try:
                pa, size, name = layer._translate(va)
            except PagedInvalidAddressException:
                continue
            if size > PAGE:
                large[group] += 1
                continue
            Check(name == physical.name and size == PAGE and len(tables) == 4, "unexpected walk")
            slot = tables[-1] + ((va // PAGE) % 512) * 8
            entry = int.from_bytes(physical.read(slot, 8), "little")
            if not entry & 1:
                continue
            Check(va not in pages and pa == (entry & 0x000FFFFFFFFFF000), "stock leaf mismatch")
            pages[va] = dict(group=group, slot=slot, pfn=pa // PAGE, sha256=Digest(layer, va),
                             vma_flags=hex(int(vma.vm_flags)), dirty=bool(entry & 64))
    return dict(pages=pages, examined=examined, large=large, volatility=constants.PACKAGE_VERSION)


def Predict(layer, physical, plan, marker):
    from volatility3.framework.exceptions import PagedInvalidAddressException

    # replace only the selected eight-byte slots in copies returned by the file layer
    slots = defaultdict(list)
    for address in plan.values():
        slots[address // PAGE].append(address)
    original = physical.read
    replacement = marker.to_bytes(8, "little")

    def Overlay(offset, length, pad=False):
        raw = original(offset, length, pad)
        end = offset + len(raw)
        for p in range(offset // PAGE, (end + PAGE - 1) // PAGE):
            for slot in slots.get(p, ()):
                start, stop = max(slot, offset), min(slot + 8, end)
                if start < stop:
                    raw = raw[:start - offset] + replacement[start - slot:stop - slot] + raw[stop - offset:]
        return raw

    physical.read = Overlay
    predictions = {}
    provenance = getattr(layer, "get_memtruth_provenance", lambda va: "stock")
    for key in plan:
        va = int(key)
        try:
            pa, size, name = layer._translate(va)
        except PagedInvalidAddressException:
            predictions[key] = dict(pfn=None, sha256=None, source=provenance(va))
            continue
        Check(name == physical.name and size == PAGE, "unexpected fallback mapping")
        predictions[key] = dict(pfn=pa // PAGE, sha256=Digest(layer, va), source=provenance(va))
    return predictions


def ReviewDifferences(task, pairs):
    # inspect backlinks after scoring, never use them to select pages
    sys.path.insert(0, str(ROOT))
    from memtruth.linux.mmu_engine import LinuxMMUEngine

    ctx = task._context
    kernel = next(m for m in ctx.modules.values() if m.symbol_table_name == task.get_symbol_table_name())
    engine = LinuxMMUEngine(ctx, kernel.name)
    observations = {}
    for vma in task.mm.get_vma_iter():
        if not int(vma.vm_file):
            continue
        start = int(vma.vm_start)
        for va in range(start, vma.vm_end, PAGE):
            if str(va) not in pairs:
                continue
            mapping = engine.get_file_mapping(int(vma.vm_file))
            index = int(vma.vm_pgoff) + (va - start) // PAGE
            observations[va] = [
                engine.verify_divergent_exec_page(pfn, mapping, index)[0].name if pfn else "NO_TRANSLATION"
                for pfn in pairs[str(va)]
            ]
    return observations


def Run(args, stage, plan=None):
    # each subprocess starts with fresh translation caches and no reference hashes
    cmd = [sys.executable, "-B", __file__, "--image", args.image, "--symbols", args.symbols,
           "--worker", stage]
    run = subprocess.run(cmd, check=True, stdout=subprocess.PIPE,
                         input=json.dumps(plan), text=True)
    return json.loads(run.stdout)


def Summarize(args):
    manifest = json.loads((ROOT / "docs/data/EVIDENCE.json").read_bytes())
    with args.image.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    expected = args.sha256 or manifest["inputs"]["linCI"]["sha256"]
    Check(digest == expected.lower(), "input SHA-256 mismatch")
    stock = Run(args, "stock")
    pages = stock["pages"]
    plan = {va: row["slot"] for va, row in pages.items()}
    Check(plan and len(set(plan.values())) == len(plan), "missing or duplicate leaf slots")
    results = {mode: Run(args, mode, plan) for mode in ("blank", "fallback", "nonzero", "exec_only")}
    Check(all(set(rows) == set(plan) for rows in results.values()), "incomplete predictions")
    held, restricted = results["fallback"], results["exec_only"]
    changed = {va: (row["pfn"], held[va]["pfn"]) for va, row in pages.items()
               if row["group"] != "anonymous" and row["pfn"] != held[va]["pfn"]}
    review = Run(args, "review", changed) if changed else {}
    Check(set(review) == set(changed), "incomplete backlink review")
    scores = {}
    for group, examined in stock["examined"].items():
        keys = [va for va, row in pages.items() if row["group"] == group]
        scores[group] = dict(
            examined=examined, held_out=len(keys),
            unique_pfns=len({pages[va]["pfn"] for va in keys}),
            translated=sum(held[va]["pfn"] is not None for va in keys),
            same_pfn=sum(held[va]["pfn"] == pages[va]["pfn"] for va in keys),
            same_bytes=sum(held[va]["sha256"] == pages[va]["sha256"] for va in keys),
            both=sum(all(held[va][k] == pages[va][k] for k in ("pfn", "sha256")) for va in keys),
            sources=Counter(held[va]["source"] for va in keys),
            exec_only_translated=sum(restricted[va]["pfn"] is not None for va in keys),
            exec_only_both=sum(all(restricted[va][k] == pages[va][k] for k in ("pfn", "sha256"))
                               for va in keys),
            exec_only_sources=Counter(restricted[va]["source"] for va in keys),
        )
    blank = sum(row["pfn"] is not None for row in results["blank"].values())
    refused = sum(row["source"] == "swapped_or_nonpresent_pte_refused" and row["pfn"] is None
                  for row in results["nonzero"].values())
    report = dict(image_sha256=digest, volatility=stock["volatility"], pid=1,
                  excluded_large=stock["large"], stock_after_mask=blank, nonzero_refused=refused,
                  total_held_out=len(plan), groups=scores,
                  changed_links=Counter(" / ".join(pair) for pair in review.values()))
    with args.image.open("rb") as stream:
        Check(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "source hash changed")
    print(json.dumps(report, indent=2))
    if args.ledger:
        with args.ledger.open("x", encoding="utf-8") as stream:
            json.dump(dict(summary=report, stock=pages, predictions=results, backlinks=review), stream, indent=2)
    Check(blank == 0 and refused == len(plan), "mask or nonzero control failed")
    Check(scores["anonymous"]["held_out"] and not scores["anonymous"]["translated"], "anonymous control failed")
    primary = scores["file_exec"]
    Check(primary["held_out"] and primary["both"] == primary["held_out"] == primary["exec_only_both"],
          "executable holdout mismatch")
    Check(all(not scores[k]["exec_only_translated"] for k in ("file_other", "anonymous")),
          "exec-only control failed")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--image", type=Path, required=True)
    cli.add_argument("--symbols", type=Path, required=True, help="parent of the linux symbol folder")
    cli.add_argument("--sha256", help="expected SHA-256 for a different x86-64 Linux image")
    cli.add_argument("--ledger", type=Path, help="new JSON file for per-VA results")
    cli.add_argument("--worker", choices=["stock", "blank", "fallback", "nonzero", "exec_only", "review"],
                     help=argparse.SUPPRESS)
    args = cli.parse_args()
    if args.worker:
        task, layer, physical = LoadLayer(args)
        if args.worker == "stock":
            print(json.dumps(Baseline(task, layer, physical)))
        elif args.worker == "review":
            print(json.dumps(ReviewDifferences(task, json.load(sys.stdin))))
        else:
            print(json.dumps(Predict(layer, physical, json.load(sys.stdin), 2 if args.worker == "nonzero" else 0)))
    else:
        with TemporaryDirectory() as cache:
            os.environ.update(APPDATA=cache, XDG_CACHE_HOME=cache, PYTHONDONTWRITEBYTECODE="1")
            Summarize(args)


if __name__ == "__main__":
    main()
