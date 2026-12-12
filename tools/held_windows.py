"""Compare masked 4 KiB translations on Windows. Defaults to Foundation CI PID 3952."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

if __package__:
    from .held_out import Check, Digest, PAGE, Predict, ROOT
else:
    from held_out import Check, Digest, PAGE, Predict, ROOT


DEFAULT_PID = 3952


def LoadWindows(args):
    if (ROOT.parent / "volatility3/volatility3/__init__.py").is_file():
        sys.path.insert(0, str(ROOT.parent / "volatility3"))
    import volatility3.plugins
    import volatility3.symbols
    from volatility3 import framework
    from volatility3.framework import automagic, constants, contexts, plugins
    from volatility3.framework.automagic import stacker
    from volatility3.plugins.windows.pslist import PsList

    constants.OFFLINE = True
    if args.symbols:
        volatility3.symbols.__path__ = [str(args.symbols.resolve())] + constants.SYMBOL_BASEPATHS
    framework.import_files(volatility3.plugins, True)
    enabled = args.worker in ("fallback", "nonzero")
    if enabled:
        sys.path.insert(0, str(ROOT))
        from memtruth.automagic import unblind  # register the release automagic

    ctx = contexts.Context()
    ctx.config["automagic.LayerStacker.single_location"] = args.image.resolve().as_uri()
    auto = automagic.choose_automagic(automagic.available(ctx), PsList)
    ctx.config["automagic.LayerStacker.stackers"] = stacker.choose_os_stackers(PsList)
    plugin = plugins.construct_plugin(ctx, auto, PsList, "plugins", None, None)
    kernel = plugin.config["kernel"]
    proc, = PsList.list_processes(ctx, kernel, filter_func=PsList.create_pid_filter([args.pid]))
    layer = ctx.layers[proc.add_process_layer()]
    Check(bool(getattr(layer, "_memtruth_unblind_wrapped", False)) == enabled,
          "unexpected process layer configuration")
    return proc, layer, ctx.layers[layer.config["memory_layer"]], kernel


def Baseline(proc, layer, physical, kernel):
    from volatility3.framework import constants, exceptions
    from volatility3.plugins.windows import vadinfo

    ctx = proc._context
    nt = ctx.modules[kernel]
    protections = vadinfo.VadInfo.protect_values(ctx, nt.layer_name, nt.symbol_table_name)
    pages, counts, tables = {}, Counter(), []
    original = layer._get_valid_table

    def Trace(base):
        tables.append(base)
        return original(base)

    layer._get_valid_table = Trace
    for vad in proc.get_vad_root().traverse():
        private = bool(vad.get_private_memory())
        if not private:
            if "EXECUTE" not in vad.get_protection(protections, vadinfo.winnt_protections):
                continue
            name = vad.get_file_name()
            if not isinstance(name, str) or not name:
                counts["unnamed_exec_vads"] += 1
                continue
            counts["named_exec_vads"] += 1
        # the private control is a bounded sample in traversal order
        for va in range(vad.get_start(), vad.get_end() + 1, PAGE):
            if private and counts["private_controls"] == 128:
                break
            if not private:
                counts["file_pages_examined"] += 1
            tables.clear()
            try:
                pa, size, base = layer._translate(va)
            except exceptions.InvalidAddressException:
                continue
            if size != PAGE:
                counts["large_pages_skipped"] += 1
                continue
            Check(base == physical.name and len(tables) == 4, "unexpected page walk")
            slot = tables[-1] + ((va // PAGE) % 512) * 8
            entry = int.from_bytes(physical.read(slot, 8), "little")
            if not entry & 1:
                continue
            Check(pa == (entry & 0x000FFFFFFFFFF000) and va not in pages, "stock leaf mismatch")
            try:
                digest = Digest(layer, va)
            except exceptions.InvalidAddressException:
                counts["data_read_failed"] += 1
                continue
            if private:
                group = "private"
                counts["private_controls"] += 1
            else:
                group = "file_rx" if not entry & ((1 << 63) | 2) else "file_other"
            pages[va] = dict(group=group, slot=slot, pfn=pa // PAGE, sha256=digest)
    return dict(pages=pages, counts=counts, volatility=constants.PACKAGE_VERSION)


def Worker(args):
    proc, layer, physical, kernel = LoadWindows(args)
    if args.worker == "stock":
        return Baseline(proc, layer, physical, kernel)
    if args.worker == "review":
        sys.path.insert(0, str(ROOT))
        from memtruth.windows.mmu_engine import WindowsMMUEngine

        engine = WindowsMMUEngine(proc._context, kernel)
        return {va: engine.verify_divergent_exec_page(*pair)[0].name
                for va, pair in json.load(sys.stdin).items()}
    return Predict(layer, physical, json.load(sys.stdin), 2 if args.worker == "nonzero" else 0)


def Run(args, mode, plan=None):
    cmd = [sys.executable, "-B", __file__, "--image", args.image, "--worker", mode, "--pid", str(args.pid)]
    if args.symbols:
        cmd.extend(["--symbols", args.symbols])
    run = subprocess.run(cmd, check=True, stdout=subprocess.PIPE, input=json.dumps(plan), text=True)
    return json.loads(run.stdout)


def Summarize(args):
    manifest = json.loads((ROOT / "docs/data/EVIDENCE.json").read_bytes())
    with args.image.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    expected = args.sha256 or manifest["inputs"]["winCI"]["sha256"]
    Check(digest == expected.lower(), "Windows input SHA-256 mismatch")
    stock = Run(args, "stock")
    pages = stock["pages"]
    plan = {va: row["slot"] for va, row in pages.items()}
    Check(plan and len(set(plan.values())) == len(plan), "missing or duplicate leaf slots")
    results = {mode: Run(args, mode, plan) for mode in ("blank", "fallback", "nonzero")}
    Check(all(set(rows) == set(plan) for rows in results.values()), "incomplete predictions")
    held = results["fallback"]
    changed = {va: (row["pfn"], held[va]["pfn"], row["slot"] // PAGE)
               for va, row in pages.items() if held[va]["pfn"] not in (row["pfn"], None)}
    review = Run(args, "review", changed) if changed else {}
    scores = {}
    for group in ("file_rx", "file_other", "private"):
        keys = [va for va, row in pages.items() if row["group"] == group]
        scores[group] = dict(
            held_out=len(keys), unique_pfns=len({pages[va]["pfn"] for va in keys}),
            translated=sum(held[va]["pfn"] is not None for va in keys),
            same_pfn=sum(held[va]["pfn"] == pages[va]["pfn"] for va in keys),
            same_bytes=sum(held[va]["sha256"] == pages[va]["sha256"] for va in keys),
            both=sum(all(held[va][k] == pages[va][k] for k in ("pfn", "sha256")) for va in keys),
            sources=Counter(held[va]["source"] for va in keys),
            divergent_links=Counter(review[va] for va in keys if va in review),
        )
    blank = sum(row["pfn"] is not None for row in results["blank"].values())
    refused = sum(row["source"] == "private_pte_refused" and row["pfn"] is None
                  for row in results["nonzero"].values())
    report = dict(image_sha256=digest, volatility=stock["volatility"], pid=args.pid,
                  counts=stock["counts"], stock_after_mask=blank, nonzero_refused=refused,
                  total_held_out=len(plan), groups=scores)
    with args.image.open("rb") as stream:
        Check(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "source hash changed")
    print(json.dumps(report, indent=2))
    if args.ledger:
        with args.ledger.open("x", encoding="utf-8") as stream:
            json.dump(dict(summary=report, stock=pages, predictions=results, backlinks=review), stream, indent=2)
    Check(blank == 0 and refused == len(plan), "mask or nonzero control failed")
    Check(scores["private"]["held_out"] and not scores["private"]["translated"], "private control failed")
    Check(scores["file_rx"]["held_out"] and scores["file_rx"]["translated"], "no executable comparison")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--image", type=Path, required=True)
    cli.add_argument("--pid", type=int, default=DEFAULT_PID, help="Target process (default 3952 for Foundation CI)")
    cli.add_argument("--sha256", help="Expected SHA-256 for an alternative Windows image")
    cli.add_argument("--symbols", type=Path, help="parent of the windows symbol folder")
    cli.add_argument("--ledger", type=Path, help="new JSON file for per-VA results")
    cli.add_argument("--worker", choices=["stock", "blank", "fallback", "nonzero", "review"],
                     help=argparse.SUPPRESS)
    args = cli.parse_args()
    if args.pid < 1:
        cli.error("Provide a positive PID")
    if args.worker:
        print(json.dumps(Worker(args)))
    else:
        with TemporaryDirectory() as cache:
            os.environ.update(APPDATA=cache, XDG_CACHE_HOME=cache, PYTHONDONTWRITEBYTECODE="1")
            Summarize(args)


if __name__ == "__main__":
    main()
