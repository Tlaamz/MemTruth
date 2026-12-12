"""Compare naturally missing PID 1 pages with ordinary resident mappings in other tasks.

Only the prediction worker loads MemTruth. The stock worker collects peer
observations before any predicted frame numbers or contents are available.
"""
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


def require(value, explanation):
    if not value:
        raise ValueError(explanation)


def file_ranges(task):
    """Use inode identity and the file position. Never match on a path alone."""
    for area in task.mm.get_vma_iter():
        if not int(area.vm_file) or not int(area.vm_flags) & 4:
            continue
        inode = area.vm_file.get_inode()
        require(inode is not None, "Cannot identify the mapped inode")
        start, stop = int(area.vm_start), int(area.vm_end)
        require(start < stop and not (start % PAGE or stop % PAGE), "Invalid VMA bounds")
        yield int(inode.vol.offset), int(area.vm_pgoff), start, stop


def baseline(task, layer, physical):
    from volatility3.framework import constants
    from volatility3.framework.exceptions import PagedInvalidAddressException
    from volatility3.plugins.linux.pslist import PsList

    require(not any(s.startswith("memtruth.") for s in sys.modules), "Unexpected MemTruth import")
    ctx = task._context
    kernel = next(m for m in ctx.modules.values() if m.symbol_table_name == task.get_symbol_table_name())
    requested = defaultdict(lambda: defaultdict(list))
    targets = {}
    examined = 0
    for inode, index, start, stop in file_ranges(task):
        for va in range(start, stop, PAGE):
            examined += 1
            try:
                layer._translate(va)
            except PagedInvalidAddressException:
                require(va not in targets, "Repeated target address")
                targets[va] = []
                requested[inode][index + (va - start) // PAGE].append(va)

    counts = Counter()
    seen = {int(task.mm)}
    for peer in PsList.list_tasks(ctx, kernel.name):
        mm = int(peer.mm)
        if not mm or mm in seen:
            continue
        seen.add(mm)
        counts["other_address_spaces"] += 1
        other = None
        for inode, index, start, stop in file_ranges(peer):
            if inode not in requested:
                continue
            for pos in range(index, index + (stop - start) // PAGE):
                if pos not in requested[inode]:
                    continue
                if other is None:
                    other = ctx.layers[peer.add_process_layer()]
                    require(not getattr(other, "_memtruth_linux_unblind_wrapped", False),
                            "Expected an unmodified peer layer")
                peer_va = start + (pos - index) * PAGE
                try:
                    offset, size, name = other._translate(peer_va)
                except PagedInvalidAddressException:
                    counts["peer_absent"] += 1
                    continue
                if size != PAGE:
                    counts["peer_large"] += 1
                    continue
                # Linux can translate PROT_NONE entries. Require the hardware Present bit here.
                entry, position = other._translate_entry(peer_va)
                require(position == 11 and entry & 1, "Peer lacks a present 4 KiB hardware entry")
                require(name == physical.name and offset % PAGE == 0, "Peer frame is not aligned")
                data = physical.read(offset, PAGE, pad=False)
                require(len(data) == PAGE, "Short physical read")
                observation = [offset // PAGE, hashlib.sha256(data).hexdigest()]
                for va in requested[inode][pos]:
                    targets[va].append(observation)
                counts["peer_observations"] += 1
    require(not any(s.startswith("memtruth.") for s in sys.modules), "Stock worker imported MemTruth")
    return dict(volatility=constants.PACKAGE_VERSION, examined=examined,
                counts=counts, targets=targets)


def predict(layer, physical, addresses):
    from volatility3.framework.exceptions import PagedInvalidAddressException

    rows = {}
    for key in addresses:
        va = int(key)
        try:
            offset, size, name = layer._translate(va)
        except PagedInvalidAddressException:
            rows[key] = None
            continue
        require(name == physical.name and size == PAGE and offset % PAGE == 0, "Bad prediction")
        require(layer.get_memtruth_provenance(va) == "xarray_cache", "Expected a file-cache read")
        data = layer.read(va, PAGE, pad=False)
        require(len(data) == PAGE and data == physical.read(offset, PAGE, pad=False), "Frame bytes differ")
        rows[key] = [offset // PAGE, hashlib.sha256(data).hexdigest()]
    return rows


def ledger_digest(targets, predictions):
    """Bind each target to its full peer multiset and prediction, independent of traversal order."""
    require(targets.keys() == predictions.keys(), "Missing or unexpected target")
    rows = []
    for key in sorted(targets, key=int):
        observed = targets[key]
        if isinstance(observed, dict):
            observed = [observed["image"], sorted(observed["peers"])]
        else:
            observed = sorted(observed)
        rows.append([int(key), observed, predictions[key]])
    payload = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def classify(peers, prediction, frame_hashes=None):
    # In a single immutable capture, one physical frame must always hash to the same value.
    if frame_hashes is None:
        frame_hashes = {}
    observations = {tuple(value) for value in peers}
    frames = observations.copy()
    if prediction is not None:
        frames.add(tuple(prediction))
    for pfn, digest in frames:
        require(frame_hashes.setdefault(pfn, digest) == digest, "Different bytes for the same frame")
    if not observations:
        return "no_peer"
    if len(observations) != 1:
        return "peers_disagree"
    if prediction is None:
        return "no_prediction"
    pfn, digest = observations.pop()
    if pfn == prediction[0]:
        return "same_frame_and_bytes"
    if digest == prediction[1]:
        return "same_bytes_other_frame"
    return "different_bytes"


def summarize(stock, predictions):
    targets = stock["targets"]
    require(targets.keys() == predictions.keys(), "Missing or unexpected target")
    require(0 < len(targets) <= stock["examined"], "No evaluable missing pages")
    groups, frame_hashes = Counter(), {}
    for key, observations in targets.items():
        groups[classify(observations, predictions[key], frame_hashes)] += 1
    return dict(pid=1, volatility=stock["volatility"], examined=stock["examined"],
                missing=len(targets), predicted=sum(p is not None for p in predictions.values()),
                predicted_without_peer=sum(not peers and predictions[key] is not None
                                           for key, peers in targets.items()),
                missing_after_fallback=sum(p is None for p in predictions.values()),
                **stock["counts"], outcomes=dict(sorted(groups.items())))


def evaluate(args):
    def digest():
        hasher = hashlib.sha256()
        with args.image.open("rb") as fd:
            for block in iter(lambda: fd.read(1024 * 1024), b""):
                hasher.update(block)
        return hasher.hexdigest()

    inputs = json.loads((ROOT / "docs/data/EVIDENCE.json").read_bytes())["inputs"]
    lab = json.loads((ROOT / "docs/data/Linux-Inputs.json").read_bytes())["images"]
    supported = {inputs["linCI"]["sha256"]: "linCI"}
    supported.update({r["sha256"]: r["name"] for r in lab})
    identifier = digest()
    require(identifier in supported, "Use a decompressed reference Linux image")

    def run(kind, request):
        command = [sys.executable, "-B", str(Path(__file__).resolve()), "--worker", kind,
                   "--image", str(args.image), "--symbols", str(args.symbols)]
        result = subprocess.run(command, check=True, input=json.dumps(request),
                                stdout=subprocess.PIPE, text=True)
        return json.loads(result.stdout)

    stock = run("stock", [])
    predicted = run("fallback", list(stock["targets"]))
    require(digest() == identifier, "Image changed during the comparison")
    report = dict(image=supported[identifier], sha256=identifier,
                  ledger_sha256=ledger_digest(stock["targets"], predicted), **summarize(stock, predicted))
    print(json.dumps(report, indent=2), flush=True)
    if args.ledger:
        with args.ledger.open("x", encoding="utf-8") as out:
            json.dump(dict(summary=report, observations=stock["targets"], predictions=predicted), out)
    if args.check:
        expected = json.loads((ROOT / "docs/data/Peer-Results.json").read_bytes())
        require(report == expected.get(report["image"]), "Report differs from the published reference")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--symbols", type=Path, required=True, help="ISF root containing linux/")
    parser.add_argument("--ledger", type=Path, help="New file for private, per-page results")
    parser.add_argument("--check", action="store_true", help="Verify the published counts and per-page digest")
    parser.add_argument("--worker", choices=("stock", "fallback"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        from held_out import LoadLayer
        task, layer, physical = LoadLayer(args)
        request = json.load(sys.stdin)
        result = baseline(task, layer, physical) if args.worker == "stock" else predict(layer, physical, request)
        print(json.dumps(result))
    else:
        with TemporaryDirectory() as cache:
            os.environ.update(APPDATA=cache, XDG_CACHE_HOME=cache, PYTHONDONTWRITEBYTECODE="1")
            evaluate(args)


if __name__ == "__main__":
    main()
