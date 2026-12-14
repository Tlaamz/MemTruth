# Windows YARA comparison after Volatility PR 2043

**On the pinned development build, default MemTruth added 296 exact addresses and retained all 51 stock matches.** The optional Windows policy added another 12. I tested one literal on three Windows image and PID pairs on 12 December 2026.

[PR 2043](https://github.com/volatilityfoundation/volatility3/pull/2043) changed how Windows large pages are interpreted. Its [merge commit](https://github.com/volatilityfoundation/volatility3/commit/2d31c829947777725c92bacb865c9df97bdf7c79) is an ancestor of the development snapshot tested here. The two revisions also include other differences, so this comparison cannot isolate the effect of the PR.

## Same MemTruth 1.2.1 code, different Volatility builds

The stock, default and optional columns show **exact matches / returned rows** and elapsed seconds. I decoded the hexadecimal `Value` of each `windows.vadyarascan` row and compared it to the ASCII string `This program cannot be run`. Every row had the requested PID and a unique offset within its run. The last column compares exact virtual addresses with stock on the **same revision**. In the layout below, default adds `-p MemTruth` and optional also enables `--memtruth-heal-smear`.

| Image and PID | Volatility | Stock | Default | Optional | Added and lost, default / optional |
|---|---|---:|---:|---:|---|
| Windows CI 3952 | 2.28.2 | 49/49 (32.6s) | 160/160 (69.6s) | 160/160 (52.7s) | +111 −0 / +111 −0 |
| Windows CI 3952 | develop | 49/49 (27.3s) | 160/160 (63.6s) | 160/160 (72.4s) | +111 −0 / +111 −0 |
| RedLine 5328 | 2.28.2 | 2/19 (23.2s) | 120/137 (21.0s) | 121/121 (22.2s) | +118 −0 / +120 −1 |
| RedLine 5328 | develop | 1/1 (15.7s) | 119/119 (16.5s) | 121/121 (18.4s) | +118 −0 / +120 −0 |
| CS1 2956 | 2.28.2 | 3/41 (17.8s) | 47/85 (10.4s) | 81/81 (13.0s) | +44 −0 / +81 −3 |
| CS1 2956 | develop | 1/1 (17.7s) | 68/68 (14.0s) | 78/78 (12.0s) | +67 −0 / +77 −0 |

- **Stock develop omitted all 55 rows with mismatched values.** None of the 17 RedLine or 38 CS1 offsets with nonmatching bytes on 2.28.2 appeared in any of the three development-build views.
- The [four exact stock addresses lost under the 2.28.2 optional policy](../../sample/RESULTS.md) were also absent from stock develop. Stock gained one different CS1 address, `0x7ffadfd2a04e`. Comparing stock between revisions therefore requires address sets, even when every row matches the literal.
- The optional CS1 result changed from 81 to 78 exact addresses across revisions. It retained 77, added the new stock address and lost four others, `0x7ffad6f0004e`, `0x7ffae9d2004e`, `0x7ffae9d9004e` and `0x7ffaec70004e`. These four differ from the earlier stock losses.

The nine stock, default and optional scans on 2.28.2 reproduced the archived JSON hashes and all address-level match statuses.

## MemTruth 1.2.2 on the same development build

I reused each stock run and repeated the default, optional and opt-out commands with the 1.2.2 plugins. All nine raw JSON outputs matched their 1.2.1 counterparts byte for byte. For each plugin and framework combination tested, `--memtruth-no-unblind` reproduced stock JSON byte for byte.

| Image and PID | Default | Optional | Opt-out |
|---|---:|---:|---:|
| Windows CI 3952 | 160/160 (30.4s) | 160/160 (40.2s) | 49/49 (17.3s) |
| RedLine 5328 | 119/119 (17.9s) | 121/121 (18.9s) | 1/1 (10.7s) |
| CS1 2956 | 68/68 (6.9s) | 78/78 (5.0s) | 1/1 (2.7s) |

Times include process startup. Each framework revision had its own symbol cache. I ran the comparisons sequentially on a shared machine, without repeated trials or controlled cache temperature. The recorded times do not establish a speedup.

A literal match checks returned bytes. Inferring which process owned a page or whether code executed requires other evidence.

## Inputs and environment

- [Volatility 3 v2.28.2](https://github.com/volatilityfoundation/volatility3/commit/881e970121c16f0932fb9d16fbd5fb258cbcbf75) at `881e970121c16f0932fb9d16fbd5fb258cbcbf75` and [develop](https://github.com/volatilityfoundation/volatility3/commit/d65e75a24caed84751a27a2e18c6917b2ea7e09d) at `d65e75a24caed84751a27a2e18c6917b2ea7e09d`. The latter reported 2.29.0. Both used the same `windows.vadyarascan` source file, SHA-256 `17729fab97272081ff788ccf35098bd1fe4b1423cc854f46de7c0c78d75870b8`.
- MemTruth 1.2.1 ZIP SHA-256 `13252a07b2d13d12ea76d40db6066b2ca72d5dd2b85932953e4e44d8e1e8e0aa`. The list of MemTruth 1.2.2 plugin files and hashes had SHA-256 `a8eb257288af5c8f14c687eaa9dca2dce821cf2f3b7346d4c0b7b2315071945d`. Each of its 20 lines contains a lowercase SHA-256, two spaces and a forward-slash path relative to the package root. I sorted all `memtruth/**/*.py` files by relative path and terminated each line with LF.
- Windows 11 x64 build 26300, CPython 3.11.9, yara-python 4.5.4, Capstone 5.0.9, pefile 2024.8.26 and pycryptodome 3.23.0.
- I verified the SHA-256 of each decompressed image against [the image manifest](../data/EVIDENCE.json). See [sample access](../../sample/README.md). I confirmed the selected PID with `windows.pslist` and the matching kernel ISF with `windows.info` on both revisions. The table lists the ISF filename under `windows/ntkrnlmp.pdb/`.

| Image | ISF | File SHA-256 |
|---|---|---|
| Windows CI 3952 | `167FE94B5641C005AC3036212A01F8DC-1.json.xz` | `0af7aa6f97f8a4c03fd533dae99782ca6dec1946e0dbe8618e8c7d074e49b8e4` |
| RedLine 5328 | `68A17FAF3012B7846079AEECDBE0A583-1.json.xz` | `c6cdb14d2efcdad6f17731e4789828cb6ef9934d3833a92d36f285b16fb9d72b` |
| CS1 2956 | `10EFC2288044B448D2954F042A3396E0-1.json.xz` | `a9acc6e88994067aa03c95282c34ae0304ab956a4501453d973a02c52d460eb8` |

## Repeat the check

This historical check compares two pinned [Volatility launchers](../USAGE.md#choose-a-launcher). The examples use `work/` as the current directory, `MemTruth/` for the selected release and `vol-baseline/` and `vol-dev/` for the framework trees. Use the dependencies above and save this script as `repeat.py`. With 1.2.2, use the `vol-dev` commands for the direct comparison. Repeating the first comparison requires the earlier 1.2.1 package. The script checks the PID before measuring the scans. Use Python without optimization so the assertions run.

```python
from pathlib import Path
import hashlib, json, subprocess, sys, time

framework, image, pid = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
project = sys.argv[4] if len(sys.argv) > 4 else "MemTruth"
symbols = Path(sys.argv[5]) if len(sys.argv) > 5 else image.parent / "symbols"
cache = Path("cache") / framework.name
cache.mkdir(exist_ok=True, parents=True)
cli = [sys.executable, "-B", str(framework / "vol.py"), "--offline", "-q",
       "--cache-path", str(cache), "-s", str(symbols), "-r", "json"]
literal = "This program cannot be run"
ps = subprocess.check_output(cli + ["-f", str(image), "windows.pslist", "--pid", str(pid)])
assert [row["PID"] for row in json.loads(ps)] == [pid]
query = ["-f", str(image), "windows.vadyarascan", "--pid", str(pid), "--yara-string", literal]
plugin = ["-p", project]
modes = {"stock": [], "default": plugin, "optional": plugin + ["--memtruth-heal-smear"],
         "off": plugin + ["--memtruth-no-unblind"]}
for mode, flags in modes.items():
    start = time.monotonic()
    raw = subprocess.check_output(cli + flags + query)
    seconds = time.monotonic() - start
    rows = json.loads(raw)
    offsets = {r["Offset"] for r in rows}
    assert len(offsets) == len(rows) and all(r["PID"] == pid for r in rows)
    hits = {r["Offset"] for r in rows if bytes.fromhex(r["Value"]) == literal.encode("ascii")}
    if mode == "stock":
        stock_raw, stock = raw, hits
    if mode == "off":
        assert raw == stock_raw, "stock and opt-out JSON differ"
    address_hash = hashlib.sha256(json.dumps(sorted(hits)).encode("ascii")).hexdigest()
    print(mode, f"{len(hits)}/{len(rows)}", f"{seconds:.1f}s",
          "added", len(hits - stock), "lost", len(stock - hits),
          "offsets", address_hash, "JSON", hashlib.sha256(raw).hexdigest())
```

Supply the checkout directory, decompressed image path and PID for each run. You may append the project directory and symbol root after the PID, quoting paths with spaces. The defaults are `MemTruth/` and a `symbols/` folder beside the image. Run each available pair with both framework trees. The Foundation pair works independently.

```console
python -B repeat.py vol-dev ci-win/win-10_19041-2025_03.dmp 3952
python -B repeat.py vol-baseline ci-win/win-10_19041-2025_03.dmp 3952
python -B repeat.py vol-dev cases/MemoryDump.mem 5328
python -B repeat.py vol-baseline cases/MemoryDump.mem 5328
python -B repeat.py vol-dev cases/ColbaltStrike_memdump.mem 2956
python -B repeat.py vol-baseline cases/ColbaltStrike_memdump.mem 2956
```

Compare the `offsets` digests for the same image and PID between environments. The script hashes a sorted list of exact offsets. Raw JSON hashes may vary with row order or formatting. The opt-out comparison is byte for byte within each environment.
