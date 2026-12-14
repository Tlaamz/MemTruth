# Reproduce the comparisons

[Choose a sample](README.md) or skip to [direct scans](#run-the-built-in-plugins-directly) and [expected results](RESULTS.md) if you have already prepared one. The examples use `work/` as an optional starting directory. [Substitute your actual paths](README.md#use-your-own-paths) wherever you see `MemTruth/`, `Samples/`, `ci/` or `ci-win/`.

## Quick preparation for either sample

Follow [installation](../README.md#installation) and [choose a launcher](../docs/USAGE.md#choose-a-launcher). With a source checkout, replace `vol` with a command such as `python "C:/Source/Volatility 3/vol.py"` and add `--vol-py "C:/Source/Volatility 3/vol.py"` to `quickstart.py` and `verify.py`.

The [published measurements](../docs/data/EVIDENCE.json) used Python 3.11 and [Volatility 3 v2.28.2](https://github.com/volatilityfoundation/volatility3/releases/tag/v2.28.2). Record your versions when comparing results. Keep `memtruth/` outside the default plugin directories. If bare Volatility already discovers MemTruth, the verifier rejects the baseline. Disabling fallback still leaves the extension loaded.

### Use local archives

For `--archives`, use the folder containing the [image gzip and matching symbol ZIP](README.md#images-and-symbols) under their original names. Leave both files compressed. Choose the line for your capture.

```console
python MemTruth/sample/quickstart.py --windows --archives Samples
python MemTruth/sample/quickstart.py --archives Samples
```

### Download from the Foundation

If you need the archives, choose one of these commands instead.

```console
python MemTruth/sample/quickstart.py --windows --download
python MemTruth/sample/quickstart.py --download
```

### Locate the prepared files

By default, Windows uses `ci-win/` (allow 2.7 GiB) and Debian uses `ci/` (700 MiB) beside the project. `--work` overrides this location. During preparation the helper checks the SHA-256 of each archive, the decompressed image and the selected symbol file. All scans run offline.

To reuse a prepared sample, repeat `python MemTruth/sample/quickstart.py --windows` or `python MemTruth/sample/quickstart.py` with the same `--work` path if you set one. An existing directory triggers offline reuse, even with `--archives` or `--download`. To check another pair of archives, supply a `--work` path that does not yet exist.

## What the verifier checks

| Capture and PID | Stock | Opt-out | Default | Optional Windows | Retained / added / lost with default |
|---|---:|---:|---:|---:|---:|
| Windows 10, 3952 | 49 | 49 | 160 | 160 | 49 / 111 / 0 |
| Debian, 1 | 29 | 29 | 33 | n/a | 29 / 4 / 0 |

Counts refer to distinct offsets whose decoded `Value` equals the ASCII query. On these two images every returned row must match. The verifier checks the image digest, confirms the PID with stock `pslist` and requires every stock address to survive in each mode.

| Mode | Equivalent Volatility arguments from `work/` | Check |
|---|---|---|
| Stock | None | Run the built-in scanner in bare Volatility. |
| Opt-out | `-p MemTruth --memtruth-no-unblind` | Require byte-for-byte equality with stock JSON in this run. |
| Default | `-p MemTruth --memtruth-provenance-log FILE` | Count retained, added and lost addresses. Log frame choices for the audit. |
| Optional Windows | `-p MemTruth --memtruth-heal-smear` | Measure the substitution policy separately. |

The helper enables `--audit-pages`. Only its default scan writes a provenance log (`results/windows-default.jsonl` or `results/linux-default.jsonl`). The [direct comparisons](#run-the-built-in-plugins-directly) omit logging and add only `-p MemTruth` to the second scan.

Each run creates a fresh `run-…/` folder inside the prepared sample directory. Check `run.log` for errors and warnings. In `results/`, open `windows-audit.json` or `linux-audit.json` and compare it with the [worked results](RESULTS.md). A failed check returns a nonzero exit status.

The audit verifies the SHA-256 of each sorted address set and rereads the new default matches directly from the image. Windows added 111 matches on 111 pages. Debian added four matches on one page. MemTruth supplied the frame numbers, so matching bytes confirm the contents at those locations. Process ownership and execution require separate evidence.

## Run the built-in plugins directly

After preparing the image, run the two scans for that system. **The second scan adds only `-p MemTruth`.** Replace `MemTruth` with the path to the folder containing `memtruth/`. Use the same Volatility installation as the helper.

With an installed package, the helpers use the [current Python interpreter](../tools/vol_cli.py).

### Windows CI

Confirm that PID 3952 is `msedge.exe` in the Windows 10 capture, then search its mapped regions for the executable-header string.

```console
vol --offline -s ci-win/symbols -f ci-win/win-10_19041-2025_03.dmp windows.pslist --pid 3952
```

```console
vol --offline -q -r json -s ci-win/symbols -f ci-win/win-10_19041-2025_03.dmp windows.vadyarascan --pid 3952 --yara-string "This program cannot be run"
vol --offline -q -r json -s ci-win/symbols -p MemTruth -f ci-win/win-10_19041-2025_03.dmp windows.vadyarascan --pid 3952 --yara-string "This program cannot be run"
```

### Linux CI

List the initial process in the Debian sample, then search it for a library version marker.

```console
vol --offline -s ci/symbols -f ci/linux-sample-1.bin linux.pslist --pid 1
```

The search uses PID 1 from that list. The matching Linux symbol file stays compressed under `ci/symbols/linux/`. On both systems `-s` points to the parent `symbols/` directory.

```console
vol --offline -q -r json -s ci/symbols -f ci/linux-sample-1.bin linux.vmayarascan --pid 1 --yara-string "GLIBC_2."
vol --offline -q -r json -s ci/symbols -p MemTruth -f ci/linux-sample-1.bin linux.vmayarascan --pid 1 --yara-string "GLIBC_2."
```

## Optional peer checks

These checks use separate workers to compare the predicted frame and all 4,096 bytes against resident mappings in other processes. Each check draws on the same capture and kernel symbols. It cannot establish what the target process saw at an earlier time.

### Windows marker pages

The first command repeats the benchmark in a new or empty directory. The second checks its added addresses against the [Windows peer results](../docs/validation/Windows-Peers.md). To reuse a quick-start run, skip the first command and replace `results_win` after `--benchmark` with the printed `results/` directory.

```console
python -B MemTruth/tools/verify.py --offline --vol-cache ci-win/cache --foundation-ci --audit-pages --bench-only --win-dump ci-win/win-10_19041-2025_03.dmp --win-sym-dir ci-win/symbols --out-dir results_win
python -B MemTruth/tools/peer_windows.py --image ci-win/win-10_19041-2025_03.dmp --symbols ci-win/symbols --benchmark results_win --check
```

Expect agreement on 106 of 111 pages. Three lacked a present peer and two had conflicting peers.

### Debian executable file pages

The first command gives the benchmark a fixed output path. The [Linux peer check](../docs/validation/Peer-Checks.md) can run on its own. It examines missing executable file pages across PID 1, a broader set than the four added string matches.

```console
python -B MemTruth/tools/verify.py --offline --vol-cache ci/cache --foundation-ci --audit-pages --bench-only --linux-dump ci/linux-sample-1.bin --linux-sym-dir ci/symbols --out-dir results_linux
python -B MemTruth/tools/peer_check.py --image ci/linux-sample-1.bin --symbols ci/symbols --check
```

Of 359 missing pages, 144 matched a peer, 99 were retrieved without a peer and 116 remained unreadable. The page containing all four new strings had no eligible peer. See [the raw byte check](RESULTS.md#debian) to verify a match by hand.

## Choosing verifier options

- `python -B MemTruth/tools/verify.py --offline` runs tests and plugin discovery without an image. The [quick start](../sample/README.md#download-and-run) adds a real scan.
- `--foundation-ci` accepts one or both reference images, even if renamed. Only this explicit option enables the reference hashes, process selection and expected counts. The filename never selects the dataset.
- `--audit-pages` requires `--foundation-ci` and a new or empty output directory. The [PowerShell wrapper](../tools/verify.ps1) accepts `-AuditPages -FoundationCI`.
- `--bench-only` skips the three HTML reports. Omit it with `--foundation-ci` to include them. For one process, use the [case workflow](../docs/USAGE.md) separately.
- `--scan-usn-clock` adds a Windows journal check when generating reports with `--win-dump`. The PowerShell switches are `-ScanUsnClock` and `-WinDump`. A kernel timestamp alone cannot establish an acquisition interval.

The verifier rejects framework errors and new discovery warnings. On Python 3.14, it allows a SQLite shutdown warning only if bare Volatility produces the same warning equally often. Review any Python warnings from image analysis.

### Other images

For custom inputs, use `--benchmark-multiplier` with reports or `--bench-only` for comparisons alone. Use `pslist` on the supplied image, then set `--bench-win-pid` for Windows or `--bench-linux-pid` for Linux. For a run over both systems, supply both PIDs. These optional benchmarks search for fixed markers. [Use the original Volatility plugins](../docs/USAGE.md#compare-a-search) for your own query.

- `--expect-win-counts STOCK OFF DEFAULT HEAL` and `--expect-linux-counts STOCK OFF DEFAULT` check all modes. `--expect-win-hits` and `--expect-linux-hits` check the final mode only. Specify an expected final count of zero to accept an empty scan. A final row with mismatched bytes fails verification.
- `--require-retention` rejects any lost stock address. Otherwise the verifier reports losses. Across the eight published queries, the optional Windows policy lost [four exact stock matches](RESULTS.md).

## Demonstration queries

These examples require separate [sample access](README.md) and matching local symbols. Skip a case if you lack the authorized image or its symbols. Substitute your actual paths in the commands below.

### CS2 on Windows 10

Use the [decompressed CS2 image](README.md#reproduce-cs2) with Elastic Endpoint (PID 3248). These commands assume Volatility has the matching Windows symbols. For a separate symbol directory, add `-s PATH` before the plugin name.

```console
vol --offline -q -r json -f cases/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
vol --offline -q -r json -p MemTruth -f cases/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
vol --offline -q -r json -p MemTruth --memtruth-heal-smear -f cases/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
vol --offline -q -r json -p MemTruth --memtruth-no-unblind -f cases/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
vol --offline -q -r memtruth_json -p MemTruth -f cases/CobaltStrike_Injection_2.mem memtruth.windows.cowdiff --pid 3248 --unbacked-only
vol --offline -q -r memtruth_json -p MemTruth -f cases/CobaltStrike_Injection_2.mem memtruth.windows.observability --pid 3248
```

Stock, default and optional Windows scans found 1, 90 and 91 distinct image bases. The corresponding `InLoad` counts were 1, 38 and 38. For PID 3248, Observability reported 69 conflicts in 540 assessments.

For the [capture-wide comparison](RESULTS.md#cs2-observability), omit the PID filter. This command saves the report in the current directory. Choose a fresh output filename.

```console
vol --offline -q -r memtruth_html -p MemTruth -f cases/CobaltStrike_Injection_2.mem memtruth.windows.observability > cs2-observability.html
```

Find `MMU conflicts / assessed` and `Distinct assessed PFN values`. The [report guide](../docs/Reading-Reports.md) explains why an assessment can count a frame already seen in another process.

### Severed on Linux

The example uses `cases/memory.elf` and matching symbols under `cases/severed_symbols/linux/`. Substitute your paths. PID 1 produced 248 new exact matches across 22 distinct starting pages. Use a fresh log filename for each run.

```console
vol --offline -q -r json -s cases/severed_symbols -f cases/memory.elf linux.vmayarascan --pid 1 --yara-string "GLIBC_2."
vol --offline -q -r json -s cases/severed_symbols -p MemTruth --memtruth-provenance-log fresh-run.jsonl -f cases/memory.elf linux.vmayarascan --pid 1 --yara-string "GLIBC_2."
python -B MemTruth/tools/verify.py --offline --bench-only --bench-linux-pid 1 --linux-dump cases/memory.elf --linux-sym-dir cases/severed_symbols --expect-linux-counts 0 0 248 --out-dir results_severed
```

## How to audit a match

1. Retain the command, framework version, image hash, PID, symbol identifiers and raw JSON. Keep logs and traces private.
2. Decode each hexadecimal `Value` and retain exact matches to the ASCII query. Compare sets of offsets for the same image, PID and query. Count retained, added and lost addresses separately.
3. Add `--memtruth-provenance-log fresh-run.jsonl` after `-p MemTruth`. Match each address to its process layer, PID and 4 KiB virtual page. The log records the first fallback or refusal per page in that layer.
4. For a raw image use `PFN × 4096 + in-page offset`. For a bitmap crash dump, locate the frame's ordinal among stored pages. For ELF, translate through the file-backed part of the appropriate `PT_LOAD` segment. Resolve each page separately.
5. Check VAD or VMA associations and flag missing names. Compare stock and opt-out JSON within a single run. The [manifest](../docs/data/EVIDENCE.json) records historical output hashes. Ordering and formatting may vary across environments.

### Worked example across two pages

The Severed match begins at `0x7bc6aba53ffb`, five bytes before the virtual page boundary. The next three bytes come from a noncontiguous physical frame.

| Virtual page | Logged PFN | Physical start | Bytes |
|---|---|---|---|
| `0x7bc6aba53000` | `0x52bc8` | `0x52bc8ffb` | `GLIBC` |
| `0x7bc6aba54000` | `0x8c761` | `0x8c761000` | `_2.` |

Read five bytes from the first ELF location and three from the second. Concatenating them gives `GLIBC_2.`.

## Linux executable-only policy

```console
vol --offline -q -r json -s ci/symbols -p MemTruth --memtruth-linux-exec-only --memtruth-provenance-log restricted.jsonl -f ci/linux-sample-1.bin linux.vmayarascan --pid 1 --yara-string "GLIBC_2."
```

Stock translations take precedence. On a miss, only file mappings confirmed executable qualify for fallback. Unknown flags produce `linux_flags_unknown_refused`. Non-executable mappings produce `linux_nonexec_refused`. A nonzero, nonpresent leaf still takes precedence over these filters.

The restricted Debian scan returned 33 matches, retaining all 29 stock offsets. On Severed the restriction returned zero, compared with 248 under default fallback. Record which policy you used. Restricting by VMA permissions can exclude useful file metadata and cannot identify every private copy.

## Additional checks

| Question | Evidence |
|---|---|
| Can the right count hide a changed address? | [Negative controls](../tests/test_page_checks.py) cover same-count substitutions, missing provenance, conflicting frames, bitmap holes and cross-page strings. |
| Can a known mapping be recovered? | [Held-out pages](../docs/validation/Held-Out.md) compare frame numbers and contents on six images. |
| Why did CoWDiff return zero? | [Control study](../docs/validation/Control-Study.md) and [report counters](../docs/Reading-Reports.md). |
| What does a grade measure? | [Score checks](../docs/validation/Score-Checks.md) show how missing observations affect interpretation. |
| How do results vary across inputs and builds? | [Windows 11](../docs/validation/Windows-11.md), [six Linux captures](../docs/validation/Linux-Extension.md) and [the development snapshot](../docs/validation/Develop-Check.md). |

### Historical timing check

Four default scans of the Foundation Windows image used the same Volatility 2.28.2 checkout, PID, query, JSON renderer and warm symbol cache, with logging off. Historical MemTruth builds 1.2.1, 1.2.2, 1.2.2 and 1.2.1 took 82.110, 42.364, 30.751 and 57.848 seconds respectively. All returned 160 matches with JSON SHA-256 `51d4720dabf66e8a6a0738e75f29c1574bcda280db4ace934a53b6ef91fdb9fd`.

The later build resolved VAD names only for logging. Concurrent workloads and two measurements per build limit the timing comparison. A separate end-to-end run took 15.4 seconds with stock and 26.6 seconds with default fallback.

See [technical details](../docs/TECHNICAL_DETAILS.md) for the translation model and [the documentation index](../docs/README.md) for the full evidence set.
