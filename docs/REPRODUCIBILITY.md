# Reproduce the comparisons

The two Foundation examples run offline after you install the dependencies and obtain the archives. The first comparison asks whether an existing plugin can reach more bytes without losing its original matches. On Windows the test searches a Microsoft Edge process for an executable-header string. On Debian it searches the system’s initial process for a library version marker.

**First review.** Prepare one sample, run the helper and compare its summary with the expected counts below. That completes the basic check.

**Optional follow-up.** Use the direct commands to inspect Volatility’s own output. Use a peer check to ask whether other processes mapped the same file page. The [one-process workflow](Field-Guide.md) addresses coverage and code differences separately. The additional captures and timing study are independent experiments.

## Quick preparation for either sample

Open a terminal in the repository root, the directory containing `quickstart.py`. Use Python 3.11 in a clean environment. The [published measurements](data/EVIDENCE.json) used [Volatility 3 v2.28.2](https://github.com/volatilityfoundation/volatility3/releases/tag/v2.28.2).

```console
python -m pip install -r requirements.txt "volatility3==2.28.2"
```

**Keep MemTruth outside Volatility's plugin directories until all comparisons are complete.** Bare Volatility must run without discovering MemTruth. The benchmark checks the help output before scanning. If discovery already lists MemTruth, use a clean environment. The opt-out run still loads the extension.

Choose one sample. Use the [reference image digests](Sample-Data.md) to identify the inputs.

| Sample | First run from `MemTruth/` | Prepared directory | Free space |
|---|---|---|---:|
| Windows 10, download the public archives | `python -B quickstart.py --windows --download` | `../ci-win` | 2.7 GiB |
| Debian, download the public archives | `python -B quickstart.py --download` | `../ci` | 700 MiB |

For a local run, keep the two compressed files for your system together. Replace `--download` with `--archives ../archives` or give the path to the folder containing them. The helper checks both archives, the decompressed image and the selected symbol file. If an input differs, check its source before continuing. Use `--work` with a fresh directory if a previous extraction was interrupted.

The helper reuses a prepared directory offline. Each run creates a new `run-…` folder there. Open `run.log` for the checks and `results/windows-audit.json` or `results/linux-audit.json` for the added addresses. The terminal prints the exact paths.

## What the verifier checks

| Sample | Stock | Opt-out | Default | Optional Windows | Retained / added / lost with default |
|---|---:|---:|---:|---:|---:|
| Windows PID 3952 | 49 | 49 | 160 | 160 | 49 / 111 / 0 |
| Debian PID 1 | 29 | 29 | 33 | n/a | 29 / 4 / 0 |

These are distinct offsets where the decoded `Value` equals the ASCII query. The verifier prints both `rows` and `exact_matches`. On these images, every row must match. An address can contribute only once to a given image, PID and query.

| Mode | Extra Volatility arguments | Purpose |
|---|---|---|
| Stock | None | Establish the baseline in bare Volatility. |
| Opt-out | `-p . --memtruth-no-unblind` | Load MemTruth with fallback disabled. The resulting JSON must equal stock byte for byte within the run. |
| Default | `-p .` | Measure the effect of fallback on the same query. |
| Optional Windows | `-p . --memtruth-heal-smear` | Evaluate the extra Windows policy separately. |

The verifier checks the decompressed image SHA-256, confirms the PID with stock `pslist`, checks each mode's counts and requires every stock address to survive. A failed check or command returns a nonzero exit status.

The quick start also enables `--audit-pages`. This checks the SHA-256 of each sorted address set against the published baseline and reads the added default matches directly from the image. Windows added 111 matches on 111 pages. Debian added four matches on one page. The page frame numbers come from MemTruth. Matching bytes confirm the content at those frames. Process ownership and execution need separate evidence.

## Run the built-in plugins directly

Run each pair after preparing its sample. [The launcher](../tools/vol_cli.py) calls Volatility's console entry point with the current Python interpreter. In each pair, **only the second command adds `-p .`**. The dot points to the directory containing the complete `memtruth/` package.

If you prefer a source checkout, place it beside `MemTruth/` as `volatility3/`. Substitute `../volatility3/vol.py` for `tools/vol_cli.py` in direct commands. Pass `--vol-py ../volatility3/vol.py` to `quickstart.py` or `tools/verify.py` to select the same checkout.

### Windows CI

The example uses one Microsoft Edge process (`msedge.exe`) in this Windows 10 capture. Its process identifier is 3952. Confirm the name and identifier before running the search.

```console
python -B tools/vol_cli.py --offline -s ../ci-win/symbols -f ../ci-win/win-10_19041-2025_03.dmp windows.pslist --pid 3952
```

```console
python -B tools/vol_cli.py --offline -q -r json -s ../ci-win/symbols -f ../ci-win/win-10_19041-2025_03.dmp windows.vadyarascan --pid 3952 --yara-string "This program cannot be run"
python -B tools/vol_cli.py --offline -q -r json -s ../ci-win/symbols -p . -f ../ci-win/win-10_19041-2025_03.dmp windows.vadyarascan --pid 3952 --yara-string "This program cannot be run"
```

For a separate benchmark with a fixed output path and a [peer check](validation/Windows-Peers.md), run the following from the same directory.

```console
python -B tools/verify.py --offline --vol-cache ../ci-win/cache --foundation-ci --audit-pages --bench-only --win-dump ../ci-win/win-10_19041-2025_03.dmp --win-sym-dir ../ci-win/symbols --out-dir results_win
python -B tools/peer_windows.py --image ../ci-win/win-10_19041-2025_03.dmp --symbols ../ci-win/symbols --benchmark results_win --check
```

To inspect the original archives, see the [Foundation release](https://github.com/volatilityfoundation/volatility3-test-data/releases/tag/v0.0.1), [gzip image](https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1/win-10_19041-2025_03.dmp.gz) and [symbol ZIP](https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1/symbols_win-10_19041-2025_03.zip). The helper places the single JSON symbol file under `../ci-win/symbols/windows/ntkrnlmp.pdb/`.

### Linux CI

In this Debian image, PID 1 is the initial process. The marker `GLIBC_2.` is part of a common library version string. Compare exact addresses first, then check how many fall on the same page.

```console
python -B tools/vol_cli.py --offline -q -r json -s ../ci/symbols -f ../ci/linux-sample-1.bin linux.vmayarascan --pid 1 --yara-string "GLIBC_2."
python -B tools/vol_cli.py --offline -q -r json -s ../ci/symbols -p . -f ../ci/linux-sample-1.bin linux.vmayarascan --pid 1 --yara-string "GLIBC_2."
```

For the same checks with a fixed output path and a [Linux peer comparison](validation/Peer-Checks.md), run the next two commands.

```console
python -B tools/verify.py --offline --vol-cache ../ci/cache --foundation-ci --audit-pages --bench-only --linux-dump ../ci/linux-sample-1.bin --linux-sym-dir ../ci/symbols --out-dir results_linux
python -B tools/peer_check.py --image ../ci/linux-sample-1.bin --symbols ../ci/symbols --check
```

Leave `../ci/symbols/linux/Debian_3.2.57-3+deb7u2_3.2.0-4-amd64_x64.json.xz` compressed. On both systems, point `-s` at the parent `symbols` directory.

The [sample helper](../tools/prepare_sample.py) pins the following symbol archive digests.

| Archive | SHA-256 |
|---|---|
| `symbols_win-10_19041-2025_03.zip` | `abd6500fba6a59c9a7c21f2c4b8a4d7edc2da417ec3161311a19a0e0beffd94e` |
| `linux.zip` | `58bb7da2ed1e491ce922d04a59881d201e233b5605c9fd5a7f0c08ee528253c6` |

## Choosing verifier options

- `--foundation-ci` accepts one or both reference images, even if renamed. A benchmark using an original Foundation filename and its reference PID also enables the corresponding checks.
- `--audit-pages` requires `--foundation-ci` and a new or empty output directory. The PowerShell equivalents are `-AuditPages -FoundationCI`. Keep raw logs and trace files private.
- `--bench-only` runs comparisons and skips the three HTML reports. Omit it with `--foundation-ci` to include the reports. For a single process, use the [offline case workflow](Field-Guide.md) separately.
- `python -B tools/verify.py --offline` without an image runs tests and discovery only.

The verifier rejects new discovery warnings. On Python 3.14 it can encounter a SQLite shutdown warning. It permits that notice only when a run without the plugin directory produces the same warning equally often. Framework errors and WARNING messages fail the run. Review any Python warnings printed during image analysis.

### Other images

Use `--benchmark-multiplier` for a custom benchmark with reports, or `--bench-only` for the benchmark alone. Windows defaults to PID 3248 on other filenames. Override it with `--bench-win-pid`. Linux uses PID 1.

- `--expect-win-counts STOCK OFF DEFAULT HEAL` and `--expect-linux-counts STOCK OFF DEFAULT` check every mode. The older `--expect-win-hits` and `--expect-linux-hits` check only the final mode. Give an explicit final count of zero to accept a zero-match scan. A final row with mismatched bytes fails verification.
- `--require-retention` rejects any lost stock address on a custom corpus. Otherwise the verifier reports losses. The optional Windows policy lost four exact stock addresses across the eight published queries.
- `--scan-usn-clock` with `--win-dump` adds the Windows journal scan when generating reports. In PowerShell use `-ScanUsnClock` and `-WinDump`. A kernel timestamp alone cannot establish an acquisition interval.

## Demonstration queries

These optional examples correspond to the recording guide. The CS2 example asks whether more mapped headers also appear on a loader list. Severed shows how many string matches can share a page. Both use different captures from the Foundation checks. [Prepare CS2](Sample-Data.md#reproduce-cs2) in `../samples/` and make matching Windows symbols available. These commands allow Volatility to fetch missing symbols. Add `--offline` if the symbols are already local.

For CS2 PID 3248, the [loader comparison](Sample-Outputs.md) found 1 distinct image base with stock, 90 with default fallback and 91 with the optional policy. The corresponding `InLoad` counts were 1, 38 and 38. The PID-scoped visibility estimate rose from 10.37% to 57.57%.

```console
python -B tools/vol_cli.py -q -r json -f ../samples/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
python -B tools/vol_cli.py -q -r json -p . -f ../samples/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
python -B tools/vol_cli.py -q -r json -p . --memtruth-heal-smear -f ../samples/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
python -B tools/vol_cli.py -q -r json -p . --memtruth-no-unblind -f ../samples/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
python -B tools/vol_cli.py -q -r memtruth_json -p . -f ../samples/CobaltStrike_Injection_2.mem memtruth.windows.cowdiff --pid 3248 --unbacked-only
python -B tools/vol_cli.py -q -r memtruth_json -p . -f ../samples/CobaltStrike_Injection_2.mem memtruth.windows.observability --pid 3248
```

For [Severed PID 1](Sample-Data.md#other-measurements), substitute your authorized local ELF image for `memory.elf` and its symbol root for `./severed_symbols`. The exact match count rose from 0 to 248 across 22 distinct starting pages. Use a fresh log filename on each run.

```console
python -B tools/vol_cli.py --offline -q -r json -s ./severed_symbols -f memory.elf linux.vmayarascan --pid 1 --yara-string "GLIBC_2."
python -B tools/vol_cli.py --offline -q -r json -s ./severed_symbols -p . --memtruth-provenance-log fresh-run.jsonl -f memory.elf linux.vmayarascan --pid 1 --yara-string "GLIBC_2."
python -B tools/verify.py --offline --bench-only --linux-dump memory.elf --linux-sym-dir ./severed_symbols --expect-linux-counts 0 0 248 --out-dir results_severed
```

## How to audit a match

1. Save the exact command, framework version, image hash, PID, symbol identifiers and raw JSON. Keep the literal and renderer constant across modes.
2. Decode the hexadecimal `Value` on each row. Keep exact matches to the ASCII query and compare the sets of offsets for that image, PID and query. Report retained, added and lost addresses separately.
3. Add `--memtruth-provenance-log fresh-run.jsonl` after `-p .`. Join by process layer, PID and virtual address rounded down to 4 KiB. The log records the first fallback or refusal per page for that layer. Keep the stock output for comparison.
4. On a raw image, multiply the logged PFN by 4,096 and add the in-page offset. For ELF use the file-backed portion of the appropriate `PT_LOAD` segment. For a bitmap crash dump convert the PFN to its ordinal among stored pages. Resolve every virtual page crossed by the match separately.
5. Check VAD or VMA associations and flag missing names. A content match alone cannot establish process use, intent or time of execution.

The [manifest](data/EVIDENCE.json) records the results. Its `runs` entries include single-run SHA-256 digests for traceability. Compare opt-out with stock within the same run. Timing, formatting and ordering can vary across machines.

### Worked example across two pages

In the Severed ELF image, PID 1 matched `GLIBC_2.` at `0x7bc6aba53ffb`. Only five bytes fit before the virtual page boundary. The next three bytes occupy a different physical frame.

| Virtual page | Logged PFN | Physical start | Length | Bytes |
|---|---|---|---:|---|
| `0x7bc6aba53000` | `0x52bc8` | `0x52bc8ffb` | 5 | `GLIBC` |
| `0x7bc6aba54000` | `0x8c761` | `0x8c761000` | 3 | `_2.` |

Translate each physical start through its ELF load segment. Reading eight contiguous physical bytes from the first address gives the wrong continuation.

## Linux executable-only policy

Add `--memtruth-linux-exec-only` before the plugin name. Stock translations take precedence. On a miss, only a file VMA with a confirmed executable flag qualifies for cache fallback. Unknown flags produce `linux_flags_unknown_refused`. Non-executable mappings produce `linux_nonexec_refused`. The refusal for a nonzero, nonpresent leaf still takes precedence.

```console
python -B tools/vol_cli.py --offline -q -s ../ci/symbols -f ../ci/linux-sample-1.bin -p . --memtruth-linux-exec-only --memtruth-provenance-log restricted.jsonl -r json linux.vmayarascan --pid 1 --yara-string "GLIBC_2."
```

The restricted search on Debian retained all 29 stock offsets and returned 33 exact matches. On Severed, the same restriction returned zero, compared with 248 under default fallback. Report the policy used. It can exclude useful file metadata and cannot identify every private copy.

## Additional checks

| Question | Evidence |
|---|---|
| Could a count stay right when an address changed? | [Negative controls](../tests/test_page_checks.py) cover a same-count substitution, conflicting frames, missing provenance, sparse bitmap holes and a cross-page string. |
| What happens when a known mapping is withheld? | [Held-out pages](validation/Held-Out.md) compare frame numbers and contents on six images. |
| Why did CoWDiff report zero? | [Run the controls](validation/Control-Study.md) and [read the counters](Reading-Reports.md). |
| What does an A grade mean? | [Sensitivity and denominators](validation/Score-Checks.md) show how high visibility can coexist with gaps. |
| What changes with other inputs or builds? | [Windows 11 build 22000](validation/Windows-11.md), [six more Linux captures](validation/Linux-Extension.md) and a [pinned development snapshot](validation/Develop-Check.md) cover different parts of that question. |

### Historical timing check

On Foundation Windows 10, four default scans without a provenance log used the same Volatility 2.28.2 checkout, PID, query, JSON renderer and warm symbol cache. The historical MemTruth builds ran in order 1.2.1, 1.2.2, 1.2.2 and 1.2.1. Wall times were 82.110, 42.364, 30.751 and 57.848 seconds respectively. All four returned 160 matches with JSON SHA-256 `51d4720dabf66e8a6a0738e75f29c1574bcda280db4ace934a53b6ef91fdb9fd`.

The later build resolved VAD names only for logging. Other work ran concurrently, and two measurements per build cannot establish a portable speedup. In a separate end-to-end run, default fallback took 26.6 seconds and stock took 15.4 seconds.

For routine use after benchmarking, see [the two loading options](../README.md#load-memtruth-for-later-work).
