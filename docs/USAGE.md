# Using MemTruth with Volatility 3

Run commands from the repository root, where `quickstart.py` lives. For a first comparison, follow the [quick start](../README.md#quick-start). To examine one process, [save all three reports](#run-the-three-reports) or run the plugins individually.

## Installation

### Load MemTruth per command

Use a clean Python 3.11 environment. The published examples use Volatility 3 version 2.28.2.

```console
python -m pip install -r requirements.txt "volatility3==2.28.2"
vol --offline -h
vol --offline -p . -h
```

Only the second help listing should show the six MemTruth plugins. The dot points to the directory **containing** `memtruth/`. From another directory, replace it with the repository path. If `vol` is outside your PATH, use `python -B tools/vol_cli.py` in its place.

### Copy the package into a separate checkout

For repeated use, copy the entire [memtruth/](../memtruth/) directory into `volatility3/plugins/` inside a clean Volatility checkout. For a checkout beside this repository, verify that `../volatility3/volatility3/plugins/memtruth/__init__.py` exists. Use the same Python environment as above.

```console
python -B ../volatility3/vol.py --offline -h
```

Check for all six plugin names. In the direct commands below, replace `vol` with `python -B ../volatility3/vol.py` and omit `-p .`. Keep this repository for the sample and reporting tools.

**Use a separate, unmodified installation for benchmarks.** A permanent copy enables fallback on ordinary runs. The benchmark stops if Volatility already lists MemTruth without `-p`. Disabling fallback still leaves the suite loaded.

## Select a process

The examples use the [prepared Foundation samples](../sample/README.md) in their default directories. Check the process name and PID in your capture. A PID can be reused. For your own case, use an authorized working copy, record its hash and point `-s` to the parent of `windows/` or `linux/`.

```console
vol --offline -s ../ci-win/symbols -f ../ci-win/win-10_19041-2025_03.dmp windows.pslist --pid 3952
vol --offline -s ../ci/symbols -f ../ci/linux-sample-1.bin linux.pslist --pid 1
```

## Plugins

Put global options before the plugin name and plugin options after it. All six accept `--pid` followed by one or more process IDs. Omit it to examine eligible processes. Use `vol --offline -p . memtruth.windows.cowdiff -h` for one plugin’s help.

### Observability

```console
vol --offline -p . -s ../ci-win/symbols -f ../ci-win/win-10_19041-2025_03.dmp memtruth.windows.observability --pid 3952
vol --offline -p . -s ../ci/symbols -f ../ci/linux-sample-1.bin memtruth.linux.observability --pid 1
```

Read `Metric`, `Value` and `Evidence / Detail` together. Compare assessed pages with candidates and check unresolved counts. Read the counts before the [grade](validation/Score-Checks.md). Both grades show `N/A` for fewer than 31 assessed MMU mappings or a missing required denominator. Several mappings may share a frame. The grade describes this sample and reading policy. It cannot tell you the probability that a capture is complete.

### SmearAudit

```console
vol --offline -p . -s ../ci-win/symbols -f ../ci-win/win-10_19041-2025_03.dmp memtruth.windows.smearaudit --pid 3952 --max-mmu-findings 25
vol --offline -p . -s ../ci/symbols -f ../ci/linux-sample-1.bin memtruth.linux.smearaudit --pid 1 --max-mmu-findings 25
```

Start with `Category`, `TargetVA` and `Proof`. For a mapping conflict, compare the physical frame numbers in `ProcessPFN` and `ReferencePFN`. A disagreement alone cannot establish its cause.

- `--max-mmu-findings N` limits MMU conflict rows only. The default is 50.
- `--scan-usn-clock` adds a Windows search for cached journal timestamps. Clock observations can span the whole system, even with a PID filter. They cannot date a particular code change.

### CoWDiff

```console
vol --offline -p . -r memtruth_json -s ../ci-win/symbols -f ../ci-win/win-10_19041-2025_03.dmp memtruth.windows.cowdiff --pid 3952
vol --offline -p . -r memtruth_json -s ../ci/symbols -f ../ci/linux-sample-1.bin memtruth.linux.cowdiff --pid 1
```

Check `interpretation.status` and `interpretation.counts.compared_pairs` first. Each row in `records` describes a changed range. Review `PatchVA`, `Symbol`, `BytesChanged`, `TargetKind` and `OwnershipEvidence`. Several ranges can share a page.

| Option | Effect |
|---|---|
| `--include-smear` | Also examine inconsistent mappings and pages with unresolved ownership. |
| `--unbacked-only` | Keep only resolved destinations in private or anonymous mappings. Save the unfiltered report first. |
| `--dump` | Export eligible copy-on-write page pairs and JSON details. Set Volatility’s `-o DIR` before the plugin name and keep the files private. |

On Windows PID 3952, `--unbacked-only` filters out the only changed range. Its destination is file-backed. On Debian PID 1, no separate page pair reached comparison. [Reading reports](Reading-Reports.md) explains why both tables can be empty.

## Global options

Loading MemTruth lets eligible process reads try a file page from the capture when translation fails. That page may differ from a private copy. Keep the [original scan](../sample/VALIDATION.md) for comparison.

| Option | Effect |
|---|---|
| `--memtruth-no-unblind` | Bypass transparent fallback for built-in plugins. |
| `--memtruth-linux-exec-only` | Restrict Linux cache fallback to mappings with a confirmed executable flag. Ordinary translations remain available. |
| `--memtruth-heal-smear` | On Windows, substitute a reference or decline certain inconsistent reads. This changes the read view and can remove matches. The image stays unchanged. |
| `--memtruth-provenance-log FILE` | Write fallback decisions and refusals as JSON Lines. Choose a fresh file. Ordinary reads are omitted. Disabling fallback with `--memtruth-no-unblind` also disables this log. |
| `-r memtruth_json` or `-r memtruth_html` | Request structured records or a standalone HTML report. Use `-r json` for Volatility’s standard array. |

For example, log the page decisions behind a built-in Debian scan. Match `pid` and `va_page` in the log to the hit’s PID and starting page. [Sample results](../sample/RESULTS.md) show how to check a match.

```console
vol --offline -p . --memtruth-provenance-log ../debian-1.jsonl -r json -s ../ci/symbols -f ../ci/linux-sample-1.bin linux.vmayarascan --pid 1 --yara-string "GLIBC_2."
```

## Run the three reports

Choose one command. The verifier runs offline, checks one active PID with `pslist` and writes three HTML files to a new or empty directory. It limits MMU findings to 25 and leaves the Windows journal scan off.

```console
python -B tools/verify.py --win-dump ../ci-win/win-10_19041-2025_03.dmp --win-sym-dir ../ci-win/symbols --case-pid 3952 --out-dir ../case-windows
python -B tools/verify.py --linux-dump ../ci/linux-sample-1.bin --linux-sym-dir ../ci/symbols --case-pid 1 --out-dir ../case-linux
```

### Check the receipt

Open `case.json` in the output directory. The verifier writes this unsigned receipt after all three reports finish and the image hash matches its starting value. Check the PID, versions, report filenames, row counts, SHA-256 digests and CoWDiff status. Keep the acquisition record and command warnings alongside the reports. Review all rows before sharing HTML, including rows hidden by browser filters.

## Troubleshooting

| Symptom | Check |
|---|---|
| Unknown plugin or renderer | Run `vol --offline -p . -h` from the repository root. Use `-vv -h` to inspect import errors. |
| Scanner missing | Check that `yara-python` from `requirements.txt` is installed in the interpreter running Volatility. |
| Missing PID or unsatisfied kernel requirements | Check the capture, exact symbol match and symbol directory. Run the appropriate `pslist` without a PID filter. |
| Missing `case.json` | Treat the reports as incomplete. Review the error and retry in a fresh directory. |
