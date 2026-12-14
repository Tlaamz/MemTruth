# Working with your own memory image

First get a process list from stock Volatility. Then choose a process, run a report or repeat an existing search. For a complete example with no paths or PIDs to edit, use a [public sample](../sample/README.md).

[Setup](#installation) · [Find a PID](#select-a-process) · [Save HTML reports](#run-the-three-reports) · [Compare a search](#compare-a-search) · [Options](#global-options) · [Troubleshooting](#troubleshooting)

## Installation

**New to Volatility?** [Set up an isolated environment](../README.md#installation). If you already followed those steps, go straight to [Select a process](#select-a-process).

### Load MemTruth per command

**Already have Volatility?** Open its Python environment or [create a separate one](../README.md#installation) to preserve existing dependency versions. From the directory that contains `memtruth/` and `requirements.txt`, install the dependencies and check plugin discovery.

```console
python -m pip install -r requirements.txt
python -m pip check
vol --offline -h
vol --offline -p . -h
```

Only the second help listing should include the six `memtruth.windows.*` and `memtruth.linux.*` plugins. Keep the virtual environment and archives outside the plugin directory. Volatility searches it recursively. For an optional self-test without an image, run `python -B tools/verify.py --offline`.

| Where you run the command | How to load MemTruth |
|---|---|
| Inside the extracted project | `vol -p . -h` |
| In the directory containing a folder named `MemTruth` | `vol -p "./MemTruth" -h` |
| Inside a Volatility source checkout beside `MemTruth` | `python vol.py -p "../MemTruth" -h` |

From anywhere else, supply the full path to the directory containing `memtruth/`. Quote paths with spaces. A GitHub ZIP usually extracts to `MemTruth-main`. Use that name if you kept it. To install into a second checkout permanently, see [copy the package](#copy-the-package-into-a-separate-checkout).

### Minimal plugin directory

For direct Volatility use, copy the complete `memtruth/` directory to a clean directory of your choice. Keep its subfolders intact. After installing the dependencies, you can work from any directory.

```text
plugins/
└── memtruth/
    ├── __init__.py
    ├── automagic/
    ├── core/
    ├── linux/
    ├── renderers/
    └── windows/
```

From the directory containing `plugins/`, check discovery with `vol --offline -p "./plugins" -h`. Use `-p "./plugins"` wherever this guide uses `-p .`. Volatility needs no sample, tests, reference results or report scripts for direct commands. Keep the project if you want the optional [three-report helper](#run-the-three-reports).

## Select a process

Use a working copy of an x86-64 capture. Keep the image, symbols and reports outside the project. The examples below use this layout to make the relative paths concrete. You can replace the quoted paths with your own, without moving any evidence.

```text
work/
├── MemTruth/             ← run commands here
│   ├── memtruth/
│   └── requirements.txt
└── case/
    ├── memory.raw        ← your Windows or Linux image
    └── symbols/
        ├── windows/      ← Windows symbols, if working offline
        └── linux/        ← Linux symbols for the captured kernel
```

Use the section for the **captured system**. You need only its symbols. Point `-s` at the parent `symbols` directory.

### Windows image

With network access, Volatility can fetch Windows symbols. List processes before adding any MemTruth options.

```console
vol -f "../case/memory.raw" windows.pslist
```

For an offline case, supply the matching local symbols instead.

```console
vol --offline -s "../case/symbols" -f "../case/memory.raw" windows.pslist
```

Choose a process by name and creation time. Read its `PID` column. Replace `1234` with that PID in the commands below. For an online Windows run, you may omit `--offline -s "../case/symbols"` from the direct `vol` commands.

[Run one plugin](#plugins) · [Save HTML using local symbols](#run-the-three-reports) · [Compare a search](#compare-a-search)

### Linux image

Place the Volatility symbol file (ISF) matching the captured kernel under `../case/symbols/linux/`. If you need to identify the kernel, see [Volatility's Linux guide](https://volatility3.readthedocs.io/en/latest/getting-started-linux-tutorial.html).

```console
vol --offline -s "../case/symbols" -f "../case/memory.raw" linux.pslist
```

Select a row and note its PID. Replace `1234` with that number. If the process list fails, [check the symbols](#troubleshooting) before continuing.

[Run one plugin](#plugins) · [Save HTML](#run-the-three-reports) · [Compare a search](#compare-a-search)

## Run the three reports

From the full project directory, use this shortcut for a single active process if you have local symbols. It reads your image directly, without running sample checks or the test suite. Select **one** command. Replace the paths and `1234`, then choose a new or empty output directory.

**Windows image**

```console
python -B tools/verify.py --win-dump "../case/memory.raw" --win-sym-dir "../case/symbols" --case-pid 1234 --out-dir "../case/reports"
```

**Linux image**

```console
python -B tools/verify.py --linux-dump "../case/memory.raw" --linux-sym-dir "../case/symbols" --case-pid 1234 --out-dir "../case/reports"
```

The helper runs offline. It checks the PID with `pslist`, limits mapping conflicts to 25 and leaves the Windows journal scan off. In `../case/reports/` open the HTML file ending in `_observability.html` first. Then look at `_smearaudit.html` and `_cowdiff.html` for specific disagreements.

### Check the receipt

The helper writes `case.json` after all three reports finish and the final image hash agrees with the starting hash. This unsigned receipt records the PID, versions, report filenames, row counts, SHA-256 digests and CoWDiff status. Preserve the original acquisition record and command warnings. Review all rows before sharing HTML, including rows hidden by browser filters.

## Compare a search

Unblind runs when a supported plugin reads process memory with MemTruth loaded. Save an ordinary search first. Change only `-p .` on the second run. Keep the same image, symbols, process and query.

**Windows image** · Look for a string that occurs in many executable headers.

```console
vol --offline -s "../case/symbols" -f "../case/memory.raw" windows.vadyarascan --pid 1234 --yara-string "This program cannot be run"
vol --offline -s "../case/symbols" -f "../case/memory.raw" -p . windows.vadyarascan --pid 1234 --yara-string "This program cannot be run"
```

**Linux image** · Search for a library version marker.

```console
vol --offline -s "../case/symbols" -f "../case/memory.raw" linux.vmayarascan --pid 1234 --yara-string "GLIBC_2."
vol --offline -s "../case/symbols" -f "../case/memory.raw" -p . linux.vmayarascan --pid 1234 --yara-string "GLIBC_2."
```

Compare the addresses and returned bytes. A higher total can hide a lost result. A file page in RAM may differ from a private copy the process had. [Follow a match back to the image](../sample/RESULTS.md#debian) or [repeat both scans on known inputs](../sample/VALIDATION.md#run-the-built-in-plugins-directly).

## Plugins

For just one report, run its Volatility command directly. Use global options before the plugin name and plugin options after it. All six accept `--pid` followed by one or more process IDs. Omit it to examine eligible processes. For help with a plugin, use `vol --offline -p . memtruth.windows.cowdiff -h`.

### Observability

How much of the sampled executable memory was readable?

```console
vol --offline -p . -s "../case/symbols" -f "../case/memory.raw" memtruth.windows.observability --pid 1234
vol --offline -p . -s "../case/symbols" -f "../case/memory.raw" memtruth.linux.observability --pid 1234
```

Read `Sampled virtual pages` first. The total is the number of pages examined. MemTruth uses mapping information to estimate how many sampled pages the original process layer can read (`Baseline`) and how many it can reach with fallback (`Enhanced`). It does not read and verify every byte for this estimate. More readable pages need not produce more hits for a particular search.

Next, check `MMU assessment coverage`. Both [grades](validation/Score-Checks.md) show `N/A` for fewer than 31 assessed mappings or a missing required denominator. A missing region can escape the count entirely. [Even A+ can miss a region](validation/Score-Checks.md#a-known-missing-mapping-can-still-score-a).

### SmearAudit

Which mappings, process records or timestamps disagree?

```console
vol --offline -p . -s "../case/symbols" -f "../case/memory.raw" memtruth.windows.smearaudit --pid 1234 --max-mmu-findings 25
vol --offline -p . -s "../case/symbols" -f "../case/memory.raw" memtruth.linux.smearaudit --pid 1234 --max-mmu-findings 25
```

Start with `Category`, `TargetVA` and `Proof`. For a mapping conflict, compare `ProcessPFN` with `ReferencePFN`. A disagreement alone cannot establish its cause.

- `--max-mmu-findings N` limits MMU conflict rows only. The default is 50.
- `--scan-usn-clock` adds a Windows search for cached journal timestamps. Clock observations can span the whole system, even with a PID filter. They cannot date a particular code change.

### CoWDiff

Where does a private page differ from the file reference in RAM?

```console
vol --offline -p . -r memtruth_json -s "../case/symbols" -f "../case/memory.raw" memtruth.windows.cowdiff --pid 1234
vol --offline -p . -r memtruth_json -s "../case/symbols" -f "../case/memory.raw" memtruth.linux.cowdiff --pid 1234
```

Check `interpretation.status` and `interpretation.counts.compared_pairs` first. Each row in `records` describes a changed range. Review `PatchVA`, `Symbol`, `BytesChanged`, `TargetKind` and `OwnershipEvidence`. Several ranges can share a page. [An empty report can have several causes](Reading-Reports.md).

| Option | Effect |
|---|---|
| `--include-smear` | Also examine inconsistent mappings and pages with unresolved ownership. |
| `--unbacked-only` | Keep only resolved destinations in private or anonymous mappings. Save the unfiltered report first. |
| `--dump` | Export eligible copy-on-write page pairs and JSON details. Set Volatility’s `-o DIR` before the plugin name and keep the files private. |

## Global options

| Option | Effect |
|---|---|
| `--memtruth-no-unblind` | Bypass transparent fallback for built-in plugins. |
| `--memtruth-linux-exec-only` | Restrict Linux cache fallback to mappings with a confirmed executable flag. Ordinary translations remain available. |
| `--memtruth-heal-smear` | On Windows, substitute a reference or decline certain inconsistent reads. This changes the read view and can remove matches. The image stays unchanged. |
| `--memtruth-provenance-log FILE` | Write fallback decisions and refusals as JSON Lines. Choose a fresh file. Ordinary reads are omitted. Disabling fallback with `--memtruth-no-unblind` also disables this log. |
| `-r memtruth_json` or `-r memtruth_html` | Request structured records or a standalone HTML report. Use `-r json` for Volatility’s standard array. |

To record fallback decisions for the Linux search, add a fresh log path. Match `pid` and `va_page` to the hit's PID and starting page.

```console
vol --offline -p . --memtruth-provenance-log "../case/pages.jsonl" -r json -s "../case/symbols" -f "../case/memory.raw" linux.vmayarascan --pid 1234 --yara-string "GLIBC_2."
```

## Troubleshooting

**Opened a new terminal?** Return to the folder with `requirements.txt`. If you used the [standard setup](../README.md#installation), run the line for your shell. This changes only the current terminal.

PowerShell

```powershell
$env:Path = (Resolve-Path "../memtruth-venv/Scripts").Path + ";" + $env:Path
```

Bash or Zsh

```sh
. ../memtruth-venv/bin/activate
```

| Symptom | First thing to check |
|---|---|
| `py` or `python3` is missing | If `python --version` shows Python 3.11, use `python -m venv ../memtruth-venv`. On Linux, install your distribution's matching `venv` package if needed. |
| `vol` is missing or uses a different Python | Reopen the environment as shown above or replace `vol` with `python -B tools/vol_cli.py` from the project root. |
| No MemTruth names in help | Run `vol --offline -p . -h` beside `requirements.txt`. Use `-vv -h` to inspect import errors. |
| Scanner missing or a dependency failed to build | Run `python -c "import capstone, yara, volatility3.cli"`. Try a Python version with a compatible `yara-python` wheel for your platform. |
| Unsatisfied kernel requirements | Confirm that stock `pslist` works, the symbols match the capture and `-s` points one level above `linux/` or `windows/`. |
| PID missing | Rerun `pslist` without a PID filter. Select an active process in this image. |
| Missing `case.json` | Treat the reports as incomplete. Review the error and retry in a fresh output directory. |

## Copy the package into a separate checkout

For repeated use, copy the **entire** [memtruth/](../memtruth/) directory into `volatility3/plugins/` inside a dedicated Volatility source checkout. If that checkout is named `volatility3-memtruth` beside this project, you should have `../volatility3-memtruth/volatility3/plugins/memtruth/__init__.py`.

```console
python -B ../volatility3-memtruth/vol.py --offline -h
```

Look for all six plugin names. Use `python -B ../volatility3-memtruth/vol.py` instead of `vol` and omit `-p .` in that checkout. Keep the original project for the sample and report helpers.

**For comparisons, use a clean Volatility installation.** A permanent copy also enables fallback on ordinary runs. The benchmark stops if Volatility already finds MemTruth without `-p`. Disabling fallback still leaves the suite loaded.
