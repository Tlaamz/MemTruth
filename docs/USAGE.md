# Working with your own memory image

[Setup](#installation) · [Choose a launcher](#choose-a-launcher) · [Find a PID](#select-a-process) · [Save HTML reports](#run-the-three-reports) · [Compare a search](#compare-a-search) · [Troubleshooting](#troubleshooting)

## Installation

Use your usual Python environment. Start in the directory **containing** `MemTruth/`. The examples call that directory `work/`. When running from source, use the directory containing Volatility’s `vol.py` as `work/`.

```text
work/
├── vol.py                 source checkout only
├── volatility3/           source checkout only
├── MemTruth/
│   ├── memtruth/
│   └── requirements.txt
├── memory.raw             example filename
└── symbols/               for local symbols
    ├── windows/
    └── linux/
```

Use your actual image and symbol paths. There is no need to move evidence. Quote paths with spaces, for example `-f "Case files/Windows 10.raw"`. If you kept the GitHub ZIP folder name, use `MemTruth-main` wherever an example says `MemTruth`.

### Load MemTruth per command

**Already running Volatility 3?** [Check discovery](#choose-a-launcher) first. Install dependencies only if needed. Pick one of the commands below. For a separate environment, see [optional setup](#optional-virtual-environment).

**Source checkout** · Run beside `vol.py`. The editable install uses your checkout. Replace `py` with `python3` or `python` as appropriate.

```console
py -m pip install -e . -r MemTruth/requirements.txt
```

**Packaged Volatility** · Run beside `MemTruth/`.

```console
python -m pip install -r MemTruth/requirements.txt
```

### Compatibility

The [requirements file](../requirements.txt) installs dependencies for all features. The [published versions](TECHNICAL_DETAILS.md#optional-evaluation) identify the environment used to measure the reference results.

- Volatility 3 **2.27 or newer** supports external renderers through `-p`. On 2.26.x the six plugins appear in help, but `-r memtruth_json` and `-r memtruth_html` are unavailable. Use the standard table or `-r json` for ordinary rows on those versions. The optional `--bench-only` comparisons use Volatility’s standard JSON. The three-report helper needs the external renderers.
- Capstone decodes instructions for CoWDiff. Without it, expect hexadecimal bytes and incomplete target information. Inspect the unfiltered report first.
- The YARA searches use `yara-python`. The [sample helper](../sample/README.md) checks both Capstone and YARA.

## Choose a launcher

[Volatility’s `vol.py`](https://github.com/volatilityfoundation/volatility3/blob/stable/vol.py) and the [installed `vol` command](https://github.com/volatilityfoundation/volatility3/blob/stable/pyproject.toml) start the same command-line interface. Choose one row for your analysis computer.

| How you run Volatility | Check discovery without an image |
|---|---|
| Windows source checkout | `py vol.py -p MemTruth -h` |
| Linux or macOS source checkout | `python3 vol.py -p MemTruth -h` |
| Packaged installation | `vol -p MemTruth -h` |

Look for three `memtruth.windows` and three `memtruth.linux` plugins. In the remaining examples, replace `vol` with your usual launcher. For commands beginning with `python`, use the interpreter from installation. Keep the same working directory throughout.

### Optional virtual environment

To isolate the dependencies, run the block for your shell before installation. Use your own environment name if you already have one.

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Bash or Zsh**

```sh
python3 -m venv .venv
. .venv/bin/activate
```

If activation is unavailable, use the environment's interpreter directly, such as `.\.venv\Scripts\python.exe` or `.venv/bin/python`. Keep the environment outside `MemTruth/` so Volatility does not search it for plugins.

### Minimal plugin directory

For direct Volatility commands, you can copy just the [memtruth/](../memtruth/) directory, with its subfolders intact, to any plugin directory. For instance, if `plugins/memtruth/__init__.py` exists, use `-p plugins`. Only the parent of `memtruth/` belongs after `-p`. No samples or test scripts are required. Keep the full project for the optional [three-report helper](#run-the-three-reports).

[Copy into a separate checkout](#copy-the-package-into-a-separate-checkout) if you prefer a permanent installation.

## Select a process

Use a working copy of a Windows x64 or Linux x86-64 capture. Choose the section for the **captured system**. Supply its matching symbols with `-s symbols`, pointing at the parent of `windows/` or `linux/`.

### Windows image

With network access, Volatility can fetch Windows symbols. List processes before adding any MemTruth options.

```console
vol -f memory.raw windows.pslist
```

For an offline case, supply the matching local symbols instead.

```console
vol --offline -s symbols -f memory.raw windows.pslist
```

Choose a process by name and creation time. Read its `PID` column. Replace `1234` with that PID in the commands below. For an online Windows run, you may omit `--offline -s symbols` from the direct `vol` commands.

[Run one plugin](#plugins) · [Save HTML using local symbols](#run-the-three-reports) · [Compare a search](#compare-a-search)

### Linux image

Place the Volatility symbol file (ISF) matching the captured kernel under `symbols/linux/`. If you need to identify the kernel, see [Volatility's Linux guide](https://volatility3.readthedocs.io/en/latest/getting-started-linux-tutorial.html).

```console
vol --offline -s symbols -f memory.raw linux.pslist
```

Select a row and note its PID. Replace `1234` with that number. If the process list fails, [check the symbols](#troubleshooting) before continuing.

[Run one plugin](#plugins) · [Save HTML](#run-the-three-reports) · [Compare a search](#compare-a-search)

## Run the three reports

From `work/` with the full project present, use this shortcut for a single active process if you have local symbols. It reads your image directly, without running sample checks or the test suite. Select **one** command. Replace the paths and `1234`, then choose a new or empty output directory.

**Windows image**

```console
python -B MemTruth/tools/verify.py --win-dump memory.raw --win-sym-dir symbols --case-pid 1234 --out-dir reports
```

**Linux image**

```console
python -B MemTruth/tools/verify.py --linux-dump memory.raw --linux-sym-dir symbols --case-pid 1234 --out-dir reports
```

The helper runs offline. It checks the PID with `pslist`, limits mapping conflicts to 25 and leaves the Windows journal scan off. In `reports/` open the HTML file ending in `_observability.html` first. Then look at `_smearaudit.html` and `_cowdiff.html` for specific disagreements.

### Check the receipt

The helper writes `case.json` after all three reports finish and the final image hash agrees with the starting hash. This unsigned receipt records the PID, versions, report filenames, row counts, SHA-256 digests and CoWDiff status. Preserve the original acquisition record and command warnings. Review all rows before sharing HTML, including rows hidden by browser filters.

## Compare a search

Unblind runs when a supported plugin reads process memory with MemTruth loaded. Save an ordinary search first. Add `-p MemTruth` only on the second run. Keep the same image, symbols, process and query.

**Windows image** · Look for a string that occurs in many executable headers.

```console
vol --offline -s symbols -f memory.raw windows.vadyarascan --pid 1234 --yara-string "This program cannot be run"
vol --offline -s symbols -f memory.raw -p MemTruth windows.vadyarascan --pid 1234 --yara-string "This program cannot be run"
```

**Linux image** · Search for a library version marker.

```console
vol --offline -s symbols -f memory.raw linux.vmayarascan --pid 1234 --yara-string "GLIBC_2."
vol --offline -s symbols -f memory.raw -p MemTruth linux.vmayarascan --pid 1234 --yara-string "GLIBC_2."
```

Compare the addresses and returned bytes. A higher total can hide a lost result. A file page in RAM may differ from a private copy the process had. [Follow a match back to the image](../sample/RESULTS.md#debian) or [repeat both scans on known inputs](../sample/VALIDATION.md#run-the-built-in-plugins-directly).

## Plugins

For just one report, run its Volatility command directly. Use global options before the plugin name and plugin options after it. All six accept `--pid` followed by one or more process IDs. Omit it to examine eligible processes. For help with a plugin, use `vol --offline -p MemTruth memtruth.windows.cowdiff -h`.

### Observability

How much of the sampled executable memory was readable?

```console
vol --offline -p MemTruth -s symbols -f memory.raw memtruth.windows.observability --pid 1234
vol --offline -p MemTruth -s symbols -f memory.raw memtruth.linux.observability --pid 1234
```

Read `Sampled virtual pages` first. The total is the number of pages examined. MemTruth uses mapping information to estimate how many sampled pages the original process layer can read (`Baseline`) and how many it can reach with fallback (`Enhanced`). It does not read and verify every byte for this estimate. More readable pages need not produce more hits for a particular search.

Next, check `MMU assessment coverage`. Both [grades](validation/Score-Checks.md) show `N/A` for fewer than 31 assessed mappings or a missing required denominator. A missing region can escape the count entirely. [Even A+ can miss a region](validation/Score-Checks.md#a-known-missing-mapping-can-still-score-a).

### SmearAudit

Which mappings, process records or timestamps disagree?

```console
vol --offline -p MemTruth -s symbols -f memory.raw memtruth.windows.smearaudit --pid 1234 --max-mmu-findings 25
vol --offline -p MemTruth -s symbols -f memory.raw memtruth.linux.smearaudit --pid 1234 --max-mmu-findings 25
```

Start with `Category`, `TargetVA` and `Proof`. For a mapping conflict, compare `ProcessPFN` with `ReferencePFN`. A disagreement alone cannot establish its cause.

- `--max-mmu-findings N` limits MMU conflict rows only. The default is 50.
- `--scan-usn-clock` adds a Windows search for cached journal timestamps. Clock observations can span the whole system, even with a PID filter. They cannot date a particular code change.

### CoWDiff

Where does a private page differ from the file reference in RAM?

```console
vol --offline -p MemTruth -r memtruth_json -s symbols -f memory.raw memtruth.windows.cowdiff --pid 1234
vol --offline -p MemTruth -r memtruth_json -s symbols -f memory.raw memtruth.linux.cowdiff --pid 1234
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
vol --offline -p MemTruth --memtruth-provenance-log pages.jsonl -r json -s symbols -f memory.raw linux.vmayarascan --pid 1234 --yara-string "GLIBC_2."
```

## Troubleshooting

Use one Python environment for both installation and analysis. `python -m pip show volatility3` reports the installed package location. When using a checkout, run `py vol.py -h` or `python3 vol.py -h` in the directory containing the file to check what actually runs.

| Symptom | First thing to check |
|---|---|
| `py`, `python` or `python3` is missing | Use the launcher that runs your chosen Python interpreter. Use the same launcher for `-m pip`. |
| `vol` is missing or reports a different version | [Choose a launcher](#choose-a-launcher). For a pip install without `vol` on the search path, run `python MemTruth/tools/vol_cli.py -p MemTruth -h` from `work/` with that same interpreter. |
| `vol.py` cannot be opened | Run the command in the Volatility source directory or supply the full path to `vol.py`. Installing with pip provides `vol`. |
| No MemTruth names in help | Check that the directory after `-p` contains `memtruth/__init__.py`. Add `-vv` before `-h` to inspect import errors. |
| Scanner missing or a dependency failed to build | Run `python -c "import capstone, yara, volatility3.cli"` in the analysis environment. Try a Python version with a compatible `yara-python` wheel for your platform. |
| Unsatisfied kernel requirements | Confirm that stock `pslist` works, the symbols match the capture and `-s` points one level above `linux/` or `windows/`. |
| PID missing | Rerun `pslist` without a PID filter. Select an active process in this image. |
| Missing `case.json` | Treat the reports as incomplete. Review the error and retry in a fresh output directory. |

## Copy the package into a separate checkout

From a dedicated Volatility source checkout, copy the entire [memtruth/](../memtruth/) directory to `volatility3/plugins/`. Check for `volatility3/plugins/memtruth/__init__.py`, then run

```console
py vol.py -h
```

Use `python3` on Linux or macOS. Look for all six plugin names and omit `-p MemTruth` when using that checkout.

**For comparisons, use a clean Volatility installation.** A permanent copy also enables fallback on ordinary runs. The benchmark stops if Volatility already finds MemTruth without `-p`. Disabling fallback still leaves the suite loaded.
