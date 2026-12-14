# MemTruth

**Volatility 3 plugins for Windows and Linux memory captures.**

A process scan can miss a string if the scanner cannot read its page. MemTruth lets Volatility look for a copy still in RAM. You can measure coverage, trace new matches and compare private pages with their file-backed counterparts.

[Install](#installation) · [Use your own image](#run-volatility-directly) · [Try a public sample](#quick-start) · [Read a report](docs/Reading-Reports.md)

## Installation

If you have the project already, skip the download. Otherwise [download and extract the ZIP](https://github.com/Tlaamz/MemTruth/archive/refs/heads/main.zip) or clone the repository.

```sh
git clone https://github.com/Tlaamz/MemTruth.git
cd MemTruth
```

Open a terminal in the folder containing `quickstart.py` and `memtruth/`. Run all commands from there. If you already use Volatility, [load MemTruth in your existing environment](docs/USAGE.md#load-memtruth-per-command).

Use [Python 3.11](https://www.python.org/downloads/) for the reference examples. Choose the shell on **your computer**. Run one block, then keep that terminal open.

**Windows · PowerShell**

```powershell
py -3.11 -m venv ../memtruth-venv
$env:Path = (Resolve-Path "../memtruth-venv/Scripts").Path + ";" + $env:Path
python -m pip install -r requirements.txt "volatility3==2.28.2"
vol --offline -p . -h
```

**Linux or macOS · Bash or Zsh** (use `python3.11` in place of `python3` to select that version)

```sh
python3 -m venv ../memtruth-venv
. ../memtruth-venv/bin/activate
python -m pip install -r requirements.txt "volatility3==2.28.2"
vol --offline -p . -h
```

Help should list `memtruth.windows.observability` and `memtruth.linux.observability`. The dot in `-p .` points to the folder **containing** `memtruth/`. [Reopen the environment or fix a setup error](docs/USAGE.md#troubleshooting).

Next, [use your own image](#run-volatility-directly) or [run a sample without editing any commands](#quick-start).

## Run Volatility directly

Choose the OS of **your x86-64 capture**. Replace the quoted paths with your own. Run `pslist` first, then replace `1234` in the second command with a process ID from that list.

**Windows capture** · Volatility may download symbols. [Offline setup](docs/USAGE.md#windows-image)

```console
vol -f "../case/memory.raw" windows.pslist
```

```console
vol -p . -f "../case/memory.raw" memtruth.windows.observability --pid 1234
```

**Linux capture** · Place the [matching kernel symbols](docs/USAGE.md#linux-image) under `../case/symbols/linux/`.

```console
vol --offline -s "../case/symbols" -f "../case/memory.raw" linux.pslist
```

```console
vol --offline -p . -s "../case/symbols" -f "../case/memory.raw" memtruth.linux.observability --pid 1234
```

Read `Sampled virtual pages` to compare coverage. Check `MMU assessment coverage` before interpreting the grade. [Read the fields](docs/Reading-Reports.md#observability-and-smearaudit) or [save all three reports as HTML](docs/USAGE.md#run-the-three-reports).

## Quick start

Choose either sample, even if your computer runs a different OS. The helper downloads the image and symbols, checks their hashes and runs Volatility offline with and without MemTruth.

**Debian** · about 140 MiB to download · 700 MiB free space

```console
python -B quickstart.py --download
```

Expect **29 → 33** exact matches for a library marker in the initial process. The four additional addresses share one page.

**Windows 10** · about 662 MiB to download · 2.7 GiB free space

```console
python -B quickstart.py --windows --download
```

This example searches Microsoft Edge for a string in executable headers. In this capture, Edge has process ID (PID) 3952.

```text
[PASS] windows PID 3952 | 'This program cannot be run'
Stock 49   MemTruth 160   Retained 49   Added 111   Lost 0
```

Open the audit file named in the output to inspect the 111 additions. A [separate mapping check](docs/validation/Windows-Peers.md) supported 106 and left five unresolved.

[Run the two scans by hand](sample/VALIDATION.md#run-the-built-in-plugins-directly) · [RAM images on Google Drive](https://drive.google.com/drive/folders/1oPwuI3I88y6yaThdxLIG5O64TxVRd4i1?usp=drive_link) · [Use local archives](sample/README.md#run-a-local-comparison)

## Plugins

| What do you want to check? | Windows | Linux |
|---|---|---|
| [How much could I read?](docs/USAGE.md#observability) | `memtruth.windows.observability` | `memtruth.linux.observability` |
| [Which records disagree?](docs/USAGE.md#smearaudit) | `memtruth.windows.smearaudit` | `memtruth.linux.smearaudit` |
| [Where do the bytes differ?](docs/USAGE.md#cowdiff) | `memtruth.windows.cowdiff` | `memtruth.linux.cowdiff` |

**Already have a search command?** [Run it twice](docs/USAGE.md#compare-a-search), adding `-p .` only on the second run. This enables **Unblind** for supported process reads. Keep both results, since a shared page may differ from the process’s private copy. Each report works independently of `malfind`.

[Sample reports](sample/README.md#open-the-three-reports) · [Technical details](docs/TECHNICAL_DETAILS.md) · [Validation studies](docs/README.md#validation)

## Author and license

Vu Bao Tri Lam (tlam) · InfosecPTIT · Individual entry, [2026 Volatility Plugin Contest](https://volatilityfoundation.org/volatility-plugin-contest/)

[Volatility Software License 1.0](LICENSE) · [Sample sources and attribution](sample/README.md)

MemTruth code submission · Donated under VFI Individual Contributor Licensing Agreement
