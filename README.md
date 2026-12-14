# MemTruth

**Volatility 3 plugins for Windows and Linux memory captures.**

A process scan can miss a string if the scanner cannot read its page. MemTruth lets Volatility look for a copy still in RAM. You can measure coverage, trace new matches and compare private pages with their file-backed counterparts.

[Install](#installation) · [Use your own image](#run-volatility-directly) · [Try a public sample](sample/README.md#download-and-run) · [Read a report](docs/Reading-Reports.md)

## Installation

If you have the project already, skip the download. Otherwise [download and extract the ZIP](https://github.com/Tlaamz/MemTruth/archive/refs/heads/main.zip) or clone the repository.

```sh
git clone https://github.com/Tlaamz/MemTruth.git
cd MemTruth
```

Open a terminal in the folder containing `requirements.txt` and `memtruth/`. Run all commands from there. If you already use Volatility, [load MemTruth in your existing environment](docs/USAGE.md#load-memtruth-per-command).

These setup commands assume [Python 3.11](https://www.python.org/downloads/). Choose the shell on **your computer**. Run one block, then keep that terminal open.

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

Once the dependencies are installed, **only [`memtruth/`](memtruth/) is needed to run the plugins**. You can copy it into a separate plugin directory and pass that parent directory to `-p`. [See the minimal layout](docs/USAGE.md#minimal-plugin-directory).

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

## Plugins

Use the same command with the plugin name that matches your question. Add `-r memtruth_json` or `-r memtruth_html` before the plugin name for structured output.

| What do you want to check? | Windows | Linux |
|---|---|---|
| [How much could I read?](docs/USAGE.md#observability) | `memtruth.windows.observability` | `memtruth.linux.observability` |
| [Which records disagree?](docs/USAGE.md#smearaudit) | `memtruth.windows.smearaudit` | `memtruth.linux.smearaudit` |
| [Where do the bytes differ?](docs/USAGE.md#cowdiff) | `memtruth.windows.cowdiff` | `memtruth.linux.cowdiff` |

**Already have a search command?** [Run it twice](docs/USAGE.md#compare-a-search), adding `-p .` only on the second run. This enables **Unblind** for supported process reads. Keep both results, since a shared page may differ from the process’s private copy. Each report works independently of `malfind`.

[Plugin-only test](docs/validation/Control-Study.md#testing-the-plugin-directory-alone) · [Report fields](docs/Reading-Reports.md) · [Technical details](docs/TECHNICAL_DETAILS.md) · [Validation studies](docs/README.md#validation)

## Optional examples

[Try a public capture](sample/README.md) with one command, [use images from Google Drive](https://drive.google.com/drive/folders/1oPwuI3I88y6yaThdxLIG5O64TxVRd4i1?usp=drive_link) or [inspect recorded results](sample/RESULTS.md). The examples use fixed inputs so you can check the output. You can skip them entirely when examining your own capture.

## Author and license

Vu Bao Tri Lam (tlam) · InfosecPTIT · Individual entry, [2026 Volatility Plugin Contest](https://volatilityfoundation.org/volatility-plugin-contest/)

[Volatility Software License 1.0](LICENSE) · [Sample sources and attribution](sample/README.md)

MemTruth code submission · Donated under VFI Individual Contributor Licensing Agreement
