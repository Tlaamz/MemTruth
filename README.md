# MemTruth

MemTruth adds six plugins to **Volatility 3** for Windows x64 and Linux x86-64 memory images. Check which pages a scanner could read, investigate conflicting mappings and compare executable pages with file copies still in RAM.

[Installation](#installation) · [Use your own image](#run-volatility-directly) · [Read a report](docs/Reading-Reports.md) · [Try a public image](sample/README.md)

## Installation

[Download the ZIP](https://github.com/Tlaamz/MemTruth/archive/refs/heads/main.zip) and extract it as `MemTruth`, or run

```sh
git clone https://github.com/Tlaamz/MemTruth.git
```

Open a terminal **in the folder that contains `MemTruth/`**. Stay there for every command below. If the folder is called `MemTruth-main`, use that name in your commands.

### I use vol.py

Place `MemTruth/` beside `vol.py`. If Volatility already works, check that it finds the plugins.

```text
vol.py
volatility3/
MemTruth/
    memtruth/
    requirements.txt
```

**Windows**

```powershell
py vol.py -p MemTruth -h
```

**Linux or macOS**

```sh
python3 vol.py -p MemTruth -h
```

For a fresh Volatility checkout or missing dependencies, see [source setup](docs/USAGE.md#load-memtruth-per-command).

### I use pip

Run these commands in your Python environment. Use `py` or `python3` if that is how you start Python.

```console
python -m pip install -r MemTruth/requirements.txt
vol -p MemTruth -h
```

Volatility installs `vol`. Both launchers use `-p` for the plugin directory and `-f` for your memory image. Help should list three `memtruth.windows` and three `memtruth.linux` plugins. [Check compatibility and dependencies](docs/USAGE.md#installation).

## Run Volatility directly

Choose the OS of the **image**. Replace `memory.raw` with your file. Run `pslist` first, then replace `1234` with a PID from that list.

### Windows image

```powershell
py vol.py -f memory.raw windows.pslist
py vol.py -p MemTruth -f memory.raw memtruth.windows.observability --pid 1234
```

Volatility can download Windows symbols. [Use local symbols offline](docs/USAGE.md#windows-image).

### Linux image

Put the [matching kernel symbols](docs/USAGE.md#linux-image) in `symbols/linux/`.

```sh
python3 vol.py -s symbols -f memory.raw linux.pslist
python3 vol.py -p MemTruth -s symbols -f memory.raw memtruth.linux.observability --pid 1234
```

### With the installed vol command

Use `vol` in place of `py vol.py` or `python3 vol.py`. For example, the Windows commands become

```console
vol -f memory.raw windows.pslist
vol -p MemTruth -f memory.raw memtruth.windows.observability --pid 1234
```

Either launcher can analyze either system. Read `Sampled virtual pages` first. Compare the estimates under `Baseline` and `Enhanced`, then check `MMU assessment coverage` before interpreting the grade. [Read the fields](docs/Reading-Reports.md#observability-and-smearaudit) or [save all three reports as HTML](docs/USAGE.md#run-the-three-reports).

## Plugins

Replace the plugin name to ask a different question. For structured reports on [Volatility 3 2.27+](docs/USAGE.md#compatibility), put `-r memtruth_json` or `-r memtruth_html` before the plugin name.

| What do you want to check? | Windows | Linux |
|---|---|---|
| [How much could I read?](docs/USAGE.md#observability) | `memtruth.windows.observability` | `memtruth.linux.observability` |
| [Which records disagree?](docs/USAGE.md#smearaudit) | `memtruth.windows.smearaudit` | `memtruth.linux.smearaudit` |
| [Where do the bytes differ?](docs/USAGE.md#cowdiff) | `memtruth.windows.cowdiff` | `memtruth.linux.cowdiff` |

**Already have a search command?** [Run it twice](docs/USAGE.md#compare-a-search), adding `-p` and the MemTruth directory only on the second run. This enables **Unblind** for supported process reads. Keep both results, since a shared page may differ from the process’s private copy. Each report works independently of `malfind`.

[Minimal installation](docs/USAGE.md#minimal-plugin-directory) · [Plugin-only test](docs/validation/Control-Study.md#testing-the-plugin-directory-alone) · [Report fields](docs/Reading-Reports.md) · [Technical details](docs/TECHNICAL_DETAILS.md) · [Validation studies](docs/README.md#validation)

## Optional examples

[Try a public capture](sample/README.md) with one command, [use images from Google Drive](https://drive.google.com/drive/folders/1oPwuI3I88y6yaThdxLIG5O64TxVRd4i1?usp=drive_link) or [inspect recorded results](sample/RESULTS.md). The examples use fixed inputs so you can check the output. You can skip them entirely when examining your own capture.

## Author and license

Vu Bao Tri Lam (tlam) · InfosecPTIT · Individual entry, [2026 Volatility Plugin Contest](https://volatilityfoundation.org/volatility-plugin-contest/)

[Volatility Software License 1.0](LICENSE) · [Sample sources and attribution](sample/README.md)

MemTruth code submission · Donated under VFI Individual Contributor Licensing Agreement
