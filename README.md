# MemTruth

**Vu Bao Tri Lam (tlam)** · InfosecPTIT · [Volatility Software License 1.0](LICENSE) · [Cite MemTruth](https://github.com/Tlaamz/MemTruth/blob/main/CITATION.cff)

A process scan can miss a string even when its bytes are still in RAM. MemTruth helps you check what **Volatility 3** could read, repeat the scan using file pages still in memory and trace an extra match back to its source. It works with Windows x64 and Linux x86-64 captures.

[Run on your image](#run-volatility-directly) · [Install](#installation) · [Choose a plugin](#plugins) · [Try a public capture](sample/README.md) · [Contest entry](#2026-volatility-plugin-contest) · [Source integrity](#source-integrity)

## What changes in a scan?

I ran the same Volatility search twice on each of two public captures. On the second run I added the MemTruth directory with `-p`. **Unblind** lets supported scanners consult a file page in RAM when the ordinary process read fails.

| Public capture and search | Stock matches | With MemTruth | Added | Lost |
|---|---:|---:|---:|---:|
| [Windows 10 · Edge · executable header text](sample/RESULTS.md#windows-10) | 49 | 160 | 111 | 0 |
| [Debian · init · library version marker](sample/RESULTS.md#debian) | 29 | 33 | 4 | 0 |

These counts measure exact string matches. A shared page can differ from a process’s private copy. [Other processes agreed](docs/validation/Windows-Peers.md) on the frame and contents for 106 of the 111 additional Windows pages. Three lacked a comparison and two had conflicting evidence. I left those five unresolved.

## Installation

[Download and extract the ZIP](https://github.com/Tlaamz/MemTruth/archive/refs/heads/main.zip) anywhere, or clone the repository.

```sh
git clone https://github.com/Tlaamz/MemTruth.git
```

**Already using Volatility 3?** Try the [discovery check](docs/USAGE.md#choose-a-launcher). For a fresh pip install, use the command for your host and replace the path to `requirements.txt`. This installs Volatility 3, Capstone and the YARA bindings. Then follow [the installed `vol` example](#with-the-installed-vol-command).

**Windows**

```powershell
py -m pip install -r "F:\Plugins\MemTruth\requirements.txt"
```

**Linux or macOS**

```sh
python3 -m pip install -r "/opt/dfir/MemTruth/requirements.txt"
```

[Using a Volatility source checkout](docs/USAGE.md#load-memtruth-per-command) · [Compatibility](docs/USAGE.md#compatibility) · [Minimal installation](docs/USAGE.md#minimal-plugin-directory)

## Run Volatility directly

**Keep your image, Volatility and MemTruth wherever they are.** Open a terminal in any directory. Replace each quoted path independently. Pick the plugin for the operating system in the capture.

| Argument | What to supply |
|---|---|
| `-p "path to MemTruth"` | The folder containing `memtruth/__init__.py`. After extraction this may be `MemTruth-main`. |
| `-f "path to RAM image"` | The memory image file, including its filename. |
| `-s "path to symbols"` | For local symbols, the folder containing `linux/` or `windows/`. |
| `--pid 1234` | A process ID from `pslist` on that image. |

### Windows image

List the processes first. Choose a row and replace `1234` in the second command with its PID. Volatility can fetch Windows symbols or [use local symbols offline](docs/USAGE.md#windows-image).

```powershell
py "C:\Tools\Volatility 3\vol.py" -f "E:\Case 01\memory.raw" windows.pslist
py "C:\Tools\Volatility 3\vol.py" -p "F:\Plugins\MemTruth" -f "E:\Case 01\memory.raw" memtruth.windows.observability --pid 1234
```

### Linux image

Use [symbols matching the captured kernel](docs/USAGE.md#linux-image). Here the symbol file lives in `/srv/symbols/linux/`. Choose a PID from the first command.

```sh
python3 "/opt/volatility3/vol.py" -s "/srv/symbols" -f "/mnt/Case 01/memory.raw" linux.pslist
python3 "/opt/volatility3/vol.py" -p "/opt/dfir/MemTruth" -s "/srv/symbols" -f "/mnt/Case 01/memory.raw" memtruth.linux.observability --pid 1234
```

### With the installed vol command

If you installed Volatility with pip, use `vol` in place of the Python launcher and the path to `vol.py`. For example, on Windows you can run both commands this way.

```powershell
vol -f "E:\Case 01\memory.raw" windows.pslist
vol -p "F:\Plugins\MemTruth" -f "E:\Case 01\memory.raw" memtruth.windows.observability --pid 1234
```

### Read the first result

Start with `Sampled virtual pages`. On the public Debian image, the process `acpid` (PID 2157) had **139 sampled pages**. Observability estimated that 45 were readable through the ordinary process layer and 104 with fallback. The mapping check assessed 45 candidates and found no conflicts among those 45.

![Debian acpid report showing 45 of 139 pages visible before fallback and 104 after it](docs/Observability.png)

The grades summarize this sample. They do not establish the accuracy of the entire capture.

[Understand coverage and grades](docs/Reading-Reports.md#observability-and-smearaudit) · [Save three HTML reports](docs/USAGE.md#run-the-three-reports)

## Plugins

| What do you want to check? | Windows | Linux |
|---|---|---|
| [How much could I read?](docs/USAGE.md#observability) | `memtruth.windows.observability` | `memtruth.linux.observability` |
| [Which records disagree?](docs/USAGE.md#smearaudit) | `memtruth.windows.smearaudit` | `memtruth.linux.smearaudit` |
| [Where do the bytes differ?](docs/USAGE.md#cowdiff) | `memtruth.windows.cowdiff` | `memtruth.linux.cowdiff` |

Each plugin runs independently. You can also [compare a built-in search](docs/USAGE.md#compare-a-search) with and without MemTruth. Save the ordinary run first, as loading MemTruth enables fallback by default. You can use all six plugins without `malfind`.

[Output formats and options](docs/USAGE.md#global-options) · [Technical details](docs/TECHNICAL_DETAILS.md) · [Validation studies](docs/README.md#validation) · [Troubleshooting](docs/USAGE.md#troubleshooting)

## Optional examples

[Run the public examples](sample/README.md), [get the samples from Google Drive](https://drive.google.com/drive/folders/1oPwuI3I88y6yaThdxLIG5O64TxVRd4i1?usp=drive_link) or [inspect recorded results](sample/RESULTS.md). Your own captures can stay in your case directory.

## 2026 Volatility Plugin Contest

I prepared MemTruth as **one individual entry** for the [2026 Volatility Plugin Contest](https://volatilityfoundation.org/volatility-plugin-contest/). The six Windows and Linux plugins share a way to check which bytes a process scan could reach. The [contest write-up](docs/CONTEST.md) explains why I built them, how to repeat a comparison and where the evidence runs out.

I keep the signed Individual Contributor License Agreement (ICLA) private for separate delivery to the Volatility Foundation. It is excluded from the public repository and the source archive.

## Source integrity

[Source SHA-256 values](docs/SOURCE.sha256) cover the plugin code, tools, tests, sample runner and `requirements.txt`. Check them with Python from any directory. Replace the example path with the location of your copy.

```powershell
py "F:\Plugins\MemTruth\tools\package_release.py" --check
```

```sh
python3 "/opt/dfir/MemTruth/tools/package_release.py" --check
```

A match means the listed files agree with this manifest. To verify the source independently, compare against a copy of the manifest from a revision you trust. The [sample archive checksums](sample/SHA256SUMS) cover the separate downloads.

## Author and license

I’m **Vu Bao Tri Lam (tlam)**, a student at the Posts and Telecommunications Institute of Technology (PTIT) in Vietnam and a member of InfosecPTIT. I spent six months developing MemTruth.

[Report an issue](https://github.com/Tlaamz/MemTruth/issues) with the host OS, Python and Volatility versions, and a redacted command. Keep memory images, case reports and identifying details private.

[Volatility Software License 1.0](LICENSE) · [Full license terms](https://volatilityfoundation.org/license/) · [Sample sources and attribution](sample/README.md)

MemTruth code submission · Donated under VFI Individual Contributor Licensing Agreement
