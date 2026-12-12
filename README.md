# MemTruth

**Volatility 3 plugins for Windows and Linux memory forensics**

When a process scan comes up empty, did the scanner reach the page you were looking for?

A process can map a file even when its page table no longer points to a readable page. MemTruth’s **Unblind** component checks whether the capture still holds a copy elsewhere in RAM. It can offer that copy to an existing Volatility scanner and log the decision. A shared copy may differ from the process’s private bytes.

[Usage](docs/USAGE.md) · [Technical details](docs/TECHNICAL_DETAILS.md) · [Sample guide](sample/README.md) · [RAM images on Google Drive](https://drive.google.com/drive/folders/1oPwuI3I88y6yaThdxLIG5O64TxVRd4i1?usp=drive_link) · [Validation](sample/VALIDATION.md)

## Forensic applications

- **Check a negative search.** Repeat the same Volatility command with `-p .` and compare the addresses that appeared or disappeared.
- **Measure coverage.** Count which sampled executable pages were readable and examine disagreements between mappings.
- **Review changed code.** Compare a process page with an in-memory file reference, even when the page is now read-only. You can run these checks independently of `malfind`.

## Installation

Use a clean Python 3.11 environment. Run the following commands from the directory containing `quickstart.py`. The reference comparisons use Volatility 3 v2.28.2.

```console
python -m pip install -r requirements.txt "volatility3==2.28.2"
vol --offline -p . -h
```

**For comparisons**, pass `-p .` only on the MemTruth run. The dot points to the directory containing [memtruth/](memtruth/). If `vol` is outside your PATH, use `python -B tools/vol_cli.py` in its place.

**For regular use**, you can [copy the package into a separate Volatility checkout](docs/USAGE.md#copy-the-package-into-a-separate-checkout). A permanent installation also affects ordinary scans. Keep a clean installation for the baseline.

## Quick start

Choose one of the Volatility Foundation’s public test images. The helper downloads the selected image and symbols, checks their hashes, then runs Volatility offline.

| Example | Command | Working space |
|---|---|---:|
| Windows 10 · Microsoft Edge | `python -B quickstart.py --windows --download` | 2.7 GiB |
| Debian · initial process | `python -B quickstart.py --download` | 700 MiB |

Already have the [two images on Drive](https://drive.google.com/drive/folders/1oPwuI3I88y6yaThdxLIG5O64TxVRd4i1?usp=drive_link)? Get the [matching symbols](sample/README.md#images-and-symbols) and replace `--download` with `--archives ../Samples`. The Drive folder contains only the images.

### Example output

The Windows example searches for a string found in many executable headers. In this capture, `windows.pslist` identifies Microsoft Edge as `msedge.exe` with process ID 3952.

```text
[PASS] windows PID 3952 | 'This program cannot be run'
Stock 49   MemTruth 160   Retained 49   Added 111   Lost 0
```

All 49 original addresses remained. The helper read the string at the 111 additional physical locations. A [separate comparison with other processes](docs/validation/Windows-Peers.md) supported 106 page assignments and left five unresolved. Each match counts one address containing the string.

### Run Volatility directly

After the Windows quick start, repeat the search yourself. Only the second command loads MemTruth.

```console
vol --offline -q -r json -s ../ci-win/symbols -f ../ci-win/win-10_19041-2025_03.dmp windows.vadyarascan --pid 3952 --yara-string "This program cannot be run"
vol --offline -q -r json -s ../ci-win/symbols -p . -f ../ci-win/win-10_19041-2025_03.dmp windows.vadyarascan --pid 3952 --yara-string "This program cannot be run"
```

For the smaller example, see the [Debian commands](sample/VALIDATION.md#linux-ci) and [check one match by hand](sample/RESULTS.md#debian).

## Plugins

| Question | Windows | Linux |
|---|---|---|
| How much executable memory could I read? | [`memtruth.windows.observability`](docs/USAGE.md#observability) | [`memtruth.linux.observability`](docs/USAGE.md#observability) |
| Which mappings disagree? | [`memtruth.windows.smearaudit`](docs/USAGE.md#smearaudit) | [`memtruth.linux.smearaudit`](docs/USAGE.md#smearaudit) |
| Where do process and reference bytes differ? | [`memtruth.windows.cowdiff`](docs/USAGE.md#cowdiff) | [`memtruth.linux.cowdiff`](docs/USAGE.md#cowdiff) |

For example, after the Windows quick start, inspect the same browser process.

```console
vol --offline -p . -s ../ci-win/symbols -f ../ci-win/win-10_19041-2025_03.dmp memtruth.windows.cowdiff --pid 3952
```

[Save three HTML reports](docs/USAGE.md#run-the-three-reports) · [Interpret an empty result](docs/Reading-Reports.md) · [Review the experiments](docs/README.md#validation)

### What to trust in the report

Read the [comparison counts](docs/validation/Control-Study.md) before interpreting an empty table. On the Foundation Windows sample the destination filter removed all 153 changed ranges. On the Foundation Debian sample no eligible pair reached byte comparison. Those empty tables answer different questions.

[Observability](docs/validation/Score-Checks.md) shows how many mappings supported each grade. It withholds both grades below 31 assessed mappings. In a [controlled Linux example](docs/validation/Score-Checks.md#a-known-missing-mapping-can-still-score-a), a missing region reduced the sample size while the grade stayed at A+. Check the mapping list separately.

For a case with a process lead, [repeat the PowerShell search](sample/RESULTS.md#processes-chosen-from-case-notes). One capture yielded 68 additional exact addresses. On the second capture the same query in PowerShell gained none.

## Scope and testing

The examples use x86-64 captures with matching kernel symbols. MemTruth works through Volatility’s process layers. Plugins that read physical memory directly may see no change. A recovered string alone cannot establish that a process executed the bytes.

To run tests and check plugin discovery without a RAM image, use `python -B tools/verify.py --offline`.

## Author and license

Vu Bao Tri Lam (tlam) · InfosecPTIT · Individual entry, [2026 Volatility Plugin Contest](https://volatilityfoundation.org/volatility-plugin-contest/)

[Volatility Software License 1.0](LICENSE) · [Sample sources and attribution](sample/README.md)

MemTruth code submission · Donated under VFI Individual Contributor Licensing Agreement
