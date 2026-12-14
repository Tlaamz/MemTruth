# Try MemTruth on a public capture

These optional checks use two public Volatility Foundation captures. **You can run MemTruth on your own image without downloading either sample.** For that workflow, [select a process in your capture](../docs/USAGE.md#select-a-process).

[Install MemTruth](../README.md#installation) and [choose a launcher](../docs/USAGE.md#choose-a-launcher). Use the same Python environment throughout. The short commands assume you are in a folder called `work/` containing `MemTruth/`. Both names are examples. [Use your own paths](#use-your-own-paths) to keep the code, archives and results in separate locations.

If you installed Volatility in that environment, the helper uses it automatically. For a source checkout, pass the path to its `vol.py` with `--vol-py`.

| Capture | What to look for | Exact matches | Free space |
|---|---|---:|---:|
| Debian x64 | A library marker in the initial process | 29 → 33 | 700 MiB |
| Windows 10 x64 | An executable header string in Edge | 49 → 160 | 2.7 GiB |

## Download and run

Choose **one** capture. `--windows` selects the image regardless of your host OS.

**Debian** is the smaller example. The four extra matches start on one page. [Read those bytes by hand](RESULTS.md#debian).

```console
python MemTruth/sample/quickstart.py --download
```

**Windows 10** shows what changes in a browser process. [Run the same search directly in Volatility](VALIDATION.md#windows-ci).

```console
python MemTruth/sample/quickstart.py --windows --download
```

The helper downloads the image and symbols from the Volatility Foundation, checks their hashes and runs Volatility offline. It prints the path to `linux-audit.json` or `windows-audit.json`. Compare `Added` and `Lost` with the [expected results](RESULTS.md). These are exact string matches. They do not count malicious processes.

**Already downloaded the files, or the download failed?** Use the archives below. If you have your own RAM image, go to [the case guide](../docs/USAGE.md#select-a-process) instead. The helper accepts only these specific public samples.

## Images and symbols

The [Drive folder](https://drive.google.com/drive/folders/1oPwuI3I88y6yaThdxLIG5O64TxVRd4i1?usp=drive_link) holds just the two original `.gz` images from the [Volatility Foundation test collection](https://github.com/volatilityfoundation/volatility3-test-data/releases/tag/v0.0.1). Download the matching symbol ZIP from the same row below. You can also obtain each image directly from the Foundation.

| Capture | Direct image download | Matching symbols |
|---|---|---|
| Windows 10 x64 | [win-10_19041-2025_03.dmp.gz](https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1/win-10_19041-2025_03.dmp.gz) · 693,221,397 bytes | [symbols_win-10_19041-2025_03.zip](https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1/symbols_win-10_19041-2025_03.zip) |
| Debian 3.2.57 x64 | [linux-sample-1.bin.gz](https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1/linux-sample-1.bin.gz) · 143,967,523 bytes | [linux.zip](https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1/linux.zip) |

## Run a local comparison

`--archives` reads both files from one folder. Keep the original filenames and leave both files compressed. Replace `Samples` with the path to that folder.

**Debian** · use `linux-sample-1.bin.gz` and `linux.zip`.

```console
python MemTruth/sample/quickstart.py --archives Samples
```

**Windows 10** · use `win-10_19041-2025_03.dmp.gz` and `symbols_win-10_19041-2025_03.zip`.

```console
python MemTruth/sample/quickstart.py --windows --archives Samples
```

By default the helper creates `ci/` for Debian or `ci-win/` for Windows beside the project directory. Each run writes a new `run-…/` subfolder.

| Capture | Prepared image | Symbol directory | Audit file inside the run folder |
|---|---|---|---|
| Debian | `ci/linux-sample-1.bin` | `ci/symbols` | `results/linux-audit.json` |
| Windows 10 | `ci-win/win-10_19041-2025_03.dmp` | `ci-win/symbols` | `results/windows-audit.json` |

### Use your own paths

This command runs on Windows and checks the Debian sample. Replace the paths with your own. Omit `--vol-py` and its value for an installed Volatility package.

```console
python "C:/DFIR tools/MemTruth-main/sample/quickstart.py" --archives "E:/Public samples/Debian" --work "F:/Lab results/Debian CI" --vol-py "C:/Tools/Volatility 3/vol.py"
```

`--work` selects the prepared sample directory itself. Here the image is `F:/Lab results/Debian CI/linux-sample-1.bin`. Use `"F:/Lab results/Debian CI"` in place of `ci` in the [manual commands](VALIDATION.md#run-the-built-in-plugins-directly). For the Windows sample, add `--windows`, choose the Windows archive pair and use a separate directory in place of `ci-win`.

For a first run, give `--work` a path that **does not exist yet**. If the directory exists, the helper reuses the prepared image and symbols offline and ignores `--download` or `--archives`. An empty or incomplete directory fails the check. Use a new path to verify another archive pair.

## Open the three reports

Once the sample is ready, use its image, symbols and known PID together. Replace `MemTruth`, `ci` or `ci-win` with your actual paths. If using a checkout, pass `--vol-py` as above. Each command needs a new or empty output directory.

**Debian** · initial process, PID 1

```console
python -B MemTruth/tools/verify.py --linux-dump ci/linux-sample-1.bin --linux-sym-dir ci/symbols --case-pid 1 --out-dir case-linux
```

**Windows 10** · Microsoft Edge, PID 3952

```console
python -B MemTruth/tools/verify.py --win-dump ci-win/win-10_19041-2025_03.dmp --win-sym-dir ci-win/symbols --case-pid 3952 --out-dir case-windows
```

Open `case-linux` or `case-windows`. [Read the three HTML files](../docs/Reading-Reports.md) and [check the receipt](../docs/USAGE.md#check-the-receipt) in `case.json`. For other processes, start with [`pslist`](../docs/USAGE.md#select-a-process).

## Verify the files

[SHA256SUMS](SHA256SUMS) contains the digests of all four compressed files. Compare them with the Foundation’s [image hashes](https://github.com/volatilityfoundation/volatility3-test-data/blob/v0.0.1/images/SHA256SUMS) and [symbol hashes](https://github.com/volatilityfoundation/volatility3-test-data/blob/v0.0.1/symbols/SHA256SUMS). The [preparation helper](../tools/prepare_sample.py) verifies the chosen pair and their extracted contents before scanning.

Check the downloaded files with PowerShell or GNU coreutils. The examples use the short paths above.

```powershell
Get-ChildItem -LiteralPath Samples -File | Get-FileHash -Algorithm SHA256 | Format-List Path, Hash
```

```sh
manifest="$PWD/MemTruth/sample/SHA256SUMS"
(cd Samples && sha256sum --ignore-missing --check "$manifest")
```

The GNU command skips missing files. Check that both names for your chosen system appear with `OK`.

<details>
<summary>SHA-256 values for compressed and extracted files</summary>

| File | SHA-256 |
|---|---|
| `win-10_19041-2025_03.dmp.gz` | `b377ecd13bf40c90f59a8c41ffc8bc81166462627a7800ec82a67a73520c7f9d` |
| `symbols_win-10_19041-2025_03.zip` | `abd6500fba6a59c9a7c21f2c4b8a4d7edc2da417ec3161311a19a0e0beffd94e` |
| `win-10_19041-2025_03.dmp` | `ef92b50aa2ba2f830e3f816eb55ed8d15b0658fdfff0ab7af8adb68f2c8da460` |
| `linux-sample-1.bin.gz` | `910f272e5eeecdbf229e648d7b136a6722a11a5000f3995647364339417dfddd` |
| `linux.zip` | `58bb7da2ed1e491ce922d04a59881d201e233b5605c9fd5a7f0c08ee528253c6` |
| `linux-sample-1.bin` | `8ce57b7c7b423173ce970fe8f51e7016c04ef1b4a5f73d5c5f1001d5c18780bc` |

</details>

The two images are unmodified test data. **Not a Contribution.** Copyright (C) 2007-2026 Volatility Foundation. All Rights Reserved. [Volatility Software License](https://volatilityfoundation.org/license/).

## Other datasets

The following studies use separate captures. Only the two Foundation examples above are in the Drive folder. Keep memory images and local reports outside Git.

### Three Windows exercises on Zenodo

Here `cases/` stands for the folder containing your Zenodo files.

The [process examples](RESULTS.md#processes-chosen-from-case-notes) use PowerShell on CS1 and CS2. AsyncRAT provides another complete process list for [CoWDiff](../docs/validation/Control-Study.md). The [sample results](RESULTS.md) show three lost matches on CS1 and the change in mapped bases on CS2. Both exercises may require Volatility to fetch matching Windows symbols.

Daniel Jeremiah and Husnain Rafiq, [*Memory Forensics Attack Simulation Dataset*](https://doi.org/10.5281/zenodo.23575239), version 1.0.0, 20 July 2025. The [Zenodo record](https://zenodo.org/records/23575239) describes controlled Windows 10 simulations and lists [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). I used the authors’ images without modifying their contents. CS2 requires one gzip decompression. The labels `cs1` and `cs2` are local shorthand.

| Case | Download or extracted file | Bytes | Locally computed SHA-256 |
|---|---|---:|---|
| CS2, scenario 6 | [CobaltStrike_Injection_2.mem.gz](https://zenodo.org/api/records/23575239/files/CobaltStrike_Injection_2.mem.gz/content) | 1,792,176,431 | `1b65fb28914b9615acf72f6b022644e8fb6751afa78146f271671ab1e41c355a` |
| CS2, Elastic Endpoint (PID 3248) and PowerShell (PID 14484) | `CobaltStrike_Injection_2.mem` | 6,740,246,528 | `4847e71fad6b5682c552c1195be3eab613b672b8ef604c7b935e73d05ee06115` |
| AsyncRAT | [AsyncRAT_Win10.mem](https://zenodo.org/api/records/23575239/files/AsyncRAT_Win10.mem/content) | 2,147,483,648 | `9897c64de8f3788ec88774ea8fd5945393035ac4105c9d88cedb57cc8a34ff0c` |
| CS1, scenario 3, PIDs 2956 and 7300 | [ColbaltStrike_memdump.mem](https://zenodo.org/api/records/23575239/files/ColbaltStrike_memdump.mem/content) | 2,147,483,648 | `f47a19f1bf7d67871374997980d94093e962afc7bdb725642ada3935ab075dd2` |

The spelling `ColbaltStrike` follows Zenodo. The local MD5 digests matched the [published record](https://zenodo.org/api/records/23575239) for the CS1 and CS2 downloads and the authors’ original MD5 for the decompressed CS2 file. Use SHA-256 above to check your copies. Public memory captures can still contain sensitive data. Keep them in a controlled analysis directory and share only the required results.

#### Reproduce CS2

These commands examine Elastic Endpoint (PID 3248). The [PowerShell investigation](RESULTS.md#processes-chosen-from-case-notes) concerns a different process in the same capture (PID 14484).

1. Follow [installation](../README.md#installation). Use the compressed CS2 file above. Allow at least 8 GiB for both copies, plus space for symbols and output.
2. Verify the compressed digest, extract once with 7-Zip or gzip and verify the extracted digest. The commands use `cases/CobaltStrike_Injection_2.mem` for the extracted file.
3. Make matching Windows symbols available. The commands below allow the framework to retrieve missing symbols. For a prepared offline environment, add `--offline` before the plugin or to the verifier.

```console
vol -q -r json -f cases/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
vol -q -r json -p MemTruth -f cases/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
vol -q -r json -p MemTruth --memtruth-heal-smear -f cases/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
```

In the recorded comparison, the three runs returned 1, 90 and 91 distinct `Base` values. The corresponding counts with `InLoad` true were 1, 38 and 38. These measure different properties. For a separate check of the Windows search string, use a fresh output directory.

```console
python -B MemTruth/tools/verify.py --win-dump cases/CobaltStrike_Injection_2.mem --bench-win-pid 3248 --bench-only --expect-win-counts 22 22 111 112 --require-retention --out-dir results_cs2
```

These are exact byte matches in stock, opt-out, default and optional Windows modes. The [Foundation controls](VALIDATION.md) use different images and PIDs.

### 13Cubed challenges

Use the [challenge processes](RESULTS.md#processes-chosen-from-case-notes) to see what a small change in readable pages does to a search. Check the ZIP before extracting. The [control manifest](../docs/data/Control-Results.json) records the extracted digests under `mini13-cohort` and `desktop13-cohort`.

| Source | Files to keep together | ZIP SHA-256 |
|---|---|---|
| [Mini Memory CTF](https://cdn.13cubed.com/downloads/mini_memory_ctf.zip) | `memdump.mem` and matching Windows symbols | `b0ed7f3de8365d129eabcf4084dd8943380b1cd953649fa13891abb94d044df0` |
| [Linux challenge](https://cdn.13cubed.com/downloads/linux_challenge.zip) | `memory.vmem` next to `memory.vmsn`, plus [Ubuntu symbols](https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/isf-Ubuntu-amd64-6.5.0/Ubuntu_6.5.0-41-generic_6.5.0-41.41.22.04.2_amd64.json.xz) under `symbols/linux/` | `ca7f3f4c4638dcbf4b667e19d4406e4a3c5ca323abb42bf0e2a803ef711e4ec2` |

### Other measurements

The [evidence manifest](../docs/data/EVIDENCE.json) includes sizes and hashes for all six images in the original comparison.

- `red` identifies the RedLine exercise `MemoryDump.mem` and PIDs 7732, 5896 and 5328. The archive is not bundled. Verify the decompressed image against the manifest if you have authorized access. The two Foundation checks run independently of this image.
- `htb` identifies Hack The Box Severed `memory.elf`, PID 1, Linux 7.0.0-22-generic. Access is restricted to authorized users. Obtain it through the provider with matching symbols. No image or access credentials are included. The public Debian sample above reproduces a separate Linux comparison.
- `winCI` and `linCI` correspond to the two Foundation images above.

For the six additional Linux images from [danitzhaki/linux-altview-samples](https://github.com/danitzhaki/linux-altview-samples/tree/e8a340830ac729d619dad92001db669ac8a21fc6), see [Linux extension](../docs/validation/Linux-Extension.md) and the [pinned sources and hashes](../docs/data/Linux-Inputs.json).

Respect each provider's access and distribution terms. If an image is unavailable, record that case as skipped. Never substitute another image under a reference name.

### Additional Windows sample

For the public PassMark x64 build 22000 example, see [download, hash and reproduction](../docs/validation/Windows-11.md). The process is explorer.exe PID 3244. Keep this separate from the Foundation PID 3952 and CS2 PID 3248 cases.
