# Reference images

The Windows example searches Microsoft Edge for an executable header. The smaller Debian example shows how to verify a single page by hand. Both use public test captures from the Volatility Foundation.

## Images and matching symbols

Follow the [installation steps](../README.md#try-a-public-image). Choose one row below. Either run the download command or save the two original files together and replace `--download` with `--archives DIR`. Keep the files compressed. Use a fresh working directory for different datasets.

| System | Process | Original image | Matching symbols | Command from the repository root |
|---|---|---|---|---|
| Windows 10 | Edge, PID 3952 | [Image, 693,221,397 bytes](https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1/win-10_19041-2025_03.dmp.gz) | [Symbols, 789,065 bytes](https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1/symbols_win-10_19041-2025_03.zip) | `python -B quickstart.py --windows --download` |
| Debian | PID 1 | [Image, 143,967,523 bytes](https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1/linux-sample-1.bin.gz) | [Symbols, 2,980,184 bytes](https://github.com/volatilityfoundation/volatility3-test-data/releases/download/v0.0.1/linux.zip) | `python -B quickstart.py --download` |

Compare the four original files with the Foundation’s [image hashes](https://github.com/volatilityfoundation/volatility3-test-data/blob/v0.0.1/images/SHA256SUMS) and [symbol hashes](https://github.com/volatilityfoundation/volatility3-test-data/blob/v0.0.1/symbols/SHA256SUMS). The helper also checks the extracted files. The sample archives are third-party data, **Not a Contribution**. Copyright (C) 2007-2026 Volatility Foundation. All Rights Reserved. [Volatility Software License](https://volatilityfoundation.org/license/).

## Recommended reproduction

[The sample helper](../tools/prepare_sample.py) verifies both archives, the decompressed image and the selected symbol file. Keep `win-10_19041-2025_03.dmp.gz` with `symbols_win-10_19041-2025_03.zip` for Windows, or `linux-sample-1.bin.gz` with `linux.zip` for Debian. See [the offline commands](REPRODUCIBILITY.md#quick-preparation-for-either-sample). Allow 700 MiB free for Linux or 2.7 GiB for Windows on the output volume.

- **Windows 10 x64** · [Volatility Foundation test data v0.0.1](https://github.com/volatilityfoundation/volatility3-test-data/releases/tag/v0.0.1). Obtain `win-10_19041-2025_03.dmp.gz`, decompress once and pass `win-10_19041-2025_03.dmp` to Volatility. Use the Microsoft Edge process (`msedge.exe`) with PID 3952 in this capture. A valid symbol cache is required for offline operation.
- **Debian Linux 3.2.57** · [Foundation sample](https://downloads.volatilityfoundation.org/volatility3/images/linux-sample-1.bin.gz) and [Linux symbols](https://downloads.volatilityfoundation.org/volatility3/symbols/linux.zip). Place its matching 3.2.57 ISF below `symbols/linux/` and point `-s` to `symbols`. Use PID 1.

| File | SHA-256 |
|---|---|
| `win-10_19041-2025_03.dmp.gz` | `b377ecd13bf40c90f59a8c41ffc8bc81166462627a7800ec82a67a73520c7f9d` |
| `symbols_win-10_19041-2025_03.zip` | `abd6500fba6a59c9a7c21f2c4b8a4d7edc2da417ec3161311a19a0e0beffd94e` |
| `win-10_19041-2025_03.dmp` | `ef92b50aa2ba2f830e3f816eb55ed8d15b0658fdfff0ab7af8adb68f2c8da460` |
| `linux-sample-1.bin.gz` | `910f272e5eeecdbf229e648d7b136a6722a11a5000f3995647364339417dfddd` |
| `linux.zip` | `58bb7da2ed1e491ce922d04a59881d201e233b5605c9fd5a7f0c08ee528253c6` |
| `linux-sample-1.bin` | `8ce57b7c7b423173ce970fe8f51e7016c04ef1b4a5f73d5c5f1001d5c18780bc` |

## Public Windows demonstration images

CS1 and CS2 are separate exercises. The [sample results](Sample-Outputs.md) show three lost matches on CS1 and the change in mapped bases on CS2. Both exercises may require Volatility to fetch matching Windows symbols.

Daniel Jeremiah and Husnain Rafiq, [*Memory Forensics Attack Simulation Dataset*](https://doi.org/10.5281/zenodo.23575239), version 1.0.0, 20 July 2025. The [Zenodo record](https://zenodo.org/records/23575239) describes controlled Windows 10 simulations and lists [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). I used the authors’ images without modifying their contents. CS2 requires one gzip decompression. The labels `cs1` and `cs2` are local shorthand.

| Case | Download or extracted file | Bytes | Locally computed SHA-256 |
|---|---|---:|---|
| CS2, scenario 6 | [CobaltStrike_Injection_2.mem.gz](https://zenodo.org/api/records/23575239/files/CobaltStrike_Injection_2.mem.gz/content) | 1,792,176,431 | `1b65fb28914b9615acf72f6b022644e8fb6751afa78146f271671ab1e41c355a` |
| CS2, PID 3248 | `CobaltStrike_Injection_2.mem` | 6,740,246,528 | `4847e71fad6b5682c552c1195be3eab613b672b8ef604c7b935e73d05ee06115` |
| CS1, scenario 3, PID 2956 | [ColbaltStrike_memdump.mem](https://zenodo.org/api/records/23575239/files/ColbaltStrike_memdump.mem/content) | 2,147,483,648 | `f47a19f1bf7d67871374997980d94093e962afc7bdb725642ada3935ab075dd2` |

The spelling `ColbaltStrike` follows Zenodo. The local MD5 digests matched the [published record](https://zenodo.org/api/records/23575239) for the two downloads and the authors’ original MD5 for the decompressed CS2 file. Use SHA-256 above to check your copies. Public memory captures can still contain sensitive data. Keep them in a controlled analysis directory and share only the required results.

### Reproduce CS2

1. Follow [installation](../README.md#try-a-public-image). Place the compressed CS2 file in a sibling directory named `samples`, alongside the extracted MemTruth directory. Allow at least 8 GiB for both copies, plus space for symbols and output.
2. Verify the compressed digest, extract once with 7-Zip or gzip and verify the extracted digest. Use the path `../samples/CobaltStrike_Injection_2.mem` from the extracted MemTruth directory.
3. Make matching Windows symbols available. The commands below allow the framework to retrieve missing symbols. For a prepared offline environment, add `--offline` before the plugin or to the verifier.

```console
python -B tools/vol_cli.py -q -r json -f ../samples/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
python -B tools/vol_cli.py -q -r json -p . -f ../samples/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
python -B tools/vol_cli.py -q -r json -p . --memtruth-heal-smear -f ../samples/CobaltStrike_Injection_2.mem windows.malware.ldrmodules --pid 3248
```

In the recorded comparison, the three runs returned 1, 90 and 91 distinct `Base` values. The corresponding counts with `InLoad` true were 1, 38 and 38. These measure different properties. For a separate check of the Windows search string, use a fresh output directory.

```console
python -B tools/verify.py --win-dump ../samples/CobaltStrike_Injection_2.mem --bench-win-pid 3248 --bench-only --expect-win-counts 22 22 111 112 --require-retention --out-dir results_cs2
```

These are exact byte matches in stock, opt-out, default and optional Windows modes. The [Foundation controls](REPRODUCIBILITY.md) use different images and PIDs.

## Other measurements

The [evidence manifest](data/EVIDENCE.json) includes sizes and hashes for all six images in the original comparison.

- `red` identifies the RedLine exercise `MemoryDump.mem` and PIDs 7732, 5896 and 5328. The archive is not bundled. Verify the decompressed image against the manifest if you have authorized access. The two Foundation checks run independently of this image.
- `htb` identifies Hack The Box Severed `memory.elf`, PID 1, Linux 7.0.0-22-generic. Access is restricted to authorized users. Obtain it through the provider with matching symbols. No image or access credentials are included. The public Debian sample above reproduces a separate Linux comparison.
- `winCI` and `linCI` correspond to the two Foundation images above.

For the six additional Linux images from [danitzhaki/linux-altview-samples](https://github.com/danitzhaki/linux-altview-samples/tree/e8a340830ac729d619dad92001db669ac8a21fc6), see [Linux extension](validation/Linux-Extension.md) and the [pinned sources and hashes](data/Linux-Inputs.json).

Respect each provider's access and distribution terms. If an image is unavailable, record that case as skipped. Never substitute another image under a reference name.


## Additional Windows sample

For the public PassMark x64 build 22000 example, see [download, hash and reproduction](validation/Windows-11.md). The process is explorer.exe PID 3244. Keep this separate from the Foundation PID 3952 and CS2 PID 3248 cases.
