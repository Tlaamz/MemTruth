# CoWDiff controls on Windows and Linux

CoWDiff can return an empty table for three different reasons. On Foundation Windows 10, filtering removed all 153 changed ranges. On Foundation Debian no pair qualified for comparison. On ForTrace, two distinct pairs qualified and their bytes matched.

## What each scan covered

I ran Volatility 3 v2.28.2 offline, once with the default settings and once with `--unbacked-only`. I selected every positive PID from stock `windows.pslist`. On Linux I used no PID filter and checked the task count against `linux.pslist`. These counts precede eligibility checks. A selected task can lack a user address space, readable process pages or a distinct reference.

| Capture and `--case` | Tasks | Same frame | Missing reference | Withheld | Pairs compared | Default rows | Strict rows |
|---|---:|---:|---:|---:|---:|---:|---:|
| Foundation Windows 10 (`winCI-cohort`) | 120 | 217,812 | 8 | 0 | 20 | 153 | 0 |
| PassMark Windows 11 (`win11-cohort`) | 103 | 242,143 | 226 | 246 | 24 | 156 | 0 |
| AsyncRAT (`asyncrat-cohort`) | 94 | 17,049 | 2,444 | 2,945 | 10 | 104 | 0 |
| Cobalt Strike 1 (`cs1-cohort`) | 98 | 19,603 | 7,476 | 6,601 | 2 | 16 | 0 |
| RedLine (`red-cohort`) | 100 | 48,902 | 2,702 | 1,445 | 9 | 71 | 0 |
| Cobalt Strike 2 (`cs2-cohort`) | 192 | 487,267 | 140 | 533 | 12 | 86 | 1 |
| 13Cubed Windows (`mini13-cohort`) | 157 | 193,526 | 23 | 0 | 0 | 0 | 0 |
| Foundation Debian (`linCI-cohort`) | 133 | 61,285 | 0 | 0 | 0 | 0 | 0 |
| Debian 5.15.225 (`deb515-cohort`) | 127 | 18,477 | 0 | 0 | 0 | 0 | 0 |
| Severed (`htb-cohort`) | 238 | 234,693 | 0 | 0 | 0 | 0 | 0 |
| ForTrace Ubuntu (`fortrace-cohort`) | 153 | 46,017 | 0 | 0 | 2 | 0 | 0 |
| 13Cubed Ubuntu (`desktop13-cohort`) | 344 | 891,363 | 0 | 0 | 0 | 0 | 0 |

The seven Windows captures yielded **77 byte comparisons** across 864 selected tasks. The five Linux captures yielded **two** across 995 tasks, both on ForTrace. There is still no real Linux example here with a confirmed executable byte difference. The six smaller checks below overlap this study or come from related lab workloads. I exclude them from these totals.

- **Same frame** counts mappings that already refer to one physical frame. Multiple processes can map it. **Pairs compared** counts completed reads of distinct frames. One comparison may produce several changed ranges or none.
- **Missing reference** counts failed page lookups. **Withheld** counts pages that failed the ownership check. The [complete counters](../data/Control-Results.json) also cover unreadable walks and other exclusions. These columns do not partition all executable pages.
- **Strict rows** retain only resolved `private` or `anonymous` destinations. `filtered` means the filter removed all ranges. `insufficient_evidence` means there was no comparison. `no_difference_observed` applies only to the pairs actually compared.

## What the changes mean

On Foundation Windows 10, all 153 ranges in 11 tasks led to file mappings. A [separate reader](Peer-Bytes.md) reproduced their offsets and lengths, totaling 2,448 changed bytes. Twenty comparisons relied on just two reference frames. The rows are correlated.

In the second Cobalt Strike capture (CS2), the filter retained one of 86 ranges. The surviving seven-byte difference in a security process (PID 3248) also matched a separate read. All 178 eligible peers agreed on the reference frame. The [PowerShell lead](../../sample/RESULTS.md#processes-chosen-from-case-notes) was PID 14484, a different process. A private destination alone does not establish malicious intent.

I included CS2 after seeing the PID 3248 result. Running the complete process list removes a PID selection step but does not undo the choice of image. Scenario names describe workloads. They do not label each modified page. These counts cannot estimate sensitivity or false-positive rates.

## Smaller checks

| Capture and selection | Tasks | Same frame | Missing reference | Withheld | Pairs compared | Default rows | Strict rows |
|---|---:|---:|---:|---:|---:|---:|---:|
| Foundation Windows 10, PID 3952 | 1 | 13,636 | 1 | 0 | 1 | 1 | 0 |
| PassMark Windows 11, PID 3244 | 1 | 15,585 | 1 | 0 | 0 | 0 | 0 |
| Foundation Debian 3.2.57, PID 1 | 1 | 163 | 0 | 0 | 0 | 0 | 0 |
| Debian 12, 6.1.190, systemd group | 8 | 9,643 | 0 | 0 | 0 | 0 | 0 |
| Debian 12, 6.6.162, systemd group | 8 | 9,685 | 0 | 0 | 0 | 0 | 0 |
| CS2, Elastic Endpoint (PID 3248) and PowerShell (PID 14484) | 1 | 1,560 | 88 | 188 | 1 | 1 | 1 |

The two Debian 12 images are default lab captures from [Linux Alternate-View](https://github.com/danitzhaki/linux-altview-samples/tree/e8a340830ac729d619dad92001db669ac8a21fc6). Their workloads share a lab. I used the unedited default variants, selected all `linux.pslist` rows whose `COMM` equalled `systemd` or began with `systemd-` and required PID 1. The 19,328 same-frame observations across those 16 tasks document the comparison boundary. They do not establish 19,328 independent negative examples.

## Repeat an individual check

Use the [sample guide](../../sample/README.md), [PassMark notes](Windows-11.md) and [Debian setup](Linux-Extension.md) to prepare matching images and symbols. The 5.15.225 default image comes from [Linux Alternate-View](https://github.com/danitzhaki/linux-altview-samples). [ForTrace](https://zenodo.org/records/8359194) and Severed used experimental local symbol files. Their digests are in the [manifest](../data/Control-Results.json). These symbols are not bundled. Skip cases where the input or symbols are unavailable.

[Choose a launcher](../USAGE.md#choose-a-launcher). The short paths assume the [example layout](../../sample/README.md#use-your-own-paths). Substitute the paths to your project, image, symbols and cache. The scorer uses the active Python environment. For a source checkout, add `--vol-py "C:/Source/Volatility 3/vol.py"` with your own path.

Supply the directory containing `linux/` or `windows/` for `--symbols`. For the 13Cubed Linux case keep `memory.vmsn` beside `memory.vmem`. Check the companion file and symbol hashes separately. The tool verifies the main image before and after each run. The first two examples also compare the summary and, where recorded, the sorted PID set with the manifest.

```console
python -B MemTruth/tools/score_controls.py --cache-path control-cache --case linCI-cohort --image ci/linux-sample-1.bin --symbols ci/symbols --check
python -B MemTruth/tools/score_controls.py --cache-path control-cache --case cs1-cohort --image cases/ColbaltStrike_memdump.mem --symbols cases/symbols --check
python -B MemTruth/tools/score_controls.py --cache-path control-cache --case winCI --image ci-win/win-10_19041-2025_03.dmp --symbols ci-win/symbols
python -B MemTruth/tools/score_controls.py --cache-path control-cache --case winCI-cohort --image ci-win/win-10_19041-2025_03.dmp --symbols ci-win/symbols
python -B MemTruth/tools/score_controls.py --cache-path control-cache --case win11 --image win11/Win11Dump.mem --symbols win11/symbols
python -B MemTruth/tools/score_controls.py --cache-path control-cache --case linCI --image ci/linux-sample-1.bin --symbols ci/symbols
python -B MemTruth/tools/score_controls.py --cache-path control-cache --case deb12-6.1.190-default --image lab/deb12-6.1.190-default.elf --symbols lab/symbols
python -B MemTruth/tools/score_controls.py --cache-path control-cache --case deb12-6.6.162-default --image lab/deb12-6.6.162-default.elf --symbols lab/symbols
python -B MemTruth/tools/score_controls.py --cache-path control-cache --case cs2 --image cases/CobaltStrike_Injection_2.mem --symbols cases/symbols
```

The [scorer](../../tools/score_controls.py) obtains PIDs from stock `pslist`, runs CoWDiff twice with `-r memtruth_json`, checks both coverage counters and full rows, and prints one summary. The strict output must equal the subset of default rows with a private or anonymous target, including repeated rows. Add `--check` to require an exact match to the corresponding entry in `Control-Results.json`. A difference exits with an error and leaves the observed summary on standard output. This checks the filter against the plugin’s own target labels. It does not independently verify the target classifier.

## Known byte values without a memory image

[The unit tests](../../tests/test_controls.py) supply two ordinary 4 KiB data buffers to the Linux CoWDiff generator. They use the actual byte comparison and grouping loop, with synthetic ownership, page lookup and display logic. No code runs from either buffer.

| Test data | Expected changed ranges |
|---|---|
| Equal buffers | None, one pair compared |
| One changed byte at offset 0 or 4095 | One range of one changed byte per case |
| Changes at 12, 20 and 29 | Two ranges containing two and one changed bytes |
| Every byte changed | One range of 4,096 changed bytes |
| Read failure | Zero pairs compared, one unreadable pair |

These checks isolate byte grouping from address translation and ownership. They exercise neither live acquisition nor the correctness of symbol or instruction resolution.

## Testing the plugin directory alone

Can the plugins run without the sample data, tests, or even the rest of the repository? I copied only the 20 Python files under `memtruth/` to an otherwise empty plugin directory. I opened a separate working directory, used stock `pslist` without a PID filter and ran each report twice on the selected process. The first plugin path contained just that copy. The second pointed to the full project. I used offline Volatility 3 v2.28.2 with Python 3.11.9 on Windows and local matching symbols.

| Observation | Windows 10 x64 | Debian 12 x86-64 |
|---|---:|---:|
| Process list rows | 158 | 126 |
| Selected task | `dwm.exe`, PID 1144 | `agetty`, PID 482 |
| Pages sampled | 8,107 | 127 |
| Baseline readable | 2,062 | 108 |
| Readable with fallback | 5,236 | 127 |
| Conflicts / assessed | 0 / 1,263 | 0 / 108 |
| Observability rows | 22 | 14 |
| SmearAudit rows | 1 | 0 |
| CoWDiff pages sharing a frame | 3,347 | 319 |
| CoWDiff distinct pairs compared | 0 | 0 |

I selected the first available name in `dwm.exe`, `audiodg.exe`, `SearchUI.exe`, `notepad.exe`, `sihost.exe`, then the lowest active positive PID for that name. On Linux I sorted active tasks with PID greater than one by name and PID, keeping `agetty`, `cron`, `dbus-daemon`, `journald`, `NetworkManager`, `rsyslogd`, `systemd-journal`, `systemd-logind`, `systemd-resolve` and `systemd-udevd`. The first match was `agetty`. I made the selections before reading the MemTruth reports.

All six `memtruth_json` comparisons agreed after dropping only `generated_utc`. Both image hashes were unchanged. The Windows SmearAudit row supplied a clock reference. The Linux empty table left its coverage unknown. Both CoWDiff reports returned `insufficient_evidence`. In a separate offline test with an empty symbol directory and fresh cache, Windows Observability exited with a symbol requirement error.

I repeated the Windows case with only `memtruth/`, `tools/vol_cli.py` and `tools/verify.py` present in the project. The three HTML reports and their SHA-256 digests matched the entries in `case.json`. Direct `vol` commands need neither helper.

### Inputs for the directory comparison

The [13Cubed Mini Memory CTF](../../sample/README.md#13cubed-challenges) image was part of the earlier cohort. The [Debian 5.15.225 PTI-on image](https://github.com/danitzhaki/linux-altview-samples/releases/tag/v1.0) comes from the same lab as other Debian captures. This checks package independence on two processes. It cannot establish reconstruction accuracy or compatibility with every image.

| File | SHA-256 |
|---|---|
| 13Cubed `memdump.mem` | `a18fff858422bc3957a71d242bb1776fff6d177281ff4bc6f86be5fb798e411b` |
| 13Cubed Windows kernel symbols | `641f49abffbfadc3ad7e53dfd86cc79bf4d0af074851897f9c5601ee8f531d2e` |
| `deb12-5.15.225-pti-on.elf.xz` | `8bc4592df30196ec1d0bbef089fa01bff0b7cfdb48fada64b8846cf88634f8b5` |
| Decompressed Linux ELF | `24271b4075d1045847ad88db4712a6022bcea8cb63e7721ba4171a69a464089e` |
| `linux-5.15.225-lab.json.xz` | `21dd2f6642cd2dd58bd2d7c8038f9ce904da043a3f139c971719ff806a420078` |

To repeat the comparison on another capture, follow [the minimal layout](../USAGE.md#minimal-plugin-directory), list processes and select a PID on that capture. For each plugin, request `-r memtruth_json`, change only the `-p` directory between runs and compare the parsed documents after excluding the generation time. Preserve both original reports.
