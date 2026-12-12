# CoWDiff controls on Windows and Linux

On the Foundation Windows 10 image, CoWDiff compared **20 pairs of 4 KiB pages** across 120 selected tasks and reported **153 changed ranges in 11 tasks**. All 153 destinations resolved to file mappings. A second run with `--unbacked-only` retained zero. On CS2, PID 3248, both runs returned one seven-byte range with a private destination.

A private destination merits review. Neither destination class establishes intent. The sample providers do not supply a label for every executable modification. These counts cannot estimate a false-positive rate, sensitivity or malware prevalence.

## What each scan covered

I used a development build of MemTruth 1.2.3 on 13 December 2026 with Volatility 3 v2.28.2, Python 3.11.9, Capstone 5.0.9 and Windows 11 x64. The scans were offline. I checked the decompressed image hashes before scanning. The [results](../data/Control-Results.json) contain only aggregate counts and process selections.

| Image and selection | Tasks | Same frame | Missing reference | Withheld | Pairs compared | Default rows | Strict rows |
|---|---:|---:|---:|---:|---:|---:|---:|
| Foundation Windows 10, all positive PIDs | 120 | 217,812 | 8 | 0 | 20 | 153 | 0 |
| Foundation Windows 10, PID 3952 | 1 | 13,636 | 1 | 0 | 1 | 1 | 0 |
| PassMark Windows 11, PID 3244 | 1 | 15,585 | 1 | 0 | 0 | 0 | 0 |
| Foundation Debian 3.2.57, PID 1 | 1 | 163 | 0 | 0 | 0 | 0 | 0 |
| Debian 12, 6.1.190, systemd group | 8 | 9,643 | 0 | 0 | 0 | 0 | 0 |
| Debian 12, 6.6.162, systemd group | 8 | 9,685 | 0 | 0 | 0 | 0 | 0 |
| CS2, PID 3248 | 1 | 1,560 | 88 | 188 | 1 | 1 | 1 |

The Foundation PID 3952 run is nested within the first row. It supplies a shorter check with one 16-byte range. CS2 was chosen because an earlier demonstration had found a private destination there. It is a repeatability check on a known observation. Do not pool these selections or treat them as independent trials.

- **Same frame** counts mappings where the process and reference already pointed to the same physical frame. CoWDiff skipped a separate byte comparison. Multiple processes can map the same frame.
- **Missing reference** counts page lookups without a usable reference. **Withheld** counts cases where the ownership check did not qualify the page for default comparison. The columns omit other skip conditions. They do not give a denominator for all executable pages.
- **Pairs compared** counts completed reads of separate frames for byte comparison. A row describes a group of changed bytes. Several rows can arise from one pair. The 153 ranges summed to 2,448 changed bytes across those mappings.
- **Strict** retains only resolved `private` or `anonymous` destinations. The Windows CI strict scans report `filtered`. The four zero-pair selections report `insufficient_evidence` in both views. Neither status asserts that a process was unmodified.

The two Debian 12 images are default lab captures from [Linux Alternate-View](https://github.com/danitzhaki/linux-altview-samples/tree/e8a340830ac729d619dad92001db669ac8a21fc6). Their workloads share a lab. I used the unedited default variants, selected all `linux.pslist` rows whose `COMM` equalled `systemd` or began with `systemd-` and required PID 1. The 19,328 same-frame observations across those 16 tasks document the comparison boundary. They do not establish 19,328 independent negative examples.

## Repeat an individual check

Run from the extracted package root. See [Foundation and CS2 inputs](../../sample/README.md), [PassMark](Windows-11.md) and [Debian setup](Linux-Extension.md). The tool checks the image against [the original input hashes](../data/EVIDENCE.json), [the PassMark result](../data/Windows-11-Results.json) or [the Debian manifest](../data/Linux-Inputs.json). Prepare the matching symbols first. Point `--symbols` at the directory containing `linux/` or `windows/`. Omit it for Windows if the framework already has the necessary symbols.

```console
python -B tools/score_controls.py --vol-py tools/vol_cli.py --cache-path ../control-cache --case winCI --image ../ci-win/win-10_19041-2025_03.dmp --symbols ../ci-win/symbols
python -B tools/score_controls.py --vol-py tools/vol_cli.py --cache-path ../control-cache --case winCI-cohort --image ../ci-win/win-10_19041-2025_03.dmp --symbols ../ci-win/symbols
python -B tools/score_controls.py --vol-py tools/vol_cli.py --cache-path ../control-cache --case win11 --image ../win11/Win11Dump.mem --symbols ../win11/symbols
python -B tools/score_controls.py --vol-py tools/vol_cli.py --cache-path ../control-cache --case linCI --image ../ci/linux-sample-1.bin --symbols ../ci/symbols
python -B tools/score_controls.py --vol-py tools/vol_cli.py --cache-path ../control-cache --case deb12-6.1.190-default --image ../lab/deb12-6.1.190-default.elf --symbols ../lab/symbols
python -B tools/score_controls.py --vol-py tools/vol_cli.py --cache-path ../control-cache --case deb12-6.6.162-default --image ../lab/deb12-6.6.162-default.elf --symbols ../lab/symbols
python -B tools/score_controls.py --vol-py tools/vol_cli.py --cache-path ../control-cache --case cs2 --image ../samples/CobaltStrike_Injection_2.mem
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
