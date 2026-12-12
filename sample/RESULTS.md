# Expected output and interpretation

The [quick start](VALIDATION.md) prints the paths to these files. It logs frame choices during the default scan so you can check the bytes. The two direct Volatility commands compare the same search without that log.

## Windows 10

The selected Microsoft Edge process (`msedge.exe`) has process identifier 3952 in this capture.

```text
[PASS] windows PID 3952 | 'This program cannot be run'
Stock 49   MemTruth 160   Retained 49   Added 111   Lost 0
```

Open `results/windows-audit.json` to inspect the 111 additional matches. The [peer comparison](../docs/validation/Windows-Peers.md) is a separate step. It found 106 corroborated page assignments, three without a peer and two with conflicts.

## Debian

```text
[PASS] linux PID 1 | 'GLIBC_2.'
Stock 29   MemTruth 33   Retained 29   Added 4   Lost 0
```

All four additional matches start on one page. The first address is `0x7f4897bce717`. Look for `va_page` equal to `0x7f4897bce000` in `results/linux-default.jsonl`. The recorded frame is `0xc968`. Run the following from the package root after the Debian quick start.

```console
python -c "with open('../ci/linux-sample-1.bin','rb') as f: f.seek(0xc968 * 4096 + 0x717); print(f.read(8))"
```

Expect `b'GLIBC_2.'`. This offset calculation applies to this raw image. It checks the bytes at a location selected by MemTruth. No eligible peer established that PID 1 had the same bytes.

## One process, three reports

After preparing an image, follow [Run the three reports](../docs/USAGE.md#run-the-three-reports). These are the row counts in `case.json` from the two example runs.

| Capture and process | Observability | SmearAudit | CoWDiff |
|---|---:|---:|---:|
| Windows 10, Edge, PID 3952 | 22 | 1 | 1 |
| Debian, PID 1 | 14 | 0 | 0 |

For Edge, CoWDiff compared one page pair and reported one 16-byte difference in `ntdll.dll`. Its destination fell within a file mapping. Adding `--unbacked-only` hides that range (`filtered`). For Debian, no distinct page pair reached comparison (`insufficient_evidence`). [Read the counters](../docs/Reading-Reports.md) before interpreting an empty table.

## Processes chosen from case notes

A lead from a case write-up gives an examiner a reason to look at a process before running MemTruth. I used [StackHunter’s scenario notes](https://github.com/0xZyyz/stackhunter/blob/451570073540c79f82a52574727bef703c0d450c/docs/PLAN.md#L201-L216) for PowerShell and the [RedLine walkthrough](https://bernie6401.github.io/CyberDefender-RedLine/) for the RedLine process tree. I also kept two comparisons from the same images, the security process in CS2 and a second `oneetx.exe` in RedLine. A scenario label does not tell us which bytes changed.

Each arrow compares stock Volatility with the default MemTruth read policy. The first count uses distinct addresses whose decoded `Value` exactly equals `This program cannot be run`. The second counts distinct `Base` addresses from `windows.malware.ldrmodules`. All six opt-out runs agreed with stock for both measurements. No stock address disappeared in these six default comparisons.

| Capture | Process | Exact addresses | Image bases |
|---|---|---:|---:|
| CS1 | `powershell.exe` (PID 7300) | 1 → 69 | 0 → 56 |
| CS2 | `powershell.exe` (PID 14484) | 97 → 97 | 113 → 113 |
| CS2 | `elastic-endpoi` (PID 3248) | 22 → 111 | 1 → 90 |
| RedLine | `oneetx.exe` (PID 5896) | 1 → 47 | 1 → 44 |
| RedLine | `rundll32.exe` (PID 7732) | 0 → 27 | 0 → 24 |
| RedLine | `oneetx.exe` (PID 5480) | 1 → 1 | 1 → 1 |

### Repeating the PowerShell comparison

Prepare [CS1](README.md#three-windows-exercises-on-zenodo) and matching Windows symbols in the framework cache. The filename follows the spelling on Zenodo. Run from the project root, using a fresh log path. To check the opt-out, repeat the stock command with `-p . --memtruth-no-unblind` before `-f`.

```console
vol --offline -q -f ../samples/ColbaltStrike_memdump.mem windows.pslist --pid 7300
vol --offline -q -r json -f ../samples/ColbaltStrike_memdump.mem windows.vadyarascan --pid 7300 --yara-string "This program cannot be run"
vol --offline -q -r json -p . --memtruth-provenance-log ../cs1-7300.jsonl -f ../samples/ColbaltStrike_memdump.mem windows.vadyarascan --pid 7300 --yara-string "This program cannot be run"
vol --offline -q -r json -f ../samples/ColbaltStrike_memdump.mem windows.malware.ldrmodules --pid 7300
vol --offline -q -r json -p . -f ../samples/ColbaltStrike_memdump.mem windows.malware.ldrmodules --pid 7300
```

The two searches returned 10 and 78 rows. Nine in each returned different bytes. Of the 68 additional exact matches, the log attributed 39 to `prototype_l1tf` and 29 to `subsection_cache`. To check the address set, sort the 68 new offsets numerically and encode each in lowercase hexadecimal without a prefix, followed by LF. The SHA-256 of that ASCII stream was `b11b8ea38c5a3ad834a4b7749515cea5c53892745c56c5f838090292c3c5a3a7`.

I confirmed the raw Windows file layer before reading each logged frame at `PFN × 4096`. That calculation does not apply to arbitrary dump formats. All 68 distinct frames contained `MZ`, a PE signature at the header offset and the marker at `0x4e`. This checks the bytes at the proposed locations. It cannot independently assign those pages to the process.

Of the 56 image bases, 55 matched a new address at `Base + 0x4e` and used the same logged frame. The remaining header had both signatures but lacked the marker there. No base had `InLoad` set. Both plugins share the same process layer, so their agreement cannot establish loader registration or execution.

On CS2, the PowerShell process kept all 97 exact addresses. It supplied no distinct CoWDiff pair. The [seven-byte change](../docs/validation/Peer-Bytes.md) came from PID 3248. The name in the table is the short process name reported by Volatility.

### Two challenge processes

- **Windows.** The [13Cubed solution guide](https://cdn.13cubed.com/downloads/mini_memory_ctf_solutions_guide.pdf) identifies `svchost.exe` (PID 8560) with `explorer.exe` (PID 4824) as its parent. I repeated the Windows search above on `memdump.mem` for PID 8560. Exact matches rose from **84 to 87**. I confirmed the three new markers in the raw frames.
- **Linux.** The [Linux walkthrough](https://www.iblue.team/ctf-challenges/13cubed-linux-memory-forensics) points to PID 4910, shown as `youtube_downloa`. The `GLIBC_2.` search returned **zero in both views** even though sampled visibility rose from 599 to 603 of 671 pages. I could not confirm PID 6279 in the process or thread list and excluded it.

The [input guide](README.md#13cubed-challenges) links both archives. Neither challenge yielded a distinct frame pair in the [CoWDiff comparisons](../docs/validation/Control-Study.md).

## Other cases in the original six-image study

In the CS2 demo, `windows.malware.ldrmodules` at PID 3248 produced 1, 90 and 91 distinct bases for stock, default and optional Windows views. Loader membership was 1, 38 and 38, respectively. The filtered Windows CoW report produced one row for `KernelBase.dll!LoadLibraryExW` with 7 changed bytes and target kind `private`. The finding merits investigation. Its cause is unresolved.

On HTB Severed, the Linux PID 1 query found 248 exact rows across 22 start pages. Multiple rows can be on the same page.

### CS2 Observability

The [two Observability commands](VALIDATION.md#cs2-on-windows-10) use the same CS2 image with different process selections. The first row is a subset of the second.

| Scope | Sampled virtual pages | Estimated visibility, stock → fallback | Candidates | Conflicts / assessed | Distinct assessed frames |
|---|---:|---:|---:|---:|---:|
| PID 3248 | 6,644 | 10.37% → 57.57% | 567 | 69 / 540 | 540 |
| No PID filter | 1,216,703 | 23.90% → 51.22% | 165,708 | 306 / 165,668 | 44,026 |

Without a PID filter, 40 candidates lacked a reference. The conflict rate was 0.185% of assessments. Several mappings can point to one frame, so 306 conflicts need not involve 306 distinct frames. Only the visibility term changed between the two [heuristic scores](../docs/Reading-Reports.md#observability-and-smearaudit), 74.71 and 81.54.

## Four exact stock matches missing under the optional Windows policy

| Case | Virtual address | Policy outcome | Original level 2 entry |
|---|---|---|---|
| RedLine 5328 | `0x7ffa3aa0204e` | invalid_mapping_refused | `0x200068a14880` |
| CS1 2956 | `0x7ffacf3c704e` | invalid_mapping_refused | `0x200049018880` |
| CS1 2956 | `0x7ffae850204e` | smear_healed | `0x200034efd880` |
| CS1 2956 | `0x7ffae853e04e` | smear_healed | `0x200034efd880` |

The four stock addresses also matched in default mode. Their disappearance needs review. `smear_healed` denotes an alternative reference read and makes no claim about historical ground truth. `invalid_mapping_refused` means there was no usable alternative under the policy. Both outcomes retain the original PFN and reason when logging is enabled.
