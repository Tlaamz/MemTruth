# Expected output and interpretation

The [quick start](VALIDATION.md) repeats a stock Volatility search to see which exact matches MemTruth retains, adds or loses.

The examples use `work/` as a starting directory for short paths. [Use your own locations](README.md#use-your-own-paths) and [choose a launcher](../docs/USAGE.md#choose-a-launcher) for your environment.

The helper prints the path to `run-…/results/` inside the prepared sample folder and logs the physical frames chosen during the default scan. The direct baseline commands omit that log. The PowerShell example below explicitly enables logging for the second run.

## Windows 10

The Windows example searches a browser for a string common in executable headers. In this capture, Microsoft Edge (`msedge.exe`) has process ID (PID) 3952.

```text
[PASS] windows PID 3952 | 'This program cannot be run'
Stock 49   MemTruth 160   Retained 49   Added 111   Lost 0
```

Open `windows-audit.json` in the printed results directory to inspect the 111 additional matches. Reading the logged frames confirms that the string was in RAM. A separate [peer comparison](../docs/validation/Windows-Peers.md) checked the proposed mappings for Edge. Other processes agreed on frame and contents for 106 pages. Three pages had no peer and two had conflicting peers.

## Debian

The Debian example searches the initial process (PID 1) for a library version marker.

```text
[PASS] linux PID 1 | 'GLIBC_2.'
Stock 29   MemTruth 33   Retained 29   Added 4   Lost 0
```

All four additional matches start on one page. The first address is `0x7f4897bce717`. In the printed results directory, open `linux-default.jsonl` and find `va_page` equal to `0x7f4897bce000`. The recorded frame is `0xc968`. After the Debian quick start, replace `ci` below with the prepared sample directory if you used `--work`.

```console
python -c "with open('ci/linux-sample-1.bin','rb') as f: f.seek(0xc968 * 4096 + 0x717); print(f.read(8))"
```

Expect `b'GLIBC_2.'`. This calculation locates the bytes in the raw image. No eligible peer could confirm that PID 1 saw those same bytes.

## One process, three reports

After preparing an image, [run the three reports](../docs/USAGE.md#run-the-three-reports) for the same process. These counts from `case.json` measure report rows. Each plugin reports a different kind of observation.

| Capture and process | Observability | SmearAudit | CoWDiff |
|---|---:|---:|---:|
| Windows 10, Edge, PID 3952 | 22 | 1 | 1 |
| Debian, PID 1 | 14 | 0 | 0 |

For Edge, CoWDiff compared one page pair and reported one 16-byte difference in `ntdll.dll`. Its destination fell within a file mapping. Adding `--unbacked-only` hides that range (`filtered`). For Debian, no distinct page pair reached comparison (`insufficient_evidence`). [Read the counters](../docs/Reading-Reports.md) before interpreting an empty table.

## Processes chosen from case notes

Would an examiner following an existing lead see more of the process? I used [StackHunter’s scenario notes](https://github.com/0xZyyz/stackhunter/blob/451570073540c79f82a52574727bef703c0d450c/docs/PLAN.md#L201-L216) to select PowerShell in two Cobalt Strike exercises (CS1 and CS2). The [RedLine walkthrough](https://bernie6401.github.io/CyberDefender-RedLine/) identified `oneetx.exe` and its child `rundll32.exe`. For comparison, I included the CS2 security process and a second `oneetx.exe` in RedLine. These leads cannot tell us which bytes changed.

Read each arrow as **stock Volatility → default MemTruth**. Exact addresses are distinct offsets whose decoded `Value` equals `This program cannot be run`. Image bases are distinct `Base` addresses from `windows.malware.ldrmodules`.

| Capture | Process | Exact addresses | Image bases |
|---|---|---:|---:|
| CS1 | `powershell.exe` (PID 7300) | 1 → 69 | 0 → 56 |
| CS2 | `powershell.exe` (PID 14484) | 97 → 97 | 113 → 113 |
| CS2 | `elastic-endpoi` (PID 3248) | 22 → 111 | 1 → 90 |
| RedLine | `oneetx.exe` (PID 5896) | 1 → 47 | 1 → 44 |
| RedLine | `rundll32.exe` (PID 7732) | 0 → 27 | 0 → 24 |
| RedLine | `oneetx.exe` (PID 5480) | 1 → 1 | 1 → 1 |

All six processes retained every stock address. Disabling fallback reproduced both stock results for each process. PowerShell gained 68 exact matches in CS1 and kept its original 97 with no additions in CS2.

### Repeating the PowerShell comparison

There are two PowerShell processes to distinguish in CS1. The [original comparison](#other-cases-in-the-original-six-image-study) used PID 2956. The case notes point to PID 7300. The process list shows 2956 as its parent. The commands below examine the child.

To check the 68 additions, use the folder containing [CS1](README.md#three-windows-exercises-on-zenodo) in place of `cases/` and cache the matching Windows symbols. The filename follows the spelling on Zenodo. Choose a fresh log filename. Use the [same launcher](../docs/USAGE.md#choose-a-launcher) throughout. To check the opt-out, repeat each stock search with `-p MemTruth --memtruth-no-unblind` before `-f`.

```console
vol --offline -q -f cases/ColbaltStrike_memdump.mem windows.pslist --pid 2956 7300
vol --offline -q -r json -f cases/ColbaltStrike_memdump.mem windows.vadyarascan --pid 7300 --yara-string "This program cannot be run"
vol --offline -q -r json -p MemTruth --memtruth-provenance-log cs1-7300.jsonl -f cases/ColbaltStrike_memdump.mem windows.vadyarascan --pid 7300 --yara-string "This program cannot be run"
vol --offline -q -r json -f cases/ColbaltStrike_memdump.mem windows.malware.ldrmodules --pid 7300
vol --offline -q -r json -p MemTruth -f cases/ColbaltStrike_memdump.mem windows.malware.ldrmodules --pid 7300
```

The two `vadyarascan` runs returned 10 and 78 rows. In each run, nine rows contained bytes that differed from the search string. Excluding them leaves **1 and 69 exact matches**. The log attributed 39 additions to `prototype_l1tf` and 29 to `subsection_cache`.

To check the address set, sort the 68 new offsets numerically and encode each in lowercase hexadecimal without a prefix, followed by LF. The SHA-256 of that ASCII stream was `b11b8ea38c5a3ad834a4b7749515cea5c53892745c56c5f838090292c3c5a3a7`.

I confirmed the raw Windows file layer before reading each logged frame at `PFN × 4096`. That calculation does not apply to arbitrary dump formats. All 68 distinct frames contained `MZ`, a PE signature at the header offset and the marker at `0x4e`. This checks the bytes at the proposed locations. It cannot independently assign those pages to the process.

Of the 56 image bases, 55 matched a new address at `Base + 0x4e` and used the same logged frame. The remaining header had both signatures but lacked the marker there. No base had `InLoad` set. Both plugins share the same process layer, so their agreement cannot establish loader registration or execution.

In CS2, CoWDiff found no distinct page pair to compare in PowerShell. The [seven-byte change](../docs/validation/Peer-Bytes.md) came from the security process, PID 3248. Volatility reports its short name as `elastic-endpoi`.

### Two challenge processes

I repeated the marker searches on two processes identified in 13Cubed challenge guides.

- **Windows.** The [13Cubed solution guide](https://cdn.13cubed.com/downloads/mini_memory_ctf_solutions_guide.pdf) identifies `svchost.exe` (PID 8560) with `explorer.exe` (PID 4824) as its parent. In `memdump.mem`, exact matches for PID 8560 rose from **84 to 87**. I confirmed the three new markers in the raw frames.
- **Linux.** The [Linux walkthrough](https://www.iblue.team/ctf-challenges/13cubed-linux-memory-forensics) points to PID 4910, shown as `youtube_downloa`. The `GLIBC_2.` search returned **zero in both views** even though sampled visibility rose from 599 to 603 of 671 pages. I could not confirm PID 6279 in the process or thread list and excluded it.

The [input guide](README.md#13cubed-challenges) links both archives. Neither challenge yielded a distinct frame pair in the [CoWDiff comparisons](../docs/validation/Control-Study.md).

## Other cases in the original six-image study

The [original study](../docs/data/EVIDENCE.json) used the same header marker for the parent PowerShell (CS1, PID 2956) and another browser instance (RedLine, `msedge.exe` PID 5328). Default fallback retained their three and two original addresses, respectively. The [optional policy](#four-exact-stock-matches-missing-under-the-optional-windows-policy) lost three on the parent and one on the browser.

The CS2 demo applies all three read policies to the security process. For PID 3248, `windows.malware.ldrmodules` found 1, 90 and 91 distinct bases under stock, default and optional Windows policies. Only 1, 38 and 38, respectively, had `InLoad` set. The filtered CoWDiff report showed one row for `KernelBase.dll!LoadLibraryExW` with 7 changed bytes and target kind `private`. The cause remains unresolved.

Repeating the Debian PID 1 search on HTB Severed illustrates how matches can cluster. The 248 exact matches started on just 22 pages.

### CS2 Observability

The [two Observability commands](VALIDATION.md#cs2-on-windows-10) use the same CS2 image with different process selections. The first row is a subset of the second.

| Scope | Sampled virtual pages | Estimated visibility, stock → fallback | Candidates | Conflicts / assessed | Distinct assessed frames |
|---|---:|---:|---:|---:|---:|
| PID 3248 | 6,644 | 10.37% → 57.57% | 567 | 69 / 540 | 540 |
| No PID filter | 1,216,703 | 23.90% → 51.22% | 165,708 | 306 / 165,668 | 44,026 |

Without a PID filter, 40 candidates lacked a reference. The conflict rate was 0.185% of assessments. Several mappings can point to one frame, so 306 conflicts need not involve 306 distinct frames. Only the visibility term changed between the two [heuristic scores](../docs/Reading-Reports.md#observability-and-smearaudit), 74.71 and 81.54.

## Four exact stock matches missing under the optional Windows policy

Higher totals can hide individual losses. In the original study, two other processes lost these addresses when `--memtruth-heal-smear` was enabled.

| Case | Virtual address | Policy outcome | Original level 2 entry |
|---|---|---|---|
| RedLine 5328 | `0x7ffa3aa0204e` | invalid_mapping_refused | `0x200068a14880` |
| CS1 2956 | `0x7ffacf3c704e` | invalid_mapping_refused | `0x200049018880` |
| CS1 2956 | `0x7ffae850204e` | smear_healed | `0x200034efd880` |
| CS1 2956 | `0x7ffae853e04e` | smear_healed | `0x200034efd880` |

The four stock addresses also matched in default mode. Their disappearance needs review. `smear_healed` denotes an alternative reference read and makes no claim about historical ground truth. `invalid_mapping_refused` means there was no usable alternative under the policy. Both outcomes retain the original PFN and reason when logging is enabled.
