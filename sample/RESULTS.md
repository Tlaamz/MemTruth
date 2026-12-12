# Expected output and interpretation

These excerpts come from [the public sample comparisons](VALIDATION.md). The terminal reports the exact locations of the generated files on your own machine.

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

For Edge, CoWDiff reported one 16-byte difference in `ntdll.dll`. The destination fell within a file mapping, so the optional `--unbacked-only` filter removes it. In the Debian example, no distinct page pair reached comparison. See [why empty reports can mean different things](../docs/Reading-Reports.md).

## Other cases in the original six-image study

In the CS2 demo, `windows.malware.ldrmodules` at PID 3248 produced 1, 90 and 91 distinct bases for stock, default and optional Windows views. Loader membership was 1, 38 and 38, respectively. The filtered Windows CoW report produced one row for `KernelBase.dll!LoadLibraryExW` with 7 changed bytes and target kind `private`. The finding merits investigation. Its cause is unresolved.

On HTB Severed, the Linux PID 1 query found 248 exact rows across 22 start pages. Multiple rows can be on the same page.

## Four exact stock matches missing under the optional Windows policy

| Case | Virtual address | Policy outcome | Original level 2 entry |
|---|---|---|---|
| RedLine 5328 | `0x7ffa3aa0204e` | invalid_mapping_refused | `0x200068a14880` |
| CS1 2956 | `0x7ffacf3c704e` | invalid_mapping_refused | `0x200049018880` |
| CS1 2956 | `0x7ffae850204e` | smear_healed | `0x200034efd880` |
| CS1 2956 | `0x7ffae853e04e` | smear_healed | `0x200034efd880` |

The four stock addresses also matched in default mode. Their disappearance needs review. `smear_healed` denotes an alternative reference read and makes no claim about historical ground truth. `invalid_mapping_refused` means there was no usable alternative under the policy. Both outcomes retain the original PFN and reason when logging is enabled.
