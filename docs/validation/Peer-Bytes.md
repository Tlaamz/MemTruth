# Rechecking CoWDiff against other processes

When CoWDiff reports a difference, can another reader find the same changed bytes by choosing a reference frame independently of MemTruth? I tested this first on the Microsoft Edge process from the [Windows example](../../sample/RESULTS.md#windows-10).

The Foundation Windows 10 report identified one changed range in Edge, PID 3952. A total of 99 of 109 eligible address spaces mapped the same comparison frame. A full 4 KiB comparison against that frame found differences at offsets 2,528 through 2,543 inclusive. The start and the 16 changed bytes agree with the report. The other 10 address spaces mapped different frames.

## Repeat the Edge check

The reference results used Python 3.11 and Volatility 3 v2.28.2. Prepare the [Windows sample](../../sample/README.md) and [choose a launcher](../USAGE.md#choose-a-launcher). The second command imports Volatility from your Python environment. Run from `work/`, the folder containing `MemTruth/` and `ci-win/`. If `work/` is a Volatility checkout, install it with `python -m pip install -e .` in that environment. Save the unfiltered report to a new file. If you already have the JSON, run only the second command.

```console
vol --offline -q -p MemTruth -s ci-win/symbols -f ci-win/win-10_19041-2025_03.dmp -r memtruth_json memtruth.windows.cowdiff --pid 3952 > edge.json
python -B MemTruth/tools/peer_bytes.py --image ci-win/win-10_19041-2025_03.dmp --symbols ci-win/symbols --report edge.json
```

On Windows, use PowerShell 7 or cmd for redirection. The second command requires local symbols. It stops on a digest mismatch, a missing majority, a process frame or page-table mismatch, or a changed range that differs in start or length. It prints aggregate counts and saves no memory bytes.

## Results on the selected pages

| Capture and selection | Reported process pages checked | Exact ranges | Changed bytes | Other address spaces mapping the majority frame |
|---|---:|---:|---:|---|
| Foundation Windows 10, Edge PID 3952 | 1 | 1 | 16 | 99 of 109 |
| Foundation Windows 10, 120 selected tasks, 11 with changes | 20 | 153 | 2,448 | 99 of 109 for 11 pages, 88 of 96 for 9 pages |
| CS2, PID 3248 | 1 | 1 | 7 | 178 of 178 |

The Edge page is included in the 20 Foundation pages. The 20 pages across 11 processes used just two reference frames. The votes measure agreement among mappings in the same capture. They cannot be counted as independent acquisitions.

For the full Foundation selection, use the same first command without `--pid 3952`. Verify that the JSON selected 120 tasks and reached 20 comparisons. For CS2, use the [second Windows exercise](../../sample/README.md) and its symbols in both commands, select `--pid 3248` and save a new JSON report. The CS2 check covers only this selection.

As a control, I changed the reported start by one byte, then changed the length by one byte in a separate copy. The reader rejected both changes in each of the two single-process reports. The capture was never modified.

## How the comparison works

1. Read the PID and page address from each reported range. Check the image SHA-256 against the known public input.
2. Use stock Volatility for process roots and VAD metadata. Walk the four levels of x64 page tables directly in the file. Accept only present 4 KiB leaves. For the Windows bitmap dump, count the stored frames before the selected frame. The CS2 image uses raw physical offsets.
3. Exclude the target process and count each other page-table root once. Require a present mapping at the same address with the same image subsection, control area, first prototype pointer and relative image offset. Choose a physical frame only if it has at least two votes and a strict majority.
4. Compare all 4,096 bytes and list contiguous runs of unequal bytes. Check the runs against every reported start and length on that page, then compare the reported process frame and leaf-table frame. Verify the source hash again.

This check uses pages selected by the report. It does not measure missed changes or establish original file contents, code execution, destination classification or intent. The changes in these two examples are contiguous. A general CoWDiff row may group separate changes or start at an instruction boundary, so the test applies only to the documented selections.
