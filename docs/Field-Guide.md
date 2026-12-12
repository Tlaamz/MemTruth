# Examine one process offline

Use this workflow to check what MemTruth could read for one PID and review any differences in executable pages. It produces three HTML reports and a `case.json` receipt. For the comparison between bare Volatility and `-p .`, follow [Reproduce the comparisons](REPRODUCIBILITY.md) first.

## Select a process

Use the process list from your own capture to identify the program you want to examine. The identifiers in this guide belong only to the two reference captures. The Windows example concerns a browser. The Debian example concerns the system’s initial process.

## Run the three reports

Open a terminal in the directory containing `quickstart.py`. Follow the [setup instructions](../README.md#try-a-public-image) in an environment where bare Volatility does not load MemTruth. Prepare the [Debian](Sample-Data.md) or [Windows sample](REPRODUCIBILITY.md#quick-preparation-for-either-sample) once. Choose the command for that sample.

**Windows 10, Microsoft Edge (`msedge.exe`), PID 3952**

```console
python -B tools/verify.py --win-dump ../ci-win/win-10_19041-2025_03.dmp --win-sym-dir ../ci-win/symbols --case-pid 3952 --out-dir ../case-windows
```

**Debian, PID 1**

```console
python -B tools/verify.py --linux-dump ../ci/linux-sample-1.bin --linux-sym-dir ../ci/symbols --case-pid 1 --out-dir ../case-linux
```

For your own case, use an authorized working copy and substitute the image, matching symbol directory, PID and a new or empty output directory. Point the symbol option at the directory containing `windows/` or `linux/`.

`--case-pid` runs offline and requires exactly one image. Volatility's built-in `pslist` must return the PID before the reports run. If it does not, check the symbols, the completeness of the capture and whether the process was still listed. A reused PID can identify a different process. Check the name and timeline independently.

## Check the receipt

Open `../case-windows/case.json` or `../case-linux/case.json`. The verifier writes it after all three reports finish and the image SHA-256 matches the digest computed before analysis. It records the PID, software versions, report filenames, row counts, SHA-256 digests and CoWDiff status.

If the receipt is missing, treat the HTML files as incomplete. Keep the acquisition record and run warnings with the reports. The receipt is unsigned. A matching image digest shows the input stayed the same across the checks.

## Read the reports in this order

1. **Observability** shows how much of the sample the reader could assess. Compare the candidate count with the assessed count before quoting a grade. See the [worked example](validation/Score-Checks.md).
2. **SmearAudit** reports inconsistencies. The case workflow limits MMU findings to 25 and leaves the optional Windows journal scan off. Windows clock observations can describe the whole system. They cannot date a particular code change.
3. **CoWDiff** shows changed byte ranges. Check completed page comparisons and missing references before reviewing destinations. Keep the unfiltered report even if you later restrict the view to private or anonymous destinations. See [how to read an empty report](Reading-Reports.md).

## Three decisions from public captures

| Question | Observation | What to report |
|---|---|---|
| Does the new string belong to this process? | [Debian PID 1](validation/Peer-Checks.md) gained four matches on one page. The logged frame contains the bytes. No eligible peer confirmed that page. | Record the string, offsets and lack of corroboration. Historical ownership remains unresolved. |
| Did 69 more DLLs load? | [Windows 11 explorer.exe, PID 3244](validation/Windows-11.md) gained 69 distinct image bases. The number marked `InLoad` rose by 35. All 69 new pages had the tested PE markers. | Distinguish mapped image headers from loader records. Seek separate evidence of execution before drawing conclusions about use. |
| Which difference merits review? | [Windows 10 CS2 simulation, PID 3248](validation/Control-Study.md) yielded one compared pair and a seven-byte change at `LoadLibraryExW` with a private destination. | Compare the bytes and destination with a trusted build or independent process activity. One pair cannot identify the writer or quantify missed changes. |

To repeat the last case, follow [CS2 preparation](Sample-Data.md#reproduce-cs2). Use the decompressed file with `--win-dump`, matching symbols, `--case-pid 3248` and a fresh output directory. Keep this case separate from Foundation PID 3952, whose only changed range points to a file mapping.

Review the actual files before sharing. The HTML can retain process names, paths and addresses hidden by an on-screen filter.
