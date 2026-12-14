# Windows marker pages in other processes

For the Foundation Windows 10 capture, PID 3952, the default
`windows.vadyarascan` query retained all 49 exact stock matches and added
111. Other processes mapped **106 of those 111 pages** to the same frame
with the same SHA-256 of all 4,096 bytes, with no dissenting present peer
for those 106 pages. Five results remain inconclusive.

| Target section | Added pages | All observed peers agree with fallback | No present peer | Peers disagree |
|---|---:|---:|---:|---:|
| Image flag set | 107 | 102 | 3 | 2 |
| Other file sections | 4 | 4 | 0 | 0 |

In one disputed case, 17 of 19 peer mappings matched the prediction. In the
other, one of four matched. Both remain disputed regardless of majority.
[Published results](../data/Windows-Peers.json) include the counts and SHA-256
digests for the dump, the added marker positions and the per-page comparisons.

## Method and limits

The [check](../../tools/peer_windows.py) takes the added virtual addresses
of `This program cannot be run` from the benchmark. All 111 markers occur
at offset 0x4e within the first page of a file-backed VAD. A separate stock
Volatility 3 worker checks that each page has no stock translation in the
target process. The worker receives page addresses only. It does not load
MemTruth or see its proposed frames.

The stock worker walks 119 other address spaces, counted by distinct page
table roots. It pairs VAD bases by the same subsection address, control
area, first prototype PTE address and image flag. The first prototype
address must equal the subsection base and the starting sector must be
zero. Names are unused. Of the matching mappings, 1,039 have a present
4 KiB hardware entry. Another 1,203 fail that criterion. The worker
requires agreement between the raw present leaf and the stock translation
before hashing the physical page.

A fresh process uses default fallback on the original, unmodified capture.
It checks the marker at its reported offset and compares the virtual
page with a direct physical read. Of 111 predictions, 103 used a prototype
PTE and eight used the subsection cache. The scorer counts agreement only
when all available peers give one identical frame and page hash, and that
pair matches the prediction. A missing prediction cannot count as agreement.
Different hashes for one physical frame in this capture stop the check.
Multiple mappings can share a page, so the 1,039 observations are
correlated and the table counts target pages.

The comparison examines pages selected by a positive marker result.
It cannot estimate missed markers, accuracy on arbitrary pages, whether
the target process held a private copy, or whether a page executed.
These observations share one capture and its kernel structures. A peer
mapping corroborates a shared reference. Ownership by PID 3952 remains
unresolved.

## Reproduce

The reference run used Python 3.11 and Volatility 3 v2.28.2. Prepare the [Foundation Windows sample](../../sample/README.md) with local symbols and [choose a launcher](../USAGE.md#choose-a-launcher). Replace `MemTruth` and `ci-win` with your [project and sample paths](../../sample/README.md#use-your-own-paths). To use a Volatility checkout, install it in the active Python environment for `peer_windows.py` and pass its launcher to `verify.py`, for example `--vol-py "C:/Source/Volatility 3/vol.py"`.

If you already ran the [Windows quick start](../../sample/VALIDATION.md#windows-ci), skip the first command and replace `results_win` in the second with the directory that contains `windows-audit.json`.

```console
python -B MemTruth/tools/verify.py --offline --foundation-ci --bench-only --win-dump ci-win/win-10_19041-2025_03.dmp --win-sym-dir ci-win/symbols --out-dir results_win
python -B MemTruth/tools/peer_windows.py --image ci-win/win-10_19041-2025_03.dmp --symbols ci-win/symbols --benchmark results_win --check
```

The check reads `windows_3952_stock.json` and `windows_3952_default.json`.
The marker digest covers the added offsets in ascending order, each in
lowercase hexadecimal without a prefix and followed by one LF byte.
`--check` first verifies both complete address sets against the
[benchmark digests](../../tools/audit_pages.py). It then compares the full
report, including the [per-page digest](Peer-Checks.md#rechecking-individual-pages).
Optional `--ledger <new-file>` keeps target addresses, peer frame numbers
and hashes, predictions and source labels with the local evidence.
