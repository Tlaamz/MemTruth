# Are any of the extra pages also present in another address space?

In the Foundation Debian image the stock layer could not translate 359 of the 522 executable file pages mapped by PID 1. MemTruth retrieved 243 of them. Another address space had a readable mapping of the same inode and file position for **144 of those 243 pages**. Each of these 144 matched the other mapping in both physical frame and all 4,096 bytes. For 99 retrieved pages the image provided no such comparison. Another 116 pages remained unreadable.

## Reproduce the smallest case

The reference run used Python 3.11 and Volatility 3 v2.28.2. Follow the [Debian setup](../../sample/VALIDATION.md#linux-ci) and [choose a launcher](../USAGE.md#choose-a-launcher). Replace `MemTruth` and `ci` with your [project and sample paths](../../sample/README.md#use-your-own-paths). The checker imports Volatility from the active Python environment. If you use a checkout, install it in that environment.

```console
python -B MemTruth/tools/peer_check.py --image ci/linux-sample-1.bin --symbols ci/symbols --check
```

The checker verifies the decompressed image digest before and after analysis. With `--check`, a difference in the counts or the per-page digest from [the reference](../data/Peer-Results.json) returns a nonzero exit status. Use the matching symbols. Add `--ledger fresh-file.json` to retain each observation and prediction locally. Keep the ledger private.

## Where the comparison comes from

1. An offline stock worker enumerates the file-backed executable VMAs of PID 1. It attempts to translate each 4 KiB position. A page enters the study only when the framework raises a paged invalid address exception. No entry is hidden or altered.
2. The stock worker excludes the target `mm` and visits each other distinct `mm` once. It looks for the same inode object and file page offset in an executable mapping. Large pages are excluded. For a successful 4 KiB translation the worker requires the hardware Present bit, then hashes all 4,096 bytes from the physical layer. A translated 4 KiB peer that lacks this bit stops the check.
3. A fresh process receives the target virtual addresses. It loads MemTruth and compares each successful file-cache read with a direct read of the reported physical frame before returning its frame number and page hash. The request contains no peer frames or hashes.
4. The scorer counts each target page once. Agreement requires at least one readable peer, a prediction and the same frame and bytes throughout. Different frames among peers remain disputed even if most peers agree. Two hashes for one physical frame anywhere in a single capture stop the check.

The JSON field `outcomes.no_peer` counts **all** missing target pages with no readable peer, including pages still missing after fallback. In the Foundation image this is 215 pages. Only 99 of those pages were retrieved. The other 116 remained unreadable. A prediction is scored separately from peer availability, so `predicted_without_peer` is the count used in the table.

## Rechecking individual pages

The shared `ledger_digest` function hashes a list ordered by numeric target address. Each row contains the page address, the sorted peer pairs of frame number and SHA-256, and the prediction or `null`. Sorting preserves repeated observations. The [Windows check](Windows-Peers.md) also includes the image flag and prediction source. The encoding is compact JSON with sorted object keys, ASCII bytes and no trailing newline. The published `ledger_sha256` covers these rows. It excludes formatting, peer enumeration order and process names. Neither ledger records the identity of each peer.

## Results on seven captures

| PID 1 image | Examined | Missing | Retrieved | Frame and hash agree | Retrieved without peer | Still unreadable |
|---|---:|---:|---:|---:|---:|---:|
| Foundation 3.2.57 | 522 | 359 | 243 | 144 | 99 | 116 |
| 6.1.190 default | 2,684 | 1,243 | 965 | 615 | 350 | 278 |
| 6.6.162 default | 2,684 | 1,233 | 955 | 605 | 350 | 278 |
| 6.6.162 PTI | 2,684 | 1,232 | 954 | 604 | 350 | 278 |
| 6.6.162 containers | 2,684 | 1,243 | 1,074 | 664 | 410 | 169 |
| 6.12.115 containers | 3,041 | 1,398 | 1,123 | 892 | 231 | 275 |
| 7.2.12 containers | 3,041 | 1,364 | 1,364 | 571 | 793 | 0 |
| **Sum** | **17,340** | **8,072** | **6,678** | **4,095** | **2,583** | **1,394** |

The six lab captures come from the same [Linux Alternate-View release](Linux-Extension.md). The 11,728 individual comparison observations refer to 4,095 target virtual pages. They are correlated. Summing the rows describes the workload. It gives no population accuracy estimate.

For a lab image, obtain the exact files using [the Linux instructions](Linux-Extension.md) and use its name in the command, for example

```console
python -B MemTruth/tools/peer_check.py --image lab/deb12-6.6.162-default.elf --symbols lab/symbols --check
```

## What remains unknown

The workers share the same captured kernel metadata, symbols and framework. Other mappings can hold a private copy. They do not establish what PID 1 would have read at an earlier time. A missing peer is inconclusive. The four new `GLIBC_2.` hits in the Debian demonstration share one of the **99 pages without a peer**. Their contents can be reread directly, but the peer test cannot confirm their assignment. Use [held-out mappings](Held-Out.md) for the separate question of whether the original captured translation can be recovered under controlled removal.

The [page tests](../../tests/test_page_checks.py) cover conflicting references, equal bytes at different frames and missing predictions. The [shared scoring tests](../../tests/test_windows_peers.py) also check inconsistent hashes, repeated observations and swapped predictions that leave counts unchanged.
