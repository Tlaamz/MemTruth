# How MemTruth reads and checks process memory

Vu Bao Tri Lam (tlam) · InfosecPTIT · 2026 Volatility Plugin Contest

I started with a question about an empty scan. If Volatility cannot translate a browser’s virtual address, how much can we learn from a copy of the file page elsewhere in the capture?

In the Foundation’s Windows 10 image, a scan of Microsoft Edge found **111 additional matches** with MemTruth. I could read the matching bytes at all 111 physical locations. Other processes supported **106 page assignments**. The gap between those numbers explains why the read path and the evidence checks are separate.

[Installation](../README.md#installation) · [Quick start](../README.md#quick-start) · [Plugin usage](USAGE.md) · [Reference samples](../sample/README.md)

## Where the read path changes

A file can remain mapped in a process even when its page table has no usable entry for a particular address. MemTruth intervenes where Volatility translates that address for a plugin.

[`MemTruthUnblindAutomagic`](../memtruth/automagic/unblind.py) wraps `EPROCESS.add_process_layer` on Windows and `task_struct.add_process_layer` on Linux at runtime. Each eligible layer calls its original `_translate` first. By default, successful translations pass through unchanged.

On `PagedInvalidAddressException`, the wrapper inspects the failed entry. A usable frame yields a 4 KiB translation with the original offset within the page. Inside a mapped file, the wrapper can narrow a larger failed range to one page so the scanner can try the next page.

The capture and Volatility source files stay unchanged. A plugin that reads physical memory directly can bypass this path. The [six reporting plugins](../README.md#plugins) examine the underlying mappings and frames separately.

## How Windows chooses a frame

[`TranslateWindows`](../memtruth/automagic/unblind.py#L294) distinguishes several states of the page-table entry (PTE).

| Evidence at the failed address | Read decision |
|---|---|
| Transition entry | Decode the candidate page frame number (PFN), accounting for the inversion mask when required. Return a valid resident frame. Refuse an unusable transition entry because it may describe a private copy. |
| Prototype reference | Follow the decoded prototype address. A usable resident frame yields `prototype_l1tf`. If the prototype can be read but supplies no resident bytes, decline the read. |
| Eligible missing entry, prototype sentinel or inaccessible prototype table | Find the enclosing non-private virtual address descriptor (VAD). Walk its subsection chain to the corresponding prototype entry. A usable frame yields `subsection_cache`. |
| Other nonzero leaf indicating private state, paging or compression | Preserve the failure. A copy from the file could conceal different process bytes. |

The optional `--memtruth-heal-smear` policy also examines successful Windows translations when a physical range is unavailable or a large mapping warrants a second check. It can substitute a subsection reference or refuse a questionable mapping. The log records the original frame and the reason. A `smear_healed` label describes a substitution. It cannot establish what the process saw when the page was captured.

## How Linux locates the file page

[`TranslateLinux`](../memtruth/automagic/unblind.py#L643) declines a nonzero, non-present leaf because it may encode swap, migration or restricted access. For an eligible miss, it finds the file-backed virtual memory area (VMA) containing the address and computes the index in the file’s page cache.

```text
file_page_index = vm_pgoff + ((virtual_address - vm_start) >> 12)
```

The lookup follows the file mapping through an XArray or a supported older radix tree. A valid cache frame yields `xarray_cache`. A missing file mapping leaves no file reference to consult. With `--memtruth-linux-exec-only`, the wrapper also refuses fallback when the VMA lacks execute permission or its flags cannot be read.

A writable mapping illustrates the risk. The process may have acquired a private copy while the cache still holds the shared file page. Both pages can be readable and their contents can differ.

## Following a match back to the capture

With `--memtruth-provenance-log`, each process layer records the first tagged fallback or refusal per virtual page. Each JSON Lines record identifies the system, PID, layer, virtual page, observed entry, selected frame if any, and decision. Ordinary successful translations and some unresolved misses leave no record.

The [verifier](../tools/verify.py) runs the same query with stock Volatility, fallback disabled, default fallback and, on Windows, the optional policy. The disabled run must reproduce the stock JSON byte for byte. Each match must have the requested PID, a unique offset within its run and the exact query bytes.

The [physical audit](../tools/audit_pages.py) checks addresses added by **default fallback**. It requires an unambiguous frame record for every page touched by each new match, then reads the bytes directly from the capture.

| Foundation capture and query | Stock | Default | Retained | Added | Lost | Pages containing additions |
|---|---:|---:|---:|---:|---:|---:|
| Windows 10, `windows.vadyarascan`, Edge PID 3952, `This program cannot be run` | 49 | 160 | 49 | 111 | 0 | 111 |
| Debian, `linux.vmayarascan`, PID 1, `GLIBC_2.` | 29 | 33 | 29 | 4 | 0 | 1 |

In the raw Debian image the first new match starts at `0x7f4897bce717`. The log associates page `0x7f4897bce000` with frame `0xc968`. Reading eight bytes at file offset `0xc968 × 4096 + 0x717` returns `GLIBC_2.`. All four new offsets fall on this page. No eligible peer confirmed the assignment. A Windows crash dump requires its own physical-to-file mapping.

The [validation procedure](../sample/VALIDATION.md) and [sample results](../sample/RESULTS.md) describe how to repeat these checks.

## Testing the page assignment against other processes

A stock worker reads other address spaces without seeing MemTruth’s predictions. Agreement requires the same PFN and SHA-256 of all 4,096 bytes across eligible peers and the prediction.

- **Windows.** Of the 111 new pages, 103 came from prototype entries and eight from subsections. The [Windows worker](../tools/peer_windows.py) matched section metadata across 119 other address spaces. It found [106 supported assignments, three without a suitable peer and two disputed](validation/Windows-Peers.md). Even a 17-to-2 majority left one page disputed. I left all five unresolved.
- **Linux.** The [Linux worker](../tools/peer_check.py) matched executable file mappings by inode object and file position. Of 359 pages unavailable to stock Volatility in PID 1, MemTruth returned 243. Peers supported 144, another 99 lacked a comparison and 116 remained unreadable. [This broader study](validation/Peer-Checks.md) counts pages across mappings, beyond the single page containing the four new strings.

These observations share the same captured kernel metadata. A process may have held a private copy even when every other mapping agrees.

## Testing a translation with a known answer

For the [held-out study](validation/Held-Out.md), I recorded the original PFN and whole-page hash of each selected page. A second reader saw a zeroed leaf entry through a read overlay. The capture stayed intact. A match required both the original frame and its full-page digest.

| Selected pages | Hidden | Both matched | Different | Unread |
|---|---:|---:|---:|---:|
| Windows 10 Edge, PID 3952, file RX | 13,638 | 13,636 | 1 | 1 |
| Windows 11 Explorer, PID 3244, file RX | 15,586 | 15,585 | 0 | 1 |
| Four Linux images, executable file mappings | 4,732 | 4,732 | 0 | 0 |
| Same four Linux images, other file mappings | 3,662 | 2,784 | 877 | 1 |

The [Windows test](../tools/held_windows.py) selects readable 4 KiB leaves in executable file VADs with the hardware write and NX bits clear. Masking the leaf exercises the subsection path. It cannot validate the prototype, transition or optional substitution paths. The discrepant Windows 10 page had a backlink consistent with a private copy.

The [Linux test](../tools/held_out.py) also tried executable-only fallback. That policy avoided 877 divergent reads and gave up 2,784 correct ones. Both policies left 1,595 anonymous controls untranslated. The [results by image](data/Held-Out-Results.json) describe these selections. They cannot supply an error rate for naturally missing pages.

## What the three reports measure

The [Windows engine](../memtruth/windows/mmu_engine.py) checks page-table and prototype backlinks in `_MMPFN` when the process and reference frames differ. The [Linux engine](../memtruth/linux/mmu_engine.py) examines the page’s mapping and file index, including whether the process frame appears anonymous. Missing metadata can leave a comparison undecided.

### Observability estimates visibility on a sample

Each eligible executable mapping contributes its first 16 pages and then every fourth page. The [scoring function](../memtruth/core/grading.py) assigns up to 60 points for consistency, 15 for metadata and 25 for visibility. Only visibility changes between policies.

Both grades are `N/A` if there are no sampled pages, no eligible metadata records or **fewer than 31 assessed MMU mappings**. The [minimum](../memtruth/core/grading.py#L12) follows from the penalty formula. With one conflict in 30 assessments, `4 + 800 / 30` reaches the 30-point cap. With 31 it costs 29.81 points. Several virtual pages can refer to the same physical frame, so 31 assessments do not guarantee 31 independent observations. The [raw counts](validation/Score-Checks.md#denominators) remain available when the grade is withheld.

On [Debian 12 with kernel 6.6.162](validation/Score-Checks.md), estimated visibility rose from 607 to 847 of 917 sampled pages. The grade rose from 91.55 to 98.09. The frame check assessed 607 of 607 candidates, leaving 310 sampled pages outside that check. The grade is an uncalibrated heuristic. It gives no probability that the capture is complete.

### SmearAudit records conflicts and clock observations

[Windows](../memtruth/windows/smearaudit.py) compares frame metadata and process links and can relate cached USN timestamps to the kernel clock. [Linux](../memtruth/linux/smearaudit.py) examines task links, file descriptors and page mappings and can supply time anchors to the timeline. A disagreement has several possible causes. The timestamps alone cannot establish acquisition duration.

### CoWDiff compares distinct frames

CoWDiff checks present 4 KiB process pages with the leaf NX bit clear. [Windows](../memtruth/windows/cowdiff.py) looks up the corresponding subsection entry. [Linux](../memtruth/linux/cowdiff.py) uses the file mapping and page index. Both skip pairs that share a frame. By default, a pair of distinct frames reaches byte comparison only when the ownership evidence supports a private copy and both pages can be read. [Shared helpers](../memtruth/core/symbols.py) group nearby changed bytes and resolve symbols where possible. A difference identifies two versions in the capture. It cannot identify the writer, establish intent or authenticate the file on disk.

On Edge PID 3952, one pair reached comparison. A 16-byte difference in `ntdll.dll` had a file-backed destination. The `--unbacked-only` filter removed it, producing `filtered`. On Debian PID 1, 163 pages already shared their reference frames. No pair reached comparison, producing `insufficient_evidence`. Neither empty table establishes that the process was clean. See [the controls](validation/Control-Study.md) and [report interpretation](Reading-Reports.md#cowdiff).

## Where the comparison stops

In [six related Linux lab captures](validation/Linux-Extension.md) estimated visibility increased on every image. The three marker searches still returned the same 1,774 matches across images. In the [Windows results](../sample/RESULTS.md), the optional policy lost four exact stock addresses that default fallback retained. Two were refusals and two were substitutions. I keep the stock scan alongside each alternative view for this reason.

The reference comparisons used Volatility 3 v2.28.2. [A separate development build comparison](validation/Develop-Check.md) illustrates why results should be tied to a specific revision. Additional independent captures, Windows builds and Linux configurations would help establish how often these outcomes recur.

## Related work and authorship

Frank Block’s [PTE analysis plugins](https://insinuator.net/2021/12/release-of-pte-analysis-plugins-for-volatility-3/) examine individual page-table entries. His [DFRWS USA 2023 paper, sections 3.2–3.3](https://dfrws.org/wp-content/uploads/2023/07/block-windowsmemoryforensics.pdf#page=4) describes how [`imgmalfind`](https://github.com/f-block/volatility-plugins/blob/c4b6ad45ce34f0b7eae9aef80dd6e9594e8c5b84/README.md#imgmalfind) locates changed bytes in mapped Windows images. It follows subsection prototype entries to find the image section’s page in RAM and compares it with the process page. The [plugin](https://github.com/f-block/volatility-plugins/blob/c4b6ad45ce34f0b7eae9aef80dd6e9594e8c5b84/imgmalfind.py) also supports allow-list filters. Windows CoWDiff shares this in-memory comparison approach. The tests here do not compare the two plugins’ accuracy.

Volatility 3 v2.28.2 also provides [`malfind`](https://volatility3.readthedocs.io/en/v2.28.2/volatility3.plugins.windows.malware.malfind.html) to flag possible injection regions and [`InodePages`](https://volatility3.readthedocs.io/en/v2.28.2/volatility3.plugins.linux.pagecache.html#volatility3.plugins.linux.pagecache.InodePages) to recover cached Linux file pages. MemTruth pairs process and reference frames on both systems. Its separate translation wrapper lets existing plugins consult those references when a process read fails. [Oliveri and Balzarotti](https://arxiv.org/abs/2503.15065) measured inconsistencies during acquisition. MemTruth can observe conflicts in a saved image but cannot reconstruct the acquisition sequence from those conflicts alone.

I am a student at the Posts and Telecommunications Institute of Technology in Vietnam and a member of InfosecPTIT. I spent six months researching and developing MemTruth. I used AI assistance for design review, programming, testing and editing. I am the sole submitting author.

[Documentation index](README.md) · [Source](../memtruth/) · [Tests](../tests/)
