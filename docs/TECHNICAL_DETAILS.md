# How MemTruth reads and checks process memory

Vu Bao Tri Lam (tlam) · InfosecPTIT · 2026 Volatility Plugin Contest

Suppose I search a browser’s memory for a string from a library and get no matches. Was the library absent, or did the scanner never reach the page containing the string?

**MemTruth** extends Volatility 3 on Windows and Linux. Its Unblind component lets me repeat a search with the same scanner and consult file pages that the operating system still holds in RAM. I can then check which addresses appeared, which disappeared and where each additional match came from.

A process can have its own modified copy of a shared file page. That distinction shapes the investigation. First I check whether the bytes exist at the proposed physical location. Then I look for other evidence linking the page to the process. Finally, I test the lookup on pages whose original mappings I already know.

[Installation](../README.md#installation) · [Quick start](../README.md#quick-start) · [Plugin usage](USAGE.md) · [Reference samples](../sample/README.md)

## Where the read path changes

A browser uses a virtual address to read a library. Volatility normally follows the process page tables to the physical frame in RAM that holds the requested bytes. If that translation fails, the operating system may still record the file and offset mapped at the address. Unblind can use those records to look for a candidate frame. I call this second lookup **fallback**.

To see the effect, save an ordinary Volatility scan, then repeat it with `-p .` from the project directory. I refer to these as the **stock** and **default** scans. The [direct commands](../sample/VALIDATION.md#run-the-built-in-plugins-directly) use the same process, image, symbols and search string.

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

The first question is whether the added bytes really appear in the capture. I chose two public images from the Volatility Foundation so another examiner can [repeat the searches](../sample/README.md). On Windows I looked for a string common in executable headers in a Microsoft Edge process. On Linux I looked for a library version string in the system’s initial process. The process identifiers (PIDs) in the table refer to these specific captures.

With `--memtruth-provenance-log`, each process layer records the first tagged fallback or refusal per virtual page. Each JSON Lines record identifies the system, PID, layer, virtual page, observed entry, selected frame if any, and decision. Ordinary successful translations and some unresolved misses leave no record.

For these two Foundation examples, the [verifier](../tools/verify.py) runs the same query with stock Volatility, fallback disabled, default fallback and, on Windows, the optional policy. The disabled run must reproduce the stock JSON byte for byte. Each match must have the requested PID, a unique offset within its run and the exact query bytes.

The [physical audit](../tools/audit_pages.py) checks addresses added by **default fallback**. It requires an unambiguous frame record for every page touched by each new match, then reads the bytes directly from the capture.

| Foundation capture and query | Stock | Default | Retained | Added | Lost | Pages containing additions |
|---|---:|---:|---:|---:|---:|---:|
| Windows 10, `windows.vadyarascan`, Edge PID 3952, `This program cannot be run` | 49 | 160 | 49 | 111 | 0 | 111 |
| Debian, `linux.vmayarascan`, PID 1, `GLIBC_2.` | 29 | 33 | 29 | 4 | 0 | 1 |

In Edge, the physical reader found the marker at all 111 additional locations. The reader used locations chosen by MemTruth. Reading a frame independently verifies its contents while leaving the choice of frame open to question.

The Debian example lets you [repeat that read by hand](../sample/RESULTS.md#debian). In the raw Debian image the first new match starts at `0x7f4897bce717`. The log associates page `0x7f4897bce000` with frame `0xc968`. Reading eight bytes at file offset `0xc968 × 4096 + 0x717` returns `GLIBC_2.`. All four new offsets fall on this page. No eligible peer confirmed the assignment. A Windows crash dump requires its own physical-to-file mapping.

The [validation procedure](../sample/VALIDATION.md) and [sample results](../sample/RESULTS.md) describe how to repeat these checks.

## Testing the page assignment against other processes

A second process may still have a readable mapping of the same part of the file. To find that evidence, a separate worker runs stock Volatility without seeing MemTruth’s predictions. Agreement requires the same PFN and SHA-256 of all 4,096 bytes across eligible peers and the prediction.

- **Windows.** Of the 111 new pages, 103 came from prototype entries and eight from subsections. The [Windows worker](../tools/peer_windows.py) matched section metadata across 119 other address spaces. It found [106 supported assignments, three without a suitable peer and two disputed](validation/Windows-Peers.md). Even a 17-to-2 majority left one page disputed. I left all five unresolved.
- **Linux.** The [Linux worker](../tools/peer_check.py) matched executable file mappings by inode object and file position. Of 359 pages unavailable to stock Volatility in PID 1, MemTruth returned 243. Peers supported 144, another 99 lacked a comparison and 116 remained unreadable. [This broader study](validation/Peer-Checks.md) counts pages across mappings, beyond the single page containing the four new strings.

I extended the Linux check to [six related lab captures](validation/Peer-Checks.md). Across seven captures, 8,072 executable file pages lacked a stock translation. MemTruth returned 6,678, of which 4,095 had matching peers and 2,583 had no eligible peer. The other 1,394 remained unreadable. The four new Debian string matches share one page without a peer. This seven-image check concerns executable mappings. It did not test the 248 additional string matches in the separate Severed exercise.

These observations share the same captured kernel metadata. A process may have held a private copy even when every other mapping agrees.

## Testing a translation with a known answer

A naturally missing mapping leaves no direct answer to compare against. In the [controlled test](validation/Held-Out.md), I started with **readable** pages and saved the original frame number and SHA-256 of every 4 KiB page. A second reader saw zero in place of the selected page-table entries. The capture itself stayed intact. I counted a match only when the fallback reproduced both the frame number and the entire page digest.

On Windows I returned to Edge and added an Explorer process from the [Windows 11 sample](validation/Windows-11.md). In each process I separated pages marked read-only and executable in hardware (RX) from the other readable pages in the same executable file regions. On Linux I grouped the initial process’s pages by whether the mapping allowed execution.

| Selected pages | Hidden | Both matched | Different | Unread |
|---|---:|---:|---:|---:|
| Windows 10 Edge, PID 3952, file RX | 13,638 | 13,636 | 1 | 1 |
| Windows 11 Explorer, PID 3244, file RX | 15,586 | 15,585 | 0 | 1 |
| Windows 10 Edge, other pages in the same regions | 5,150 | 4,465 | 359 | 326 |
| Windows 11 Explorer, other pages in the same regions | 8,737 | 7,373 | 773 | 591 |
| Four Linux images, executable file mappings | 4,732 | 4,732 | 0 | 0 |
| Same four Linux images, other file mappings | 3,662 | 2,784 | 877 | 1 |

The [Windows test](../tools/held_windows.py) defines RX by a present 4 KiB entry with the hardware write and no-execute bits clear. Different frame numbers counted as discrepancies even when the bytes matched. Masking the leaf exercises the subsection path. It cannot validate the prototype, transition or optional substitution paths. The discrepant Windows 10 page had a backlink consistent with a private copy.

The [Linux test](../tools/held_out.py) also tried executable-only fallback. That policy avoided 877 divergent reads and gave up 2,784 correct ones. Both policies left 1,595 anonymous controls untranslated. In [separate marker searches](../sample/VALIDATION.md), the restricted policy preserved all 33 Debian matches. On Severed the count fell from 248 to zero. Those matches started on just 22 pages. The [results by image](data/Held-Out-Results.json) describe these selections. They cannot supply an error rate for naturally missing pages.

## What the three reports measure

The controlled tests show why a single address count cannot settle a case. I use the three reports to examine what was readable, where evidence disagreed and what changed when two copies were available.

The [Windows engine](../memtruth/windows/mmu_engine.py) checks page-table and prototype backlinks in `_MMPFN` when the process and reference frames differ. The [Linux engine](../memtruth/linux/mmu_engine.py) examines the page’s mapping and file index, including whether the process frame appears anonymous. Missing metadata can leave a comparison undecided.

### Observability estimates visibility on a sample

Each eligible executable mapping contributes its first 16 pages and then every fourth page. The [scoring function](../memtruth/core/grading.py) assigns up to 60 points for consistency, 15 for metadata and 25 for visibility. Only visibility changes between policies.

Both grades are `N/A` if there are no sampled pages, no eligible metadata records or **fewer than 31 assessed MMU mappings**. The [minimum](../memtruth/core/grading.py#L12) follows from the penalty formula. With one conflict in 30 assessments, `4 + 800 / 30` reaches the 30-point cap. With 31 it costs 29.81 points. Several virtual pages can refer to the same physical frame, so 31 assessments do not guarantee 31 independent observations. The [raw counts](validation/Score-Checks.md#denominators) remain available when the grade is withheld.

On [Debian 12 with kernel 6.6.162](validation/Score-Checks.md), estimated visibility rose from 607 to 847 of 917 sampled pages. The grade rose from 91.55 to 98.09. The frame check assessed 607 of 607 candidates, leaving 310 sampled pages outside that check. The grade is an uncalibrated heuristic. It gives no probability that the capture is complete.

What if a whole region disappears from the list being sampled? In a [paired Linux exercise](validation/Score-Checks.md#a-known-missing-mapping-can-still-score-a), the process lost one listed executable region. Sampled visibility changed from 124/124 to 122/122. Both enhanced grades were 100 (A+). A missing region can remove both the observations and the opportunity to count them.

### SmearAudit records conflicts and clock observations

[Windows](../memtruth/windows/smearaudit.py) compares frame metadata and process links and can relate cached USN timestamps to the kernel clock. [Linux](../memtruth/linux/smearaudit.py) examines task links, file descriptors and page mappings and can supply time anchors to the timeline. A disagreement has several possible causes. The timestamps alone cannot establish acquisition duration.

### CoWDiff compares distinct frames

A disagreement about a mapping raises a further question. Do the bytes actually differ? CoWDiff checks present 4 KiB process pages with the leaf NX bit clear. [Windows](../memtruth/windows/cowdiff.py) looks up the corresponding subsection entry. [Linux](../memtruth/linux/cowdiff.py) uses the file mapping and page index. Both skip pairs that share a frame. By default, a pair of distinct frames reaches byte comparison only when the ownership evidence supports a private copy and both pages can be read. [Shared helpers](../memtruth/core/symbols.py) group nearby changed bytes and resolve symbols where possible. A difference identifies two versions in the capture. It cannot identify the writer, establish intent or authenticate the file on disk.

On Edge PID 3952, one pair reached comparison. A 16-byte difference in `ntdll.dll` had a file-backed destination. The `--unbacked-only` filter examines the destination of a change, separately from whether the page being compared is private. It removed that range, producing `filtered`. On Debian PID 1, 163 pages already shared their reference frames. No pair reached comparison, producing `insufficient_evidence`. Neither empty table establishes that the process was clean. See [the controls](validation/Control-Study.md) and [report interpretation](Reading-Reports.md#cowdiff).

The third possible outcome is `no_difference_observed`. Across 995 tasks on five Linux images, only two distinct pairs qualified, both on ForTrace. Their bytes matched. The [12-capture study](validation/Control-Study.md) reports the coverage behind each result.

## Following an investigation lead

To see how these checks fit together, I followed a [PowerShell lead in two Cobalt Strike exercises](../sample/RESULTS.md#processes-chosen-from-case-notes). In the first capture (CS1), the original benchmark examined PowerShell PID 2956. The case notes led to its child, another PowerShell process (PID 7300). A search in the child went from one exact header marker to 69. I found the bytes at all 68 additional locations. Of 56 image bases reported by `ldrmodules`, 55 lined up with an added marker at offset `0x4e` in the same frame. Both plugins used the same process layer. Neither observation establishes that an image ran.

In the second capture (CS2), PowerShell PID 14484 had 97 exact matches in both views. CoWDiff had no distinct pair to compare there. The [seven-byte difference](validation/Peer-Bytes.md) that survived filtering belonged to a separate security process, PID 3248. I would record the difference against that process and keep the original lead open.

## Where the comparison stops

In [six related Linux lab captures](validation/Linux-Extension.md) estimated visibility increased on every image. The three marker searches still returned the same 1,774 matches across images. In the [Windows results](../sample/RESULTS.md), the optional policy lost four exact stock addresses that default fallback retained. Two were refusals and two were substitutions. I keep the stock scan alongside each alternative view for this reason.

The main comparisons used Volatility 3 v2.28.2, Python 3.11.9, yara-python 4.5.4 and Capstone 5.0.9 on Windows 11 x64. The [original eight searches](data/EVIDENCE.json) used MemTruth 1.2.1. Later checks record their builds separately. [A separate development build comparison](validation/Develop-Check.md) illustrates why results should be tied to a specific revision. Additional independent captures, Windows builds and Linux configurations would help establish how often these outcomes recur.

## What I would report for the browser

I would keep the 49 original Edge addresses alongside 111 additions. The physical reads confirmed the bytes at all 111 locations. Other processes supported 106 of those page assignments. Three lacked a comparison and two were disputed. I would leave those five unresolved. The controlled tests describe how the lookup behaved on known pages. They cannot resolve those five individually.

## Related work and authorship

Frank Block’s [PTE analysis plugins](https://insinuator.net/2021/12/release-of-pte-analysis-plugins-for-volatility-3/) examine individual page-table entries. His [DFRWS USA 2023 paper, sections 3.2–3.3](https://dfrws.org/wp-content/uploads/2023/07/block-windowsmemoryforensics.pdf#page=4) describes how [`imgmalfind`](https://github.com/f-block/volatility-plugins/blob/c4b6ad45ce34f0b7eae9aef80dd6e9594e8c5b84/README.md#imgmalfind) locates changed bytes in mapped Windows images. It follows subsection prototype entries to find the image section’s page in RAM and compares it with the process page. The [plugin](https://github.com/f-block/volatility-plugins/blob/c4b6ad45ce34f0b7eae9aef80dd6e9594e8c5b84/imgmalfind.py) also supports allow-list filters. Windows CoWDiff shares this in-memory comparison approach. The tests here do not compare the two plugins’ accuracy.

Volatility 3 v2.28.2 also provides [`malfind`](https://volatility3.readthedocs.io/en/v2.28.2/volatility3.plugins.windows.malware.malfind.html) to flag possible injection regions and [`InodePages`](https://volatility3.readthedocs.io/en/v2.28.2/volatility3.plugins.linux.pagecache.html#volatility3.plugins.linux.pagecache.InodePages) to recover cached Linux file pages. MemTruth pairs process and reference frames on both systems. Its separate translation wrapper lets existing plugins consult those references when a process read fails. [Oliveri and Balzarotti](https://arxiv.org/abs/2503.15065) measured inconsistencies during acquisition. MemTruth can observe conflicts in a saved image but cannot reconstruct the acquisition sequence from those conflicts alone.

I am a student at the Posts and Telecommunications Institute of Technology in Vietnam and a member of InfosecPTIT. I spent six months researching and developing MemTruth. I used AI assistance for design review, programming, testing and editing. I am the sole submitting author.

[Documentation index](README.md) · [Source](../memtruth/) · [Tests](../tests/)
