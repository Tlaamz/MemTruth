# How MemTruth reads and checks process memory

Vu Bao Tri Lam (tlam) · InfosecPTIT · 2026 Volatility Plugin Contest

When a search returns no matches, could the scanner read the pages you wanted to check? **MemTruth** lets you repeat a Volatility 3 search using file pages still in RAM, trace a new match to its physical location and compare a process page with its file reference when both copies survive.

[Installation](../README.md#installation) · [Plugin usage](USAGE.md) · [Read decisions](#where-the-read-path-changes) · [Report fields](#what-the-three-reports-measure) · [Optional evaluation](#optional-evaluation)

## Inputs and process selection

Choose the plugin family for the **captured kernel**, independently of the computer running Volatility. The six plugins require an x86-64 (`Intel64`) Windows or Linux memory image and matching kernel symbols. They use the captured process structures, page tables and memory-resident file metadata. No reference disk, sample archive or prior report is required.

1. [Choose the launcher you already use](USAGE.md#choose-a-launcher). Compare its help listing with and without the MemTruth plugin directory. On a clean installation, adding `-p` with that directory makes six MemTruth plugins available.
2. [List the processes](USAGE.md#select-a-process) with stock `windows.pslist` or `linux.pslist`. Volatility can fetch missing Windows symbols online. For offline use, supply matching local symbols and `--offline`. Linux needs symbols for the captured kernel. Point `-s` at the parent of `windows/` or `linux/`.
3. Select a process by name and creation time where available. Supply its process ID (PID) with `--pid` to limit a report. Omit the filter to consider eligible processes across the image. A failed process listing or missing symbol table leaves the analysis incomplete.

## Where the read path changes

Volatility normally follows a process’s page tables from a virtual address to the physical frame holding the requested bytes. If translation fails, the operating system may still record the file and offset mapped there. **Unblind** uses those records to look for a candidate frame. This second lookup is called **fallback**.

Save an ordinary Volatility scan, then [repeat the search](USAGE.md#compare-a-search) with `-p` and your plugin directory using the same image, symbols, PID and query. These are the **stock** and **default** views. Loading the extension with `--memtruth-no-unblind` disables fallback for an additional check. A clean stock run establishes the baseline.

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

The optional `--memtruth-heal-smear` policy also examines successful Windows translations when a physical range is unavailable or a large mapping warrants a second check. It can substitute a subsection reference or refuse a questionable mapping. When enabled, the log records the original frame and the reason. A `smear_healed` label describes a substitution. It cannot establish what the process saw when the page was captured.

## How Linux locates the file page

[`TranslateLinux`](../memtruth/automagic/unblind.py#L643) declines a nonzero, non-present leaf because it may encode swap, migration or restricted access. For an eligible miss, it finds the file-backed virtual memory area (VMA) containing the address and computes the index in the file’s page cache.

```text
file_page_index = vm_pgoff + ((virtual_address - vm_start) >> 12)
```

The lookup follows the file mapping through an XArray or a supported older radix tree. A valid cache frame yields `xarray_cache`. A missing file mapping leaves no file reference to consult. With `--memtruth-linux-exec-only`, the wrapper also refuses fallback when the VMA lacks execute permission or its flags cannot be read.

A writable mapping illustrates the risk. The process may have acquired a private copy while the cache still holds the shared file page. Both pages can be readable and their contents can differ.

## Following a match back to the capture

Choose a fresh file for `--memtruth-provenance-log FILE`. With fallback enabled, each process layer records the first tagged fallback or refusal per virtual page. Each JSON Lines record identifies the system, PID, layer, virtual page, observed entry, selected frame if any, and decision. Ordinary successful translations and some unresolved misses leave no record.

1. Compare addresses and returned bytes for the same PID and query. Count retained, added and lost addresses separately.
2. Match each additional address to its process layer, PID and virtual page in the log. For a raw image, read at `PFN × 4096 + offset within the page`. For a crash dump or ELF image, first translate the physical address through the dump format. Resolve each page of a cross-page match separately.
3. Record whether the bytes match and what ties the frame to the process. Other processes mapping the same part of the file may corroborate the assignment. Keep missing or conflicting evidence visible.

## What the three reports measure

Each [report](USAGE.md#plugins) can run independently of a search. Use the prefix for the captured system, for example `memtruth.windows.observability` or `memtruth.linux.observability`. Use `-r memtruth_json` for structured records and interpretation, or `-r memtruth_html` for a standalone report.

The [Windows engine](../memtruth/windows/mmu_engine.py) checks page-table and prototype backlinks in `_MMPFN` when the process and reference frames differ. The [Linux engine](../memtruth/linux/mmu_engine.py) examines the page’s mapping and file index, including whether the process frame appears anonymous. Missing metadata can leave a comparison undecided.

### Observability estimates visibility on a sample

`observability` estimates how much of the sampled executable memory each read policy could reach. Read `Metric`, `Value` and `Evidence / Detail` together. Compare assessed mappings with eligible candidates and with all sampled pages. `Distinct assessed PFN values` counts each physical frame number once, even when several mappings refer to it.

Each eligible executable file mapping contributes its first 16 pages and then every fourth page. The [scoring function](../memtruth/core/grading.py) assigns up to 60 points for consistency, 15 for metadata and 25 for visibility. Only visibility changes between policies.

Both grades are `N/A` if there are no sampled pages, no eligible metadata records or **fewer than 31 assessed MMU mappings**. The [minimum](../memtruth/core/grading.py#L12) follows from the penalty formula. With one conflict in 30 assessments, `4 + 800 / 30` reaches the 30-point cap. With 31 it costs 29.81 points. Several virtual pages can refer to the same physical frame, so 31 assessments do not guarantee 31 independent observations. The [raw counts](validation/Score-Checks.md#denominators) remain available when the grade is withheld.

### SmearAudit records conflicts and clock observations

[Windows](../memtruth/windows/smearaudit.py) compares frame metadata and process links and can relate cached USN timestamps to the kernel clock. [Linux](../memtruth/linux/smearaudit.py) examines task links, file descriptors and page mappings and can supply time anchors to the timeline. A disagreement has several possible causes. The timestamps alone cannot establish acquisition duration.

In `smearaudit`, start with `Category`, `TargetVA` and `Proof`. For frame conflicts compare `ProcessPFN` with `ReferencePFN`. `--max-mmu-findings` limits displayed mapping conflicts. With `--scan-usn-clock` on Windows, journal timestamps can reflect system-wide activity even with a PID filter.

### CoWDiff compares distinct frames

`cowdiff` compares eligible copy-on-write pages with their in-memory file references. It checks present 4 KiB process pages with the leaf no-execute (NX) bit clear. [Windows](../memtruth/windows/cowdiff.py) looks up the corresponding subsection entry. [Linux](../memtruth/linux/cowdiff.py) uses the file mapping and page index. Both skip pairs that share a frame. By default, a pair of distinct frames reaches byte comparison only when the ownership evidence supports a private copy and both pages can be read. [Shared helpers](../memtruth/core/symbols.py) group nearby changed bytes and resolve symbols where possible. A difference identifies two versions in the capture. It cannot identify the writer, establish intent or authenticate the file on disk.

Inspect `PatchVA`, `BytesChanged`, `Symbol`, `OwnershipEvidence` and `TargetKind`. Several ranges can come from one page. `--include-smear` also admits unresolved or conflicting ownership for review. `--unbacked-only` keeps only resolved destinations in private or anonymous mappings.

For an empty table, read `interpretation.status` and `interpretation.counts.compared_pairs` in the [structured report](Reading-Reports.md#cowdiff). Stock `-r json` returns rows alone.

| Status | Interpretation |
|---|---|
| `insufficient_evidence` | No pair reached byte comparison. |
| `no_difference_observed` | At least one pair was compared and the compared bytes matched. |
| `filtered` | Target or CLI filters excluded all reportable ranges. |
| `unknown_coverage` | The renderer lacked counters to explain the empty result. |

## Where the comparison stops

A physical read establishes which bytes the capture contains at that location. A process may have held a private copy even when all other mappings agree. No read alone proves execution or reconstructs the process at an earlier instant.

The Observability score is an uncalibrated heuristic for sampled mappings. A missing region can escape both the count and its denominator. The grade gives no probability that a capture is complete. Preserve the stock scan alongside each alternative view, including the policy, scope, software versions and unresolved observations.

## Optional evaluation

The studies below test different claims. The public examples check the bytes, the peer studies check the proposed mappings, and the controlled tests compare translations with a known answer.

[Quick start](../sample/README.md#download-and-run) · [Reference samples](../sample/README.md) · [Direct commands](../sample/VALIDATION.md#run-the-built-in-plugins-directly)

The main comparisons used Volatility 3 v2.28.2, Python 3.11.9, yara-python 4.5.4 and Capstone 5.0.9 on Windows 11 x64. The [original eight searches](data/EVIDENCE.json) used MemTruth 1.2.1. Later checks record their builds separately. [A separate development build comparison](validation/Develop-Check.md) illustrates why results should be tied to a specific revision. Additional independent captures, Windows builds and Linux configurations would help establish how often these outcomes recur.

### Checking added matches in two public captures

I chose two public images from the Volatility Foundation so another examiner can [repeat the searches](../sample/README.md). On Windows I looked for a string common in executable headers in a Microsoft Edge process. On Linux I looked for a library version string in the system’s initial process. The PIDs below apply only to these captures.

For these two Foundation examples, the [verifier](../tools/verify.py) runs the same query with stock Volatility, fallback disabled, default fallback and, on Windows, the optional policy. The disabled run must reproduce the stock JSON byte for byte. Each match must have the requested PID, a unique offset within its run and the exact query bytes.

The [physical audit](../tools/audit_pages.py) checks addresses added by **default fallback**. It requires an unambiguous frame record for every page touched by each new match, then reads the bytes directly from the capture.

| Foundation capture and query | Stock | Default | Retained | Added | Lost | Pages containing additions |
|---|---:|---:|---:|---:|---:|---:|
| Windows 10, `windows.vadyarascan`, Edge PID 3952, `This program cannot be run` | 49 | 160 | 49 | 111 | 0 | 111 |
| Debian, `linux.vmayarascan`, PID 1, `GLIBC_2.` | 29 | 33 | 29 | 4 | 0 | 1 |

In Edge, the physical reader found the marker at all 111 additional locations. The reader used locations chosen by MemTruth. Reading a frame independently verifies its contents while leaving the choice of frame open to question.

The Debian example lets you [repeat that read by hand](../sample/RESULTS.md#debian). In the raw Debian image the first new match starts at `0x7f4897bce717`. The log associates page `0x7f4897bce000` with frame `0xc968`. Reading eight bytes at file offset `0xc968 × 4096 + 0x717` returns `GLIBC_2.`. All four new offsets fall on this page. No eligible peer confirmed the assignment. A Windows crash dump requires its own physical-to-file mapping.

The [validation procedure](../sample/VALIDATION.md) and [sample results](../sample/RESULTS.md) describe how to repeat these checks.

### Testing the page assignment against other processes

A second process may still have a readable mapping of the same part of the file. To find that evidence, a separate worker runs stock Volatility without seeing MemTruth’s predictions. Agreement requires the same PFN and SHA-256 of all 4,096 bytes across eligible peers and the prediction.

- **Windows.** Of the 111 new pages, 103 came from prototype entries and eight from subsections. The [Windows worker](../tools/peer_windows.py) matched section metadata across 119 other address spaces. It found [106 supported assignments, three without a suitable peer and two disputed](validation/Windows-Peers.md). Even a 17-to-2 majority left one page disputed. I left all five unresolved.
- **Linux.** The [Linux worker](../tools/peer_check.py) matched executable file mappings by inode object and file position. Of 359 pages unavailable to stock Volatility in PID 1, MemTruth returned 243. Peers supported 144, another 99 lacked a comparison and 116 remained unreadable. [This broader study](validation/Peer-Checks.md) counts pages across mappings, beyond the single page containing the four new strings.

I extended the Linux check to [six related lab captures](validation/Peer-Checks.md). Across seven captures, 8,072 executable file pages lacked a stock translation. MemTruth returned 6,678, of which 4,095 had matching peers and 2,583 had no eligible peer. The other 1,394 remained unreadable. The four new Debian string matches share one page without a peer. This seven-image check concerns executable mappings. It did not test the 248 additional string matches in the separate Severed exercise.

These observations share the same captured kernel metadata. A process may have held a private copy even when every other mapping agrees.

### Testing a translation with a known answer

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

### Checking grades and empty reports

On [Debian 12 with kernel 6.6.162](validation/Score-Checks.md), estimated visibility rose from 607 to 847 of 917 sampled pages. The grade rose from 91.55 to 98.09. The frame check assessed 607 of 607 candidates, leaving 310 sampled pages outside that check.

What if a whole region disappears from the list being sampled? In a [paired Linux exercise](validation/Score-Checks.md#a-known-missing-mapping-can-still-score-a), the process lost one listed executable region. Sampled visibility changed from 124/124 to 122/122. Both enhanced grades were 100 (A+). A missing region can remove both the observations and the opportunity to count them.

On Edge PID 3952, one pair reached comparison. A 16-byte difference in `ntdll.dll` had a file-backed destination. The `--unbacked-only` filter examines the destination of a change, separately from whether the page being compared is private. It removed that range, producing `filtered`. On Debian PID 1, 163 pages already shared their reference frames. No pair reached comparison, producing `insufficient_evidence`. Neither empty table establishes that the process was clean. See [the controls](validation/Control-Study.md) and [report interpretation](Reading-Reports.md#cowdiff).

A third empty result is `no_difference_observed`. Across 995 tasks on five Linux images, only two distinct pairs qualified, both on ForTrace. Their bytes matched. The [12-capture study](validation/Control-Study.md) reports the coverage behind each result.

### Following an investigation lead

To see how these checks fit together, I followed a [PowerShell lead in two Cobalt Strike exercises](../sample/RESULTS.md#processes-chosen-from-case-notes). In the first capture (CS1), the original benchmark examined PowerShell PID 2956. The case notes led to its child, another PowerShell process (PID 7300). A search in the child went from one exact header marker to 69. I found the bytes at all 68 additional locations. Of 56 image bases reported by `ldrmodules`, 55 lined up with an added marker at offset `0x4e` in the same frame. Both plugins used the same process layer. Neither observation establishes that an image ran.

In the second capture (CS2), PowerShell PID 14484 had 97 exact matches in both views. CoWDiff had no distinct pair to compare there. The [seven-byte difference](validation/Peer-Bytes.md) that survived filtering belonged to a separate security process, PID 3248. I would record the difference against that process and keep the original lead open.

### When a higher count can mislead

In [six related Linux lab captures](validation/Linux-Extension.md) estimated visibility increased on every image. The three marker searches still returned the same 1,774 matches across images. In the [Windows results](../sample/RESULTS.md), the optional policy lost four exact stock addresses that default fallback retained. Two were refusals and two were substitutions. I keep the stock scan alongside each alternative view for this reason.

### What I would report for the browser

I would keep the 49 original Edge addresses alongside 111 additions. The physical reads confirmed the bytes at all 111 locations. Other processes supported 106 of those page assignments. Three lacked a comparison and two were disputed. I would leave those five unresolved. The controlled tests describe how the lookup behaved on known pages. They cannot resolve those five individually.

## Related work and authorship

Frank Block’s [PTE analysis plugins](https://insinuator.net/2021/12/release-of-pte-analysis-plugins-for-volatility-3/) examine individual page-table entries. His [DFRWS USA 2023 paper, sections 3.2–3.3](https://dfrws.org/wp-content/uploads/2023/07/block-windowsmemoryforensics.pdf#page=4) describes how [`imgmalfind`](https://github.com/f-block/volatility-plugins/blob/c4b6ad45ce34f0b7eae9aef80dd6e9594e8c5b84/README.md#imgmalfind) locates changed bytes in mapped Windows images. It follows subsection prototype entries to find the image section’s page in RAM and compares it with the process page. The [plugin](https://github.com/f-block/volatility-plugins/blob/c4b6ad45ce34f0b7eae9aef80dd6e9594e8c5b84/imgmalfind.py) also supports allow-list filters. Windows CoWDiff shares this in-memory comparison approach. The tests here do not compare the two plugins’ accuracy.

Volatility 3 v2.28.2 also provides [`malfind`](https://volatility3.readthedocs.io/en/v2.28.2/volatility3.plugins.windows.malware.malfind.html) to flag possible injection regions and [`InodePages`](https://volatility3.readthedocs.io/en/v2.28.2/volatility3.plugins.linux.pagecache.html#volatility3.plugins.linux.pagecache.InodePages) to recover cached Linux file pages. MemTruth pairs process and reference frames on both systems. Its separate translation wrapper lets existing plugins consult those references when a process read fails. [Oliveri and Balzarotti](https://arxiv.org/abs/2503.15065) measured inconsistencies during acquisition. MemTruth can observe conflicts in a saved image but cannot reconstruct the acquisition sequence from those conflicts alone.

I am a student at the Posts and Telecommunications Institute of Technology in Vietnam and a member of InfosecPTIT. I spent six months researching and developing MemTruth. I used AI assistance for design review, programming, testing and editing. I am the sole submitting author.

[Documentation index](README.md) · [Source](../memtruth/) · [Tests](../tests/)
