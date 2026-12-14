# Reading an Observability grade

The grades summarize sampled mappings under two read policies. The weights
and cutoffs are heuristics. No labeled collection of good and bad captures
was used to calibrate them. A high grade gives no probability that a dump is
complete, internally consistent or suitable for a particular investigation.

## A known missing mapping can still score A+

[Linux Alternate-View](https://github.com/danitzhaki/linux-altview-samples) publishes a [baseline](https://github.com/danitzhaki/linux-altview-samples/releases/download/v1.0/deb12-6.6.162-default.elf.xz) and a [controlled variant](https://github.com/danitzhaki/linux-altview-samples/releases/download/v1.0/r2_exec_hide_vma.elf.xz) in which a mapping of `av_exec` is absent from the VMA listing. I checked the [provider's manifest](https://raw.githubusercontent.com/danitzhaki/linux-altview-samples/main/images.tsv), compared the images and confirmed PID 622 in both. Each ELF contains 2,164,461,275 bytes. Eight bytes differ.

| PID 622 | Regions | Executable regions | Stock visible | Enhanced visible | Conflicts / assessed | Enhanced score |
|---|---:|---:|---:|---:|---:|---:|
| Original | 32 | 10 | 100/124 | 124/124 | 0/100 | 100 A+ |
| Controlled variant | 31 | 9 | 98/122 | 122/122 | 0/98 | 100 A+ |

Matching start, end and flags retained 31 regions, lost one executable region and added none. The missing region never entered the second sample. A larger minimum assessment count cannot validate the completeness of that list. **Report the sample size with the grade.** The three read modes agreed on 47 `GLIBC_2.` addresses in the variant. CoWDiff saw 292 same-frame mappings and no distinct pair to compare.

I used Volatility 3 v2.28.2 for the reference run. Prepare the [6.6.162 lab symbols](Held-Out.md#debian-12-linux-66162), decompress both files under `work/lab/` and [choose a launcher](../USAGE.md#choose-a-launcher). From `work/`, the folder containing `MemTruth/` and `lab/`, run these commands once per image, substituting `r2_exec_hide_vma.elf` for the second run.

```console
vol --offline -q -r json -s lab/symbols -f lab/deb12-6.6.162-default.elf linux.proc.Maps --pid 622
vol --offline -q -p MemTruth -r memtruth_json -s lab/symbols -f lab/deb12-6.6.162-default.elf memtruth.linux.observability --pid 622
```

## Recorded cases

Observability estimates both read policies in one pass over the same sample.
A higher second grade means higher estimated visibility. The acquisition and
its observed conflicts stay fixed. Start with the denominators and check
the specific evidence you need separately.

[Score-Results.json](../data/Score-Results.json) preserves 17 single-PID
reports and one all-task report from 13 images. Selection depended on
available 1.2.3 reports with matching capture hashes. Replaying the counters
under the 31-assessment rule retained all 17 graded results and one N/A.
The table shows selected rows. Arrows run from baseline to enhanced.

| Image and PID | Sampled pages | Assessed / candidates | Conflicts | Estimated visible | Score and grade | Exact matches |
|---|---:|---:|---:|---:|---|---:|
| Windows CI 3952 | 27,931 | 3,801 / 3,801 | 0 | 5,158 → 20,173 | 79.62 B → 93.06 A | 49 → 160 |
| Debian CI 1 | 185 | 77 / 77 | 0 | 77 → 148 | 70.41 C → 80.00 B | 29 → 33 |
| CS1 2956 | 13,845 | 0 / 0 | — | 0 → 3,144 | N/A → N/A | 3 → 47 |
| CS2 3248 | 6,644 | 540 / 567 | 69 | 689 → 3,825 | 47.59 F → 59.39 D | 22 → 111 |
| CS2 all tasks | 1,216,703 | 165,668 / 165,708 | 306 | 290,764 → 623,201 | 74.71 C → 81.54 B | — |
| RedLine 5896 | 4,011 | 36 / 53 | 25 | 74 → 1,332 | 30.46 F → 38.30 F | 1 → 47 |
| Debian 12, 6.6.162 default, 1 | 917 | 607 / 607 | 0 | 607 → 847 | 91.55 A → 98.09 A+ | 287 → 287 |

Windows CI assessed every candidate but only 13.61% of sampled pages.
RedLine assessed 0.90% of sampled pages and still qualified for a grade.
CS2 all tasks covered 165,668 virtual mappings on just 44,026 distinct
physical frames. Repeated mappings need not provide independent evidence.

For 13 reports we could pair separate string scans by capture SHA-256 and
PID using the [original cases](../data/EVIDENCE.json), [Windows 11](../data/Windows-11-Results.json)
and [Linux lab](../data/Linux-Results.json). A dash means no comparable
measurement. These scans used the versions and queries in their own studies.
Their counts depend on the search and process. A grade change cannot predict
a gain for a specific search. All six related [Debian lab](Linux-Extension.md)
captures moved from A to A+ on PID 1 while the same 1,774 exact matches
remained at the same addresses across the six comparisons.

## Checking the minimum on a separate PID selection

Before comparing versions on the Foundation Debian image, I chose the 20
lowest positive PIDs with a non-null `mm` from 133 positive PIDs, 94 with
`mm`. PID 1 overlaps the table above. Each PID ran separately. The
`debian_threshold_check` section records the earlier scores at `7b4a192`
and the current status. Both versions reported identical page counts.
Two PIDs lost their grades and the other 18 retained both scores with
36–430 assessments.

| PID | Assessed / candidates | Sampled | Estimated visible | Metadata | Earlier scores | Current grades |
|---:|---:|---:|---:|---:|---|---|
| 1798 | 27 / 27 | 242 | 27 → 170 | 1 / 1 | 77.79 C → 92.56 A | N/A → N/A |
| 2344 | 13 / 13 | 193 | 13 → 164 | 0 / 1 | 61.68 D → 81.24 B | N/A → N/A |

Both had zero observed conflicts. The new status
`INSUFFICIENT_SAMPLE_TOO_FEW_MMU_COMPARISONS` keeps coverage visible.

## Reproduction

From `work/`, the folder containing `MemTruth/`, [replay the counters](../../tests/test_grading.py)
and check the linked scan counts without an image. In the JSON, `reported`
holds the earlier baseline and enhanced scores. A null PID means all tasks.
A null `exact_matches` means no paired scan.

```console
python -B -W error -m unittest discover -s MemTruth/tests -p test_grading.py -v
```

For fresh measurements, first prepare the [Foundation samples](../../sample/README.md)
and symbols. Replace 1798 with 2344 or 1 in separate invocations. Combining
PIDs changes the denominator.

```console
vol --offline -q -p MemTruth -r memtruth_json -s ci/symbols -f ci/linux-sample-1.bin memtruth.linux.observability --pid 1798
vol --offline -q -p MemTruth -r memtruth_json -s ci-win/symbols -f ci-win/win-10_19041-2025_03.dmp memtruth.windows.observability --pid 3952
```

## Denominators

The fraction is authoritative. A count of 99,999 out of 100,000 is displayed
as greater than 99.99%. Only a full numerator earns 100% coverage. Small positive fractions
remain distinguishable from zero. A rounded score of 100 can still describe
a partial sample. Inspect the coverage rows before interpreting a grade.

* The sampler visits the first 16 pages of each eligible executable file
  mapping, then every fourth page. Pages in different mappings can share a
  physical frame. The sample is deterministic and can miss entire mappings
  whose roots or backing structures were unreadable.
* Candidates have a present, executable 4 KiB hardware entry. An assessment
  also requires a backing reference and a conclusive comparison. Missing
  references and inconclusive comparisons stay outside the conflict rate.
  An empty candidate set gives N/A. Zero assessments among existing
  candidates gives 0% coverage and an undefined conflict rate.
* Metadata counts processes with a qualifying Windows process-parameters
  entry, or Linux user tasks with a present 4 KiB argument-start entry.
  These checks do not verify the full command line.
* Structural coverage counts successful link reads and, on Linux, tasks
  with a readable descriptor table. The limit is 1,024 slots per task.
  Unreadable or absent structures contribute no observed conflict.
  Check these rows before interpreting a zero.

## Arithmetic

The 60 / 15 / 25 split expresses a priority. Consistency carries more weight than the other two components together. With valid denominators, zero consistency leaves at most 40 points (F). Zero visible pages caps the score at 75 (C), and zero observed metadata caps it at 85 (B). These are consequences of a design choice, not thresholds fitted to labeled acquisitions. Visibility is the only component that can change when comparing read policies, so even going from no visible pages to all of them adds at most 25 points.

| Component | Rule |
|---|---|
| Frame penalty | Zero with no observed conflicts. Otherwise the smaller of 30 and `4 + 800 × conflicts / assessed`. |
| Structure penalty | The smaller of 15 and `5 × link breaks + 2 × descriptor conflicts`. Reserved descriptors are excluded. |
| Clock penalty | Windows uses the positive excess of the latest selected process creation time over the shared system clock. Up to 0.5 seconds costs zero. Above that, charge 0.4 points per second, capped at 15. |
| Consistency | Subtract all three penalties from 60. Without a clock, subtract the first two from 45 and multiply by 60/45. Linux always uses this branch. |
| Metadata | Add `15 × observed / eligible`. |
| Visibility | Add `25 × estimated visible / sampled` separately for each policy. Only this term can change between the two grades. |

Round each total to two decimals. The lower bounds are 95 for A+, 88 for A,
78 for B, 65 for C and 50 for D. Lower totals receive F. Both grades are
N/A if there are no sampled pages, no eligible metadata records or fewer
than 31 conclusive MMU assessments (`checked_frames`). API consumers should
check the grade before reading the legacy numeric fields, which remain zero
in that case.

## How much the weights matter

I moved ten points between consistency and visibility, holding metadata at
15 and the letter cutoffs fixed. For visibility weight `w`, multiply the
unrounded fraction of available consistency points retained by `85 − w`
and add the metadata term and `w × estimated visible / sampled`.
Count a report once if either letter differs from its 60/15/25 result.
These alternatives are retrospective sensitivity checks.

| Consistency / metadata / visibility | Reports with changed letters | CS2 all tasks |
|---|---:|---|
| 60 / 15 / 25 | Reference | 74.71 C → 81.54 B |
| 70 / 15 / 15 | 9 / 17 | 81.41 B → 85.51 B |
| 50 / 15 / 35 | 8 / 17 | 68.01 C → 77.58 C |

The large number of changes is one reason to report counts alongside
letters. This convenience sample includes related images and processes.
It gives no basis for choosing optimal weights.

## Synthetic controls

For a single conflict the penalty `4 + 800 / assessed` reaches the 30-point
cap for any denominator from 1 to 30. At 31 a single conflict first falls
below the cap. This arithmetic sets the minimum. It guarantees neither a
representative sample nor a confidence level.

Hold visibility and metadata at full coverage, the measured clock offset
at zero and structure conflicts at zero. Vary only the frame counts.

| Assessed | Conflicts | Current score |
|---:|---:|---:|
| 0 | 0 | N/A |
| 30 | 0 or 1 | N/A |
| 31 | 0 | 100 |
| 31 | 1 | 70.19 |
| 1,000 | 0 | 100 |
| 1,000 | 1 | 95.2 |
| 1,000 | 10 | 88 |
| 1,000 | 33 | 70 |

The tests also vary structural conflicts, clock skew, metadata and
visibility separately, and exercise partial reads on both operating systems.

## Does sampled visibility track a full walk?

I paired PID 1 in seven Linux captures by image SHA-256 and PID. The [sampled counts](../data/Score-Results.json) give extra weight to the beginning of each mapping. A [separate page walk](Peer-Checks.md) attempted translation at every 4 KiB position in the executable file mappings. I compared the two percentages on each capture.

| Capture | Stock sample | Stock full walk | Enhanced sample | Enhanced full walk |
|---|---:|---:|---:|---:|
| Foundation Debian | 41.62% | 31.23% | 80.00% | 77.78% |
| deb12-6.1.190-default | 65.98% | 53.69% | 92.37% | 89.64% |
| deb12-6.6.162-containers | 65.98% | 53.69% | 95.42% | 93.70% |
| deb12-6.6.162-default | 66.19% | 54.06% | 92.37% | 89.64% |
| deb12-6.6.162-pti-on | 66.19% | 54.10% | 92.37% | 89.64% |
| deb13-6.12.115-containers | 64.21% | 54.03% | 93.02% | 90.96% |
| deb13-7.2.12-containers | 66.20% | 55.15% | 100.00% | 100.00% |

For stock, subtract `missing` from `examined` in [Peer-Results.json](../data/Peer-Results.json) and divide by `examined`. For the enhanced view, subtract `missing_after_fallback` instead. In Foundation Debian, for example, stock gives 77/185 sampled positions versus 163/522 in the full walk.

The sample exceeded the stock full walk by **10.18 to 12.29 percentage points** (mean 11.49). For the enhanced view the gap was **0 to 2.72 points** (mean 2.02). The means give each capture equal weight and use the unrounded fractions. Applied to just the 25-point visibility component, the maximum differences would be 3.07 and 0.68 score points.

Use the full counts for a process-wide translation claim. The two methods differ in both sampling and read checks. The full walk measures address translation, not ownership of the recovered bytes. Six images share a lab, and all seven use PID 1. These discrepancies do not supply a correction factor for other processes or calibrate grades against acquisition quality.

Run `python -B -m unittest discover -s MemTruth/tests -p test_linux_evidence.py` to recompute the ranges and means from the packaged data.
