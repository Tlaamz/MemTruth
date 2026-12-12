# Reading an Observability grade

The grades summarize sampled mappings under two read policies. The weights
and cutoffs are heuristics. No labeled collection of good and bad captures
was used to calibrate them. A high grade gives no probability that a dump is
complete, internally consistent or suitable for a particular investigation.

## Two measured cases

On [Debian 12, 6.6.162 default](Linux-Extension.md), PID 1, Volatility 3
2.28.2, both policies used the same 917 sampled virtual pages. The baseline
visibility estimate was 607 pages and the enhanced estimate was 847.
The grade moved from 91.55 (A) to 98.09 (A+). The combined consistency and
metadata contribution was unchanged at 75 points.

The frame check could assess **607 of 607 candidates, or 607 of the 917
sampled pages**. It recorded zero conflicts. The other 310 pages fell outside
the candidate set. The check provides no independent confirmation of those
pages. The [marker comparison](../data/Linux-Results.json) returned the same 287
exact matches under both policies.

Repeating the comparison on Debian 12, 6.1.190 default, gave 605 assessments
among 917 sampled pages, with 605 visible at baseline and 847 with fallback.
The same three markers yielded 287 exact matches in each mode. Both
captures come from one lab and share a workload.

With the image and matching symbols from the [Linux lab](Linux-Extension.md),
run from the submission root using a fresh output directory.

```console
python -B tools/compare_linux.py --vol-py tools/vol_cli.py --images ../lab --only deb12-6.6.162-default --out ../score-66
```

Inspect `../score-66/deb12-6.6.162-default/observability.json`. The comparison
checks the three page counts against the release data. The additional rows
report frame, task link and file descriptor coverage. For the second image,
change `--only` to `deb12-6.1.190-default` and choose a new output directory.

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

| Component | Rule |
|---|---|
| Frame penalty | Zero with no observed conflicts. Otherwise the smaller of 30 and `4 + 800 × conflicts / assessed`. |
| Structure penalty | The smaller of 15 and `5 × link breaks + 2 × descriptor conflicts`. Reserved descriptors are excluded. |
| Clock penalty | Windows uses the positive excess of the latest selected process creation time over the shared system clock. Up to 0.5 seconds costs zero. Above that, charge 0.4 points per second, capped at 15. |
| Consistency | Subtract all three penalties from 60. Without a clock, subtract the first two from 45 and multiply by 60/45. Linux always uses this branch. |
| Metadata | Add `15 × observed / eligible`. |
| Visibility | Add `25 × estimated visible / sampled` separately for each policy. Only this term can change between the two grades. |

Round each total to two decimals. The lower bounds are 95 for A+, 88 for A,
78 for B, 65 for C and 50 for D. Lower totals receive F. With no sampled
pages, assessed entries or eligible metadata records, both grades are N/A.
API consumers should check the grade before reading the legacy numeric
fields, which remain zero in that case.

## Synthetic controls

```console
python -B -W error -m unittest discover -s tests -p test_grading.py -v
```

Start with all visibility and metadata observed, a measured zero clock
offset and no structural conflicts. Vary only the frame counts.

| Assessed | Conflicts | Score |
|---:|---:|---:|
| 1,000 | 0 | 100 |
| 1,000 | 1 | 95.2 |
| 1,000 | 10 | 88 |
| 1,000 | 33 | 70 |
| 1 | 0 | 100 |
| 1 | 1 | 70 |
| 0 | 0 | N/A |

One assessment can earn the same grade as a thousand. The formula has no
sample-size adjustment. The tests also vary structural conflicts, clock
skew, metadata and visibility separately, and exercise partial reads on
both operating systems. These controls check the arithmetic and reporting.
They establish no error rate for actual acquisitions.
