# Reading MemTruth reports

Start with the task that produced the report. For [Observability](#observability-and-smearaudit), check how many pages were assessed. For [SmearAudit](#observability-and-smearaudit), inspect each disagreement in context. For [CoWDiff](#cowdiff), check how many distinct pairs reached byte comparison before interpreting the rows.

## CoWDiff

The Windows and Linux reports use the same counters. In HTML, read the counts under the summary. In `-r memtruth_json`, read `interpretation.status` together with `interpretation.counts` and `interpretation.options`.

| Status | What the run established |
|---|---|
| `rows_reported` | At least one changed byte range reached the report. Several ranges can come from one page. Review the ownership evidence and destination before assigning a cause. |
| `filtered` | The target filter, Volatility's CLI filters or both excluded all reportable ranges. Check the two filter counts. |
| `no_difference_observed` | At least one pair reached byte comparison. The compared pairs had equal contents. The result applies only to those pairs. |
| `insufficient_evidence` | No pair reached byte comparison. Check the PID selection, shared frames, unavailable references and failed reads. |
| `unknown_coverage` | The renderer received an empty result without the counters needed to explain it. |

### Follow the counts

1. **Tasks and mappings.** `selected_tasks` counts tasks after PID selection, before the user address space checks. `unreadable_roots`, `mapping_read_errors`, `missing_mapping_references` and `unreadable_walks` count events at different stages. A single failed walk can cover a large range. These counters cannot be added to estimate missing pages.
2. **References.** `missing_reference_pages` counts failed page lookups. `same_frame_pages` counts equal physical frame numbers. Linux can also recognize a shared file mapping and page index in `shared_mapping_pages`. These cases skip the byte comparison.
3. **Comparisons.** `withheld_pages` counts pages excluded by the default ownership check. With `--include-smear`, unresolved or conflicting ownership still requires review. `unreadable_pairs` counts failed paired reads. `compared_pairs` counts completed comparisons of two 4 KiB pages. The same frame may recur in several tasks.
4. **Changed ranges.** `--unbacked-only` keeps only destinations resolved to private or anonymous mappings. `target_filtered_hunks` counts the ranges it excluded. `emitted_rows` counts the remaining ranges before CLI filtering. A private destination alone cannot establish intent.

The empty HTML summary combines both filters under **Ranges filtered**. To reconcile it with JSON, use the following identities.

```text
Ranges filtered = target_filtered_hunks + cli_filtered_rows
record_count    = emitted_rows - cli_filtered_rows
```

## Observability and SmearAudit

**Read the counts before the grade.** Observability counts conclusive checks of sampled virtual mappings. A shared physical frame can contribute several assessments. `Distinct assessed PFN values` counts each physical frame number once. In [CS2](../sample/RESULTS.md#cs2-observability), 165,668 assessments covered 44,026 distinct frames. Use assessments as the denominator for the conflict rate.

An Observability check can establish that two mappings point to the same frame. CoWDiff skips that case because there is no separate pair to compare. The counters answer different questions.

**When is the grade available?** Both grades are `N/A` below 31 completed assessments or when sampled pages or eligible metadata records are absent. At 30 or fewer assessments, a single conflict would incur the maximum frame penalty. The cutoff counts repeat observations and gives no statistical guarantee. Read the counts even when grading is withheld. Legacy APIs may return zero as a placeholder.

The [A+ to F scale](validation/Score-Checks.md) combines consistency checks (60 points), metadata availability (15) and estimated visibility (25). Only visibility changes between the baseline and fallback scores. A higher score describes a change in estimated access to sampled pages. It cannot establish that the capture is complete or that recovered bytes belonged to a process.

For SmearAudit, check the PID scope, the limit on MMU findings and whether the optional Windows journal scan ran. A disagreement can justify another check. Increased visibility alone cannot identify its cause, and a system clock observation cannot date a specific code change.

## Optional comparison of two public captures

**Start with the number of completed page comparisons.** On the [Foundation controls](validation/Control-Study.md), two empty CoWDiff tables have different explanations.

| Selection | Page pairs compared | What happened | Status |
|---|---:|---|---|
| Windows 10, PID 3952, `--unbacked-only` | 1 | The only changed range pointed to a file mapping. The target filter excluded it. | `filtered` |
| Debian, PID 1, default | 0 | The process and reference pointed to the same frame on 163 pages. No separate pair reached byte comparison. | `insufficient_evidence` |

Neither result establishes that the process is clean.

## Export and compatibility

- Volatility's `-r json` returns an array. Save the command with the file. An empty array carries no coverage information.
- `-r memtruth_json` stores rows in `records` and can include `interpretation` alongside them. For CoWDiff, `interpretation.options` records `pid_filter`, `include_smear` and `unbacked_only`. Read `schema_version` for the record layout and `release_version` for the software that produced the report.

## Sharing a report

The UTC time in the footer tells you when the report was written. Record the acquisition time separately.

HTML retains every row that passed CLI filtering. A recipient can press Escape to restore rows hidden by a browser search or table filter. Review the complete file locally before sharing it.

- **CSV** exports the visible rows in the current sort order. Check paths, process names, addresses and byte previews.
- **Print or PDF** includes visible rows and the original summary totals. Inspect the print preview for local paths in browser headers or footers.
- **Column selection** takes effect before rendering. A summary may show `N/A` if a required field was omitted. A value hidden in one column may also appear elsewhere.

Work on an authorized copy. Save its original hash and the result from bare Volatility. Keep images, logs, reports and page exports outside the project. If a command fails or a log is incomplete, resolve the problem before interpreting an empty result.
