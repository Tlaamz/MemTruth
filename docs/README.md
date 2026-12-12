# MemTruth guides and evidence

The [technical write-up](WRITEUP.md) explains how MemTruth reads a page and what the result can establish. Start with [two Volatility commands](../README.md#run-volatility-directly) to compare the same process before and after loading the extension.

| I want to… | Open |
|---|---|
| Prepare a reference image and reproduce the counts | [Reproduction guide](REPRODUCIBILITY.md) and [input hashes](Sample-Data.md) |
| See expected output without downloading a capture | [Windows and Linux examples](Sample-Outputs.md) |
| Examine one process in a local capture | [Field guide](Field-Guide.md) |
| Interpret a grade, an empty result or a changed byte | [Report fields](Reading-Reports.md) |
| Review implementation and test coverage | [Plugin package](../memtruth/) and [tests](../tests/) |

## Read policies

Put global options before the plugin name. Keep the first output from a clean Volatility installation with no MemTruth loaded.

| Options | What changes |
|---|---|
| `-p .` | Eligible process reads can use a file page from the capture when a translation fails. |
| `-p . --memtruth-provenance-log run.jsonl` | Record the first fallback decision or refusal per process layer and virtual page. Ordinary reads are omitted. Choose a fresh path. |
| `-p . --memtruth-no-unblind` | Load the suite and bypass fallback for built-in plugins. Compare with the clean run. |
| `-p . --memtruth-linux-exec-only` | Restrict Linux cache fallback to file mappings with a confirmed executable flag. Normal translations remain available. |
| `-p . --memtruth-heal-smear` | On Windows, substitute a reference or decline certain inconsistent reads. This optional view lost [four original matches](Sample-Outputs.md) in the study. The image stays unchanged. |

Use `-r json` for the standard Volatility rows. Use `-r memtruth_json` to keep report status and coverage, or `-r memtruth_html` for a standalone report. The [Linux control](validation/Held-Out.md) explains why a missing private page matters. An absent log record cannot certify a hardware translation.

## Validation

These are separate experiments. An address, a page, a mapping and a changed byte range count different things.

| Question | Method | Data |
|---|---|---|
| Which matches changed on six images? | [Exact addresses and bytes](REPRODUCIBILITY.md#how-to-audit-a-match) | [Original study, build 1.2.1](data/EVIDENCE.json) |
| Do other processes support the new mappings? | [Windows](validation/Windows-Peers.md) · [Linux](validation/Peer-Checks.md) | [Windows](data/Windows-Peers.json) · [Linux](data/Peer-Results.json) |
| Can fallback recover a mapping hidden for the test? | [Withheld page entries](validation/Held-Out.md) | [Recorded outcomes](data/Held-Out-Results.json) |
| Why did a filtered CoWDiff scan return nothing? | [Controls](validation/Control-Study.md) | [Coverage and counts](data/Control-Results.json) |
| What does the grade measure? | [Scoring and denominators](validation/Score-Checks.md) | [Linux results](data/Linux-Results.json) |
| What changes on other images? | [Windows 11](validation/Windows-11.md) · [Six Linux images](validation/Linux-Extension.md) | [Windows](data/Windows-11-Results.json) · [Linux inputs](data/Linux-Inputs.json) |
| Does the framework revision matter? | [Development build](validation/Develop-Check.md) | [Prior work and compatibility](validation/Upstream-Notes.md) |

## Check the installation without a memory image

From the package root, run `python -B tools/verify.py --offline` to check the tests and confirm that Volatility discovers all six plugins. This command does not examine a capture.

Keep evidence outside the project folder. See [handling guidance](Reading-Reports.md#sharing-a-report).
