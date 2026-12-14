# MemTruth guides and evidence

[Set up MemTruth](../README.md#installation) · [Analyze your own image](USAGE.md#select-a-process) · [Try a public image](../sample/README.md)

The [technical write-up](TECHNICAL_DETAILS.md) explains how MemTruth reads a page and what the result can establish. To compare two scans, use [your own process](USAGE.md#compare-a-search) or [the Foundation examples](../sample/VALIDATION.md#run-the-built-in-plugins-directly).

| I want to… | Open |
|---|---|
| Prepare a reference image and reproduce the counts | [Pick an image](../sample/README.md) and [review the checks](../sample/VALIDATION.md) |
| See expected output without downloading a capture | [Windows and Linux examples](../sample/RESULTS.md) |
| Examine one process in a local capture | [Plugin usage](USAGE.md) |
| Interpret a grade, an empty result or a changed byte | [Report fields](Reading-Reports.md) |
| Review implementation and test coverage | [Plugin package](../memtruth/) and [tests](../tests/) |

[Contest write-up](CONTEST.md) · [Check the source files](../README.md#source-integrity)

## Read policies and reports

The [global options](USAGE.md#global-options) control which pages are eligible and whether MemTruth records each fallback. See [technical details](TECHNICAL_DETAILS.md) for the read decision on each operating system. The [HTML and JSON guide](Reading-Reports.md) explains coverage and the limits of each finding.

## Validation

These are separate experiments. An address, a page, a mapping and a changed byte range count different things.

| Question | Method | Data |
|---|---|---|
| Which matches changed on six images? | [Exact addresses and bytes](../sample/VALIDATION.md#how-to-audit-a-match) | [Original study, build 1.2.1](data/EVIDENCE.json) |
| Do other processes support the new mappings? | [Windows](validation/Windows-Peers.md) · [Linux](validation/Peer-Checks.md) | [Windows](data/Windows-Peers.json) · [Linux](data/Peer-Results.json) |
| Can fallback recover a mapping hidden for the test? | [Withheld page entries](validation/Held-Out.md) | [Recorded outcomes](data/Held-Out-Results.json) |
| Why did a filtered CoWDiff scan return nothing? | [Controls](validation/Control-Study.md) | [Coverage and counts](data/Control-Results.json) |
| Do reported ranges agree with separate page reads? | [Windows byte checks](validation/Peer-Bytes.md) | [Independent reader](../tools/peer_bytes.py) |
| What does the grade measure? | [Scoring and denominators](validation/Score-Checks.md) | [Recorded inputs and sensitivity checks](data/Score-Results.json) |
| What changes on other images? | [Windows 11](validation/Windows-11.md) · [Six Linux images](validation/Linux-Extension.md) | [Windows](data/Windows-11-Results.json) · [Linux inputs](data/Linux-Inputs.json) |
| Does the framework revision matter? | [Development build](validation/Develop-Check.md) | [Prior work and compatibility](validation/Upstream-Notes.md) |

## Check the installation without a memory image

Run `python3 "/opt/dfir/MemTruth/tools/verify.py" --offline` with the path to your copy of the project and your [chosen Python launcher](USAGE.md#choose-a-launcher) to check the tests and confirm that Volatility discovers all six plugins. This command does not examine a capture.

You can check [the source hashes](SOURCE.sha256) without installing Volatility. Follow the [cross-platform instructions](../README.md#source-integrity) or run `sha256sum -c docs/SOURCE.sha256` from the project root on systems with GNU coreutils.

Keep evidence outside the project folder. See [handling guidance](Reading-Reports.md#sharing-a-report).
