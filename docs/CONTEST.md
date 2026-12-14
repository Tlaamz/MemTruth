# MemTruth at the 2026 Volatility Plugin Contest

**Vu Bao Tri Lam (tlam)** · InfosecPTIT · Individual entry

[Run on your own image](USAGE.md#select-a-process) · [Repeat a public example](../sample/README.md) · [Review the evidence](README.md#validation)

## Why I built MemTruth

When I search a process for a string and find nothing, I want to know how much of that process the scanner could actually read. The page table may give Volatility no usable translation for an address even while a corresponding file page remains in RAM. I wanted to keep the scanner I was using and make it possible for another examiner to check each extra result.

I’m a student at the Posts and Telecommunications Institute of Technology in Vietnam and a member of InfosecPTIT. I spent six months developing MemTruth. What drew me to memory forensics was the chance to trace a finding all the way back to the bytes behind it.

## How the pieces fit together

I prepared the six plugins and their shared read mechanism as **one entry**. Each of the three reports has a Windows x64 and a Linux x86-64 implementation. You can run any report on its own.

1. **Establish coverage.** Run stock `pslist`, choose a process and use [Observability](USAGE.md#observability) to estimate how much of its sampled executable memory the scanner can reach.
2. **Repeat a search.** Save the ordinary scan. Load MemTruth with `-p` for a second run and keep the same image, symbols, PID and query. [Unblind](USAGE.md#compare-a-search) can supply a file page for a supported read. The optional provenance log records fallback decisions so you can inspect the frames behind a match.
3. **Check disagreements.** [SmearAudit](USAGE.md#smearaudit) flags inconsistent mappings and records. When distinct process and file pages are available, [CoWDiff](USAGE.md#cowdiff) compares their bytes. A difference needs context before it can support a conclusion about code changes.

This lets an examiner compare results from an existing Volatility scanner, follow an added match back to physical memory and report the uncertainty around its attribution. [Implementation and prior work](validation/Upstream-Notes.md) explain how the approach relates to earlier tools.

## A comparison you can check

The [Windows example](../sample/RESULTS.md#windows-10) uses a common string from executable headers in a Microsoft Edge process. The original scan returned 49 exact matches. The second scan retained all 49 and added 111. A separate reader found the string in every logged frame. Since the reader used frame numbers supplied by MemTruth, this checks the bytes at the proposed locations.

For a second check I looked for other processes mapping the same file sections. [Peer observations](validation/Windows-Peers.md) agreed on both frame and contents for 106 additional pages. Three lacked an eligible peer and two had conflicting observations. All five remain unresolved.

The [Debian example](../sample/RESULTS.md#debian) shows a different limit. Four additional matches came from a single page. You can read the bytes at a calculated offset in the capture. That check alone cannot establish what the process saw at the instant of acquisition.

## Limits and reproducibility

- The [grades](validation/Score-Checks.md) summarize sampled observations. They have no calibrated probability of correctness.
- An [empty CoWDiff report](validation/Control-Study.md) can mean that no distinct pair was available, that the bytes matched or that a filter removed the findings. Check the pair count and status.
- The examples count string matches. They do not measure a malware detection rate. [Validation studies](README.md#validation) list inputs, controls, methods and recorded outcomes.

Use the [source integrity check](../README.md#source-integrity) for the code and [sample checksums](../sample/SHA256SUMS) for the separate archives. Record the revision, Volatility version, image hash and commands with your results.

## Submission and license

The public project contains the [source](../memtruth/), [instructions](USAGE.md) and supporting studies. The submission archive also includes the technical paper. The signed Individual Contributor License Agreement is kept private for separate delivery to the Volatility Foundation under [contest rule 5](https://volatilityfoundation.org/volatility-plugin-contest/).

I am the sole submitting author. I used AI tools for design review, programming, testing and editing. [Volatility Software License 1.0](../LICENSE) applies to the MemTruth code. [Sample providers](../sample/README.md) set their own terms.
