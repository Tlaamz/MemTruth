# MemTruth

Vu Bao Tri Lam (tlam) · InfosecPTIT · 2026 Volatility Plugin Contest

[Summary](#executive-summary) · [Motivation](#motivation) · [Implementation](#technical-contribution) · [Demo](#demonstration) · [Output](#example-output) · [Related work](#related-work) · [Limits](#limits-and-future-work) · [Conclusion](#conclusion) · [Files](#files-included)

## Executive summary

MemTruth extends the way Volatility 3 reads process memory on Windows and Linux. If a scanner cannot reach a page through the process page tables, a copy of the file page may still be in the capture. MemTruth lets existing plugins use that copy where the mapping supports it. An optional log records how it chose the page.

| Component | What an examiner gets |
|---|---|
| Process read extension | A second view of the same capture for eligible built-in plugins |
| Observability | An estimate of how much executable memory the scanner could read, with sample counts |
| SmearAudit | Mapping conflicts and time observations to review during a live acquisition investigation |
| CoWDiff | Changed byte ranges between a process page and its reference in RAM |

Each report has a Windows and a Linux plugin. The [README](../README.md#choose-a-report) lists the six command names.

## Motivation

I’m a student at the Posts and Telecommunications Institute of Technology (PTIT) in Vietnam and a member of InfosecPTIT. I’ve spent the past six months researching and developing MemTruth. What I love about memory forensics is being able to follow a finding all the way back to the bytes in a capture.

A browser process illustrates the problem. If a search for a library in a browser process returns nothing, was the library absent, or could the scanner simply not read the relevant page? I built MemTruth to explore that question while preserving the original scan for comparison.

## Technical contribution

### Give existing plugins a second read path

Volatility loads MemTruth through its plugin search path. A runtime component wraps the functions that create process memory layers. On Windows it considers page-table state, shared image information and the relevant file section. On Linux it uses the mapping and file offset to look up a page in the file cache. A missing file mapping or a missing reference can leave the page unreadable. A private modification can make the shared copy differ from the process page. The [controlled comparisons](validation/Held-Out.md) measure both outcomes.

A read policy can be switched off for a comparison. With logging enabled, the first fallback decision for each process layer and virtual page goes into a JSON Lines file. Plugins that bypass the wrapped layers may see no change.

### Show what was and was not assessed

Observability reports how many eligible pages were sampled. SmearAudit exposes inconsistent observations without claiming to reconstruct the acquisition timeline. CoWDiff records how many pairs reached byte comparison. Its structured report distinguishes a filter that removed all results from a scan that had no pair to compare.

## Demonstration

### 1. Choose a process and a marker

I chose the Foundation’s public Windows 10 capture so another examiner can repeat the experiment. In this image, `windows.pslist` lists a Microsoft Edge process named `msedge.exe` with process identifier (PID) `3952`. I searched that process for `This program cannot be run`, a string found in many Windows executable headers. The question is whether the same scanner can reach additional copies of the string.

### 2. Reproduce the comparison

From a clean Python 3.11 environment, open the repository root. The second command downloads the [Foundation capture and symbols](Sample-Data.md), checks their hashes and runs Volatility offline. If you already have both archives, replace `--download` with `--archives DIR`.

```console
python -m pip install -r requirements.txt "volatility3==2.28.2"
python -B quickstart.py --windows --download
```

The [two direct Volatility commands](../README.md#run-volatility-directly) are available for manual review after preparation.

### 3. Check what changed

| Run | Purpose |
|---|---|
| Stock Volatility | Establish which exact addresses the original plugin returned. |
| MemTruth loaded with fallback off | Check that loading the suite alone preserves the original JSON. |
| Default fallback | Find addresses gained or lost when file pages become available. |
| Optional Windows policy | Measure the effect of replacing or declining questionable translations separately. |

The helper prints the path to `windows-audit.json`. Inspect the physical rereads there. A second experiment checks whether other processes support the same page assignment.

## Example output

The following lines are from the verification helper. It runs the built-in `windows.vadyarascan` plugin with the same query before and after loading MemTruth.

```text
[PASS] windows PID 3952 | 'This program cannot be run'
Stock 49   MemTruth 160   Retained 49   Added 111   Lost 0
```

All 111 additional strings were present at the recorded physical locations. A [separate check of other processes](validation/Windows-Peers.md) supported 106 page assignments. Three pages had no suitable comparison and two had conflicting evidence. I left all five unresolved.

### Check a different question on the same process

A marker tells us where bytes can be read. To ask whether any process bytes differ from a reference in RAM, use the [unfiltered CoWDiff command](../README.md#choose-a-report) on the same Edge process. The excerpt below shows selected fields from that report.

```json
{
  "PID": 3952,
  "Process": "msedge.exe",
  "Module": "ntdll.dll",
  "BytesChanged": 16,
  "TargetKind": "file_mapping"
}
```

One pair reached byte comparison. The destination was file-backed, so the optional private-destination filter removed this row. The result alone cannot identify who changed the code. See [report interpretation](Reading-Reports.md#cowdiff).

### Optional Linux check

To follow one new result by hand, run `python -B quickstart.py --download`. On the Debian sample, the initial process has PID 1. A search for `GLIBC_2.` finds 29 original addresses and 33 with MemTruth. [Read the bytes directly](Sample-Outputs.md#debian) to check why the four additions count as one page.

### What happens when the expected frame is known?

I recorded the frame and hash of each eligible readable page. During a second scan I hid its page-table entry from the reader, leaving the capture intact. A separate check compared the proposed frame and bytes with the values saved before the test.

| Selection | Pages hidden | Matching reads | Different reads | Unread |
|---|---:|---:|---:|---:|
| Windows 10, Edge, PID 3952 | 13,638 | 13,636 | 1 | 1 |
| Windows 11, Explorer, PID 3244 | 15,586 | 15,585 | 0 | 1 |

This test simulates a missing entry. It cannot reproduce every reason a mapping might be unavailable in a live capture. The [Linux controls](validation/Held-Out.md) also show the cost of rejecting uncertain reads. Across four images, the stricter policy avoided 877 divergent substitutions and gave up 2,784 correct reads.

### Did every search improve?

No. In the [six Linux lab images](validation/Linux-Extension.md), more sampled pages became readable, yet the three searches returned the same 1,774 distinct addresses. In the [Windows comparisons](Sample-Outputs.md), four exact addresses disappeared under the optional policy. These are reasons to retain the original scan and compare addresses individually.

## Related work

| Work | What it examines | How it relates to this entry |
|---|---|---|
| [Volatility malfind](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.windows.malware.malfind.html) | Memory ranges that may contain injected code | MemTruth can examine a file mapping independently of a malfind result. |
| [PTE Analysis](https://insinuator.net/2021/12/release-of-pte-analysis-plugins-for-volatility-3/) and [Block’s image-file study](https://dfrws.org/wp-content/uploads/2023/07/block-windowsmemoryforensics.pdf) | Page-table evidence and differences in mapped image files | MemTruth exposes a shared read policy to existing Windows and Linux plugins and logs the fallback decisions. |
| [Oliveri and Balzarotti](https://arxiv.org/abs/2503.15065) | Memory inconsistencies observed during acquisition | MemTruth uses evidence available in an existing capture. Its time observations cannot establish the duration of acquisition. |

## Limits and future work

A shared file page may differ from a process’s private copy. [Linux controls](validation/Held-Out.md) measured this directly. The score also depends on the sampled pages. A high grade cannot certify an acquisition. I would next test more independent captures, additional Windows builds and Linux configurations missing from the present evaluation.

## Conclusion

The original scan tells us which addresses Volatility could read. A physical reread tells us whether the bytes exist in the capture. A separate mapping can help establish whether those bytes belong at a particular process address.

The [withheld-page study](validation/Held-Out.md) and [peer checks](validation/Peer-Checks.md) illustrate where those observations agree and where they leave questions open. The [four lost matches](Sample-Outputs.md) are why the additional Windows policy is optional.

## Files included

| Path | Purpose |
|---|---|
| [README.md](../README.md) | Installation, example commands and named plugins |
| [memtruth/](../memtruth/) | Loadable Volatility package |
| [docs/Sample-Data.md](Sample-Data.md) | Download links, hashes and instructions for the reference images |
| [docs/](README.md) | Usage, validation studies and machine-readable evidence |
| [tools/](../tools/) and [tests/](../tests/) | Reproduction scripts and offline tests |

[Memory images](Sample-Data.md) are handled separately. I used AI assistance for design review, programming, testing and editing. I am the sole submitting author.
