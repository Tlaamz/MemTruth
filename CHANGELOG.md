# Release notes

## Current review

- Document both Volatility launchers and use the active Python environment for verification. The reference versions are recorded with the measurements. The optional checks now stream SHA-256 with the same helper as the main verifier.

- Keep plugin discovery and ordinary image reports independent of example files. The optional reproduction script moved from the project root to `sample/quickstart.py`.
- Reference hashes and expected counts require `--foundation-ci`. For a custom benchmark, choose the target with `--bench-win-pid` or `--bench-linux-pid`. The image name no longer selects a reference workflow.

- Withhold both grades below 31 assessed mappings while preserving the observed counts. Record how alternative weights affect the grades and compare sampled visibility with full page walks.
- Extend the CoWDiff study beyond previously selected processes. Check reported Windows byte ranges against a separate reader and preserve cases with no comparable pages.

## Distribution

Use `python -B MemTruth/tools/verify.py --offline` to check plugin discovery and run the tests. To package the plugin with its Markdown guides, run `python -B MemTruth/tools/package_release.py` from the folder containing `MemTruth/`.

- The [technical write-up](docs/TECHNICAL_DETAILS.md) explains the method, results and limitations. The [sample guide](sample/README.md) links to original captures and matching symbols.
- Use `--archives Samples` for a local image and its matching symbols. Benchmarks check for an existing installation before comparing against stock Volatility.

## 1.2.3 · 13 December 2026

- Reproduce a public image with `sample/quickstart.py` using local archives or an explicit download. Reuse the verified image offline.
- Run `--case-pid` on a single local image. Check stock process membership, save three reports and compare the image hash before and after analysis.

- Check naturally missing Linux pages and Windows marker pages against process mappings found in a separate stock run. Preserve missing and conflicting comparisons.
- Verify exact offset sets and directly reread the logged frames for both Foundation examples with `--audit-pages`. Prepare the samples from local archives or an explicit public download. Check scanner availability before reading an image for a benchmark.
- Show comparison coverage, filter effects and missing evidence in HTML and MemTruth JSON. Keep standard Volatility JSON rows and the 1.2.2 schema identifier. Report the installed version separately.
- Separate missing from measured coverage, show the sample behind each grade and guard against rounding partial coverage to 100%.
- Publish CoWDiff control runs, sensitivity checks, replay instructions and the limits of each observation.

## 1.2.2 · 12 December 2026

- Add an optional Linux policy that permits file-cache fallback only on confirmed executable mappings. Keep original successful reads. Report non-executable mappings and unavailable flags as separate refusals.
- Avoid name resolution when the Windows page log is off. Reuse a resolved file name for subsequent pages of the same VAD.
- Check image hashes, per-mode counts, retention and opt-out bytes on Foundation samples. Add a benchmark-only path and explicit Windows symbol directory.
- Test known mappings with a read overlay across four Linux captures, Windows 10 and Windows 11. Publish controlled disagreements and no-gain cases separately from the original eight searches.
- Compare against a development revision containing PR 2043. Include six supplemental Linux captures and one Windows 11 test in the reproduction guide.

## 1.2.1 · 12 December 2026

- Track options, log output and kernel caches per Volatility context. Refuse a nonempty log path and surface failed writes.
- Preserve the original PFN, mapping size, entry level, observed bits and reason for Windows substitutions and refusals. Represent an unavailable entry as null.
- Separate assessed mappings, unavailable metadata and sampled coverage. Withhold a grade if essential denominators are missing. An unavailable clock is reported explicitly.
- Require positive private or anonymous target classification for `--unbacked-only`. Add `TargetKind`. Rename disassembly columns to `ReferenceDisasm` and `ProcessDisasm`, and the evidence column to `OwnershipEvidence`.
- Use neutral conflict labels instead of causal verdicts. Update reference preview fields, chart categories, saved page filenames and renderer schema to 1.2.1.
- Compare exact output bytes for opt-out, validate PIDs, distinguish skipped checks and build a fixed archive manifest. Refresh the evaluation on six images.
- Label large byte differences, short return sequences and acquisition tool name matches by observation. The report shows visibility changes in percentage points. Sorting and filtering work with the keyboard, including on small screens.
- Run the test suite from the unpacked release without any private lab files.

## 1.2.0 · Earlier research baseline

The initial integrated suite combined automatic fallback, Windows/Linux analyses, offline reports and per-page JSONL. Its grade, denominators and older benchmark tables are historical. Recompute them when comparing with this release.
