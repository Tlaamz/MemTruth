# Can the cache recover a withheld process mapping?

A shared file page can differ from the process’s own copy. To test how often the lookup chose the original page in a controlled setting, I saved known translations and hid them from the reader. Each match required both the original physical frame and the digest of the entire page.

The first two Linux captures exposed a difference between executable and other file mappings. I then [repeated the test on two more Linux images](#two-additional-linux-images). Across all four, 4,732 of 4,732 executable file pages matched. Of 3,662 other file pages, 2,784 matched, 877 differed and one remained unreadable. The [Windows 10](#windows-10-control) and [Windows 11](#windows-11-check-after-selecting-a-new-image) sections use a separate selection by hardware permissions.

## Linux results

For the initial process (PID 1) in the first two images, MemTruth reproduced the original frame number and the SHA-256 of all 4,096 bytes for **1,614 of 1,614** present pages in executable file mappings. In non-executable file mappings, **273 replacements differed** in both frame and contents. A cached file page can differ from the process page that occupied the same virtual address.

## Linux results

Each row covers one process in one image. “Examined” counts virtual pages in that mapping class. “Held out” counts the subset with present 4 KiB leaf entries. Each match requires both the original page frame number (PFN) and the full-page digest at the same process virtual address.

| Kernel | Mapping class | Examined | Held out | Default matches | Different | No translation | Exec-only matches |
|---|---|---:|---:|---:|---:|---:|---:|
| 3.2.57 | Executable file | 522 | 163 | 163 | 0 | 0 | 163 |
| 3.2.57 | Other file | 2,059 | 3 | 0 | 2 | 1 | 0 |
| 3.2.57 | Anonymous | 81 | 8 | 0 | 0 | 8 | 0 |
| 6.6.162 | Executable file | 2,684 | 1,451 | 1,451 | 0 | 0 | 1,451 |
| 6.6.162 | Other file | 1,817 | 1,134 | 863 | 271 | 0 | 0 |
| 6.6.162 | Anonymous | 21,036 | 449 | 0 | 0 | 449 | 0 |

**The trade-off.** With `--memtruth-linux-exec-only` the process layer declined all 1,137 non-executable file lookups. This avoided 273 different replacements, sacrificed 863 correct ones and left one already unresolved address unreadable. Both policies left all 457 anonymous pages untranslated. Executable status here means the VMA had `VM_EXEC`. It says nothing about whether an instruction ran.

## What the Linux experiment hides

1. Stock Volatility walks every VMA of PID 1. For each present 4 KiB page it records the virtual address, physical location of the leaf slot, PFN and SHA-256 of the process-layer read. The script checks the PFN against the raw present entry. Selection uses no cache lookup. No large mappings were excluded in either run.
2. Each prediction runs in a fresh Python process. It receives the virtual addresses and leaf-slot locations. The coordinator keeps the expected PFNs and hashes. A read overlay replaces only those eight-byte entries in returned buffers. The file contents, VMAs and file cache remain available. The coordinator checks the source SHA-256 before and after the experiment.
3. With the slots set to zero, stock Volatility translated **0 of 3,208** held-out addresses. The default and executable-only runs used the same mask and the release automagic. A separate run set each slot to the synthetic nonzero, non-present value `0x2`. MemTruth recorded `swapped_or_nonpresent_pte_refused` for all 3,208. This tests one ambiguous encoding.
4. After scoring, a separate pass inspects frame metadata for divergent file-backed addresses. This pass uses MemTruth’s backlink checks and cannot influence selection or predictions.

## Why 273 replacements differed in the first two tests

All 273 original frames had an anonymous backlink in a private file VMA. Each alternate frame matched the file mapping and page index. These observations are consistent with private copy-on-write. At capture, 239 of these pages lay in VMAs with write permission clear and 34 in VMAs with it set. The metadata cannot identify the writer or date a change. The one unresolved file-backed address also had an anonymous original frame.

For example, in the 3.2.57 image, PID 1 at `0x7f48979a4000` mapped PFN `0xa322`. After masking, the default view returned PFN `0xf78e` with different bytes. The restricted view refused this lookup. The per-address ledger records both hashes without saving page contents.

## Reproduce the Linux checks

The reference run used Python 3.11 and Volatility 3 v2.28.2. Follow [installation](../../README.md#installation) and [choose a launcher](../USAGE.md#choose-a-launcher). Substitute your own [project and sample paths](../../sample/README.md#use-your-own-paths). Both checks import Volatility from the active Python environment. To use a source checkout, install it into that environment with a command such as `python -m pip install -e "C:/Source/Volatility 3"`.

Use the [prepared Debian image](../../sample/VALIDATION.md#linux-ci) for the first command. The second uses [a separate lab capture](Linux-Extension.md). The [script](../../tools/held_out.py) works offline. Choose a fresh ledger filename for each run.

### Foundation Linux sample

Use [linux-sample-1.bin and its matching Debian ISF](../../sample/README.md). The image hash defaults to `inputs.linCI.sha256` in [the manifest](../data/EVIDENCE.json).

```console
python -B MemTruth/tools/held_out.py --image ci/linux-sample-1.bin --symbols ci/symbols --ledger foundation-pages.json
```

### Debian 12 Linux 6.6.162

Use the [Linux Alternate-View sample release](https://github.com/danitzhaki/linux-altview-samples/releases/tag/v1.0). Decompress `deb12-6.6.162-default.elf.xz`. In this example `lab/` contains the ELF file and `lab/symbols/linux/` contains the [6.6.162-lab ISF](https://raw.githubusercontent.com/danitzhaki/linux-altview-samples/e8a340830ac729d619dad92001db669ac8a21fc6/symbols-6.6/linux-6.6.162-lab.json.xz). Its SHA-256 is `873df329355dd7eb2da45340146fb1589ed65188927491c23ff2bf0bd047db4e`.

```console
python -B MemTruth/tools/held_out.py --image lab/deb12-6.6.162-default.elf --symbols lab/symbols --sha256 7688f7c86dd066ecdbd5472184ff75c1777a7c6f72be3159f4920e44740be8c6 --ledger debian-pages.json
```

The optional JSON ledger uses decimal virtual addresses as keys under `stock`, `predictions` and `backlinks`. The summary shows each denominator, source and control. A failed control or executable-page mismatch exits with an error. Non-executable differences remain visible in a successful run.

## Windows 10 control

The [Windows check](../../tools/held_windows.py) uses the same read overlay and scoring rule with the [Foundation Windows CI crash dump](../../sample/README.md), PID 3952. Its stock walk visited 104,599 virtual pages across 156 named, non-private VADs with executable protection. It retained 18,788 present, readable 4 KiB leaves. The primary group requires both the leaf NX bit and hardware write bit to be clear. “RX” below describes those bits in the captured leaf, without inferring the process’s earlier permissions.

| Held-out group | Pages | Both matched | Other PFN | No translation |
|---|---:|---:|---:|---:|
| File RX | 13,638 | 13,636 | 1 | 1 |
| Other leaves in the same VADs | 5,150 | 4,465 | 359 | 326 |
| First 128 present private pages in traversal order | 128 | 0 | 0 | 128 |

At `0x7ff8272ad000` the RX leaf mapped PFN `0x1011ea`. Fallback returned `0x101a12` and the bytes differed. A post-scoring check of the original frame’s page-table backlink was consistent with a private copy. At `0x7ffff4542000` the RX leaf mapped PFN `0x1011e9` and fallback returned no translation. Among the other leaves, two of the 359 different PFNs had matching full-page digests. Counting only equal contents would overstate agreement on the frame.

Stock translated 0 of 18,916 masked addresses. The `0x2` marker elicited 18,916 `private_pte_refused` decisions. Every successful fallback used `subsection_cache`. Zeroing the leaf removes its original state, so this test covers the subsection path. It cannot establish the reliability of prototype, transition or optional Windows substitution paths.

Use the same Python environment as above. Prepare the [Windows sample and symbols](../../sample/VALIDATION.md#windows-ci) first. The check runs offline with a fresh cache. It checks the dump hash before and after reading. An exit code of zero means the controls passed and an RX comparison ran. Inspect the reported differences and misses separately.

```console
python -B MemTruth/tools/held_windows.py --image ci-win/win-10_19041-2025_03.dmp --symbols ci-win/symbols --ledger windows-pages.json
```

## Two additional Linux images

After fixing the policy and scoring procedure, I repeated the check on two more PID 1 processes. These images share the [same lab source](Linux-Extension.md) as the 6.6.162 example. The results add kernel and configuration coverage. They are correlated observations from a small set of processes.

| Image | Executable file, both correct / held out | Other file, both correct / held out | Other file, different | Anonymous, translated / held out |
|---|---:|---:|---:|---:|
| 6.1.190 default | 1,441 / 1,441 | 864 / 1,135 | 271 | 0 / 453 |
| 7.2.12 containers | 1,677 / 1,677 | 1,057 / 1,390 | 333 | 0 / 685 |

Across all four Linux images the two modes reproduced all 4,732 executable file pages. Of 3,662 other file pages the default recovered 2,784 exactly, returned 877 different pages and left one untranslated. The restricted mode declined all 3,662. Both left 1,595 anonymous addresses untranslated. Masked stock returned zero translations. The nonzero control caused 9,989 refusals. [Machine-readable summaries](../data/Held-Out-Results.json) include all six experiments, keyed by input ID and SHA-256.

After [preparing the additional images](Linux-Extension.md), replace `lab` with the directory you used.

```console
python -B MemTruth/tools/held_out.py --image lab/deb12-6.1.190-default.elf --symbols lab/symbols --sha256 8875a7ac7d30a633cf713a263a37c39dbf783abae03f860cd9b5d11bc45a806f --ledger linux61.json
python -B MemTruth/tools/held_out.py --image lab/deb13-7.2.12-containers.elf --symbols lab/symbols --sha256 331f94bfb6ddeccc938a1211225a14e7a4d20b895e38ae4ac637512da432216a --ledger linux72.json
```

## Windows 11 check after selecting a new image

On the [PassMark Windows 11 image](Windows-11.md), PID 3244, the stock walk examined 80,896 pages in 303 named executable VADs. The same read overlay produced the following results.

| Group | Held out | Both matched | Other PFN | No translation |
|---|---:|---:|---:|---:|
| File RX | 15,586 | 15,585 | 0 | 1 |
| Other file leaves in those VADs | 8,737 | 7,373 | 773 | 591 |
| Private controls | 128 | 0 | 0 | 128 |

Thirty-eight of the 773 changed frame numbers still yielded identical contents. The masked stock run returned no translation, and the nonzero marker elicited 24,451 refusals. The file RX criteria, selection order and limitations match the Windows 10 experiment above. This uses the same x64 subsection path on one more build.

```console
python -B MemTruth/tools/held_windows.py --image win11/Win11Dump.mem --pid 3244 --symbols win11/symbols --sha256 0f00815b8f78f30a63d742c73152474b2a3c35183dbb1d92c8fc6a81fa3de9f1 --ledger win11-pages.json
```

## Scope

The target is a captured, readable translation. Hiding its leaf entry leaves the rest of memory intact. Naturally absent entries may represent different states and lack such a reference. Six processes across six images cannot establish general recovery rates, ownership for naturally absent mappings or malware detection accuracy. A successful executable-page check cannot rule out an unseen private copy. Keep both views when evaluating a case.
