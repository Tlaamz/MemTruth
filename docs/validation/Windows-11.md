# Windows 11 build 22000 on the PassMark sample

[PassMark lists the Windows 11 64-bit sample](https://www.osforensics.com/tools/volatility-workbench.html) for memory-analysis practice. On 12 December 2026 I obtained [Win11Dump.zip](https://www.osforensics.com/downloads/Win11Dump.zip) directly. The archive held one 3,745,951,744-byte raw image. I verified the ZIP member CRC32 and computed both hashes locally. The values below identify these files and are not a publisher signature.

| File | SHA-256 |
|---|---|
| Win11Dump.zip | `150b62a071debc39651368c89ff2ba990fe825a8363be78af0e7889ce9605412` |
| Win11Dump.mem | `0f00815b8f78f30a63d742c73152474b2a3c35183dbb1d92c8fc6a81fa3de9f1` |

The 2.28.2 `windows.info` output reported Is64Bit True, MachineType 34404 (AMD64), Major/Minor 15.22000 and kernel symbol ID `8E3373D6124E747F0E72EF8E02E676B3-1`. I selected the lowest explorer.exe PID from `windows.pslist`, 3244. There is no assertion about how the system was hosted.

## Which observations changed?

| View | Distinct image bases | InLoad true | Exact DOS string hits |
|---|---:|---:|---:|
| Stock | 284 | 268 | 285 |
| MemTruth disabled | 284 | 268 | 285 |
| Default | 353 | 303 | 354 |
| Optional Windows policy | 353 | 303 | 354 |

All stock addresses survived. Stock and disabled JSON were byte-identical within each plugin. The new YARA offsets were exactly the 69 new bases plus 0x4e. For all 69, I read the logged physical page directly from the raw image. It began with MZ, held the expected string at 0x4e and had a PE signature at the offset in the DOS header. These observations support the presence of image headers. The two scanners share a process layer, so this agreement cannot prove ownership or execution. An address that appears in a mapped image need not belong to a currently loaded DLL.

The separate [held-out experiment](Held-Out.md#windows-11-check-after-selecting-a-new-image) matched 15,585 of 15,586 present RX leaves. Observability sampled 23,689 virtual pages under its own eligibility rules. Its stock estimate was 7,934 and its enhanced estimate 13,282. Keep these counts separate from the complete leaf experiment. This is one process on build 22000, with no inference about 24H2 or 25H2.

## Reproduce

Follow [installation](../../README.md#installation) and [choose a launcher](../USAGE.md#choose-a-launcher). Verify the ZIP hash before extraction. Replace the example paths with your project, archive and output locations. The helper uses the active Python environment. To select a source checkout, pass its path to `check_win11.py`, for example `--vol-py "C:/Source/Volatility 3/vol.py"`.

The first framework invocation can retrieve the matching public kernel symbols if your setup permits. For offline use, point `-s` and `--symbols` at the folder containing `windows/ntkrnlmp.pdb/` with the matching kernel ISF. Add `--offline` to the info command. Initial symbol validation can take several minutes.

```console
python -m zipfile -e win11/Win11Dump.zip win11
python -c "from pathlib import Path; Path('win11/symbols').mkdir(exist_ok=True)"
vol -q -s win11/symbols --cache-path win11/cache -f win11/Win11Dump.mem windows.info
vol --offline -q -s win11/symbols --cache-path win11/cache -f win11/Win11Dump.mem windows.pslist --pid 3244
python -B MemTruth/tools/check_win11.py --image win11/Win11Dump.mem --symbols win11/symbols --cache-path win11/cache --out win11/check1
```

The reference run used Python 3.11. The [verifier](../../tools/check_win11.py) runs offline and requires a new output directory. It checks the input SHA-256, four policies per scanner, every result-set digest and the 69 physical pages. [Reference results](../data/Windows-11-Results.json) use sorted lowercase hexadecimal addresses, one per line with LF endings before hashing. For a shorter comparison run these two commands directly.

```console
vol --offline -q -s win11/symbols --cache-path win11/cache -f win11/Win11Dump.mem -r json windows.malware.ldrmodules --pid 3244
vol --offline -q -s win11/symbols --cache-path win11/cache -f win11/Win11Dump.mem -r json -p MemTruth windows.malware.ldrmodules --pid 3244
```

Use the provider's original download. This release includes no PassMark dump, symbol archive or personal process paths.
