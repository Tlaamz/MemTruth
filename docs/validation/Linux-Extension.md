# Six additional Linux captures

**PID 1 returned the same 1,774 exact string matches with and without MemTruth.** The sampled visibility estimates rose on every image. The returned strings were already visible in these processes. For the original 1.2.2 study I repeated each of the 24 commands. The 24 JSON outputs were byte-identical to their first runs. The result sets, including their virtual addresses, were unchanged. Version 1.2.3 adds [coverage rows](Score-Checks.md) to Observability. Compare the sampled page counts across versions. The historical reports have fewer rows.

## Samples and design

These are six distinct QEMU lab captures from [danitzhaki's Linux Alternate-View sample release](https://github.com/danitzhaki/linux-altview-samples/releases/tag/v1.0). They include stock and self-built kernels, configurations with and without page-table isolation, and guests running containers. They share a lab and workloads. A repeated configuration is not an independent population. The selected files exclude the offline-edited scenario variants.

I checked each compressed archive, each ELF and all five symbol tables against the publisher's SHA-256 lists at [commit e8a34083](https://github.com/danitzhaki/linux-altview-samples/tree/e8a340830ac729d619dad92001db669ac8a21fc6). [Input manifest](../data/Linux-Inputs.json) lists the exact URLs, byte lengths and digests. Only the manifests and small tools are included here.

I ran `linux.vmayarascan` on PID 1 with stock Volatility 3 v2.28.2, then with the suite disabled and with default fallback. The [rule](../../tools/Public-Strings.yar) contains GLIBC_2., libc.so.6, __libc_start_main and an absent control. Each key is an image, a marker name and a virtual address. The scorer checks every returned byte string, rejects duplicates and requires exact stock and disabled JSON equality. None of the six images returned the negative control. Each new match would also require a logged frame and a matching direct ELF read. There were no new matches in this series, so it supplies no such physical confirmations.

| Guest | Configuration | Exact stock | Default | Estimated visible pages, stock → enhanced | Pages sampled |
|---|---|---:|---:|---:|---:|
| 6.1.190 | Debian 12 stock 6.1.0-54 | 287 | 287 | 605 → 847 | 917 |
| 6.6.162 | PTI off | 287 | 287 | 607 → 847 | 917 |
| 6.6.162 | PTI on | 287 | 287 | 607 → 847 | 917 |
| 6.6.162 | Containers | 287 | 287 | 605 → 875 | 917 |
| 6.12.115 | Containers | 313 | 313 | 644 → 933 | 1,003 |
| 7.2.12 | Containers | 313 | 313 | 664 → 1,003 | 1,003 |

Observability estimates readable pages in eligible executable mappings, while the string scan covers mapped regions. The estimates count sampled virtual pages and may share backing frames. They are not a count of recovered instructions. For a separate check against held-out present mappings, see [the four Linux comparisons](Held-Out.md). These results remain separate from the original two-literal study.

<a id="reproduce-with-python-311"></a>

## Reproduce the comparison

The reference run used Python 3.11. [Choose a launcher](../USAGE.md#choose-a-launcher) and try one image first. Replace `MemTruth` and `lab` with your project and data directories. Both can be absolute paths. `compare_linux.py` uses the active Python environment. To select a source checkout, add its path, for example `--vol-py "C:/Source/Volatility 3/vol.py"`.

The [fetcher](../../tools/fetch_linux.py) uses the URLs in the input manifest only when invoked. Allow about 2.5 GiB for one capture or 14 GiB for all six. On Unix filesystems without hard links, allow space for one additional copy of the largest file during transfer. Existing matching files are reused. Use a fresh results path.

```console
python -B MemTruth/tools/fetch_linux.py --images lab --only deb12-6.6.162-default
python -B MemTruth/tools/compare_linux.py --images lab --only deb12-6.6.162-default --out run-66
```

For all six, first download and decompress the data. The second command runs offline. Initial ISF validation took several minutes per new kernel on the test host. Use `--cache-path` with an existing local Volatility cache to reuse previous validations.

```console
python -B MemTruth/tools/fetch_linux.py --images lab --all
python -B MemTruth/tools/compare_linux.py --images lab --out run-six
```

One direct comparison after setup is shown below. Save the two results separately when checking them.

```console
vol --offline -q -s lab/symbols -f lab/deb12-6.6.162-default.elf -r json linux.vmayarascan --pid 1 --yara-file MemTruth/tools/Public-Strings.yar
vol --offline -q -s lab/symbols -f lab/deb12-6.6.162-default.elf -r json -p MemTruth linux.vmayarascan --pid 1 --yara-file MemTruth/tools/Public-Strings.yar
```

[Reference results](../data/Linux-Results.json) include marker counts, addresses hashed in sorted marker/offset order, fallback page counts and sampled denominators. A comparison exits with an error if the results differ from the reference. Inspect stderr files in the output folder as well as the comparison result. The `seconds.json` files capture startup and symbol validation. A cold first scan and later scans cannot be used as a speed comparison.
