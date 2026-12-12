# MemTruth

MemTruth is a Volatility 3 plugin suite for Windows and Linux. When a process scan misses a page, MemTruth can look for a file copy in the same capture and record where the bytes came from. A shared copy may differ from the process’s private page.

[Technical write-up](docs/WRITEUP.md) · [Sample files and hashes](docs/Sample-Data.md) · [Sample output](docs/Sample-Outputs.md) · [Use your own image](docs/Field-Guide.md)

## Try a public image

Open a terminal in the repository root, where `quickstart.py` lives. Start with a clean Python 3.11 environment. Leave MemTruth outside Volatility’s plugin directories until you finish the comparison.

```console
python -m pip install -r requirements.txt "volatility3==2.28.2"
python -B quickstart.py --windows --download
```

The Windows example needs 2.7 GiB of free space. The command downloads a Windows 10 test image and its symbols from the Volatility Foundation, verifies their SHA-256 hashes and runs the scans offline. [Already have the files?](docs/REPRODUCIBILITY.md#quick-preparation-for-either-sample)

The helper runs Volatility’s own scanner on Microsoft Edge, then repeats the search with MemTruth. In this image, the same string appears at all 49 original addresses and 111 additional ones.

```text
Stock 49   MemTruth 160   Retained 49   Added 111   Lost 0
```

Open the printed `windows-audit.json` path to inspect the added matches. Keep `run.log` alongside the results. The [separate mapping check](docs/validation/Windows-Peers.md) explains why five page assignments remain unresolved.

**For a smaller example**, run `python -B quickstart.py --download` with 700 MiB free. On Debian, the original 29 addresses remain and four new matches share a single page. You can [read one of those matches by hand](docs/Sample-Outputs.md#debian).

## Run Volatility directly

After preparing Windows, these commands repeat the same query on `msedge.exe` (process ID 3952 in this capture). The second adds only `-p .`. The dot points to the directory containing `memtruth/`.

```console
vol --offline -q -r json -s ../ci-win/symbols -f ../ci-win/win-10_19041-2025_03.dmp windows.vadyarascan --pid 3952 --yara-string "This program cannot be run"
vol --offline -q -r json -s ../ci-win/symbols -p . -f ../ci-win/win-10_19041-2025_03.dmp windows.vadyarascan --pid 3952 --yara-string "This program cannot be run"
```

If `vol` is outside your PATH, use `python -B tools/vol_cli.py` in its place. See [reproduction instructions](docs/REPRODUCIBILITY.md) for Debian, custom archive paths and a Volatility checkout.

## Choose a report

| Question | Windows | Linux |
|---|---|---|
| How many sampled executable pages were readable? | `memtruth.windows.observability` | `memtruth.linux.observability` |
| Which observations disagree? | `memtruth.windows.smearaudit` | `memtruth.linux.smearaudit` |
| Where does code differ from a file copy in RAM? | `memtruth.windows.cowdiff` | `memtruth.linux.cowdiff` |

The [field guide](docs/Field-Guide.md) saves all three reports for a process. [Reading reports](docs/Reading-Reports.md) explains coverage and empty results.

## Load MemTruth for later work

Use `-p .` per command for comparisons. After benchmarking, you can instead copy the entire [memtruth/](memtruth/) folder into `volatility3/plugins/` and omit `-p`. Check that `vol --offline -h` lists all six plugins. A permanent copy affects ordinary scans, so use a clean installation when collecting a baseline.

[Documentation and evidence](docs/README.md) · [License](LICENSE)

Vu Bao Tri Lam (tlam) · InfosecPTIT · Individual entry, 2026 Volatility Plugin Contest

MemTruth code submission · Donated under VFI Individual Contributor Licensing Agreement
