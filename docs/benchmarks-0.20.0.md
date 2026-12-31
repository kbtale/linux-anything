# v0.20.0 measurement record

See the [release plan](PLAN-0.20.0.md) and [workflow guide](installer-verification.md). Measurements use a Windows 11 x64 machine and the unoptimized Cargo test and dev profiles. Other builds and tests were running concurrently. Timings are observations, not cross-machine guarantees. No proprietary application was used.

## Repeated reads of compressed data

The regression builds two real MSZIP folders with equal numbers of deterministic 32 KiB members. The old per-file reader and the sequential reader consume the same encoded cabinet. Both decoded outputs must equal the original bytes. The meter counts bytes returned by the underlying in-memory reader, including metadata. These are decoder reads, not physical disk transfers.

| Files | Cabinet bytes | Per-file reads | Sequential reads | Per-file time | Sequential time |
|---:|---:|---:|---:|---:|---:|
| 64 | 2,099,552 | 34,620,288 | 2,115,936 | 346.7 ms | 17.4 ms |
| 256 | 8,398,168 | 541,318,616 | 8,414,552 | 12.38 s | 182.6 ms |

The test limits reads to the encoded size plus 64 KiB for this fixture. It does not assert a timing ratio. Times exclude cabinet construction, outer MSI parsing, artifact analysis and writing files.

```sh
cargo test --locked --lib sequential_cab_reads -- --nocapture
LA_CAB_FILES=128 cargo test --locked --lib sequential_cab_reads -- --nocapture
```

In PowerShell set `$env:LA_CAB_FILES = "128"` before running the second test. The value is per folder.

## Independent MSI construction

The Windows regression builds a managed library with the .NET Framework compiler, compresses 32 copies with MakeCab and creates an MSI database with Windows Installer. Its File table contains four-byte integers, long names and Component and Directory links. The CLI recovered 32 installed assemblies and 32 separately scoped copies of the same embedded resource. The test compares every SHA-256 digest with the source and verifies the provenance manifest. The MSI is never installed.

Run in PowerShell with a fresh output path.

```powershell
./tests/installer_live.ps1 -Cli ./target/debug/linux-anything.exe -Destination ./installer-live
```

## Managed inventory

The test used the complete installed Microsoft.NETCore.App 10.0.16 Windows runtime directory. The CLI reported 186 artifacts, 80,010,432 artifact bytes, 172 managed assemblies and 676 findings. The harness compares canonical JSON after removing only the cache statistics. Every scan produced the same inventory digest within this run. Paths are part of the report, so digests can differ between machines.

| Scan | Elapsed | Hits | Misses |
|---|---:|---:|---:|
| Cache disabled | 19.686 s | — | — |
| Empty analysis cache | 18.865 s | 0 | 172 |
| Warm analysis cache, median of three | 5.343 s | 172 | 0 |

“Cold” means an empty application cache. The OS page cache was not cleared. Warm scans still read inputs, inspect native headers, validate cache entries, reconstruct findings, traverse dependencies and serialize JSON. The 10× warm-scan goal remains unproven. This benchmark does not measure application behavior, peak resident memory or whole-installer speedup.

```sh
cargo build --locked
python tests/benchmark_ingest.py target/debug/linux-anything "$RUNTIME_DIRECTORY"
python tests/coreclr_live.py target/debug/linux-anything net10.0
python tests/shim_live.py
```

Point the harness at an authorized installer to collect local results. Keep path, limits and executable fixed across trials. Check warnings, opaque items and extracted provenance before interpreting any comparison. For memory profiling on Linux, run the same ingest command under `/usr/bin/time -v` with JSON redirected to a file outside the input.
