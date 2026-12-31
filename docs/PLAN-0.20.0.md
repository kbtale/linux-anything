# linux-anything v0.20.0

[Issue #2](https://github.com/kbtale/linux-anything/issues/2) exposed slow installer reads, incomplete extraction and misleading runtime evidence. The release goal is to get from an installer to an independently tested workflow with an auditable record of what remains unknown.

## Review order

Each change targets the previous branch. Merge in order, retaining ancestry. Keep the release version change in the final PR. No release tag is required to test this series.

| PR | Scope | Acceptance evidence |
|---|---|---|
| 01 | Strict probe parsing | Empty, partial and malformed output cannot earn load credit. Preserve actual loader errors. |
| 02 | Generated host | Compile and run the emitted project against installed SDKs, select the entry runtime and support explicit overrides. |
| 03 | Assembly outcomes | Separate resources, forwarders, internal types, partial reflection and genuine load failures. Respect framework resolution. |
| 04 | MSI column widths | Test short and wide integers and string references against column-major tables. |
| 05 | Installed layout | Resolve component directories and keep same-named resources separate with provenance and safe paths. |
| 06 | CAB decoder | Measure bytes read on real compressed cabinets and verify content after sequential decompression. |
| 07 | Bounded ingestion | Consume payloads incrementally while retaining extraction budgets, diagnostics and hashes. |
| 08 | Native imports | Preserve platform-specific dependencies while generating Windows adapters only for valid candidates. |
| 09 | Dependency identity | Distinguish side-by-side libraries, preserve ambiguous edges and prove scan-order independence. |
| 10 | Incremental cache | Reuse content analysis across runs, invalidate on changes and compare cold and warm results. |
| 11 | Entry points | Traverse workflow-specific dependencies, retaining unresolved and dynamic uncertainty. |
| 12 | Shim execution | Verify real library loads, symbols and supervised invocations with negative controls. |
| 13 | Root causes | Group blockers and rank impact while preserving underlying occurrences. |
| 14 | Evidence levels | Separate diagnostic thresholds from required evidence. Reject incomplete, stale and mismatched proofs. |
| 15 | Incremental planning | Compare snapshots, surface regressions and select the next task based on observed changes. |
| 16 | Release benchmarks | Exercise large generated inputs, record reproducible results and align distribution versions at 0.20.0. |

## Measurement protocol

Use redistributable generated fixtures for CI. Keep proprietary installers external. Record input size, folder and file counts, content equality, compressed bytes read, cold and warm wall time, memory where available and environment. Compare identical stages and report timeouts explicitly. Targets of 5× cold and 10× warm are hypotheses. A different number of files, findings or hashes invalidates a speed comparison until explained.

For an authorized Simio installation, repeat the issue's runner and full MSI commands, with and without unpacking, and scan the resulting directory. Compare recovered paths and bytes against an independent extraction. Record load evidence separately for the engine, runner and UI. Verify a representative simulation against Windows before claiming workflow compatibility. Keep licensing, device and GUI constraints visible.

No mandatory scenario may be inferred from a successful process exit, a generated plan, a type count or a benchmark. Run negative controls as well as the normal path and retain the original verdicts.
