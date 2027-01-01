# Installer analysis and .NET verification

Use an authorized local copy of the application. Inventory is static. Run probes only on libraries you trust. A child process and a timeout do not contain arbitrary native code. Use a disposable VM or isolated container for unfamiliar software.

## Inventory

```sh
linux-anything ingest installer.msi --unpack unpacked --json > installer.json
linux-anything ingest --verify unpacked
linux-anything ingest unpacked/extracted --cache-dir .analysis --json > before.json
```

Keep reports, the cache and extraction destination outside the input. Use a fresh destination. MSI payloads live under `extracted/`. Embedded managed resources have their own `resources/<origin-sha256>/<ordinal>/` paths. See `provenance.json` for original locations and hashes. Component and Directory metadata describe a logical installation tree. Custom actions, runtime installer properties and multi-volume cabinets can require independent inspection.

The decoder reads each compression folder sequentially. Different cabinet identifiers can refer to exactly the same offset and length in one folder. The decoder reads that range once and preserves every installed path and origin. Each logical file counts toward the file, byte and compression-ratio limits. Partial overlaps and nested ranges remain opaque. The cab library handles decompression and block checksums.

Unpacking spools the payloads to a temporary file before writing the destination. Allow space for both the spool and the final tree. A large member, shared data and outer containers can still require substantial RAM.

`--cache-dir` reuses managed metadata by content, extension and analyzer version. Use a private, trusted directory. The CLI checks entry integrity, rebuilds damaged entries and recomputes findings and graph relationships for each origin. Unpacking always uses original bytes. The cache contains static information only.

### WiX Burn installers

For a version 2 Burn section with attached cabinet data and a single Windows Installer database, pass the setup executable directly. The CLI reads the section's container table and original signature boundaries. It never starts setup or invokes an external extractor.

```sh
linux-anything ingest PowerToysSetup-0.103.3622.0-x64.exe --unpack tree --json > setup.json
linux-anything ingest --verify tree
```

The original MSI is available at `tree/containers/installer.msi`. Its mapped files and managed resources use the same layout as a standalone MSI. The provenance manifest links each installed file to the executable, attached container, MSI member, cabinet and file identifier. The attached payloads and inner files share one extraction budget. The bootstrapper UI, network downloads and multi-MSI chains are outside this workflow.

### Reproduce the PowerToys check

Use the [PowerToys v0.103.3622 machine-wide x64 installer](https://github.com/microsoft/PowerToys/releases/tag/v0.103.3622), Python 3.11 or newer, and a CLI built from this checkout. The test checks the installer digest, runs the CLI with an empty executable search path and verifies every output against its provenance. The destination must be new. Allow at least 3 GB free for unpacking in addition to the installer and build.

```powershell
cargo build --locked
python tests/powertoys_live.py target/debug/linux-anything.exe PowerToysSetup-0.103.3622.0-x64.exe checked
```

The expected SHA-256 inventory comes from Windows Installer's File, Component and Directory tables and the Windows cabinet decoder. For each installed file, concatenate `cabinet!identifier`, the relative installation path with forward slashes, decimal size and lowercase SHA-256 with tab separators and a final LF. Sort the records lexicographically, concatenate and hash the UTF-8 bytes. This covers all 2,931 paths in six cabinets, including 721 additional identifiers for shared ranges. The test also pins the original MSI digest.

The reference run verified 4,136 outputs. Those comprise the MSI, 2,931 installed files totaling 1,114,042,247 bytes and 1,204 managed resources. Windows Installer and the Windows cabinet decoder were used once to establish the expected inventory. Repeating the test only requires the original installer, Python and the built CLI.

The decoder uses the [WiX Burn section layout](https://github.com/wixtoolset/wix/blob/main/src/burn/engine/section.cpp) and the [Windows Installer storage class identifier](https://devblogs.microsoft.com/setup/identifying-windows-installer-file-types/) to locate the database.

## Choose a workflow

Inspect `dotnet_closure.assemblies[].path` and use an exact inventory path. Managed entry points are selected automatically unless you supply one or more `--entry` values.

```sh
linux-anything ingest unpacked/extracted --entry "$ASSEMBLY" --cache-dir .analysis --json > initial.json
linux-anything ingest unpacked/extracted --entry "$ASSEMBLY" --cache-dir .analysis --compare-ingest initial.json --json > current.json
linux-anything plan --from-ingest current.json --json
```

`workflows` follows static reference edges. Unresolved identities and plugin discovery deserve runtime tests. Assembly metadata, sibling directories and strong-name tokens help distinguish plugins. Reflection, runtime binding policies, native search paths and calls behind conditionals can change the executed graph. Preserve the full application plan.

`root_causes` groups related dependencies and rules. Each group links to zero-based positions in `findings` and `incompatible_dependencies`. Shared workflow impact comes first. `delta` tracks changed artifacts, newly affected scopes and workflows to recheck. A missing feature may remove its findings. Inspect lost scope explicitly and replay the Windows baseline after each migration step.

## Probe CoreCLR

```sh
linux-anything dotnet-probe unpacked/extracted --emit-host probe --tfm net10.0
dotnet build probe
linux-anything dotnet-probe unpacked/extracted --tiers tier1-2 --verify-host "dotnet probe/bin/Debug/net10.0/CoreClrProbe.dll" --save-proof .linux-anything/coreclr-verification.json --json
```

Use an installed SDK and matching runtime. Without an override the host uses a root runtime configuration, then unambiguous managed target metadata, then net8.0. Multiple detected targets require a choice. The host honors `LA_SHIM_DIR` with `LA_SHIM_LIB_DIR` as a fallback.

Regenerate older hosts and receipts. Version 2 binds each result to its assembly hash, the host hash and reported runtime. The gate recomputes the required tier 1 and 2 inventory for tasks with `assemblies_dir`. Missing, duplicate, stale or incomplete records fail. `passed` describes the diagnostic threshold, while `complete` describes the selected load evidence. A trusted host is still required. File hashes cannot authenticate a dishonest host.

The evidence progresses from discovery and static resolution to inspection, native invocation and comparison. Type inspection can verify internal-only, forwarding and resource-only assemblies without equating the number of public types with successful execution. Initialization, dynamic behavior and user workflows need their own recorded scenarios and a passing gate.

## Compare an exported function

Managed bridge generation includes `shim_probe.py`. Its contract lists native import candidates. Confirm the ABI from the library's documentation. This probe supports cdecl functions returning a signed 32-bit integer and up to eight signed 32-bit integer arguments. A minimal call specification for the C runtime's absolute value function is

```json
{"abi":"cdecl-i32","calls":[{"symbol":"abs","args":[-42]}]}
```

```sh
python shim_probe.py "$ORIGINAL_LIBRARY" calls.json > reference.json
python shim_probe.py "$CANDIDATE_LIBRARY" calls.json --baseline reference.json
```

Use the same specification on each platform. Each call runs in its own process with a timeout. A matched result covers the return values of those calls only. Side effects, richer ABIs, timing and application integration require dedicated scenarios.
