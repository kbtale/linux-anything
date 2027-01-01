param(
    [string]$App = "target/release/linux-anything.exe",
    [string]$Gnu = "target/x86_64-unknown-linux-gnu/debug/linux-anything",
    [string]$Musl = "target/x86_64-unknown-linux-musl/debug/linux-anything"
)
$ErrorActionPreference = "Stop"
$cli = (Resolve-Path $App).Path
$runner = (Resolve-Path $Gnu).Path
$alpine = (Resolve-Path $Musl).Path
$example = (Resolve-Path examples/distribution).Path
$base = (New-Item -ItemType Directory -Path "target/distribution-$([guid]::NewGuid().ToString('N'))").FullName
$packages = (New-Item -ItemType Directory -Path "$base/packages").FullName
$project = (New-Item -ItemType Directory -Path "$base/project").FullName
Write-Output "Local results in $base"
docker run --rm --pull never --network none --mount "type=bind,src=$runner,dst=/bin/la,readonly" --mount "type=bind,src=$PSScriptRoot,dst=/harness,readonly" --mount "type=bind,src=$example,dst=/example,readonly" --mount "type=bind,src=$packages,dst=/out" linux-anything-release:local python3 /harness/verify.py
if ($LASTEXITCODE) { throw "Package lifecycle failed" }
Copy-Item "$example/*" $project -Recurse
docker run --rm --pull never --network none --mount "type=bind,src=$project,dst=/out" --workdir /out linux-anything-distribution:local sh -ec 'gcc -DRELEASE=1 -O2 linecheck.c -o linecheck && musl-gcc -DRELEASE=1 -O2 linecheck.c -o linecheck-musl'
if ($LASTEXITCODE) { throw "Native builds failed" }
Push-Location $project
try {
    @"

[profiles.musl]
tool = "linecheck"
program = "./linecheck-musl"
"@ | Add-Content linux-anything.toml -Encoding utf8
    @"
baseline = "source"
[matrix.debian]
image = "linux-anything-distribution:local"
profile = "linux"
runner = '$runner'
files = ["linecheck"]

[matrix.fedora]
image = "fedora:latest"
profile = "linux"
runner = '$runner'
files = ["linecheck"]

[matrix.arch]
image = "archlinux:base"
profile = "linux"
runner = '$runner'
files = ["linecheck"]

[matrix.alpine]
image = "alpine:latest"
profile = "musl"
runner = '$alpine'
files = ["linecheck-musl"]
"@ | Set-Content distribution.toml -Encoding utf8
    & $cli record --id source
    if ($LASTEXITCODE) { throw "Recording failed" }
    $raw = & $cli matrix --id native --json
    if ($LASTEXITCODE) { throw "Distribution replay failed $raw" }
    $report = $raw | ConvertFrom-Json
    if ($report.rows.Count -ne 4 -or $report.cases -ne 2) { throw "Incomplete matrix" }
    foreach ($row in $report.rows) {
        $expected = if ($row.name -eq "alpine") { "^musl" } else { "^glibc " }
        if ($row.status -ne "matched" -or $row.environment.libc -notmatch $expected) { throw "Unexpected environment $raw" }
        Write-Output "$($row.environment.distro) $($row.environment.libc) $($row.status)"
    }
    Copy-Item distribution.toml native.toml
    @"
baseline = "source"
[matrix.broken]
image = "linux-anything-distribution:local"
profile = "regression"
runner = '$runner'
files = ["reference.py"]
"@ | Set-Content distribution.toml -Encoding utf8
    $negative = & $cli matrix --id regression --json
    if ($LASTEXITCODE -ne 1 -or ($negative | ConvertFrom-Json).status -ne "failed") { throw "Regression was not detected $negative" }
    Copy-Item native.toml distribution.toml -Force
    Write-Output "Regression detected"
} finally {
    Pop-Location
}
