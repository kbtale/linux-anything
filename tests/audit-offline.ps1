param(
    [string]$WindowsBinary,
    [string]$LinuxBinary
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (!$WindowsBinary) { $WindowsBinary = Join-Path $root 'target/release/linux-anything.exe' }
if (!$LinuxBinary) { $LinuxBinary = Join-Path $root 'target/x86_64-unknown-linux-gnu/debug/linux-anything' }
$app = (Resolve-Path -LiteralPath $WindowsBinary).Path
$linux = (Resolve-Path -LiteralPath $LinuxBinary).Path
$folder = (New-Item -ItemType Directory -Path (Join-Path $root "target/audit-$([guid]::NewGuid().ToString('N'))")).FullName
Write-Output "Local evidence in $folder"
foreach ($project in 'behavior', 'service') {
    $source = Join-Path $root "examples/$project"
    $dir = (New-Item -ItemType Directory -Path (Join-Path $folder $project)).FullName
    Copy-Item -Path "$source/*.py","$source/*.toml","$source/scenarios" -Destination $dir -Recurse
    Push-Location $dir
    try {
        & $app record --id $project
        if ($LASTEXITCODE) { throw "Recording failed for $project" }
        & $app export $project --out "$folder/$project.labundle"
        if ($LASTEXITCODE) { throw "Export failed for $project" }
    } finally {
        Pop-Location
    }
}
docker run --rm --pull never --network none --mount "type=bind,src=$folder,dst=/inputs,readonly" --mount "type=bind,src=$linux,dst=/bin/la,readonly" --mount "type=bind,src=$PSScriptRoot/linux-desktop,dst=/harness,readonly" linux-anything-desktop:local sh /harness/offline.sh
if ($LASTEXITCODE) { throw 'Offline replay checks failed' }
