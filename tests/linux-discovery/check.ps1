param(
    [string]$App = "target/release/linux-anything.exe",
    [string]$Linux = "target/x86_64-unknown-linux-gnu/debug/linux-anything"
)
$ErrorActionPreference = "Stop"
$runner = (Resolve-Path -LiteralPath $Linux).Path
$cli = (Resolve-Path -LiteralPath $App).Path
$base = (New-Item -ItemType Directory -Path "target/observation-$([guid]::NewGuid().ToString('N'))").FullName
$example = (New-Item -ItemType Directory -Path "$base/example").FullName
$out = (New-Item -ItemType Directory -Path "$base/linux").FullName
Write-Output "Evidence in $base"
Copy-Item examples/discovery/* $example -Recurse
Push-Location $example
try {
    $report = & $cli discover --id inspect --json | ConvertFrom-Json
    if ($LASTEXITCODE -or $report.rows[0].proposed.Count -ne 3) { throw "Discovery failed" }
    $expected = @("plugin:project/extension.py","read:project/settings.ini","spawn:python")
    if (Compare-Object $expected $report.rows[0].proposed) { throw "Unexpected effect" }
    Add-Content -LiteralPath scenarios/open.toml -Value ("`n" + $report.proposals[0].toml)
} finally { Pop-Location }
& ./runners/reference.ps1 -Tier Native -App $cli -Project $example -Id source
$transfer = "$example/.linux-anything/references/source"
& ./runners/reference.ps1 -Tier Fast -App $cli -Project $example -Baseline "$transfer/source.labundle" -Id good -Profile linux
$rejected = $false
try {
    & ./runners/reference.ps1 -Tier Fast -App $cli -Project $example -Baseline "$transfer/source.labundle" -Id bad -Profile no-child
} catch {
    $rejected = $_.Exception.Message.StartsWith("Disagreement.")
}
if (!$rejected) { throw "Native escalation missing" }
$inputDir = (New-Item -ItemType Directory -Path "$base/input").FullName
Copy-Item "$example/scenarios" $inputDir -Recurse
Copy-Item "$example/*.py","$example/*.ini","$example/*.toml" $inputDir
docker run --rm --pull never --network none --mount "type=bind,src=$runner,dst=/bin/la,readonly" --mount "type=bind,src=$PSScriptRoot,dst=/tests,readonly" --mount "type=bind,src=$inputDir,dst=/example,readonly" --mount "type=bind,src=$transfer/source.labundle,dst=/transfer/source.labundle,readonly" --mount "type=bind,src=$out,dst=/out" linux-anything-discovery:local python3 /tests/verify.py
if ($LASTEXITCODE) { throw "Linux verification failed" }
