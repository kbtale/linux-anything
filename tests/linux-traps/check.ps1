param(
    [string]$App = "target/release/linux-anything.exe",
    [string]$Linux = "target/x86_64-unknown-linux-gnu/debug/linux-anything",
    [string]$MacReport
)
$ErrorActionPreference = "Stop"
$cli = (Resolve-Path -LiteralPath $App).Path
$linuxRunner = (Resolve-Path -LiteralPath $Linux).Path
if ($MacReport) { $MacReport = (Resolve-Path -LiteralPath $MacReport).Path }
$base = (New-Item -ItemType Directory -Path "target/traps-$([guid]::NewGuid().ToString('N'))").FullName
Write-Output "Native evidence in $base"
Push-Location -LiteralPath $base
try {
    $source = & $cli traps --run windows --json
    $windowsCode = $LASTEXITCODE
    $source | Set-Content windows-results.json -Encoding utf8
    $target = docker run --rm --network none --pull never --mount "type=bind,src=$linuxRunner,dst=/bin/la,readonly" --mount "type=bind,src=$base,dst=/evidence" --workdir /evidence linux-anything-traps:local /bin/la traps --run linux --json
    $linuxCode = $LASTEXITCODE
    $target | Set-Content linux-results.json -Encoding utf8
    $reports = @("--verify",".linux-anything/traps/windows.json","--verify",".linux-anything/traps/linux.json")
    if ($MacReport) { $reports += @("--verify",$MacReport) }
    $summary = & $cli traps @reports --json
    $code = $LASTEXITCODE
    $summary | Set-Content combined.json -Encoding utf8
    $result = $summary | ConvertFrom-Json
    foreach ($entry in $result.rows) {
        Write-Output "$($entry.id) $($entry.name) $($entry.status)"
        if ($entry.status -ne "passed" -and $entry.id -notlike "MAC-*") { $entry.checks | ConvertTo-Json -Depth 8 }
    }
    $expected = if ($MacReport) { 38 } else { 30 }
    $expectedCode = if ($MacReport) { 0 } else { 3 }
    $missing = @($result.rows | Where-Object { $_.status -eq "blocked" -and $_.id -like "MAC-*" })
    if ($windowsCode -or $linuxCode -or $code -ne $expectedCode -or $result.failed -or $result.passed -ne $expected -or $missing.Count -ne (38 - $expected)) { throw "Incomplete or incorrect trap results. Inspect $base" }
    $one = & $cli traps --only 10 @reports --json | ConvertFrom-Json
    if ($LASTEXITCODE -or $one.passed -ne 1) { throw "Targeted verification failed" }
    $tampered = (Get-Content .linux-anything/traps/linux.json -Raw).Replace('"broken": "SIGPIPE"', '"broken": "EPIPE"')
    $tampered | Set-Content edited.json -Encoding utf8
    $bad = & $cli traps --verify edited.json --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 2 -or $bad.reason -notmatch "invalid or stale") { throw "Edited report accepted" }
    Write-Output "$($result.passed) verified, $($result.blocked) blocked, edited evidence rejected"
} finally {
    Pop-Location
}
