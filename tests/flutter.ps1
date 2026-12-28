param(
    [Parameter(Mandatory)][string]$FlutterRoot,
    [string]$Executable = (Join-Path $PSScriptRoot '..\target\release\linux-anything.exe')
)
$ErrorActionPreference = 'Stop'
$sample = Join-Path $FlutterRoot 'examples/platform_channel'
function Test-PlatformTrace([string]$Platform, [string]$Target, [string]$Api, [string]$Function, [string]$Caller) {
    $source = Join-Path $sample $Platform
    $output = & $Executable graph $source --target $Target --to $Api --json
    if ($LASTEXITCODE -ne 0) { throw "Could not analyze $source" }
    $report = ($output -join [Environment]::NewLine) | ConvertFrom-Json
    $sites = @($report.findings | Where-Object {
        $_.api -ceq $Api -and $_.symbol -ceq $Function -and $_.targets -ccontains $Target -and
        $_.state -eq 'active' -and $_.callers.symbol -ccontains $Caller
    })
    if ($sites.Count -lt 1) { throw "Missing trace $Caller -> $Function -> $Api" }
    $location = $sites[0]
    $line = (Get-Content -LiteralPath (Join-Path $source $location.file))[$location.line - 1]
    if (!$line.Contains($Api)) { throw "Incorrect source location for $Api" }
    Write-Output "PASS $Target -> $Caller -> $Function -> $Api ($($location.file) line $($location.line))"
}
Test-PlatformTrace windows platform_channel GetSystemPowerStatus GetBatteryLevel OnCreate
Test-PlatformTrace macos Runner IOPSGetPowerSourceDescription getCurrentCapacity awakeFromNib
