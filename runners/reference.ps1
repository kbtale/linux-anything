[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet("Native","Fast","Wine","VM")][string]$Tier,
    [Parameter(Mandatory)][string]$Project,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$')][string]$Id,
    [Parameter(Mandatory)][string]$App,
    [string]$Baseline,
    [string]$Profile = "original",
    [string]$Image,
    [string]$ParentDisk,
    [PSCredential]$Credential
)
$ErrorActionPreference = "Stop"
$cli = (Resolve-Path -LiteralPath $App).Path
$root = (Resolve-Path -LiteralPath $Project).Path
if (!(Test-Path -LiteralPath "$root/linux-anything.toml" -PathType Leaf)) { throw "Missing project configuration" }
if ($Profile -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$') { throw "Invalid local profile" }
if ($Tier -in "Wine","Fast") {
    if (!$Baseline) { throw "A native Windows recording is required for comparison" }
    $source = (Resolve-Path -LiteralPath $Baseline).Path
    $evidence = (Get-Content -LiteralPath $source -Raw | ConvertFrom-Json).evidence
    if ($evidence.os -ne "windows" -or $evidence.baseline -or $evidence.id -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}$') { throw "Expected a native Windows baseline" }
    if ($Tier -eq "Fast" -and ($evidence.cases.observers | Where-Object { $_ -notin "process","filesystem" })) { throw "Fast comparison requires CLI cases" }
}
if ($Tier -eq "Wine" -and (!$Image -or $Image.StartsWith("-"))) { throw "Supply a local Wine image" }
if ($Tier -eq "VM") {
    if (!$ParentDisk -or !$Credential) { throw "A powered-off Windows parent VHDX and guest credentials are required" }
    $parent = (Resolve-Path -LiteralPath $ParentDisk).Path
    if ((Get-VHD -Path $parent).Attached) { throw "Parent disk must be offline" }
}
if ($Tier -ne "Wine" -and $env:OS -ne "Windows_NT") { throw "Native Windows runner required" }
$destination = Join-Path $root ".linux-anything/references/$Id"
New-Item -ItemType Directory -Path $destination | Out-Null
$stage = Join-Path $destination "input"
New-Item -ItemType Directory -Path $stage | Out-Null
$items = Get-ChildItem -Force -LiteralPath $root | Where-Object { $_.Name -notin ".linux-anything",".git","target" }
foreach ($item in $items) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Remove links from reference inputs" }
    if ($item.PSIsContainer -and (Get-ChildItem -LiteralPath $item.FullName -Recurse -Force -Attributes ReparsePoint)) { throw "Remove links from reference inputs" }
    Copy-Item -LiteralPath $item.FullName -Destination $stage -Recurse -Force
}
$bundle = Join-Path $destination "source.labundle"
$native = {
    param($Binary,$Job,$Name,$Build,$OutputPath)
    $ErrorActionPreference = "Stop"
    Push-Location -LiteralPath $Job
    try {
        & $Binary record --profile $Build --id $Name --json
        if ($LASTEXITCODE) { throw "Native recording failed" }
        & $Binary export $Name --out $OutputPath --json
        if ($LASTEXITCODE) { throw "Native export failed" }
    } finally { Pop-Location }
}
if ($Tier -eq "Native") {
    & $native $cli $stage $Id $Profile $bundle
    return
}
if ($Tier -eq "VM") {
    $name = "la-$([guid]::NewGuid().ToString('N'))"
    $disk = Join-Path $destination "$name.vhdx"
    $machine = $null
    $session = $null
    $overlay = New-VHD -Path $disk -ParentPath $parent -Differencing
    try {
        $machine = New-VM -Name $name -Generation 2 -MemoryStartupBytes 2GB -VHDPath $overlay.Path
        $machine | Get-VMNetworkAdapter | Disconnect-VMNetworkAdapter
        Set-VM -VM $machine -AutomaticCheckpointsEnabled $false
        Start-VM -VM $machine | Out-Null
        $limit = (Get-Date).AddMinutes(4)
        while (!$session -and (Get-Date) -lt $limit) {
            $session = New-PSSession -VMId $machine.Id -Credential $Credential -ErrorAction SilentlyContinue
            if (!$session) { Start-Sleep -Seconds 3 }
        }
        if (!$session) { throw "PowerShell Direct did not start" }
        $guest = "C:\$name"
        Invoke-Command -Session $session -ScriptBlock { param($Path) New-Item -ItemType Directory -Path $Path | Out-Null } -ArgumentList $guest
        Copy-Item -LiteralPath $stage -Destination $guest -Recurse -ToSession $session
        Copy-Item -LiteralPath $cli -Destination "$guest\la.exe" -ToSession $session
        Invoke-Command -Session $session -ScriptBlock $native -ArgumentList "$guest\la.exe","$guest\input",$Id,$Profile,"$guest\source.labundle"
        Copy-Item -FromSession $session -LiteralPath "$guest\source.labundle" -Destination $bundle
    } finally {
        if ($session) { Remove-PSSession $session }
        if ($machine) {
            if ((Get-VM -Id $machine.Id).State -ne "Off") { Stop-VM -VM $machine -TurnOff -Force }
            Remove-VM -VM $machine -Force
        }
        if ($overlay.Path -eq $disk -and $overlay.Path -ne $parent) { Remove-Item -LiteralPath $overlay.Path }
    }
    return
}
$ref = $evidence.id
if ($Tier -eq "Fast") {
    Push-Location -LiteralPath $stage
    try {
        & $cli import $source --json
        if ($LASTEXITCODE) { throw "Native baseline rejected" }
        $result = & $cli replay --baseline $ref --build $Profile --id $Id --json
        $code = $LASTEXITCODE
    } finally { Pop-Location }
} else {
    $digest = docker image inspect --format '{{.Id}}' $Image
    if ($LASTEXITCODE -or $digest -notmatch '^sha256:[a-f0-9]{64}$') { throw "Local image unavailable" }
    $result = docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges --mount "type=bind,src=$stage,dst=/input,readonly" --mount "type=bind,src=$cli,dst=/la.exe,readonly" --mount "type=bind,src=$source,dst=/ref.labundle,readonly" --entrypoint /bin/sh $digest -ec '
export WINEPREFIX=/tmp/preview WINEDEBUG=-all
mkdir /tmp/job
cp -R /input/. /tmp/job/
cd /tmp/job
wine /la.exe import "Z:\ref.labundle" --json >/dev/null
wine /la.exe replay --baseline "$1" --build "$2" --id "$3" --json
' preview $ref $Profile $Id
    $code = $LASTEXITCODE
}
if ($code -notin 0,1) { throw "Preview incomplete. Run the native Windows reference again." }
$comparison = $result | ConvertFrom-Json
if ($comparison.run -ne $Id -or $comparison.baseline -ne $ref -or $comparison.status -notin "matched","failed") { throw "Invalid preview response" }
$status = if ($code -eq 0 -and $comparison.status -eq "matched" -and $comparison.fallback_count -eq 0) { "preview-match" } else { "native-required" }
$report = [ordered]@{tier=$Tier;status=$status;image=$digest;comparison=$comparison}
$report | ConvertTo-Json -Depth 32 | Set-Content -LiteralPath "$destination/preview.json" -Encoding utf8
$report | ConvertTo-Json -Depth 32
if ($status -eq "native-required") { throw "Disagreement. Repeat on native Windows before accepting any changes." }
