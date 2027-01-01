param(
    [string]$Windows = "target/debug/linux-anything.exe",
    [string]$Linux = "target/x86_64-unknown-linux-gnu/release/linux-anything",
    [string]$Archive = "target/yori-3e00fa6ae6115d58c68edc1e4c19db83b3588cea/source.zip"
)
$ErrorActionPreference = "Stop"
$sha = "3e00fa6ae6115d58c68edc1e4c19db83b3588cea"
if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne "E5AE4C635220F3108AEE306B70A643112AB60E3C56195F70AF19817606C3335B") { throw "Check the pinned Yori archive before compiling" }
$cli = (Resolve-Path $Windows).Path
$runner = (Resolve-Path $Linux).Path
$port = $PSScriptRoot
$base = (New-Item -ItemType Directory -Path "target/yori-$([guid]::NewGuid().ToString('N'))").FullName
Write-Output "Evidence in $base"
Expand-Archive -LiteralPath $Archive -DestinationPath $base
$up = "$base/yori-$sha"
$win = (New-Item -ItemType Directory -Path "$base/windows").FullName
Copy-Item "$port/scenarios" -Destination $win -Recurse
Copy-Item "$port/linux-anything.toml" -Destination $win
Push-Location "$up/hexdump"
try {
    foreach ($action in @("analyze","assess","traps","abi")) {
        $arguments = @(switch ($action) {
            "abi" { "hexdump.c" }
            "traps" { @() }
            default { "." }
        })
        $ErrorActionPreference = "Continue"
        $lines = & $cli $action @arguments 2>&1
        $status = $LASTEXITCODE
        $ErrorActionPreference = "Stop"
        $lines | ForEach-Object { $_.ToString() } | Set-Content "$base/$action.txt" -Encoding utf8
        if ($status -ne 0) { throw "$action failed with exit $status" }
    }
} finally {
    Pop-Location
}
Push-Location $up
try {
    $vcvars = $null
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($installPath) {
            $candidate = Join-Path $installPath "VC\Auxiliary\Build\vcvars64.bat"
            if (Test-Path $candidate) { $vcvars = $candidate }
        }
    }
    if (-not $vcvars) {
        foreach ($edition in @("Community", "Professional", "Enterprise", "BuildTools")) {
            $candidate = "C:\Program Files\Microsoft Visual Studio\2022\$edition\VC\Auxiliary\Build\vcvars64.bat"
            if (Test-Path $candidate) { $vcvars = $candidate; break }
        }
    }
    if (-not $vcvars) { throw "MSVC vcvars64.bat not found. Install Visual Studio 2022 C++ Build Tools." }
    cmd.exe /c "call `"$vcvars`" >nul && nmake /nologo SHDIRS= DIRS1=`"crt lib`" DIRS2=hexdump" > "$base/msvc.txt"
    if ($LASTEXITCODE) { throw "Yori build failed" }
    Copy-Item "hexdump/hexdump.exe" -Destination $win
} finally {
    Pop-Location
}
Push-Location $win
try {
    & $cli record --id windows
    if ($LASTEXITCODE) { throw "Windows baseline failed" }
    & $cli export windows --out "$base/windows.labundle"
    if ($LASTEXITCODE) { throw "Windows export failed" }
} finally {
    Pop-Location
}
docker run --rm --pull never --network none --mount "type=bind,src=$runner,dst=/bin/la,readonly" --mount "type=bind,src=$port,dst=/port,readonly" --mount "type=bind,src=$up,dst=/upstream,readonly" --mount "type=bind,src=$base,dst=/evidence" linux-anything-release:local python3 /port/verify.py
if ($LASTEXITCODE) { throw "Native Linux verification failed" }
