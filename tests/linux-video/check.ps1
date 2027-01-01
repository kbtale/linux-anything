param(
    [string]$LinuxBinary,
    [string]$VideoTests,
    [string]$WindowsBinary,
    [switch]$Window
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$build = Join-Path $root 'target/x86_64-unknown-linux-gnu/debug'
if (!$LinuxBinary) { $LinuxBinary = Join-Path $build 'linux-anything' }
if (!$VideoTests) {
    $tests = @(Get-ChildItem -Path "$build/deps/video-*" -File | Where-Object { $_.Extension -eq '' })
    if ($tests.Count -ne 1) { throw 'Specify -VideoTests with the Linux video test binary.' }
    $VideoTests = $tests[0].FullName
}
if ($Window -and !$WindowsBinary) { throw 'Supply -WindowsBinary for the dedicated window check.' }
$image = 'linux-anything-video:local'
$mounts = @(
    '--mount', "type=bind,src=$((Resolve-Path -LiteralPath $LinuxBinary).Path),dst=/bin/la,readonly",
    '--mount', "type=bind,src=$((Resolve-Path -LiteralPath $VideoTests).Path),dst=/bin/test-video,readonly",
    '--mount', "type=bind,src=$root/examples/video,dst=/work/examples/video,readonly",
    '--mount', "type=bind,src=$PSScriptRoot,dst=/harness,readonly"
)
function Invoke-VideoContainer([string[]]$Command) {
    docker run --rm --pull never --network none -e LA_TEST_BINARY=/bin/la @mounts $image @Command
    if ($LASTEXITCODE) { throw 'Video container check failed.' }
}
Invoke-VideoContainer @('/bin/test-video')
Invoke-VideoContainer @('sh', '/harness/display.sh')
if ($WindowsBinary) {
    $app = (Resolve-Path -LiteralPath $WindowsBinary).Path
    if ($Window) {
        python "$PSScriptRoot/window.py" $app
        if ($LASTEXITCODE) { throw 'Dedicated window capture failed.' }
    }
    $dir = New-Item -ItemType Directory -Path (Join-Path $root "target/video-$([guid]::NewGuid().ToString('N'))")
    Copy-Item -Path "$root/examples/video/cut.py", "$root/examples/video/linux-anything.toml", "$root/examples/video/scenarios" -Destination $dir.FullName -Recurse
    Push-Location $dir.FullName
    try {
        & $app record --id windows
        if ($LASTEXITCODE) { throw 'Windows recording failed.' }
        & $app export windows --out windows.labundle
        if ($LASTEXITCODE) { throw 'Windows export failed.' }
        $mounts += @('--mount', "type=bind,src=$($dir.FullName)/windows.labundle,dst=/windows.labundle,readonly")
        Invoke-VideoContainer @('python3', '/harness/portable.py')
        Write-Output "Local recording saved in $($dir.FullName)"
    } finally {
        Pop-Location
    }
}
