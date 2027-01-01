param(
    [string]$LinuxBinary,
    [string]$AudioTests,
    [string]$WindowsBinary
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$build = Join-Path $root 'target/x86_64-unknown-linux-gnu/debug'
if (!$LinuxBinary) { $LinuxBinary = Join-Path $build 'linux-anything' }
if (!$AudioTests) {
    $tests = @(Get-ChildItem -Path "$build/deps/audio-*" -File | Where-Object { $_.Extension -eq '' })
    if ($tests.Count -ne 1) { throw 'Specify -AudioTests with the Linux audio test binary.' }
    $AudioTests = $tests[0].FullName
}
$image = 'linux-anything-audio:local'
$mounts = @(
    '--mount', "type=bind,src=$((Resolve-Path -LiteralPath $LinuxBinary).Path),dst=/bin/la,readonly",
    '--mount', "type=bind,src=$((Resolve-Path -LiteralPath $AudioTests).Path),dst=/bin/test-audio,readonly",
    '--mount', "type=bind,src=$root/examples/audio,dst=/work/examples/audio,readonly",
    '--mount', "type=bind,src=$PSScriptRoot,dst=/harness,readonly"
)
function Invoke-AudioContainer([string[]]$Command) {
    docker run --rm --pull never --network none -e LA_TEST_BINARY=/bin/la @mounts $image @Command
    if ($LASTEXITCODE) { throw 'Audio container check failed.' }
}
Invoke-AudioContainer @('/bin/test-audio')
Invoke-AudioContainer @('dbus-run-session', '--', 'sh', '/harness/start.sh', 'sh', '/harness/run.sh')
if ($WindowsBinary) {
    $app = (Resolve-Path -LiteralPath $WindowsBinary).Path
    $dir = New-Item -ItemType Directory -Path (Join-Path $root "target/audio-$([guid]::NewGuid().ToString('N'))")
    Copy-Item -Path "$root/examples/audio/mix.py", "$root/examples/audio/linux-anything.toml", "$root/examples/audio/scenarios" -Destination $dir.FullName -Recurse
    Push-Location $dir.FullName
    try {
        & $app record --id windows --measure
        if ($LASTEXITCODE) { throw 'Windows record failed.' }
        & $app export windows --out windows.labundle
        if ($LASTEXITCODE) { throw 'Windows export failed.' }
        $mounts += @('--mount', "type=bind,src=$($dir.FullName)/windows.labundle,dst=/windows.labundle,readonly")
        Invoke-AudioContainer @('sh', '/harness/portable.sh')
    } finally {
        Pop-Location
    }
}
