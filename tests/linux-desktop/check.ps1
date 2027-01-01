param(
    [switch]$Offline,
    [string]$Bundle,
    [string]$LinuxBinary,
    [string]$DesktopTests
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$build = Join-Path $root 'target/x86_64-unknown-linux-gnu/debug'
if (!$LinuxBinary) { $LinuxBinary = Join-Path $build 'linux-anything' }
if (!$DesktopTests) {
    $tests = @(Get-ChildItem -Path "$build/deps/desktop-*" -File | Where-Object { $_.Extension -eq '' })
    if ($tests.Count -ne 1) { throw 'Specify -DesktopTests with the path to the Linux desktop integration test binary.' }
    $DesktopTests = $tests[0].FullName
}
$image = 'linux-anything-desktop:local'
$mounts = @(
    '--mount', "type=bind,src=$((Resolve-Path -LiteralPath $LinuxBinary).Path),dst=/bin/la,readonly",
    '--mount', "type=bind,src=$((Resolve-Path -LiteralPath $DesktopTests).Path),dst=/bin/desktop-tests,readonly",
    '--mount', "type=bind,src=$root/examples/desktop,dst=/work/examples/desktop,readonly",
    '--mount', "type=bind,src=$root/tests/linux-desktop,dst=/work/harness,readonly",
    '--mount', "type=bind,src=$root/src/behavior/desktop,dst=/driver,readonly"
)
if ($Bundle) {
    $mounts += @('--mount', "type=bind,src=$((Resolve-Path -LiteralPath $Bundle).Path),dst=/windows.labundle,readonly")
}
function Invoke-DesktopSession([string]$Mode, [string[]]$Command) {
    docker run --rm --pull never --network none -e LA_TEST_BINARY=/bin/la @mounts $image dbus-run-session -- sh harness/run.sh $Mode @Command
    if ($LASTEXITCODE) { throw "Desktop check failed on $Mode" }
}
if ($Offline) {
    docker image inspect --format '{{.Id}}' $image
    if ($LASTEXITCODE) { throw 'The local test image must already exist for offline checks.' }
} else {
    docker build --tag $image $PSScriptRoot
    if ($LASTEXITCODE) { throw 'Desktop image build failed' }
}
foreach ($mode in 'x11', 'wayland') {
    Invoke-DesktopSession $mode @('/bin/desktop-tests', '--include-ignored', '--test-threads=1')
    if ($Bundle) {
        Invoke-DesktopSession $mode @('sh', 'harness/replay.sh', '/bin/la', '/windows.labundle')
    }
}
Invoke-DesktopSession x11 @('python3', 'harness/filechooser.py')
