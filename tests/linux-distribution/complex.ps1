param(
    [string]$Linux = "target/x86_64-unknown-linux-gnu/debug/linux-anything",
    [string]$ExistingEvidence
)
$ErrorActionPreference = "Stop"
$runner = (Resolve-Path -LiteralPath $Linux).Path
$root = (Get-Location).Path
$options = @(
    "run", "--rm", "--pull", "never", "--network", "none",
    "--env", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "--env", "LANG=C", "--env", "LC_ALL=C", "--env", "TZ=UTC",
    "--mount", "type=bind,src=$runner,dst=/bin/la,readonly"
)
if ($ExistingEvidence) {
    $base = (Resolve-Path -LiteralPath $ExistingEvidence).Path
} else {
    $base = (New-Item -ItemType Directory -Path "target/ship-$([guid]::NewGuid().ToString('N'))").FullName
    Write-Output "Release evidence in $base"
    docker @options --mount "type=bind,src=$root/tests/linux-distribution,dst=/harness,readonly" --mount "type=bind,src=$root/examples/distribution,dst=/example,readonly" --mount "type=bind,src=$base,dst=/out" linux-anything-release:local python3 /harness/complex.py
    if ($LASTEXITCODE) { throw "Multi-file package checks failed" }
}
foreach ($version in 2,3) {
    foreach ($kind in "rpm","pkgbuild") {
        $image = if ($kind -eq "rpm") { "fedora:latest" } else { "archlinux:base" }
        $result = docker @options --mount "type=bind,src=$base/$version,dst=/input,readonly" $image sh -ec 'cp -R /input /tmp/project; cd /tmp/project; chmod +x bin/linecheck; if [ "$3" = rpm ]; then mkdir -p "$HOME/.config/rpm"; echo "%_pkgverify_level digest" > "$HOME/.config/rpm/macros"; fi; /bin/la smoke "$1" --upgrade-from "$2" --json' sh "v$version.$kind" "v$($version-1).$kind" $kind
        if ($LASTEXITCODE) { throw "$image smoke failed $result" }
        $report = $result | ConvertFrom-Json
        $phases = $report.phases
        if ($report.status -ne "passed" -or ($phases.phase -join ",") -ne "install,remove,install-prior,interrupted,rollback,migrate,upgrade,remove-upgrade" -or $phases[3].before -ne $phases[4].restored -or $phases[4].export_sha256 -ne $phases[5].export_sha256 -or $phases[5].after -ne $phases[7].user_data_sha256 -or !$phases[6].landlock -or $phases[6].requires -notcontains "glibc") {
            throw "Invalid installed gate evidence for $kind"
        }
        $result | Set-Content -LiteralPath "$base/$version/$kind.json" -Encoding utf8
        Write-Output "$version $image $kind rollback and upgrade passed"
    }
}
