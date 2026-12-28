$ErrorActionPreference = "Stop"
$root = (Resolve-Path "$PSScriptRoot\..\examples\mixed").Path
$dir = (Resolve-Path "$PSScriptRoot\..\target\mixed-local").Path
$headers = "$dir\node_modules\node-api-headers"
if (!(Test-Path "$headers\include\node_api.h")) { throw "Install the test headers per docs/v0.5.md" }
Push-Location $dir
try {
    cl.exe /nologo /EHsc /std:c++17 /LD "$root\native\desk.cpp" "$root\native\location.cpp" /Fe:desk.dll /link /EXPORT:read_location
    if ($LASTEXITCODE) { throw "Native library build failed" }
    & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /out:Monitor.exe "$root\managed\Monitor.cs"
    if ($LASTEXITCODE) { throw "C# build failed" }
    $managed = .\Monitor.exe
    if ($LASTEXITCODE -or $managed -ne "1") { throw "P/Invoke mismatch" }
    $probe = python "$root\probe.py"
    if ($LASTEXITCODE -or $probe -ne "1") { throw "ctypes mismatch" }
    foreach ($name in @("js_native_api", "node_api")) {
        lib.exe /nologo /machine:x64 "/def:$headers\def\$name.def" "/out:$name.lib"
        if ($LASTEXITCODE) { throw "Import library build failed" }
    }
    New-Item -ItemType Directory -Force -Path build\Release | Out-Null
    cl.exe /nologo /EHsc /std:c++17 /DNAPI_DISABLE_CPP_EXCEPTIONS /LD "/I$headers\include" /Inode_modules\node-addon-api "$root\packages\shell\addon.cpp" "$root\native\location.cpp" js_native_api.lib node_api.lib /Fe:build\Release\desktop.node
    if ($LASTEXITCODE) { throw "Addon build failed" }
    Copy-Item -LiteralPath "$root\packages\shell\main.js" -Destination .\main.js
    node .\main.js
    if ($LASTEXITCODE) { throw "Node addon mismatch" }
    Write-Output "P/Invoke, ctypes and Node addon passed"
} finally {
    Pop-Location
}
