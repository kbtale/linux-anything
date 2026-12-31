param(
    [Parameter(Mandatory)][string] $Cli,
    [Parameter(Mandatory)][string] $Destination
)

$ErrorActionPreference = 'Stop'
$tool = (Resolve-Path -LiteralPath $Cli).Path
$work = (New-Item -Path $Destination -ItemType Directory).FullName
Push-Location -LiteralPath $work
try {
    Set-Content types.cs 'public class Example { public static int Count() { return 3; } }'
    Set-Content Embedded.xml '<real/>'
    & "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:library /resource:Embedded.xml,ILLink.Substitutions.xml /out:Sample.dll types.cs
    if ($LASTEXITCODE) { throw "csc" }
    $lines = @('.OPTION EXPLICIT','.Set CabinetNameTemplate=test.cab','.Set DiskDirectoryTemplate=.','.Set CompressionType=MSZIP','.Set Cabinet=on','.Set Compress=on','.Set MaxDiskSize=0')
    $lines+= @(1..32 | ForEach-Object {"Sample.dll Payload$_"})
    Set-Content test.ddf $lines -Encoding ASCII
    makecab.exe /F test.ddf | Out-Null
    if ($LASTEXITCODE) {throw "makecab"}
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db=$installer.OpenDatabase((Join-Path $work "test.msi"),3)
    function Invoke-InstallerStatement([string] $statement) {
      $view=$db.OpenView($statement)
      $view.Execute()
      $view.Close()
    }
    Invoke-InstallerStatement 'CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)'
    Invoke-InstallerStatement 'CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `Directory_` CHAR(72) NOT NULL PRIMARY KEY `Component`)'
    Invoke-InstallerStatement 'CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` LONG NOT NULL PRIMARY KEY `File`)'
    Invoke-InstallerStatement 'INSERT INTO `Directory` (`Directory`,`DefaultDir`) VALUES (''TARGETDIR'', ''SourceDir'')'
    Invoke-InstallerStatement 'INSERT INTO `Directory` (`Directory`,`Directory_Parent`,`DefaultDir`) VALUES (''Child'', ''TARGETDIR'', ''PROGRA~1|Program Files'')'
    Invoke-InstallerStatement 'INSERT INTO `Component` (`Component`,`Directory_`) VALUES (''Application'', ''Child'')'
    $len=(Get-Item Sample.dll).Length
    foreach($n in 1..32) {
      Invoke-InstallerStatement ('INSERT INTO `File` (`File`,`Component_`,`FileName`,`FileSize`,`Sequence`) VALUES (''Payload{0}'', ''Application'', ''FILE{0}.DLL|Assembly{0}.dll'', {1}, {0})' -f $n,$len)
    }
    $view=$db.OpenView('INSERT INTO `_Streams` (`Name`, `Data`) VALUES (''test.cab'', ?)')
    $rec=$installer.CreateRecord(1)
    $rec.SetStream(1,(Join-Path $work 'test.cab'))
    $view.Execute($rec)
    $view.Close()
    $db.Commit()
    & $tool ingest test.msi --unpack actual --json > report.json
    if($LASTEXITCODE){throw 'analysis failed'}
    $v=Get-Content -Raw report.json | ConvertFrom-Json
    if ($v.dotnet_closure.total_assemblies -ne 32) {throw "expected 32 assembly origins"}
    $code=(Get-FileHash Sample.dll).Hash
    $resource=(Get-FileHash Embedded.xml).Hash
    foreach ($n in 1..32) {
        $file = "actual/extracted/Program Files/Assembly$n.dll"
        if ((Get-FileHash -LiteralPath $file).Hash -ne $code) {throw "wrong assembly $file"}
    }
    $embedded = @(Get-ChildItem -LiteralPath actual/resources -Recurse -Filter 'ILLink.Substitutions.xml')
    if ($embedded.Count -ne 32) {throw "expected 32 independent resources"}
    foreach ($item in $embedded) {
        if ((Get-FileHash -LiteralPath $item.FullName).Hash -ne $resource) {throw "wrong resource bytes"}
    }
    $verified = & $tool ingest --verify actual --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $verified.files_verified -ne 64) {throw "expected 64 verified files"}
    Write-Output "Verified 32 installed assemblies and 32 resources"
} finally {
    Pop-Location
}
