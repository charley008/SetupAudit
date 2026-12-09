[CmdletBinding()]
param(
    [string]$AuditHome = 'C:\SetupInspector',
    [string]$AutorunscPath,
    [switch]$PrepareOnly,
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$builder = Join-Path $repository 'dist\SetupInspector\SetupInspector.exe'
if (-not (Test-Path -LiteralPath $builder -PathType Leaf)) {
    throw 'SetupInspector.exe is missing. Build the application first.'
}

$AuditHome = [System.IO.Path]::GetFullPath($AuditHome)
$inputDir = Join-Path $AuditHome 'input'
$appDir = Join-Path $AuditHome 'app'
$toolsDir = Join-Path $AuditHome 'tools'
$session = 'session-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 8))
$outputDir = Join-Path (Join-Path $AuditHome 'output') $session
foreach ($folder in @($inputDir, $appDir, $toolsDir, $outputDir)) {
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
}
Copy-Item -LiteralPath $builder -Destination (Join-Path $appDir 'SetupInspector.exe') -Force
$consoleBuilder = Join-Path $repository 'dist\SetupInspector-console.exe'
if (Test-Path -LiteralPath $consoleBuilder -PathType Leaf) {
    Copy-Item -LiteralPath $consoleBuilder -Destination (Join-Path $appDir 'SetupInspector-console.exe') -Force
}

$stagedTool = Join-Path $toolsDir 'Autorunsc64.exe'
if (-not $AutorunscPath -and (Test-Path -LiteralPath $stagedTool -PathType Leaf)) {
    $AutorunscPath = $stagedTool
}
if (-not $AutorunscPath) {
    $downloadDir = Join-Path ([System.IO.Path]::GetTempPath()) ('SetupInspector-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $downloadDir | Out-Null
    $zip = Join-Path $downloadDir 'Autoruns.zip'
    Invoke-WebRequest -UseBasicParsing 'https://download.sysinternals.com/files/Autoruns.zip' -OutFile $zip
    Expand-Archive -LiteralPath $zip -DestinationPath $downloadDir
    $AutorunscPath = Join-Path $downloadDir 'Autorunsc64.exe'
}
$sourceTool = (Get-Item -LiteralPath $AutorunscPath).FullName
$signature = Get-AuthenticodeSignature -LiteralPath $sourceTool
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
    throw 'Autorunsc64.exe does not have a valid Microsoft Authenticode signature.'
}
if ($sourceTool -ne $stagedTool) {
    Copy-Item -LiteralPath $sourceTool -Destination $stagedTool -Force
}

# Keep the launch configuration outside the writable mapping.
$wsb = Join-Path $AuditHome ('SetupInspector-' + $session + '.wsb')
$xml = [xml]@'
<Configuration>
    <Networking>Enable</Networking>
    <VGpu>Disable</VGpu>
    <ClipboardRedirection>Disable</ClipboardRedirection>
    <PrinterRedirection>Disable</PrinterRedirection>
    <AudioInput>Disable</AudioInput>
    <VideoInput>Disable</VideoInput>
    <MappedFolders />
    <LogonCommand><Command>C:\Audit\app\SetupInspector.exe --input-dir C:\Audit\input --tools-dir C:\Audit\tools --reports-dir C:\Audit\output</Command></LogonCommand>
</Configuration>
'@
if ($Offline) {
    $xml.Configuration.Networking = 'Disable'
}
$mappings = $xml.SelectSingleNode('/Configuration/MappedFolders')
foreach ($mapping in @(
    @{Host=$inputDir; Guest='C:\Audit\input'; ReadOnly='true'},
    @{Host=$appDir; Guest='C:\Audit\app'; ReadOnly='true'},
    @{Host=$toolsDir; Guest='C:\Audit\tools'; ReadOnly='true'},
    @{Host=$outputDir; Guest='C:\Audit\output'; ReadOnly='false'}
)) {
    $mapped = $xml.CreateElement('MappedFolder')
    foreach ($field in @(
        @{Name='HostFolder'; Value=$mapping.Host},
        @{Name='SandboxFolder'; Value=$mapping.Guest},
        @{Name='ReadOnly'; Value=$mapping.ReadOnly}
    )) {
        $element = $xml.CreateElement($field.Name)
        $element.InnerText = $field.Value
        [void]$mapped.AppendChild($element)
    }
    [void]$mappings.AppendChild($mapped)
}
$xml.Save($wsb)
Write-Host "Input:  $inputDir"
Write-Host "Output: $outputDir"
Write-Host "Config: $wsb"
if (-not $PrepareOnly) {
    $sandbox = Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe'
    if (-not (Test-Path -LiteralPath $sandbox -PathType Leaf)) {
        throw 'Windows Sandbox is unavailable. Enable the Windows Sandbox optional feature.'
    }
    Start-Process -FilePath $sandbox -ArgumentList ('"' + $wsb + '"')
}
