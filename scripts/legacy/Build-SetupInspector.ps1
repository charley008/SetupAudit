[CmdletBinding()]
param([string]$AutorunscPath)

$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$root = Join-Path $repository 'dist\SetupInspector'
$tools = Join-Path $root 'tools'
foreach ($dir in @($tools, (Join-Path $root 'input'), (Join-Path $root 'reports'))) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

$stagedTool = Join-Path $tools 'Autorunsc64.exe'
if (-not $AutorunscPath) {
    if (Test-Path -LiteralPath $stagedTool -PathType Leaf) {
        $AutorunscPath = $stagedTool
    } else {
        $download = Join-Path ([IO.Path]::GetTempPath()) ('SetupInspector-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $download | Out-Null
        $zip = Join-Path $download 'Autoruns.zip'
        Invoke-WebRequest -UseBasicParsing 'https://download.sysinternals.com/files/Autoruns.zip' -OutFile $zip
        Expand-Archive -LiteralPath $zip -DestinationPath $download
        $AutorunscPath = Join-Path $download 'Autorunsc64.exe'
    }
}
$source = (Get-Item -LiteralPath $AutorunscPath).FullName
$signature = Get-AuthenticodeSignature -LiteralPath $source
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
    throw 'Autorunsc64.exe does not have a valid Microsoft Authenticode signature.'
}
if ($source -ne $stagedTool) {
    Copy-Item -LiteralPath $source -Destination $stagedTool -Force
    $eula = Join-Path (Split-Path -Parent $source) 'Eula.txt'
    if (Test-Path -LiteralPath $eula -PathType Leaf) {
        Copy-Item -LiteralPath $eula -Destination $tools -Force
    }
}

$previousCgo = $env:CGO_ENABLED
$previousGOOS = $env:GOOS
$previousGOARCH = $env:GOARCH
Push-Location $repository
try {
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    go build -trimpath -tags mygo_nodownload,mygo_noinspector -ldflags '-s -w -H=windowsgui' -o (Join-Path $root 'SetupInspector.exe') ./cmd/setupaudit
    if ($LASTEXITCODE -ne 0) { throw "Go build failed (exit $LASTEXITCODE)." }
}
finally {
    $env:CGO_ENABLED = $previousCgo
    $env:GOOS = $previousGOOS
    $env:GOARCH = $previousGOARCH
    Pop-Location
}
Write-Host "Portable folder: $root"
