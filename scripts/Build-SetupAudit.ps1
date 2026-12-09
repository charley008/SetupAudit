[CmdletBinding()]
param(
    [string]$ProcmonPath,
    [string]$OutputDirectory = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\SetupAudit'),
    [ValidatePattern('^(?:dev|v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?)$')]
    [string]$Version = 'dev'
)

$ErrorActionPreference = 'Stop'
$repository = Split-Path -Parent $PSScriptRoot
$root = [IO.Path]::GetFullPath($OutputDirectory)
foreach ($directory in @($root, "$root\reports", "$root\tools")) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
}
if ($ProcmonPath) {
    $signature = Get-AuthenticodeSignature -LiteralPath $ProcmonPath
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
        throw 'Procmon64.exe does not have a valid Microsoft Authenticode signature.'
    }
    $source = (Get-Item -LiteralPath $ProcmonPath).FullName
    $destination = Join-Path "$root\tools" 'Procmon64.exe'
    if ($source -ne $destination) {
        Copy-Item -LiteralPath $source -Destination $destination -Force
    }
}

$oldCgo, $oldOS, $oldArch = $env:CGO_ENABLED, $env:GOOS, $env:GOARCH
Push-Location $repository
try {
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $linkFlags = "-s -w -X main.appVersion=$Version"
    go build -trimpath -tags setupaudit,mygo_nodownload,mygo_noinspector -ldflags "$linkFlags -H=windowsgui" -o "$root\SetupAudit.exe" ./cmd/setupaudit
    if ($LASTEXITCODE -ne 0) { throw "Go build failed (exit $LASTEXITCODE)." }
    go build -trimpath -tags setupaudit,etltool,mygo_nodownload,mygo_noinspector -ldflags $linkFlags -o "$root\tools\SetupAudit-etl.exe" ./cmd/setupaudit
    if ($LASTEXITCODE -ne 0) { throw "ETL tool build failed (exit $LASTEXITCODE)." }
} finally {
    $env:CGO_ENABLED, $env:GOOS, $env:GOARCH = $oldCgo, $oldOS, $oldArch
    Pop-Location
}
Write-Host "Portable folder: $root"
