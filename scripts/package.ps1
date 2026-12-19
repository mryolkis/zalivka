# Run from the CI checkout root after staging the executable, metadata and locales.
param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$Platform
)

$ErrorActionPreference = 'Stop'
Copy-Item README.md, LICENSE -Destination artifacts
Copy-Item licenses -Destination artifacts -Recurse -Force
if ($IsLinux) {
    Copy-Item packaging/70-zalivka.rules -Destination artifacts
}

New-Item -ItemType Directory -Force -Path dist | Out-Null
$name = "zalivka-$Version-$Platform"

if ($IsWindows) {
    $archive = Join-Path dist ($name + '.zip')
    Compress-Archive -Path artifacts/* -DestinationPath $archive
} else {
    $archive = Join-Path dist ($name + '.tar.gz')
    & tar -czf $archive -C artifacts .
    if ($LASTEXITCODE -ne 0) { throw 'tar failed.' }
}

$hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $([IO.Path]::GetFileName($archive))" |
    Set-Content -LiteralPath ($archive + '.sha256') -Encoding utf8NoBOM
