# Package one version from a build directory that may also hold older builds.
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Za-z][0-9A-Za-z.+-]*$')][string]$Version,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Za-z][0-9A-Za-z_-]*$')][string]$Platform,
    [string]$InputDirectory = 'artifacts',
    [string]$OutputDirectory = 'dist'
)

$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$build = (Resolve-Path -LiteralPath $InputDirectory).ProviderPath
$executable = "zalivka-$Version"
if ($IsWindows) { $executable += '.exe' }
$binary = Join-Path $build $executable
$info = Get-Content -LiteralPath "$binary.json" -Raw | ConvertFrom-Json
if ($info.version -cne $Version -or $info.executable -cne $executable -or
    $info.sha256 -ne (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash) {
    throw "Build metadata or SHA-256 mismatch for $executable."
}

# Use the language packs shipped by the project, even in a customized build folder.
$payload = @($executable, "$executable.json")
foreach ($locale in Get-ChildItem -LiteralPath "$project/locales" -Filter '*.json' -File) {
    $payload += "locales/$($locale.Name)"
}
$resources = @(
    'README.md', 'LICENSE', 'licenses/macvdmtool-APACHE-2.0.txt',
    'locales/README.md', 'packaging/apple-usb/README.md'
)
if ($info.features -contains 'gui') {
    $resources += 'assets/mac-images/LICENSE-AppleDB.txt'
}
foreach ($guide in Get-ChildItem -LiteralPath "$project/docs" -Filter '*.md' -File) {
    $resources += "docs/$($guide.Name)"
}

foreach ($file in $payload + $resources) {
    $root = if ($file -in $payload) { $build } else { $project }
    if (-not (Test-Path -LiteralPath (Join-Path $root $file) -PathType Leaf)) {
        throw "Missing package file $file."
    }
}

$out = (New-Item -ItemType Directory -Force -Path $OutputDirectory).FullName
$extension = if ($IsWindows) { 'zip' } else { 'tar.gz' }
$archive = Join-Path $out "zalivka-$Version-$Platform.$extension"
if ((Test-Path -LiteralPath $archive) -or (Test-Path -LiteralPath "$archive.sha256")) {
    throw "Package already exists for $Version on $Platform."
}
if ($IsWindows) {
    $zip = [IO.Compression.ZipFile]::Open($archive, 'Create')
    try {
        foreach ($file in $payload + $resources) {
            $root = if ($file -in $payload) { $build } else { $project }
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $root $file), $file) | Out-Null
        }
    } finally {
        $zip.Dispose()
    }
} else {
    $rules = @()
    if ($IsLinux) { $rules = @('-C', (Join-Path $project 'packaging'), '70-zalivka.rules') }
    & tar -czf $archive -C $build @payload -C $project @resources @rules
    if ($LASTEXITCODE -ne 0) { throw 'tar failed.' }
}

$hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $([IO.Path]::GetFileName($archive))" |
    Set-Content -LiteralPath ($archive + '.sha256') -Encoding utf8NoBOM
