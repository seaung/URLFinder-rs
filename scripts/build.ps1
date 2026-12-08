<#
.SYNOPSIS
    Build, check and package urlfinder-rs.
.DESCRIPTION
    The release binary of this machine by default, with every optional feature:
        scripts\build.ps1
    -Check runs what a commit has to pass before building: fmt --check,
    clippy -D warnings, the tests (every feature):
        scripts\build.ps1 -Check
    -Dist packs what was built: dist\<name>.zip with the binary, README.md,
    LICENSE and the default config.yaml (`-i config.yaml` then takes it),
    and dist\SHA256SUMS over every archive there:
        scripts\build.ps1 -Dist
    -Targets names rustc triples of other platforms (rustup target add
    <triple>). The host is built as well: its binary writes the config.yaml,
    one built for another target does not run here:
        scripts\build.ps1 -Dist -Targets aarch64-pc-windows-msvc,x86_64-pc-windows-gnu
    (For Linux and macOS the Makefile does the same into a tar.gz.)
.EXAMPLE
    scripts\build.ps1 -Check -Dist -Features none
    The default build, without an optional feature, checked and packed.
#>
[CmdletBinding()]
param(
    # The rustc triples to build for, this machine by itself when empty.
    [string[]]$Targets = @(),
    # The Cargo features of the binaries; `none` for the default build.
    [string[]]$Features = @('ast', 'browser'),
    # Run fmt --check, clippy -D warnings and the tests before building.
    [switch]$Check,
    # Pack the binaries into dist\.
    [switch]$Dist,
    [string]$DistDir = 'dist'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-Cargo {
    param([string[]]$Arguments)
    & cargo @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "cargo $($Arguments -join ' ') ended with exit code $LASTEXITCODE"
    }
}

# `urlfinder-rs-<version>-<os>-<arch>` (the name of the archive) and the
# file cargo builds for a triple.
function Get-Build {
    param([string]$Triple, [string]$Version)
    $platform = if ($Triple -like '*apple-darwin*') { 'macos' }
        elseif ($Triple -like '*windows*') { 'windows' }
        else { 'linux' }
    $arch = switch ($Triple.Split('-')[0]) {
        'amd64' { 'x86_64' }
        'arm64' { 'aarch64' }
        default { $Triple.Split('-')[0] }
    }
    $file = if ($platform -eq 'windows') { 'urlfinder-rs.exe' } else { 'urlfinder-rs' }
    [pscustomobject]@{
        Name = "urlfinder-rs-$Version-$platform-$arch"
        File = $file
    }
}

# The words of a list given as `-Targets a,b` (one argument with -File) or
# as `-Targets a b`.
function Split-Words {
    param([string[]]$Words)
    @($Words | Where-Object { $_ } | ForEach-Object { $_ -split ',' } | Where-Object { $_ } | Select-Object -Unique)
}

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $version = (Select-String -Path Cargo.toml -Pattern '^version = "([^"]+)"').Matches[0].Groups[1].Value
    $hostLine = @(& rustc -vV | Where-Object { $_ -like 'host: *' })[0]
    $hostTriple = $hostLine.Substring('host: '.Length)
    $featureFlags = @()
    $features = @(Split-Words $Features | Where-Object { $_ -ne 'none' })
    if ($features.Count -gt 0) {
        $featureFlags = @('--features', ($features -join ','))
    }
    # Other platforms than the host's; naming the host's changes nothing.
    $others = @(Split-Words $Targets | Where-Object { $_ -ne $hostTriple })

    # The host's binary: the one that runs here, and writes every config.yaml.
    $hostBuild = Get-Build $hostTriple $version
    $hostBin = Join-Path $root "target\release\$($hostBuild.File)"
    $builds = @(@{ Build = $hostBuild; Bin = $hostBin; Triple = '' })
    foreach ($triple in $others) {
        if (@(& rustup target list --installed) -notcontains $triple) {
            throw "target $triple is not installed: rustup target add $triple"
        }
        $build = Get-Build $triple $version
        $builds += @{
            Build = $build
            Bin = (Join-Path $root "target\$triple\release\$($build.File)")
            Triple = $triple
        }
    }

    if ($Check) {
        Invoke-Cargo @('fmt', '--all', '--', '--check')
        Invoke-Cargo @('clippy', '--locked', '--all-targets', '--all-features', '--', '-D', 'warnings')
        Invoke-Cargo @('test', '--locked', '--all-features')
    }

    foreach ($entry in $builds) {
        $arguments = @('build', '--release', '--locked') + $featureFlags
        if ($entry.Triple) {
            $arguments += @('--target', $entry.Triple)
        }
        Invoke-Cargo $arguments
        Write-Host "built: $($entry.Bin)"
    }

    if (-not $Dist) {
        return
    }

    # Not `$dist`: variable names ignore case, and that is the switch `$Dist`.
    $outDir = Join-Path $root $DistDir
    $stage = Join-Path $outDir '_stage'
    New-Item -ItemType Directory -Force $stage | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $compression = [System.IO.Compression.CompressionLevel]::Optimal

    foreach ($entry in $builds) {
        $dir = Join-Path $stage $entry.Build.Name
        if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
        New-Item -ItemType Directory -Force $dir | Out-Null
        Copy-Item $entry.Bin (Join-Path $dir $entry.Build.File)
        Copy-Item (Join-Path $root 'README.md'), (Join-Path $root 'LICENSE') $dir
        # A missing config is written and the run ends with 0.
        $config = Join-Path $dir 'config.yaml'
        & $hostBin -i $config
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $config)) {
            throw "the default config was not written: $config"
        }
        $zip = Join-Path $outDir "$($entry.Build.Name).zip"
        if (Test-Path $zip) { Remove-Item $zip -Force }
        # Entry by entry, with `/` as the separator (the zip standard's; the
        # one-line CreateFromDirectory writes a backslash on .NET Framework,
        # which does not unzip into folders on Linux and macOS).
        $archive = [System.IO.Compression.ZipFile]::Open($zip, 'Create')
        try {
            $base = "$($entry.Build.Name)/"
            foreach ($file in Get-ChildItem $dir -Recurse -File) {
                $name = $file.FullName.Substring($dir.Length + 1) -replace '\\', '/'
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, "$base$name", $compression) | Out-Null
            }
        }
        finally {
            $archive.Dispose()
        }
        Write-Host ("packed: {0} ({1:N1} MB)" -f $zip, ((Get-Item $zip).Length / 1MB))
    }
    Remove-Item $stage -Recurse -Force

    # The checksums of every archive, in the form `sha256sum -c` takes: no
    # BOM and LF line endings, so that it reads the same on every system.
    $lines = @(Get-ChildItem $outDir -File |
        Where-Object { $_.Extension -eq '.zip' -or $_.Name -like '*.tar.gz' } |
        Sort-Object Name |
        ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()) *$($_.Name)" })
    $sums = Join-Path $outDir 'SHA256SUMS'
    [System.IO.File]::WriteAllText($sums, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "checksums: $sums"
}
finally {
    Pop-Location
}
