# Fluxpeer one-line installer for Windows (PowerShell).
# Usage:
#   irm https://raw.githubusercontent.com/fluxpeer/fluxpeer/main/scripts/install.ps1 | iex
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/fluxpeer/fluxpeer/main/scripts/install.ps1))) -Join "fp://join/..."

param(
    [string]$Channel = "beta",
    [string]$Version = "",
    [string]$InstallDir = "",
    [string]$Join = "",
    [string]$Name = "",
    [switch]$Uninstall,
    [switch]$Purge,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$ManifestUrl = if ($env:FLUXPEER_MANIFEST_URL) { $env:FLUXPEER_MANIFEST_URL } else { "https://raw.githubusercontent.com/fluxpeer/fluxpeer/next/releases.json" }
$Repo = if ($env:FLUXPEER_REPO) { $env:FLUXPEER_REPO } else { "fluxpeer/fluxpeer" }
$Target = "x86_64-pc-windows-msvc"

if (-not $InstallDir) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $InstallDir = if ($isAdmin) { "$env:ProgramFiles\Fluxpeer" } else { "$env:LOCALAPPDATA\Fluxpeer\bin" }
}

if ($Uninstall) {
    Write-Host "[fluxpeer] Uninstalling fluxpeer..."
    $Candidates = @(
        (Join-Path $InstallDir "fluxpeer.exe"),
        "$env:ProgramFiles\Fluxpeer\fluxpeer.exe",
        "$env:LOCALAPPDATA\Fluxpeer\bin\fluxpeer.exe"
    ) | Select-Object -Unique
    foreach ($c in $Candidates) {
        if (Test-Path $c) {
            if ($DryRun) { Write-Host "[fluxpeer] [dry-run] Remove $c" }
            else { Remove-Item -Force $c; Write-Host "[fluxpeer] Removed $c" }
        }
    }
    if ($Purge) {
        foreach ($d in @("$env:ProgramData\fluxpeer", "$env:LOCALAPPDATA\fluxpeer")) {
            if (Test-Path $d) {
                if ($DryRun) { Write-Host "[fluxpeer] [dry-run] Purge $d" }
                else { Remove-Item -Recurse -Force $d; Write-Host "[fluxpeer] Purged $d" }
            }
        }
    } else {
        Write-Host "[fluxpeer] Preserved config directory (pass -Purge to delete configs and keys)"
    }
    Write-Host "[fluxpeer] Uninstall complete."
    exit 0
}

if ($Version) {
    $Tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    $ArchiveName = "fluxpeer-$Tag-$Target.zip"
    $AssetUrl = "https://github.com/$Repo/releases/download/$Tag/$ArchiveName"
    $SumsText = (Invoke-WebRequest -UseBasicParsing "https://github.com/$Repo/releases/download/$Tag/SHA256SUMS.txt").Content
    $Line = ($SumsText -split "`n") | Where-Object { $_ -match [regex]::Escape($ArchiveName) } | Select-Object -First 1
    if (-not $Line) { throw "Could not find $ArchiveName in SHA256SUMS.txt" }
    $ExpectedSha = ($Line -split "\s+")[0].ToLower()
} else {
    Write-Host "[fluxpeer] Checking release manifest ($Channel)..."
    $Manifest = Invoke-RestMethod -Uri $ManifestUrl
    $ChObj = $Manifest.channels.$Channel
    if (-not $ChObj) { $ChObj = $Manifest.channels.stable }
    if (-not $ChObj) { $ChObj = $Manifest.channels.beta }
    $Cli = $ChObj.cli
    $Asset = $Cli.assets.$Target
    if (-not $Asset) { throw "No asset found for target $Target" }
    $Tag = $Cli.tag
    $AssetUrl = $Asset.url
    $ExpectedSha = $Asset.sha256.ToLower()
}

if ($DryRun) {
    Write-Host "[fluxpeer] Dry run:"
    Write-Host "  target:      $Target"
    Write-Host "  tag:         $Tag"
    Write-Host "  url:         $AssetUrl"
    Write-Host "  sha256:      $ExpectedSha"
    Write-Host "  install_dir: $InstallDir"
    exit 0
}

$TmpDir = Join-Path $env:TEMP ("fluxpeer-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null
try {
    $ZipPath = Join-Path $TmpDir "fluxpeer.zip"
    Write-Host "[fluxpeer] Downloading fluxpeer $Tag ($Target)..."
    Invoke-WebRequest -UseBasicParsing -Uri $AssetUrl -OutFile $ZipPath

    $ActualSha = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLower()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA256 mismatch! expected=$ExpectedSha actual=$ActualSha"
    }
    Write-Host "[fluxpeer] SHA256 verified ($ActualSha)"

    Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
    $Exe = Get-ChildItem -Path $TmpDir -Recurse -Filter "fluxpeer.exe" | Select-Object -First 1
    if (-not $Exe) { throw "Extracted archive did not contain fluxpeer.exe" }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $DestExe = Join-Path $InstallDir "fluxpeer.exe"
    Copy-Item -Path $Exe.FullName -Destination $DestExe -Force

    # Ensure InstallDir is on user PATH
    $Scope = if ($InstallDir.StartsWith($env:ProgramFiles)) { "Machine" } else { "User" }
    $CurPath = [Environment]::GetEnvironmentVariable("Path", $Scope)
    if ($CurPath -notlike "*$InstallDir*") {
        [Environment]::SetEnvironmentVariable("Path", "$CurPath;$InstallDir", $Scope)
        Write-Host "[fluxpeer] Added $InstallDir to $Scope PATH (open a new terminal to use 'fluxpeer')"
    }

    Write-Host "[fluxpeer] Installed $DestExe"
    if ($Join) {
        $ArgsList = @("join", $Join, "--no-run")
        if ($Name) { $ArgsList += @("--name", $Name) }
        & $DestExe @ArgsList
    }
    Write-Host "[fluxpeer] Done! Run 'fluxpeer show' or 'fluxpeer update' anytime."
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
