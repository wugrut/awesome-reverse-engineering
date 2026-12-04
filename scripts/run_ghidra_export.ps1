<#
.SYNOPSIS
    Runs Ghidra Headless with export_decompiled.py against a target binary.

.EXAMPLE
    .\scripts\run_ghidra_export.ps1 -Binary .\samples\target.bin

.EXAMPLE
    .\scripts\run_ghidra_export.ps1 -Binary .\samples\target.bin -Filter "^(main|parse_)" -NoAnalysis
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Binary,

    [string]$Filter = "",

    [string]$OutDir = "",

    [switch]$NoAnalysis
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) {
    $OutDir = Join-Path $RepoRoot "re_output"
}
$TmpDir = Join-Path $RepoRoot "ghidra_tmp"

# Resolve target binary
if (-not (Test-Path -LiteralPath $Binary)) {
    Write-Error "Target binary not found: $Binary"
    exit 1
}
$BinaryPath = (Resolve-Path -LiteralPath $Binary).Path

# Resolve Ghidra Headless
$GhidraCandidates = @()
if ($env:GHIDRA_HOME) {
    $GhidraCandidates += Join-Path $env:GHIDRA_HOME "support\analyzeHeadless.bat"
}
$GhidraCandidates += "C:\ALL MY BACKUPS\tools\ghidra\support\analyzeHeadless.bat"

$GhidraHeadless = $GhidraCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $GhidraHeadless) {
    Write-Error "Ghidra analyzeHeadless.bat not found. Set `$env:GHIDRA_HOME or extract Ghidra to C:\ALL MY BACKUPS\tools\ghidra."
    exit 1
}

# Verify JAVA_HOME
if (-not $env:JAVA_HOME -or -not (Test-Path -LiteralPath (Join-Path $env:JAVA_HOME "bin\java.exe"))) {
    Write-Error "JAVA_HOME is not set to a valid JDK directory. Set `$env:JAVA_HOME before running."
    exit 1
}

New-Item -ItemType Directory -Force -Path $TmpDir, $OutDir | Out-Null

$ProjName = "TempProj_" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8)
$ArgsList = @(
    $TmpDir,
    $ProjName,
    "-import", $BinaryPath,
    "-scriptPath", $PSScriptRoot
)

if ($NoAnalysis) {
    $ArgsList += "-noanalysis"
}

$ArgsList += "-postScript"
$ArgsList += "ExportDecompiled.java"
$ArgsList += $OutDir
if ($Filter) {
    $ArgsList += $Filter
}
$ArgsList += "-deleteProject"

Write-Host "[*] Running Ghidra Headless on: $BinaryPath"
Write-Host "[*] Output directory: $OutDir"
"" | & $GhidraHeadless @ArgsList
exit $LASTEXITCODE
