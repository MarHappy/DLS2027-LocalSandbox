#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false, Position = 0)]
    [string]$IpaPath = '',

    [Parameter(Mandatory = $false)]
    [string]$OutConfig = '',

    [Parameter(Mandatory = $false)]
    [string]$OutReport = '',

    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

$ToolsDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
$ProjectRoot = Split-Path -Parent $ToolsDir

if ([string]::IsNullOrWhiteSpace($OutConfig)) {
    $OutConfig = Join-Path $ProjectRoot 'presets\sandbox_config.json'
}
if ([string]::IsNullOrWhiteSpace($OutReport)) {
    $OutReport = Join-Path $ToolsDir 'last_ipa_report.json'
}

$PythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $PythonCmd) {
    $PythonCmd = Get-Command python3 -ErrorAction SilentlyContinue
}
if (-not $PythonCmd) {
    throw "Python 3 is required to run inspect_ipa.py. Please install Python 3.9+ and ensure it is in PATH."
}

$ScriptPath = Join-Path $PSScriptRoot 'inspect_ipa.py'
if (-not (Test-Path $ScriptPath)) {
    throw "Missing inspector script: $ScriptPath"
}

if ($SelfTest) {
    Write-Host "[TEST] Running Windows synthetic arm64 .ipa static inspector self-test..." -ForegroundColor Cyan
    & $PythonCmd.Source $ScriptPath --self-test
    if ($LASTEXITCODE -ne 0) {
        throw "inspect_ipa.py --self-test failed with exit code $LASTEXITCODE"
    }
    exit 0
}

if ([string]::IsNullOrWhiteSpace($IpaPath)) {
    Write-Host "Usage:" -ForegroundColor Yellow
    Write-Host "  .\tools\inspect_ipa.ps1 -IpaPath C:\path\to\DLS2027_Test.ipa"
    Write-Host "  .\tools\inspect_ipa.ps1 -SelfTest"
    exit 1
}

$ResolvedIpa = (Resolve-Path $IpaPath).Path
Write-Host "[INSPECT] Analyzing IPA archive: $ResolvedIpa" -ForegroundColor Cyan
& $PythonCmd.Source $ScriptPath $ResolvedIpa --out-config $OutConfig --out-report $OutReport
if ($LASTEXITCODE -ne 0) {
    throw "IPA inspection failed with exit code $LASTEXITCODE"
}

Write-Host "[READY] Updated config: $OutConfig" -ForegroundColor Green
Write-Host "[READY] Full report   : $OutReport" -ForegroundColor Green
