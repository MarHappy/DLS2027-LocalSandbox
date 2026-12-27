#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ThirdPartyDir = Join-Path $ProjectRoot 'third_party'
$NlohmannDir = Join-Path $ThirdPartyDir 'nlohmann'

New-Item -ItemType Directory -Force -Path $ThirdPartyDir | Out-Null
New-Item -ItemType Directory -Force -Path $NlohmannDir | Out-Null

$Dependencies = @(
    @{
        Name       = 'cpp-httplib (v0.18.3)'
        TargetPath = Join-Path $ThirdPartyDir 'httplib.h'
        MinBytes   = 200000
        Urls       = @(
            'https://raw.githubusercontent.com/yhirose/cpp-httplib/v0.18.3/httplib.h',
            'https://cdn.jsdelivr.net/gh/yhirose/cpp-httplib@v0.18.3/httplib.h'
        )
    },
    @{
        Name       = 'nlohmann/json (v3.11.3)'
        TargetPath = Join-Path $NlohmannDir 'json.hpp'
        MinBytes   = 800000
        Urls       = @(
            'https://github.com/nlohmann/json/releases/download/v3.11.3/json.hpp',
            'https://raw.githubusercontent.com/nlohmann/json/v3.11.3/single_include/nlohmann/json.hpp',
            'https://cdn.jsdelivr.net/gh/nlohmann/json@v3.11.3/single_include/nlohmann/json.hpp'
        )
    }
)

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][byte[]]$Bytes
    )
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        $CleanBytes = New-Object byte[] ($Bytes.Length - 3)
        [Array]::Copy($Bytes, 3, $CleanBytes, 0, $CleanBytes.Length)
        [System.IO.File]::WriteAllBytes($Path, $CleanBytes)
    } else {
        [System.IO.File]::WriteAllBytes($Path, $Bytes)
    }
}

foreach ($Dep in $Dependencies) {
    $Target = $Dep.TargetPath
    if ((-not $Force) -and (Test-Path $Target)) {
        $ExistingSize = (Get-Item $Target).Length
        if ($ExistingSize -ge $Dep.MinBytes) {
            Write-Host "[SKIP] $($Dep.Name) already exists ($ExistingSize bytes): $Target" -ForegroundColor Green
            continue
        }
    }

    $Downloaded = $false
    foreach ($Url in $Dep.Urls) {
        try {
            Write-Host "[FETCH] Downloading $($Dep.Name) from $Url ..." -ForegroundColor Cyan
            $TempFile = "$Target.tmp"
            Invoke-WebRequest -Uri $Url -OutFile $TempFile -UseBasicParsing -TimeoutSec 60
            $RawBytes = [System.IO.File]::ReadAllBytes($TempFile)
            Remove-Item -Force $TempFile -ErrorAction SilentlyContinue

            if ($RawBytes.Length -lt $Dep.MinBytes) {
                throw "Downloaded file size ($($RawBytes.Length) bytes) is smaller than expected minimum ($($Dep.MinBytes) bytes)."
            }

            Write-Utf8NoBom -Path $Target -Bytes $RawBytes
            $FinalSize = (Get-Item $Target).Length
            $Hash = (Get-FileHash -Path $Target -Algorithm SHA256).Hash
            Write-Host "[OK] Saved $($Dep.Name) -> $Target ($FinalSize bytes, SHA256=$Hash)" -ForegroundColor Green
            $Downloaded = $true
            break
        } catch {
            Write-Warning "Failed from $Url : $($_.Exception.Message)"
        }
    }

    if (-not $Downloaded) {
        throw "Unable to download dependency: $($Dep.Name)"
    }
}

Write-Host "[DONE] All single-header dependencies are ready in $ThirdPartyDir" -ForegroundColor Green
