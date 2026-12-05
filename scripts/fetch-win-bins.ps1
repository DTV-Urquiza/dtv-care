<#
.SYNOPSIS
    Descarga y prepara los binarios portátiles de Windows para DTV Care.

.DESCRIPTION
    Obtiene las últimas versiones oficiales (o las indicadas por parámetro) de:
      - ClamAV portátil x64 (clamscan.exe, freshclam.exe y DLLs requeridas)
      - smartmontools x64 (smartctl.exe extraído del instalador oficial NSIS)
    y los coloca en src-tauri/resources/bin/ para su empaquetado con Tauri v2.

.PARAMETER Force
    Fuerza la re-descarga aunque los binarios ya existan en src-tauri/resources/bin/.

.PARAMETER ClamAvVersion
    Versión específica de ClamAV a descargar (ejemplo: "1.5.5"). Si se omite, consulta la última release.

.PARAMETER SmartmontoolsTag
    Tag específico de smartmontools (ejemplo: "RELEASE_7_5"). Si se omite, consulta la última release.
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [string]$ClamAvVersion = "",
    [string]$SmartmontoolsTag = ""
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoRoot = Split-Path -Parent $PSScriptRoot
$BinDir = Join-Path $RepoRoot "src-tauri\resources\bin"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

$FallbackClamVersion = "1.5.5"
$FallbackSmartVersion = "7.5"
$FallbackSmartTag = "RELEASE_7_5"

function Write-Info([string]$Message) {
    Write-Host "[DTV Care | fetch-win-bins] $Message" -ForegroundColor Cyan
}

function Write-Ok([string]$Message) {
    Write-Host "[DTV Care | fetch-win-bins] $Message" -ForegroundColor Green
}

function Get-GitHubHeaders {
    $headers = @{
        "User-Agent" = "DTV-Care-Packager/1.0"
        "Accept"     = "application/vnd.github+json"
    }
    if ($env:GITHUB_TOKEN) {
        $headers["Authorization"] = "Bearer $($env:GITHUB_TOKEN)"
    }
    return $headers
}

function Resolve-GitHubAssetUrl {
    param(
        [string]$Repo,
        [string]$AssetRegex,
        [string]$FallbackUrl
    )

    try {
        $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
        $release = Invoke-RestMethod -Uri $apiUrl -Headers (Get-GitHubHeaders) -TimeoutSec 20
        $asset = $release.assets | Where-Object { $_.name -match $AssetRegex } | Select-Object -First 1
        if ($asset -and $asset.browser_download_url) {
            return [string]$asset.browser_download_url
        }
        Write-Warning "No se encontró un asset coincidente con '$AssetRegex' en $Repo. Usando respaldo."
    }
    catch {
        Write-Warning "No se pudo consultar la API de GitHub para $Repo ($($_.Exception.Message)). Usando URL de respaldo."
    }

    return $FallbackUrl
}

function Invoke-FileDownload {
    param(
        [string]$Url,
        [string]$Destination
    )

    Write-Info "Descargando $Url ..."
    $curlExe = Get-Command "curl.exe" -ErrorAction SilentlyContinue
    if ($curlExe) {
        & $curlExe.Source -fSL --retry 3 --retry-delay 2 -o $Destination $Url
        if ($LASTEXITCODE -eq 0 -and (Test-Path $Destination)) {
            return
        }
        Write-Warning "curl.exe devolvió código $LASTEXITCODE. Reintentando con Invoke-WebRequest..."
    }

    $prevProgress = $ProgressPreference
    try {
        $ProgressPreference = "SilentlyContinue"
        Invoke-WebRequest -Uri $Url -OutFile $Destination -Headers @{ "User-Agent" = "DTV-Care-Packager/1.0" } -TimeoutSec 300
    }
    finally {
        $ProgressPreference = $prevProgress
    }
}

function Find-SevenZip {
    $cmd = Get-Command "7z" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    foreach ($candidate in @(
        "$env:ProgramFiles\7-Zip\7z.exe",
        "${env:ProgramFiles(x86)}\7-Zip\7z.exe"
    )) {
        if ($candidate -and (Test-Path $candidate)) {
            return $candidate
        }
    }
    return $null
}

$RequiredBins = @("clamscan.exe", "freshclam.exe", "smartctl.exe")
$AlreadyReady = ($RequiredBins | ForEach-Object { Test-Path (Join-Path $BinDir $_) }) -notcontains $false
$HasDlls = @(Get-ChildItem -Path $BinDir -Filter "*.dll" -ErrorAction SilentlyContinue).Count -gt 0

if ($AlreadyReady -and $HasDlls -and -not $Force) {
    Write-Ok "Los binarios portátiles ya están presentes en '$BinDir'. Usa -Force para actualizarlos."
    exit 0
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("dtv-care-win-bins-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    # 1. ClamAV portátil Windows x64
    $clamFallbackUrl = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$FallbackClamVersion/clamav-$FallbackClamVersion.win.x64.zip"
    if ($ClamAvVersion) {
        $clamUrl = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$ClamAvVersion/clamav-$ClamAvVersion.win.x64.zip"
    }
    else {
        $clamUrl = Resolve-GitHubAssetUrl -Repo "Cisco-Talos/clamav" -AssetRegex "^clamav-.*\.win\.x64\.zip$" -FallbackUrl $clamFallbackUrl
    }

    $clamZip = Join-Path $TempDir "clamav-win-x64.zip"
    $clamExtractDir = Join-Path $TempDir "clamav-extract"
    Invoke-FileDownload -Url $clamUrl -Destination $clamZip

    Write-Info "Extrayendo ClamAV portátil (clamscan.exe, freshclam.exe y DLLs)..."
    Expand-Archive -Path $clamZip -DestinationPath $clamExtractDir -Force

    $clamScan = Get-ChildItem -Path $clamExtractDir -Filter "clamscan.exe" -Recurse -File | Select-Object -First 1
    $freshClam = Get-ChildItem -Path $clamExtractDir -Filter "freshclam.exe" -Recurse -File | Select-Object -First 1
    $clamDlls = Get-ChildItem -Path $clamExtractDir -Filter "*.dll" -Recurse -File

    if (-not $clamScan -or -not $freshClam -or $clamDlls.Count -eq 0) {
        throw "El paquete de ClamAV descargado no contiene clamscan.exe, freshclam.exe o sus DLLs."
    }

    Copy-Item -Path $clamScan.FullName -Destination (Join-Path $BinDir "clamscan.exe") -Force
    Copy-Item -Path $freshClam.FullName -Destination (Join-Path $BinDir "freshclam.exe") -Force
    foreach ($dll in $clamDlls) {
        Copy-Item -Path $dll.FullName -Destination (Join-Path $BinDir $dll.Name) -Force
    }
    $clamCerts = Get-ChildItem -Path $clamExtractDir -Directory -Filter "certs" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($clamCerts) {
        Copy-Item -Path $clamCerts.FullName -Destination (Join-Path $BinDir "certs") -Recurse -Force
        Write-Ok "Certificados CVD de ClamAV copiados en 'certs/'."
    }
    Write-Ok "ClamAV preparado: clamscan.exe, freshclam.exe y $($clamDlls.Count) DLL(s)."

    # 2. smartmontools (smartctl.exe x64)
    $smartFallbackUrl = "https://github.com/smartmontools/smartmontools/releases/download/$FallbackSmartTag/smartmontools-$FallbackSmartVersion.win32-setup.exe"
    if ($SmartmontoolsTag) {
        $verPart = ($SmartmontoolsTag -replace '^RELEASE_', '') -replace '_', '.'
        $smartUrl = "https://github.com/smartmontools/smartmontools/releases/download/$SmartmontoolsTag/smartmontools-$verPart.win32-setup.exe"
    }
    else {
        $smartUrl = Resolve-GitHubAssetUrl -Repo "smartmontools/smartmontools" -AssetRegex "^smartmontools-.*\.win32-setup\.exe$" -FallbackUrl $smartFallbackUrl
    }

    $smartInstaller = Join-Path $TempDir "smartmontools-setup.exe"
    $smartExtractDir = Join-Path $TempDir "smartmontools-extract"
    New-Item -ItemType Directory -Force -Path $smartExtractDir | Out-Null
    Invoke-FileDownload -Url $smartUrl -Destination $smartInstaller

    $sevenZip = Find-SevenZip
    if (-not $sevenZip) {
        throw "No se encontró 7-Zip (7z.exe) para extraer smartctl.exe del instalador NSIS. Instálalo con: winget install 7zip.7zip"
    }

    Write-Info "Extrayendo smartctl.exe (x64) con 7-Zip..."
    & $sevenZip e $smartInstaller "bin/smartctl.exe" "-o$smartExtractDir" -y | Out-Null

    $smartctlExe = Join-Path $smartExtractDir "smartctl.exe"
    if (-not (Test-Path $smartctlExe)) {
        & $sevenZip e $smartInstaller "smartctl.exe" -r "-o$smartExtractDir" -y | Out-Null
    }
    if (-not (Test-Path $smartctlExe)) {
        throw "No se localizó smartctl.exe tras extraer '$smartInstaller' (código $LASTEXITCODE)."
    }
    Copy-Item -Path $smartctlExe -Destination (Join-Path $BinDir "smartctl.exe") -Force
    Write-Ok "smartctl.exe preparado correctamente."

    # 3. Verificación final
    foreach ($req in $RequiredBins) {
        $target = Join-Path $BinDir $req
        if (-not (Test-Path $target)) {
            throw "Falta el binario requerido tras la preparación: $target"
        }
    }
    if (@(Get-ChildItem -Path $BinDir -Filter "*.dll" -ErrorAction SilentlyContinue).Count -eq 0) {
        throw "Faltan las librerías DLL requeridas por ClamAV en '$BinDir'."
    }

    $files = Get-ChildItem -Path $BinDir -File | Where-Object { $_.Name -ne ".gitkeep" }
    $totalMb = [Math]::Round((($files | Measure-Object -Property Length -Sum).Sum / 1MB), 2)
    Write-Ok "Empaquetado portátil listo en '$BinDir' ($($files.Count) archivos, $totalMb MB)."
}
finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
