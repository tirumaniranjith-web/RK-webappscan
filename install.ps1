<#
.SYNOPSIS
    Bootstraps all dependencies for Ranjith.rk AutoScan on a fresh Windows PC:
    - Nuclei, Katana, ffuf (official GitHub releases)
    - Nmap (via winget)
    - OWASP ZAP (via official GitHub Windows installer, if not already installed)
    - Python + OWASP OFFAT (via pip)
    - zap-cli.cmd wrapper + common.txt wordlist + User PATH updates
#>
[CmdletBinding()]
param(
    [switch]$SkipZAPInstall,
    [switch]$SkipTemplatesUpdate
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$toolsDir = "$env:LOCALAPPDATA\Programs\SecurityTools"
New-Item -ItemType Directory -Force -Path $toolsDir | Out-Null

function Add-UserPath([string]$Dir) {
    if (-not (Test-Path $Dir)) { return }
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($userPath -notlike "*$Dir*") {
        $newPath = if ($userPath) { "$userPath;$Dir" } else { $Dir }
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host "Added to User PATH: $Dir" -ForegroundColor Green
    }
    if ($env:Path -notlike "*$Dir*") {
        $env:Path = "$env:Path;$Dir"
    }
}

function Install-GitHubZip([string]$Repo, [string]$AssetPattern, [string]$DestDir) {
    Write-Host "Fetching latest $Repo..." -ForegroundColor Yellow
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "PowerShell" }
    $asset = $release.assets | Where-Object { $_.name -match $AssetPattern } | Select-Object -First 1
    if (-not $asset) { throw "No release asset matching '$AssetPattern' found in $Repo" }
    $zipPath = Join-Path $env:TEMP $asset.name
    Write-Host "Downloading $($asset.name) ($($release.tag_name))..."
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zipPath
    Expand-Archive -Path $zipPath -DestinationPath $DestDir -Force
    Remove-Item $zipPath -Force
}

# 1. Install Nuclei, Katana, ffuf
Install-GitHubZip "projectdiscovery/nuclei" "windows_amd64\.zip$" $toolsDir
Install-GitHubZip "projectdiscovery/katana" "windows_amd64\.zip$" $toolsDir
Install-GitHubZip "ffuf/ffuf" "windows_amd64\.zip$" $toolsDir
Add-UserPath $toolsDir

# 2. Install Nmap if missing
$nmapFound = (Get-Command nmap -ErrorAction SilentlyContinue) -or
             (Test-Path "C:\Program Files (x86)\Nmap\nmap.exe") -or
             (Test-Path "C:\Program Files\Nmap\nmap.exe")
if (-not $nmapFound) {
    Write-Host "Installing Nmap via winget..." -ForegroundColor Yellow
    winget install --id Insecure.Nmap --accept-package-agreements --accept-source-agreements
} else {
    Write-Host "Nmap is already installed." -ForegroundColor Green
}

# 3. Install OWASP ZAP if missing
$zapDir = "C:\Program Files\ZAP\Zed Attack Proxy"
if (-not (Test-Path $zapDir)) {
    if ($SkipZAPInstall) {
        Write-Warning "OWASP ZAP not found (skipped via -SkipZAPInstall)."
    } else {
        Write-Host "Downloading OWASP ZAP Windows installer..." -ForegroundColor Yellow
        $zapRelease = Invoke-RestMethod -Uri "https://api.github.com/repos/zaproxy/zaproxy/releases/latest" -Headers @{ "User-Agent" = "PowerShell" }
        $zapAsset = $zapRelease.assets | Where-Object { $_.name -match "^ZAP_.*_windows\.exe$" } | Select-Object -First 1
        if ($zapAsset) {
            $zapExe = Join-Path $env:TEMP $zapAsset.name
            Invoke-WebRequest -Uri $zapAsset.browser_download_url -OutFile $zapExe
            Write-Host "Running OWASP ZAP silent installer (may prompt UAC)..." -ForegroundColor Yellow
            Start-Process -FilePath $zapExe -ArgumentList "-q" -Wait
            Remove-Item $zapExe -Force -ErrorAction SilentlyContinue
        } else {
            Write-Warning "Could not locate ZAP Windows installer asset. Install manually from https://www.zaproxy.org/download/"
        }
    }
} else {
    Write-Host "OWASP ZAP is already installed at $zapDir." -ForegroundColor Green
}

# Create dynamic zap-cli.cmd wrapper (auto-detects zap-*.jar version)
$zapWrapper = @"
@echo off
setlocal enabledelayedexpansion
set "ZAP_DIR=C:\Program Files\ZAP\Zed Attack Proxy"
set "ZAP_JAR="
for %%F in ("%ZAP_DIR%\zap-*.jar") do set "ZAP_JAR=%%F"
if "%ZAP_JAR%"=="" (
    echo OWASP ZAP jar not found in "%ZAP_DIR%"
    exit /b 1
)
if exist "%USERPROFILE%\ZAP\.ZAP_JVM.properties" (
    set /p jvmopts=<"%USERPROFILE%\ZAP\.ZAP_JVM.properties"
) else (
    set jvmopts=-Xmx1024m
)
java %jvmopts% -jar "%ZAP_JAR%" %*
"@
Set-Content -Path (Join-Path $toolsDir "zap-cli.cmd") -Value $zapWrapper -Encoding ASCII

# 4. Install Python (if needed) & OWASP OFFAT
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "Installing Python 3 via winget..." -ForegroundColor Yellow
    winget install --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
}
if (Get-Command pip -ErrorAction SilentlyContinue) {
    Write-Host "Installing/updating OWASP OFFAT, Wapiti3, python-docx, and Web UI dependencies..." -ForegroundColor Yellow
    pip install --upgrade offat wapiti3 python-docx fastapi uvicorn
    $pyScripts = & python -c "import sysconfig; print(sysconfig.get_path('scripts', 'nt_user'))" 2>$null
    if ($pyScripts) { Add-UserPath $pyScripts.Trim() }
} else {
    Write-Warning "pip not found yet; open a new terminal and run: pip install offat python-docx fastapi uvicorn"
}

# 5. Download common wordlist
$wlDir = Join-Path $PSScriptRoot "wordlists"
New-Item -ItemType Directory -Force -Path $wlDir | Out-Null
$commonWl = Join-Path $wlDir "common.txt"
if (-not (Test-Path $commonWl)) {
    Write-Host "Downloading common.txt directory wordlist..." -ForegroundColor Yellow
    Invoke-WebRequest -Uri "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt" -OutFile $commonWl
}

# 6. Update Nuclei templates
if (-not $SkipTemplatesUpdate) {
    Write-Host "Updating Nuclei templates..." -ForegroundColor Yellow
    & (Join-Path $toolsDir "nuclei.exe") -ut
}

Write-Host "`nSetup complete! Open a new PowerShell window and run: .\run-scan.ps1 -Target `"example.com`" -PassiveOnly" -ForegroundColor Green
