<#
.SYNOPSIS
    Unified Security Scanner: Nmap (Ports, Services/Versions, SSL/TLS & Ciphers)
    + Directory Discovery (ffuf) + Crawling (Katana, strictly domain-scoped)
    + Nuclei (SSL + Target-Scoped Web/CVEs) + OWASP ZAP + Nikto (if installed) + OFFAT,
    with separate per-tool Word (.docx) reports & Executive Summary.

.PARAMETER Target
    Domain, IP address, or full URL of an authorized target.
.PARAMETER Tools
    Comma-separated list of tools to run (default: "nmap,ffuf,katana,nuclei,zap,nikto,offat").
.PARAMETER OpenApiFile
    Optional OpenAPI/Swagger file path.
.PARAMETER AuthHeader
    Optional HTTP auth header (e.g., "Authorization: Bearer YOUR_TOKEN").
.PARAMETER Wordlist
    Optional custom directory wordlist path.
.PARAMETER FullPorts
    Scan all 65,535 TCP ports in Nmap instead of top 1,000.
.PARAMETER PassiveOnly
    Skip OWASP ZAP active fuzzing payloads (runs passive ZAP checks only).
.PARAMETER OutputDir
    Optional explicit report directory path (used by the Web UI).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [Alias("TargetUrl")]
    [string]$Target,

    [string]$Tools = "nmap,ffuf,katana,nuclei,zap,nikto,offat",

    [string]$OpenApiFile = "",

    [string]$AuthHeader = "",

    [string]$Wordlist = "",

    [switch]$FullPorts,

    [switch]$PassiveOnly,

    [string]$OutputDir = ""
)

$ErrorActionPreference = "Continue"

$enabledTools = $Tools.ToLower().Split(",") | ForEach-Object { $_.Trim() } | Where-Object { $_ }
function Use-Tool([string]$Name) { return ($enabledTools -contains $Name.ToLower()) }

function Test-TcpPort([string]$TargetHost, [int]$Port, [int]$TimeoutMs = 2000) {
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $ar = $client.BeginConnect($TargetHost, $Port, $null, $null)
        $ok = $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if ($ok -and $client.Connected) {
            $client.EndConnect($ar) | Out-Null
            $client.Close()
            return $true
        }
        $client.Close()
    } catch {}
    return $false
}

function Test-HostMatches([string]$CandidateUrl, [string]$ExpectedHost) {
    try {
        $u = [System.Uri]$CandidateUrl
        $h = $u.Host.ToLower()
        $e = $ExpectedHost.ToLower()
        return ($h -eq $e -or $h.EndsWith(".$e"))
    } catch {
        return $false
    }
}

# --- Tool Paths ---
$toolsDir = "$env:LOCALAPPDATA\Programs\SecurityTools"
$katana   = Join-Path $toolsDir "katana.exe"
$nuclei   = Join-Path $toolsDir "nuclei.exe"
$ffuf     = Join-Path $toolsDir "ffuf.exe"
$zapCli   = Join-Path $toolsDir "zap-cli.cmd"

$offatCmd = Get-Command offat -ErrorAction SilentlyContinue
$offat    = if ($offatCmd) { $offatCmd.Source } else { "$env:APPDATA\Python\Python314\Scripts\offat.exe" }

$niktoCmd = Get-Command nikto -ErrorAction SilentlyContinue
$nikto    = if ($niktoCmd) { $niktoCmd.Source } elseif (Test-Path (Join-Path $toolsDir "nikto.cmd")) { Join-Path $toolsDir "nikto.cmd" } else { "" }

$nmapCmd  = Get-Command nmap -ErrorAction SilentlyContinue
$nmap     = if ($nmapCmd) { $nmapCmd.Source }
            elseif (Test-Path "C:\Program Files (x86)\Nmap\nmap.exe") { "C:\Program Files (x86)\Nmap\nmap.exe" }
            elseif (Test-Path "C:\Program Files\Nmap\nmap.exe") { "C:\Program Files\Nmap\nmap.exe" }
            else { "" }

if (-not $Wordlist) {
    $Wordlist = Join-Path $PSScriptRoot "wordlists\common.txt"
}

# --- Normalize Target (Domain, IP, or URL) ---
$rawTarget = $Target.Trim()
if ($rawTarget -match '^https?://') {
    $uri = [System.Uri]$rawTarget
    $targetHost = $uri.Host
    $baseUrl = $rawTarget.TrimEnd('/')
} else {
    $targetHost = ($rawTarget -split '/')[0]
    if ($targetHost -match '^([^:]+):(\d+)$') {
        $targetHost = $Matches[1]
        $explicitPort = [int]$Matches[2]
        $scheme = if ($explicitPort -eq 443 -or $explicitPort -eq 8443) { "https" } else { "http" }
        $baseUrl = "${scheme}://${rawTarget}".TrimEnd('/')
    } else {
        $baseUrl = ""
    }
}

$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$safeName = ($targetHost -replace '[^a-zA-Z0-9._-]', '_')
$reportDir = if ($OutputDir) { $OutputDir } else { Join-Path $PSScriptRoot "reports\${timestamp}_${safeName}" }
New-Item -ItemType Directory -Force -Path $reportDir | Out-Null

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Unified Security Scan" -ForegroundColor Cyan
Write-Host " Target Input : $rawTarget" -ForegroundColor Cyan
Write-Host " Host / IP    : $targetHost" -ForegroundColor Cyan
Write-Host " Tools        : $($enabledTools -join ', ')" -ForegroundColor Cyan
Write-Host " Report Dir   : $reportDir" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# Save metadata upfront
$metaObj = @{
    target_input = $rawTarget
    target_host  = $targetHost
    base_url     = $baseUrl
    timestamp    = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    tools        = $enabledTools
    passive_only = [bool]$PassiveOnly
    full_ports   = [bool]$FullPorts
}
$metaObj | ConvertTo-Json | Set-Content (Join-Path $reportDir "scan-meta.json") -Encoding UTF8

# ==============================================================================
# 1. NMAP: Port, Service/Version (-sV) & SSL/TLS Cipher Enumeration
# ==============================================================================
$nmapTxt = Join-Path $reportDir "nmap-scan.txt"
$nmapXml = Join-Path $reportDir "nmap-scan.xml"
$nmapPortsList = @()
$tlsEndpoints = @()

if ((Use-Tool "nmap") -and $nmap) {
    Write-Host "`n[1/7] Running Nmap (Ports, Services/Versions, SSL/TLS & Ciphers)..." -ForegroundColor Yellow
    $nmapArgs = @("-sT", "-sV", "-Pn", "--open", "-T4", "--script", "ssl-enum-ciphers,ssl-cert")
    if ($FullPorts) { $nmapArgs += "-p-" } else { $nmapArgs += @("--top-ports", "1000") }
    $nmapArgs += @("-oN", $nmapTxt, "-oX", $nmapXml, $targetHost)
    & $nmap @nmapArgs

    if (Test-Path $nmapXml) {
        try {
            [xml]$xmlDoc = Get-Content $nmapXml -Raw
            foreach ($p in $xmlDoc.nmaprun.host.ports.port) {
                if ($p.state.state -ne "open") { continue }
                $svcName = $p.service.name
                $tunnel  = $p.service.tunnel
                $nmapPortsList += [PSCustomObject]@{
                    Port    = "$($p.portid)/$($p.protocol)"
                    Service = if ($tunnel -eq "ssl") { "ssl/$svcName" } else { $svcName }
                }
                $sslScript = $p.script | Where-Object { $_.id -eq "ssl-enum-ciphers" }
                if ($tunnel -eq "ssl" -or $svcName -match "https|ssl" -or $sslScript) {
                    $tlsEndpoints += "${targetHost}:$($p.portid)"
                }
            }
        } catch {
            Write-Warning "Could not parse Nmap XML: $_"
        }
    }
} else {
    Write-Host "`n[1/7] Skipping Nmap." -ForegroundColor DarkGray
}

# Resolve BaseUrl if user only supplied domain or IP
if (-not $baseUrl) {
    $httpsPort = ($nmapPortsList | Where-Object { $_.Service -match 'https|ssl/http' } | Select-Object -First 1)
    $httpPort  = ($nmapPortsList | Where-Object { $_.Service -eq 'http' } | Select-Object -First 1)

    if ($httpsPort) {
        $portNum = ($httpsPort.Port -split '/')[0]
        $baseUrl = if ($portNum -eq "443") { "https://$targetHost" } else { "https://${targetHost}:${portNum}" }
    } elseif ($httpPort) {
        $portNum = ($httpPort.Port -split '/')[0]
        $baseUrl = if ($portNum -eq "80") { "http://$targetHost" } else { "http://${targetHost}:${portNum}" }
    } elseif (Test-TcpPort $targetHost 443) {
        $baseUrl = "https://$targetHost"
    } elseif (Test-TcpPort $targetHost 80) {
        $baseUrl = "http://$targetHost"
    } else {
        Write-Warning "No open HTTP/HTTPS web port detected on $targetHost."
    }
}

if ($baseUrl -and $baseUrl -match '^https://([^/:]+)(?::(\d+))?') {
    $tlsPort = if ($Matches[2]) { $Matches[2] } else { "443" }
    $ep = "${targetHost}:${tlsPort}"
    if ($tlsEndpoints -notcontains $ep) { $tlsEndpoints += $ep }
}

# Update scan-meta with resolved baseUrl
$metaObj.base_url = $baseUrl
$metaObj | ConvertTo-Json | Set-Content (Join-Path $reportDir "scan-meta.json") -Encoding UTF8

Write-Host " Resolved Web Target : $(if ($baseUrl) { $baseUrl } else { 'None' })" -ForegroundColor Cyan
Write-Host " TLS Endpoints       : $(if ($tlsEndpoints.Count -gt 0) { $tlsEndpoints -join ', ' } else { 'None' })" -ForegroundColor Cyan

# ==============================================================================
# 2. DIRECTORY DISCOVERY (ffuf)
# ==============================================================================
$ffufJson = Join-Path $reportDir "ffuf-dirs.json"
$discoveredUrls = New-Object System.Collections.Generic.HashSet[string]

if ($baseUrl) {
    $discoveredUrls.Add($baseUrl) | Out-Null

    if ((Use-Tool "ffuf") -and (Test-Path $ffuf) -and (Test-Path $Wordlist)) {
        Write-Host "`n[2/7] Running Directory Discovery (ffuf)..." -ForegroundColor Yellow
        $ffufArgs = @(
            "-u", "$baseUrl/FUZZ",
            "-w", $Wordlist,
            "-mc", "200,204,301,302,307,401,403,405,500",
            "-ac",
            "-t", "40",
            "-timeout", "10",
            "-maxtime", "120",
            "-of", "json",
            "-o", $ffufJson,
            "-s"
        )
        if ($AuthHeader) { $ffufArgs += @("-H", $AuthHeader) }
        & $ffuf @ffufArgs

        if (Test-Path $ffufJson) {
            try {
                $ffufData = Get-Content $ffufJson -Raw | ConvertFrom-Json
                foreach ($r in $ffufData.results) {
                    if (Test-HostMatches $r.url $targetHost) {
                        $discoveredUrls.Add($r.url) | Out-Null
                    }
                }
            } catch {}
        }
    } else {
        Write-Host "`n[2/7] Skipping ffuf." -ForegroundColor DarkGray
    }

# ==============================================================================
# 3. DOMAIN-SCOPED WEB CRAWLING (Katana)
# ==============================================================================
    $katanaOut = Join-Path $reportDir "katana-urls.txt"
    $allUrlsFile = Join-Path $reportDir "all-urls.txt"
    $nucleiTargetsFile = Join-Path $reportDir "nuclei-endpoints.txt"

    if ((Use-Tool "katana") -and (Test-Path $katana)) {
        Write-Host "`n[3/7] Crawling Target Domain with Katana (strictly scoped to $targetHost)..." -ForegroundColor Yellow
        $katanaArgs = @(
            "-u", $baseUrl,
            "-fs", "dn",
            "-d", "2",
            "-c", "10",
            "-rl", "30",
            "-timeout", "10",
            "-ef", "css,png,jpg,jpeg,gif,svg,woff,woff2,ttf,eot,ico,webp,mp4,mp3,pdf,zip",
            "-silent",
            "-o", $katanaOut
        )
        if ($AuthHeader) { $katanaArgs += @("-H", $AuthHeader) }
        & $katana @katanaArgs

        if (Test-Path $katanaOut) {
            foreach ($line in (Get-Content $katanaOut)) {
                $u = $line.Trim()
                if ($u -and (Test-HostMatches $u $targetHost)) {
                    $discoveredUrls.Add($u) | Out-Null
                }
            }
        }
    } else {
        Write-Host "`n[3/7] Skipping Katana." -ForegroundColor DarkGray
    }

    $sortedUrls = $discoveredUrls | Sort-Object
    $sortedUrls | Set-Content $allUrlsFile -Encoding UTF8
    # Cap endpoint list for Nuclei DAST/fuzz checks so scans complete reliably
    $sortedUrls | Select-Object -First 80 | Set-Content $nucleiTargetsFile -Encoding UTF8
} else {
    Write-Host "`n[2/7] & [3/7] Skipping ffuf and Katana (no web URL)." -ForegroundColor DarkGray
}

# ==============================================================================
# 4. NUCLEI (SSL/TLS + Strictly Target-Scoped Web/CVE Checks)
# ==============================================================================
$nucleiSslJson = Join-Path $reportDir "nuclei-ssl.jsonl"
$nucleiWebJson = Join-Path $reportDir "nuclei-web.jsonl"
$nucleiDastJson = Join-Path $reportDir "nuclei-dast.jsonl"

if ((Use-Tool "nuclei") -and (Test-Path $nuclei)) {
    if ($tlsEndpoints.Count -gt 0) {
        Write-Host "`n[4/7] Running Nuclei SSL/TLS Checks..." -ForegroundColor Yellow
        $tlsTargetFile = Join-Path $reportDir "tls-targets.txt"
        $tlsEndpoints | Set-Content $tlsTargetFile -Encoding UTF8
        & $nuclei -duc -nc -l $tlsTargetFile -t "ssl/" -jsonl -o $nucleiSslJson
    }

    if ($baseUrl) {
        Write-Host "`n[4b/7] Running Nuclei Web/CVE/Misconfiguration Scan on $baseUrl..." -ForegroundColor Yellow
        $nucleiArgs = @("-duc", "-nc", "-u", $baseUrl, "-severity", "critical,high,medium,low", "-rl", "50", "-timeout", "10", "-jsonl", "-o", $nucleiWebJson)
        if ($AuthHeader) { $nucleiArgs += @("-H", $AuthHeader) }
        & $nuclei @nucleiArgs

        if ((Test-Path $nucleiTargetsFile) -and ((Get-Item $nucleiTargetsFile).Length -gt 0)) {
            Write-Host "`n[4c/7] Running Nuclei Exposure/DAST Scan on Scoped Endpoints..." -ForegroundColor Yellow
            $dastArgs = @("-duc", "-nc", "-l", $nucleiTargetsFile, "-tags", "exposures,misconfiguration,cves,tech", "-severity", "critical,high,medium,low", "-rl", "50", "-timeout", "10", "-jsonl", "-o", $nucleiDastJson)
            if ($AuthHeader) { $dastArgs += @("-H", $AuthHeader) }
            & $nuclei @dastArgs
            if (Test-Path $nucleiDastJson) {
                Get-Content $nucleiDastJson | Add-Content $nucleiWebJson -Encoding UTF8
            }
        }
    }

    if ($OpenApiFile -and (Test-Path $OpenApiFile)) {
        Write-Host "`n[4d/7] Running Nuclei OpenAPI Checks..." -ForegroundColor Yellow
        $nucleiApiJson = Join-Path $reportDir "nuclei-api.jsonl"
        $nucleiApiArgs = @("-duc", "-nc", "-l", $OpenApiFile, "-im", "openapi", "-severity", "critical,high,medium,low", "-jsonl", "-o", $nucleiApiJson)
        if ($AuthHeader) { $nucleiApiArgs += @("-H", $AuthHeader) }
        & $nuclei @nucleiApiArgs
    }
} else {
    Write-Host "`n[4/7] Skipping Nuclei." -ForegroundColor DarkGray
}

# ==============================================================================
# 5. OWASP ZAP (Automation Framework)
# ==============================================================================
if ((Use-Tool "zap") -and $baseUrl -and (Test-Path $zapCli)) {
    Write-Host "`n[5/7] Running OWASP ZAP..." -ForegroundColor Yellow
    $zapPlanPath = Join-Path $reportDir "zap-plan.yaml"
    $escapedReportDir = $reportDir.Replace("\", "\\")
    $activeJob = if ($PassiveOnly) { "" } else {
@"
  - type: "activeScan"
    parameters:
      maxRuleDurationInMins: 5
      maxScanDurationInMins: 15
      threadPerHost: 4
"@
    }

    $apiJob = ""
    if ($OpenApiFile -and (Test-Path $OpenApiFile)) {
        $escapedSpec = (Resolve-Path $OpenApiFile).Path.Replace("\", "\\")
        $apiJob = @"
  - type: "openapi"
    parameters:
      apiFile: "$escapedSpec"
      targetUrl: "$baseUrl"
"@
    }

    $zapPlan = @"
env:
  contexts:
    - name: "TargetContext"
      urls:
        - "$baseUrl"
      excludePaths:
        - ".*logout.*"
        - ".*signout.*"
  parameters:
    failOnError: false
    failOnWarning: false
    progressToStdout: true
jobs:
  - type: "spider"
    parameters:
      maxDuration: 5
      maxDepth: 5
$apiJob
  - type: "passiveScan-wait"
    parameters:
      maxDuration: 10
$activeJob
  - type: "report"
    parameters:
      template: "traditional-html"
      reportDir: "$escapedReportDir"
      reportFile: "zap-report.html"
  - type: "report"
    parameters:
      template: "traditional-json"
      reportDir: "$escapedReportDir"
      reportFile: "zap-report.json"
"@
    Set-Content -Path $zapPlanPath -Value $zapPlan -Encoding UTF8
    & $zapCli -cmd -autorun $zapPlanPath
} else {
    Write-Host "`n[5/7] Skipping OWASP ZAP." -ForegroundColor DarkGray
}

# ==============================================================================
# 6. NIKTO (if installed on system)
# ==============================================================================
if ((Use-Tool "nikto") -and $baseUrl -and $nikto) {
    Write-Host "`n[6/7] Running Nikto..." -ForegroundColor Yellow
    $niktoJson = Join-Path $reportDir "nikto-report.json"
    $niktoTxt  = Join-Path $reportDir "nikto-report.txt"
    & $nikto -h $baseUrl -Format json -output $niktoJson -maxtime 180s | Tee-Object -FilePath $niktoTxt
} else {
    Write-Host "`n[6/7] Skipping Nikto (not installed or disabled)." -ForegroundColor DarkGray
}

# ==============================================================================
# 7. OWASP OFFAT (OpenAPI Security Scan)
# ==============================================================================
if ((Use-Tool "offat") -and $OpenApiFile -and (Test-Path $OpenApiFile) -and (Test-Path $offat)) {
    Write-Host "`n[7/7] Running OWASP OFFAT OpenAPI Security Tests..." -ForegroundColor Yellow
    $offatHtml = Join-Path $reportDir "offat-report.html"
    $offatJson = Join-Path $reportDir "offat-report.json"
    $offatHtmlArgs = @("-f", $OpenApiFile, "-o", $offatHtml, "-of", "html")
    $offatJsonArgs = @("-f", $OpenApiFile, "-o", $offatJson, "-of", "json")
    if ($AuthHeader) {
        $offatHtmlArgs += @("-H", $AuthHeader)
        $offatJsonArgs += @("-H", $AuthHeader)
    }
    & $offat @offatHtmlArgs
    & $offat @offatJsonArgs
} else {
    Write-Host "`n[7/7] Skipping OFFAT." -ForegroundColor DarkGray
}

# ==============================================================================
# 8. GENERATE SEPARATE WORD (.docx) REPORTS + EXECUTIVE SUMMARY
# ==============================================================================
Write-Host "`n[Report Builder] Generating separate Word (.docx) reports..." -ForegroundColor Cyan
$reportBuilder = Join-Path $PSScriptRoot "report_builder.py"
if (Test-Path $reportBuilder) {
    & python $reportBuilder $reportDir $targetHost
}

Write-Host "`n============================================================" -ForegroundColor Green
Write-Host " All Selected Scans & Word Reports Complete!" -ForegroundColor Green
Write-Host " Folder : $reportDir" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
