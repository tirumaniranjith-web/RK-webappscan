<#
.SYNOPSIS
    RK-webscans Unified Security Scanner:
    - Nmap (Open Ports, Services/Versions, HTTP Methods, SSL/TLS & Ciphers)
    - Directory Discovery & Admin/Auth Forced Browsing (ffuf: common + admin/auth paths)
    - Domain-Scoped Web Crawling (Katana)
    - Deep Web Audit: Server Headers, Software Versions, WordPress + Plugins,
      JS Secrets & API Endpoints, and Visual Screenshots
    - Nuclei (SSL/TLS + Tech/Versions + Web/CVEs + WordPress)
    - OWASP ZAP (Blackbox or Greybox Authenticated via Replacer)
    - Nikto (if installed) & OWASP OFFAT (OpenAPI)
    - Separate per-tool Word (.docx) reports with embedded screenshots
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [Alias("TargetUrl")]
    [string]$Target,

    [string]$Tools = "nmap,ffuf,katana,webaudit,nuclei,zap,wapiti,nikto,offat",

    [string]$OpenApiFile = "",

    [string]$BurpProxy = "",

    [string]$BurpReportFile = "",

    [ValidateSet("none", "header", "cookie", "form")]
    [string]$AuthMode = "none",

    [string]$AuthHeader = "",
    [string]$LoginUrl = "",
    [string]$Username = "",
    [string]$Password = "",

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
        $hBase = $h -replace '^www\.', ''
        $eBase = $e -replace '^www\.', ''
        return ($h -eq $e -or $h.EndsWith(".$e") -or $hBase -eq $eBase)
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

$wapitiCmd = Get-Command wapiti -ErrorAction SilentlyContinue
$wapiti    = if ($wapitiCmd) { $wapitiCmd.Source } elseif (Test-Path "$env:APPDATA\Python\Python314\Scripts\wapiti.exe") { "$env:APPDATA\Python\Python314\Scripts\wapiti.exe" } else { "" }

function Get-FreeTcpPort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $p = $listener.LocalEndpoint.Port
    $listener.Stop()
    return $p
}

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
$adminWordlist = Join-Path $PSScriptRoot "wordlists\admin-auth-paths.txt"
$browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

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
Write-Host " RK-webscans Unified Security Scanner" -ForegroundColor Cyan
Write-Host " Target Input : $rawTarget" -ForegroundColor Cyan
Write-Host " Host / IP    : $targetHost" -ForegroundColor Cyan
Write-Host " Auth Mode    : $AuthMode" -ForegroundColor Cyan
Write-Host " Tools        : $($enabledTools -join ', ')" -ForegroundColor Cyan
Write-Host " Report Dir   : $reportDir" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# --- Greybox Authentication Resolution (secrets kept in memory only) ---
$activeAuthHeaders = @()
$authStatusMsg = "Unauthenticated (Blackbox)"

if ($AuthMode -eq "header" -and $AuthHeader) {
    $activeAuthHeaders += $AuthHeader.Trim()
    $authStatusMsg = "Authenticated (Custom Header)"
} elseif ($AuthMode -eq "cookie" -and $AuthHeader) {
    $hdr = if ($AuthHeader -match '^\s*Cookie\s*:') { $AuthHeader.Trim() } else { "Cookie: $($AuthHeader.Trim())" }
    $activeAuthHeaders += $hdr
    $authStatusMsg = "Authenticated (Session Cookie)"
} elseif ($AuthMode -eq "form" -and $LoginUrl -and $Username -and $Password) {
    Write-Host "`n[Greybox Auth] Authenticating via form login at $LoginUrl..." -ForegroundColor Yellow
    $authHelper = Join-Path $PSScriptRoot "modules\greybox_auth.py"
    $loginOut = & python $authHelper --login-url $LoginUrl --username $Username --password $Password 2>$null
    try {
        $loginJson = $loginOut | ConvertFrom-Json
        if ($loginJson.success -and $loginJson.headers.Count -gt 0) {
            $activeAuthHeaders = @($loginJson.headers)
            $authStatusMsg = "Authenticated (Greybox Form Login OK -> $($loginJson.final_url))"
            Write-Host " Greybox login succeeded!" -ForegroundColor Green
        } else {
            $authStatusMsg = "Greybox Form Login Failed (HTTP $($loginJson.status_code)); continuing unauthenticated"
            Write-Warning $authStatusMsg
        }
    } catch {
        $authStatusMsg = "Greybox Form Login Error; continuing unauthenticated"
        Write-Warning $authStatusMsg
    }
} elseif ($AuthHeader) {
    $activeAuthHeaders += $AuthHeader.Trim()
    $authStatusMsg = "Authenticated (Header)"
}

# Clear sensitive password variable immediately after login
$Password = ""

$metaObj = @{
    target_input = $rawTarget
    target_host  = $targetHost
    base_url     = $baseUrl
    timestamp    = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    tools        = $enabledTools
    passive_only = [bool]$PassiveOnly
    full_ports   = [bool]$FullPorts
    auth_mode    = $AuthMode
    auth_status  = $authStatusMsg
}
$metaObj | ConvertTo-Json | Set-Content (Join-Path $reportDir "scan-meta.json") -Encoding UTF8

$reportBuilder = Join-Path $PSScriptRoot "report_builder.py"
function Update-LiveReports {
    if (Test-Path $reportBuilder) {
        & python $reportBuilder $reportDir $targetHost 2>$null | Out-Null
    }
}

# ==============================================================================
# 1. NMAP: Ports, Services/Versions (-sV), HTTP Methods, SSL/TLS & Ciphers
# ==============================================================================
$nmapTxt = Join-Path $reportDir "nmap-scan.txt"
$nmapXml = Join-Path $reportDir "nmap-scan.xml"
$nmapPortsList = @()
$tlsEndpoints = @()

if ((Use-Tool "nmap") -and $nmap) {
    Write-Host "`n[1/8] Running Nmap (Ports, Services/Versions, HTTP Methods, SSL/TLS & Ciphers)..." -ForegroundColor Yellow
    $nmapArgs = @("-sT", "-sV", "-Pn", "--open", "-T4", "--script", "ssl-enum-ciphers,ssl-cert,http-methods,http-title,http-server-header")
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
    Update-LiveReports
} else {
    Write-Host "`n[1/8] Skipping Nmap." -ForegroundColor DarkGray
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
    }
}

$webAuditScript = Join-Path $PSScriptRoot "modules\web_audit.py"
if ($baseUrl -and (Test-Path $webAuditScript)) {
    $resolveArgs = @("--report-dir", $reportDir, "--target-host", $targetHost, "--base-url", $baseUrl, "--resolve-only")
    foreach ($ah in $activeAuthHeaders) { $resolveArgs += @("--auth-header", $ah) }
    $resolvedCanonical = (& python $webAuditScript @resolveArgs 2>$null | Select-Object -Last 1).Trim()
    if ($resolvedCanonical -match '^https?://') {
        $baseUrl = $resolvedCanonical
        $targetHost = ([System.Uri]$baseUrl).Host
    }
}

if ($baseUrl -and $baseUrl -match '^https://([^/:]+)(?::(\d+))?') {
    $tlsPort = if ($Matches[2]) { $Matches[2] } else { "443" }
    $ep = "${targetHost}:${tlsPort}"
    if ($tlsEndpoints -notcontains $ep) { $tlsEndpoints += $ep }
}

$metaObj.base_url = $baseUrl
$metaObj.target_host = $targetHost
$metaObj | ConvertTo-Json | Set-Content (Join-Path $reportDir "scan-meta.json") -Encoding UTF8

$reportBuilder = Join-Path $PSScriptRoot "report_builder.py"
function Update-LiveReports {
    if (Test-Path $reportBuilder) {
        & python $reportBuilder $reportDir $targetHost 2>$null | Out-Null
    }
}

Write-Host " Resolved Web Target : $(if ($baseUrl) { $baseUrl } else { 'None' })" -ForegroundColor Cyan
Write-Host " TLS Endpoints       : $(if ($tlsEndpoints.Count -gt 0) { $tlsEndpoints -join ', ' } else { 'None' })" -ForegroundColor Cyan

# ==============================================================================
# 2. DIRECTORY DISCOVERY & ADMIN FORCED BROWSING (ffuf)
# ==============================================================================
$ffufJson = Join-Path $reportDir "ffuf-dirs.json"
$discoveredUrls = New-Object System.Collections.Generic.HashSet[string]

if ($baseUrl) {
    $discoveredUrls.Add($baseUrl) | Out-Null

    if ((Use-Tool "ffuf") -and (Test-Path $ffuf)) {
        Write-Host "`n[2/8] Running Directory & Admin Forced-Browsing Scan (ffuf)..." -ForegroundColor Yellow

        # Combine common.txt + admin-auth-paths.txt into one deduplicated temp wordlist
        $mergedWl = Join-Path $reportDir "merged-wordlist.txt"
        $wlLines = New-Object System.Collections.Generic.HashSet[string]
        foreach ($wf in @($adminWordlist, $Wordlist)) {
            if ($wf -and (Test-Path $wf)) {
                foreach ($line in (Get-Content $wf)) {
                    $w = $line.Trim().TrimStart('/')
                    if ($w -and -not $w.StartsWith("#")) { $wlLines.Add($w) | Out-Null }
                }
            }
        }
        $wlLines | Set-Content $mergedWl -Encoding UTF8

        $ffufArgs = @(
            "-u", "$baseUrl/FUZZ",
            "-w", $mergedWl,
            "-mc", "200,201,204,301,302,303,307,308,401,403,405,500",
            "-H", "User-Agent: $browserUA",
            "-t", "25",
            "-rate", "40",
            "-timeout", "10",
            "-maxtime", "150",
            "-of", "json",
            "-o", $ffufJson,
            "-s"
        )
        foreach ($ah in $activeAuthHeaders) { $ffufArgs += @("-H", $ah) }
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
        Remove-Item $mergedWl -Force -ErrorAction SilentlyContinue
        Update-LiveReports
    } else {
        Write-Host "`n[2/8] Skipping ffuf." -ForegroundColor DarkGray
    }

# ==============================================================================
# 3. DOMAIN-SCOPED WEB CRAWLING (Katana — keeps .js for JS analyzer)
# ==============================================================================
    $katanaOut = Join-Path $reportDir "katana-urls.txt"
    $allUrlsFile = Join-Path $reportDir "all-urls.txt"
    $nucleiTargetsFile = Join-Path $reportDir "nuclei-endpoints.txt"

    if ((Use-Tool "katana") -and (Test-Path $katana)) {
        Write-Host "`n[3/8] Crawling Target Domain with Katana (scoped to $targetHost)..." -ForegroundColor Yellow
        $katanaArgs = @(
            "-u", $baseUrl,
            "-fs", "dn",
            "-d", "2",
            "-c", "10",
            "-rl", "30",
            "-timeout", "10",
            "-H", "User-Agent: $browserUA",
            "-ef", "css,png,jpg,jpeg,gif,svg,woff,woff2,ttf,eot,ico,webp,mp4,mp3,pdf,zip",
            "-silent",
            "-o", $katanaOut
        )
        foreach ($ah in $activeAuthHeaders) { $katanaArgs += @("-H", $ah) }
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
        Write-Host "`n[3/8] Skipping Katana." -ForegroundColor DarkGray
    }

    $sortedUrls = $discoveredUrls | Sort-Object
    $sortedUrls | Set-Content $allUrlsFile -Encoding UTF8

# ==============================================================================
# 4. DEEP WEB AUDIT: Headers, Versions, WordPress, JS Secrets, APIs & Screenshots
# ==============================================================================
    $wpDetected = $false
    if ((Use-Tool "webaudit") -and (Test-Path $webAuditScript)) {
        Write-Host "`n[4/8] Running Web Audit (Headers, Software Versions, WordPress, JS Secrets, APIs & Screenshots)..." -ForegroundColor Yellow
        $auditArgs = @("--report-dir", $reportDir, "--target-host", $targetHost, "--base-url", $baseUrl)
        foreach ($ah in $activeAuthHeaders) { $auditArgs += @("--auth-header", $ah) }
        & python $webAuditScript @auditArgs

        $webAuditJsonPath = Join-Path $reportDir "web-audit.json"
        if (Test-Path $webAuditJsonPath) {
            try {
                $wa = Get-Content $webAuditJsonPath -Raw | ConvertFrom-Json
                if ($wa.wordpress.detected) { $wpDetected = $true }
                foreach ($ep in $wa.api_endpoints) {
                    if ($ep -and (Test-HostMatches $ep $targetHost)) {
                        $discoveredUrls.Add($ep) | Out-Null
                    }
                }
            } catch {}
        }
        $discoveredUrls | Sort-Object | Set-Content $allUrlsFile -Encoding UTF8
        Update-LiveReports
    } else {
        Write-Host "`n[4/8] Skipping Web Audit module." -ForegroundColor DarkGray
    }

    ($discoveredUrls | Sort-Object | Select-Object -First 80) | Set-Content $nucleiTargetsFile -Encoding UTF8
} else {
    Write-Host "`n[2/8]..[4/8] Skipping Web checks (no web URL). Generating Nmap screenshots..." -ForegroundColor DarkGray
    if ((Use-Tool "webaudit") -and (Test-Path $webAuditScript)) {
        & python $webAuditScript --report-dir $reportDir --target-host $targetHost
        Update-LiveReports
    }
}

# ==============================================================================
# 5. NUCLEI (SSL/TLS + Tech/Versions + Target-Scoped Web/CVEs + WordPress)
# ==============================================================================
$nucleiSslJson = Join-Path $reportDir "nuclei-ssl.jsonl"
$nucleiWebJson = Join-Path $reportDir "nuclei-web.jsonl"
$nucleiDastJson = Join-Path $reportDir "nuclei-dast.jsonl"
$nucleiWpJson   = Join-Path $reportDir "nuclei-wp.jsonl"

if ((Use-Tool "nuclei") -and (Test-Path $nuclei)) {
    if ($tlsEndpoints.Count -gt 0) {
        Write-Host "`n[5/8] Running Nuclei SSL/TLS Checks..." -ForegroundColor Yellow
        $tlsTargetFile = Join-Path $reportDir "tls-targets.txt"
        $tlsEndpoints | Set-Content $tlsTargetFile -Encoding UTF8
        & $nuclei -duc -nc -l $tlsTargetFile -t "ssl/" -jsonl -o $nucleiSslJson
    }

    if ($baseUrl) {
        Write-Host "`n[5b/8] Running Nuclei Web, Tech & CVE Scan on $baseUrl..." -ForegroundColor Yellow
        $nucleiArgs = @(
            "-duc", "-nc", "-u", $baseUrl,
            "-tags", "cves,exposures,misconfiguration,tech,exposed-panels,takeovers,tokens,default-logins",
            "-severity", "critical,high,medium,low,info",
            "-rl", "50", "-timeout", "10",
            "-jsonl", "-o", $nucleiWebJson
        )
        foreach ($ah in $activeAuthHeaders) { $nucleiArgs += @("-H", $ah) }
        & $nuclei @nucleiArgs

        if ($wpDetected) {
            Write-Host "`n[5c/8] WordPress detected — running dedicated WordPress & Plugin Nuclei scan..." -ForegroundColor Yellow
            $wpArgs = @("-duc", "-nc", "-u", $baseUrl, "-tags", "wordpress,wp-plugin", "-severity", "critical,high,medium,low,info", "-rl", "40", "-jsonl", "-o", $nucleiWpJson)
            foreach ($ah in $activeAuthHeaders) { $wpArgs += @("-H", $ah) }
            & $nuclei @wpArgs
        }

        if ((Test-Path $nucleiTargetsFile) -and ((Get-Item $nucleiTargetsFile).Length -gt 0)) {
            Write-Host "`n[5d/9] Running Nuclei Exposure Scan on Scoped Endpoints..." -ForegroundColor Yellow
            $dastArgs = @("-duc", "-nc", "-l", $nucleiTargetsFile, "-tags", "exposures,misconfiguration,cves,tech", "-severity", "critical,high,medium,low", "-rl", "50", "-timeout", "10", "-jsonl", "-o", $nucleiDastJson)
            foreach ($ah in $activeAuthHeaders) { $dastArgs += @("-H", $ah) }
            if ($BurpProxy) { $dastArgs += @("-proxy", $BurpProxy) }
            & $nuclei @dastArgs
            if (Test-Path $nucleiDastJson) {
                Get-Content $nucleiDastJson | Add-Content $nucleiWebJson -Encoding UTF8
            }
            if (-not $PassiveOnly) {
                $nucleiFuzzJson = Join-Path $reportDir "nuclei-fuzz.jsonl"
                Write-Host "`n[5e/9] Running Nuclei DAST Fuzzing Templates (-dast)..." -ForegroundColor Yellow
                $fuzzArgs = @("-duc", "-nc", "-l", $nucleiTargetsFile, "-dast", "-severity", "critical,high,medium,low", "-rl", "40", "-timeout", "10", "-jsonl", "-o", $nucleiFuzzJson)
                foreach ($ah in $activeAuthHeaders) { $fuzzArgs += @("-H", $ah) }
                if ($BurpProxy) { $fuzzArgs += @("-proxy", $BurpProxy) }
                & $nuclei @fuzzArgs
                if (Test-Path $nucleiFuzzJson) {
                    Get-Content $nucleiFuzzJson | Add-Content $nucleiWebJson -Encoding UTF8
                }
            }
        }
    }

    if ($OpenApiFile -and (Test-Path $OpenApiFile)) {
        Write-Host "`n[5e/8] Running Nuclei OpenAPI Checks..." -ForegroundColor Yellow
        $nucleiApiJson = Join-Path $reportDir "nuclei-api.jsonl"
        $nucleiApiArgs = @("-duc", "-nc", "-l", $OpenApiFile, "-im", "openapi", "-severity", "critical,high,medium,low", "-jsonl", "-o", $nucleiApiJson)
        foreach ($ah in $activeAuthHeaders) { $nucleiApiArgs += @("-H", $ah) }
        & $nuclei @nucleiApiArgs
    }
    Update-LiveReports
} else {
    Write-Host "`n[5/8] Skipping Nuclei." -ForegroundColor DarkGray
}

# ==============================================================================
# 6. OWASP ZAP (Dynamic Free Port + URL Import + Spider + AJAX Spider + Active)
# ==============================================================================
if ((Use-Tool "zap") -and $baseUrl -and (Test-Path $zapCli)) {
    $zapPort = Get-FreeTcpPort
    Write-Host "`n[6/9] Running OWASP ZAP Deep Scan on free local port $zapPort..." -ForegroundColor Yellow
    $zapPlanPath = Join-Path $reportDir "zap-plan.yaml"
    $escapedReportDir = $reportDir.Replace("\", "\\")
    $activeJob = if ($PassiveOnly) { "" } else {
@"
  - type: "activeScan"
    parameters:
      context: "TargetContext"
      maxRuleDurationInMins: 5
      maxScanDurationInMins: 20
      threadPerHost: 4
      handleAntiCSRFTokens: true
"@
    }

    $importJob = ""
    if ($allUrlsFile -and (Test-Path $allUrlsFile) -and ((Get-Item $allUrlsFile).Length -gt 0)) {
        $escapedUrlsFile = (Resolve-Path $allUrlsFile).Path.Replace("\", "\\")
        $importJob = @"
  - type: "import"
    parameters:
      type: "url"
      fileName: "$escapedUrlsFile"
"@
    }

    $replacerJob = ""
    if ($activeAuthHeaders.Count -gt 0) {
        $rulesYaml = ""
        $idx = 1
        foreach ($ah in $activeAuthHeaders) {
            if ($ah -match '^([^:]+):(.*)$') {
                $hName = $Matches[1].Trim()
                $hVal  = $Matches[2].Trim().Replace('"', '\"')
                $rulesYaml += @"
        - description: "GreyboxAuth$idx"
          url: ".*"
          matchType: "REQ_HEADER"
          matchString: "$hName"
          replacement: "$hVal"
          initiators: [1, 2, 3, 6, 7, 10]
"@
                $idx++
            }
        }
        if ($rulesYaml) {
            $replacerJob = @"
  - type: "replacer"
    parameters:
      deleteAllRules: true
    rules:
$rulesYaml
"@
        }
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
$replacerJob
$importJob
  - type: "spider"
    parameters:
      context: "TargetContext"
      maxDuration: 8
      maxDepth: 5
  - type: "spiderAjax"
    parameters:
      context: "TargetContext"
      browserId: "chrome-headless"
      maxDuration: 8
      maxCrawlDepth: 5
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
    & $zapCli -cmd -port $zapPort -autorun $zapPlanPath
    Update-LiveReports
} else {
    Write-Host "`n[6/9] Skipping OWASP ZAP." -ForegroundColor DarkGray
}

# ==============================================================================
# 7. WAPITI3 (Automated Web Application Vulnerability Scanner)
# ==============================================================================
if ((Use-Tool "wapiti") -and $baseUrl -and $wapiti) {
    Write-Host "`n[7/9] Running Wapiti Web Application Scanner..." -ForegroundColor Yellow
    $wapitiJson = Join-Path $reportDir "wapiti-report.json"
    $wapitiArgs = @(
        "-u", $baseUrl,
        "--scope", "domain",
        "-d", "3",
        "--max-scan-time", "180",
        "--max-attack-time", "60",
        "--flush-session",
        "--no-bugreport",
        "-A", $browserUA,
        "-f", "json",
        "-o", $wapitiJson
    )
    if ($PassiveOnly) {
        $wapitiArgs += @("-m", "http_headers,cookieflags,csp,backup,htaccess")
    } else {
        $wapitiArgs += @("-m", "xss,sql,exec,file,ssrf,redirect,crlf,backup,htaccess,http_headers,cookieflags,csp,xxe")
    }
    if ($OpenApiFile -and (Test-Path $OpenApiFile)) {
        $wapitiArgs += @("--swagger", $OpenApiFile)
    }
    if ($BurpProxy) {
        $wapitiArgs += @("-p", $BurpProxy)
    }
    foreach ($ah in $activeAuthHeaders) {
        $wapitiArgs += @("-H", $ah)
    }
    & $wapiti @wapitiArgs
    Update-LiveReports
} else {
    Write-Host "`n[7/9] Skipping Wapiti." -ForegroundColor DarkGray
}

if ($BurpReportFile -and (Test-Path $BurpReportFile)) {
    Copy-Item $BurpReportFile (Join-Path $reportDir "burp-report.xml") -Force
}

# ==============================================================================
# 7. NIKTO (if installed on system)
# ==============================================================================
if ((Use-Tool "nikto") -and $baseUrl -and $nikto) {
    Write-Host "`n[7/8] Running Nikto..." -ForegroundColor Yellow
    $niktoJson = Join-Path $reportDir "nikto-report.json"
    $niktoTxt  = Join-Path $reportDir "nikto-report.txt"
    & $nikto -h $baseUrl -Format json -output $niktoJson -maxtime 180s | Tee-Object -FilePath $niktoTxt
} else {
    Write-Host "`n[7/8] Skipping Nikto (not installed; built-in Web Server/Header Audit covers header & method checks)." -ForegroundColor DarkGray
}

# ==============================================================================
# 8. OWASP OFFAT (OpenAPI Security Scan)
# ==============================================================================
if ((Use-Tool "offat") -and $OpenApiFile -and (Test-Path $OpenApiFile) -and (Test-Path $offat)) {
    Write-Host "`n[8/8] Running OWASP OFFAT OpenAPI Security Tests..." -ForegroundColor Yellow
    $offatHtml = Join-Path $reportDir "offat-report.html"
    $offatJson = Join-Path $reportDir "offat-report.json"
    $offatHtmlArgs = @("-f", $OpenApiFile, "-o", $offatHtml, "-of", "html")
    $offatJsonArgs = @("-f", $OpenApiFile, "-o", $offatJson, "-of", "json")
    foreach ($ah in $activeAuthHeaders) {
        $offatHtmlArgs += @("-H", $ah)
        $offatJsonArgs += @("-H", $ah)
    }
    & $offat @offatHtmlArgs
    & $offat @offatJsonArgs
} else {
    Write-Host "`n[8/8] Skipping OFFAT." -ForegroundColor DarkGray
}

# ==============================================================================
# 9. GENERATE SEPARATE WORD (.docx) REPORTS WITH EMBEDDED SCREENSHOTS
# ==============================================================================
Write-Host "`n[Report Builder] Finalizing separate Word (.docx) reports..." -ForegroundColor Cyan
if (Test-Path $reportBuilder) {
    & python $reportBuilder $reportDir $targetHost
}

Write-Host "`n============================================================" -ForegroundColor Green
Write-Host " RK-webscans Complete!" -ForegroundColor Green
Write-Host " Folder : $reportDir" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
