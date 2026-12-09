<#
.SYNOPSIS
    Unified Security Scanner: Nmap (Ports, Services/Versions, SSL/TLS & Ciphers)
    + Directory Discovery (ffuf + Katana) + Nuclei (SSL + Web/CVEs)
    + OWASP ZAP + OWASP OFFAT (OpenAPI), consolidated into one summary report.

.PARAMETER Target
    Domain, IP address, or full URL of an authorized target (e.g., "example.com", "192.168.1.10", or "http://localhost:3000").
    (-TargetUrl is supported as an alias.)

.PARAMETER OpenApiFile
    Optional path to an OpenAPI/Swagger file to enable ZAP OpenAPI, Nuclei OpenAPI, and OFFAT API scanning.

.PARAMETER AuthHeader
    Optional HTTP header for authenticated scans (e.g., "Authorization: Bearer YOUR_TOKEN").

.PARAMETER Wordlist
    Optional path to a custom directory wordlist. Defaults to C:\Users\Admin\SecurityScanner\wordlists\common.txt.

.PARAMETER FullPorts
    Scan all 65,535 TCP ports in Nmap instead of the default top 1,000 ports.

.PARAMETER PassiveOnly
    Skip OWASP ZAP active fuzzing payloads (runs passive ZAP checks only).

.EXAMPLE
    .\run-scan.ps1 -Target "staging.example.com"
.EXAMPLE
    .\run-scan.ps1 -Target "192.168.1.25" -FullPorts
.EXAMPLE
    .\run-scan.ps1 -Target "http://localhost:3000" -OpenApiFile ".\openapi.yaml" -AuthHeader "Authorization: Bearer TOKEN"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [Alias("TargetUrl")]
    [string]$Target,

    [string]$OpenApiFile = "",

    [string]$AuthHeader = "",

    [string]$Wordlist = "",

    [switch]$FullPorts,

    [switch]$PassiveOnly
)

$ErrorActionPreference = "Continue"

function HtmlEncode([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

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

# --- Tool Paths ---
$toolsDir = "$env:LOCALAPPDATA\Programs\SecurityTools"
$katana   = Join-Path $toolsDir "katana.exe"
$nuclei   = Join-Path $toolsDir "nuclei.exe"
$ffuf     = Join-Path $toolsDir "ffuf.exe"
$zapCli   = Join-Path $toolsDir "zap-cli.cmd"
$offatCmd = Get-Command offat -ErrorAction SilentlyContinue
$offat    = if ($offatCmd) { $offatCmd.Source } else { "$env:APPDATA\Python\Python314\Scripts\offat.exe" }

$nmapCmd = Get-Command nmap -ErrorAction SilentlyContinue
$nmap = if ($nmapCmd) { $nmapCmd.Source }
        elseif (Test-Path "C:\Program Files (x86)\Nmap\nmap.exe") { "C:\Program Files (x86)\Nmap\nmap.exe" }
        elseif (Test-Path "C:\Program Files\Nmap\nmap.exe") { "C:\Program Files\Nmap\nmap.exe" }
        else { "" }

if (-not $Wordlist) {
    $Wordlist = Join-Path $PSScriptRoot "wordlists\common.txt"
}

# --- Normalize Target (Domain, IP, or URL) ---
$rawTarget = $Target.Trim()
$explicitUrl = $false
if ($rawTarget -match '^https?://') {
    $explicitUrl = $true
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
        $explicitUrl = $true
    } else {
        $baseUrl = ""
    }
}

$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$safeName = ($targetHost -replace '[^a-zA-Z0-9._-]', '_')
$reportDir = Join-Path $PSScriptRoot "reports\${timestamp}_${safeName}"
New-Item -ItemType Directory -Force -Path $reportDir | Out-Null

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Unified Security Scan" -ForegroundColor Cyan
Write-Host " Target Input : $rawTarget" -ForegroundColor Cyan
Write-Host " Host / IP    : $targetHost" -ForegroundColor Cyan
Write-Host " Report Dir   : $reportDir" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# ==============================================================================
# 1. NMAP: Port, Service/Version (-sV) & SSL/TLS Cipher Enumeration
# ==============================================================================
$nmapTxt = Join-Path $reportDir "nmap-scan.txt"
$nmapXml = Join-Path $reportDir "nmap-scan.xml"
$nmapPortsList = @()
$tlsEndpoints = @()
$cipherRows = @()

if ($nmap) {
    Write-Host "`n[1/6] Running Nmap (Ports, Services/Versions, SSL/TLS & Ciphers)..." -ForegroundColor Yellow
    $nmapArgs = @("-sT", "-sV", "-Pn", "--open", "-T4", "--script", "ssl-enum-ciphers,ssl-cert")
    if ($FullPorts) {
        $nmapArgs += "-p-"
    } else {
        $nmapArgs += @("--top-ports", "1000")
    }
    $nmapArgs += @("-oN", $nmapTxt, "-oX", $nmapXml, $targetHost)
    & $nmap @nmapArgs

    if (Test-Path $nmapXml) {
        try {
            [xml]$xmlDoc = Get-Content $nmapXml -Raw
            $ports = $xmlDoc.nmaprun.host.ports.port
            foreach ($p in $ports) {
                if ($p.state.state -ne "open") { continue }
                $svcName = $p.service.name
                $product = $p.service.product
                $version = $p.service.version
                $tunnel  = $p.service.tunnel
                $extra   = $p.service.extrainfo
                $verStr  = (@($product, $version, $extra) | Where-Object { $_ }) -join " "

                $nmapPortsList += [PSCustomObject]@{
                    Port    = "$($p.portid)/$($p.protocol)"
                    Service = if ($tunnel -eq "ssl") { "ssl/$svcName" } else { $svcName }
                    Version = $verStr
                }

                # Track TLS endpoints for Nuclei SSL scan
                $sslScript = $p.script | Where-Object { $_.id -eq "ssl-enum-ciphers" }
                if ($tunnel -eq "ssl" -or $svcName -match "https|ssl" -or $sslScript) {
                    $tlsEndpoints += "${targetHost}:$($p.portid)"
                }

                # Parse SSL/TLS protocols & ciphers from ssl-enum-ciphers XML
                if ($sslScript) {
                    foreach ($protoTable in $sslScript.table) {
                        $protoName = $protoTable.key
                        if ($protoName -notmatch '^TLS|^SSL') { continue }
                        $ciphersTable = $protoTable.table | Where-Object { $_.key -eq "ciphers" }
                        if ($ciphersTable) {
                            foreach ($c in $ciphersTable.table) {
                                $cName = ($c.elem | Where-Object { $_.key -eq "name" }).'#text'
                                $cStr  = ($c.elem | Where-Object { $_.key -eq "strength" }).'#text'
                                $cipherRows += [PSCustomObject]@{
                                    Port     = $p.portid
                                    Protocol = $protoName
                                    Cipher   = $cName
                                    Grade    = $cStr
                                }
                            }
                        }
                    }
                }
            }
        } catch {
            Write-Warning "Could not parse Nmap XML: $_"
        }
    }
} else {
    Write-Warning "Nmap not found; skipping port/service/cipher scan."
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
        Write-Warning "No open HTTP/HTTPS web port detected on $targetHost. Web scans (ffuf/Katana/ZAP) will be skipped."
    }
}

if ($baseUrl -and $baseUrl -match '^https://([^/:]+)(?::(\d+))?') {
    $tlsPort = if ($Matches[2]) { $Matches[2] } else { "443" }
    $ep = "${targetHost}:${tlsPort}"
    if ($tlsEndpoints -notcontains $ep) { $tlsEndpoints += $ep }
}

Write-Host " Resolved Web Target : $(if ($baseUrl) { $baseUrl } else { 'None' })" -ForegroundColor Cyan
Write-Host " TLS Endpoints       : $(if ($tlsEndpoints.Count -gt 0) { $tlsEndpoints -join ', ' } else { 'None' })" -ForegroundColor Cyan

# ==============================================================================
# 2. DIRECTORY DISCOVERY (ffuf) & WEB CRAWLING (Katana)
# ==============================================================================
$ffufJson = Join-Path $reportDir "ffuf-dirs.json"
$ffufTxt  = Join-Path $reportDir "ffuf-dirs.txt"
$katanaOut = Join-Path $reportDir "katana-urls.txt"
$allUrlsFile = Join-Path $reportDir "all-urls.txt"
$discoveredUrls = New-Object System.Collections.Generic.HashSet[string]
$ffufFindings = @()

if ($baseUrl) {
    $discoveredUrls.Add($baseUrl) | Out-Null

    if ((Test-Path $ffuf) -and (Test-Path $Wordlist)) {
        Write-Host "`n[2/6] Running Directory Discovery (ffuf)..." -ForegroundColor Yellow
        $ffufArgs = @(
            "-u", "$baseUrl/FUZZ",
            "-w", $Wordlist,
            "-mc", "200,204,301,302,307,401,403,405,500",
            "-ac",
            "-t", "40",
            "-timeout", "10",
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
                    $ffufFindings += [PSCustomObject]@{
                        Url    = $r.url
                        Status = $r.status
                        Length = $r.length
                        Words  = $r.words
                    }
                    $discoveredUrls.Add($r.url) | Out-Null
                }
                $ffufFindings | Format-Table -AutoSize | Out-String | Set-Content $ffufTxt -Encoding UTF8
            } catch {
                Write-Warning "Failed to parse ffuf JSON: $_"
            }
        }
    }

    if (Test-Path $katana) {
        Write-Host "`n[3/6] Crawling Endpoints with Katana..." -ForegroundColor Yellow
        $katanaArgs = @("-u", $baseUrl, "-d", "3", "-silent", "-o", $katanaOut)
        if ($AuthHeader) { $katanaArgs += @("-H", $AuthHeader) }
        & $katana @katanaArgs

        if (Test-Path $katanaOut) {
            foreach ($line in (Get-Content $katanaOut)) {
                $u = $line.Trim()
                if ($u) { $discoveredUrls.Add($u) | Out-Null }
            }
        }
    }

    $discoveredUrls | Sort-Object | Set-Content $allUrlsFile -Encoding UTF8
} else {
    Write-Host "`n[2/6] & [3/6] Skipping ffuf and Katana (no web URL)." -ForegroundColor DarkGray
}

# ==============================================================================
# 3. NUCLEI: SSL/TLS Checks + Web/CVE/Exposure/Misconfiguration Scans
# ==============================================================================
$nucleiSslTxt   = Join-Path $reportDir "nuclei-ssl.txt"
$nucleiSslJson  = Join-Path $reportDir "nuclei-ssl.jsonl"
$nucleiWebTxt   = Join-Path $reportDir "nuclei-web.txt"
$nucleiWebJson  = Join-Path $reportDir "nuclei-web.jsonl"
$nucleiFindings = @()

if (Test-Path $nuclei) {
    if ($tlsEndpoints.Count -gt 0) {
        Write-Host "`n[4/6] Running Nuclei SSL/TLS Checks..." -ForegroundColor Yellow
        $tlsTargetFile = Join-Path $reportDir "tls-targets.txt"
        $tlsEndpoints | Set-Content $tlsTargetFile -Encoding UTF8
        & $nuclei -duc -l $tlsTargetFile -t "ssl/" -jsonl -o $nucleiSslJson | Tee-Object -FilePath $nucleiSslTxt
    }

    if ($baseUrl) {
        Write-Host "`n[4b/6] Running Nuclei Web/CVE/Exposure Checks..." -ForegroundColor Yellow
        $nucleiArgs = @("-duc", "-severity", "critical,high,medium,low", "-jsonl", "-o", $nucleiWebJson)
        if ((Test-Path $allUrlsFile) -and ((Get-Item $allUrlsFile).Length -gt 0)) {
            $nucleiArgs += @("-l", $allUrlsFile)
        } else {
            $nucleiArgs += @("-u", $baseUrl)
        }
        if ($AuthHeader) { $nucleiArgs += @("-H", $AuthHeader) }
        & $nuclei @nucleiArgs | Tee-Object -FilePath $nucleiWebTxt
    }

    if ($OpenApiFile -and (Test-Path $OpenApiFile)) {
        Write-Host "`n[4c/6] Running Nuclei OpenAPI Checks..." -ForegroundColor Yellow
        $nucleiApiJson = Join-Path $reportDir "nuclei-api.jsonl"
        $nucleiApiArgs = @("-duc", "-l", $OpenApiFile, "-im", "openapi", "-severity", "critical,high,medium,low", "-jsonl", "-o", $nucleiApiJson)
        if ($AuthHeader) { $nucleiApiArgs += @("-H", $AuthHeader) }
        & $nuclei @nucleiApiArgs
    }

    foreach ($jf in @($nucleiSslJson, $nucleiWebJson, (Join-Path $reportDir "nuclei-api.jsonl"))) {
        if (Test-Path $jf) {
            foreach ($line in (Get-Content $jf)) {
                if (-not $line.Trim()) { continue }
                try {
                    $obj = $line | ConvertFrom-Json
                    $nucleiFindings += [PSCustomObject]@{
                        Template = $obj.'template-id'
                        Name     = $obj.info.name
                        Severity = $obj.info.severity
                        Matched  = $obj.'matched-at'
                    }
                } catch {}
            }
        }
    }
}

# ==============================================================================
# 4. OWASP ZAP: Automation Framework Scan
# ==============================================================================
$zapAlerts = @()
if ($baseUrl -and (Test-Path $zapCli)) {
    Write-Host "`n[5/6] Running OWASP ZAP..." -ForegroundColor Yellow
    $zapPlanPath = Join-Path $reportDir "zap-plan.yaml"
    $escapedReportDir = $reportDir.Replace("\", "\\")
    $activeJob = if ($PassiveOnly) { "" } else {
@"
  - type: "activeScan"
    parameters:
      maxRuleDurationInMins: 5
      maxScanDurationInMins: 20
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

    $zapJsonPath = Join-Path $reportDir "zap-report.json"
    if (Test-Path $zapJsonPath) {
        try {
            $zapData = Get-Content $zapJsonPath -Raw | ConvertFrom-Json
            foreach ($site in $zapData.site) {
                foreach ($alert in $site.alerts) {
                    $zapAlerts += [PSCustomObject]@{
                        Alert      = $alert.alert
                        Risk       = $alert.riskdesc
                        Confidence = $alert.confidence
                        Count      = $alert.count
                    }
                }
            }
        } catch {
            Write-Warning "Could not parse ZAP JSON report: $_"
        }
    }
} else {
    Write-Host "`n[5/6] Skipping OWASP ZAP (no web URL)." -ForegroundColor DarkGray
}

# ==============================================================================
# 5. OWASP OFFAT (OpenAPI Security Scan, if OpenApiFile supplied)
# ==============================================================================
if ($OpenApiFile -and (Test-Path $OpenApiFile) -and (Test-Path $offat)) {
    Write-Host "`n[6/6] Running OWASP OFFAT OpenAPI Security Tests..." -ForegroundColor Yellow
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
    Write-Host "`n[6/6] Skipping OFFAT (no -OpenApiFile specified)." -ForegroundColor DarkGray
}

# ==============================================================================
# 6. UNIFIED SUMMARY REPORT (SUMMARY.md & summary.html)
# ==============================================================================
$summaryMd   = Join-Path $reportDir "SUMMARY.md"
$summaryHtml = Join-Path $reportDir "summary.html"

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# Unified Security Scan Summary")
[void]$md.AppendLine("")
[void]$md.AppendLine("- **Target Input:** ``$rawTarget``")
[void]$md.AppendLine("- **Host / IP:** ``$targetHost``")
[void]$md.AppendLine("- **Web URL:** ``$(if ($baseUrl) { $baseUrl } else { 'N/A' })``")
[void]$md.AppendLine("- **Scan Time:** $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
[void]$md.AppendLine("")

[void]$md.AppendLine("## 1. Open Ports, Services & Versions (Nmap)")
if ($nmapPortsList.Count -gt 0) {
    [void]$md.AppendLine("| Port | Service | Product / Version |")
    [void]$md.AppendLine("| :--- | :--- | :--- |")
    foreach ($row in $nmapPortsList) {
        [void]$md.AppendLine("| $($row.Port) | $($row.Service) | $($row.Version) |")
    }
} else {
    [void]$md.AppendLine("No open ports parsed (see ``nmap-scan.txt`` if generated).")
}
[void]$md.AppendLine("")

[void]$md.AppendLine("## 2. SSL/TLS Protocols & Ciphers (Nmap ssl-enum-ciphers)")
if ($cipherRows.Count -gt 0) {
    [void]$md.AppendLine("| Port | Protocol | Cipher Suite | Grade |")
    [void]$md.AppendLine("| :--- | :--- | :--- | :--- |")
    foreach ($c in $cipherRows) {
        [void]$md.AppendLine("| $($c.Port) | $($c.Protocol) | $($c.Cipher) | $($c.Grade) |")
    }
} else {
    [void]$md.AppendLine("No TLS cipher suites enumerated.")
}
[void]$md.AppendLine("")

[void]$md.AppendLine("## 3. Discovered Directories & Paths (ffuf)")
if ($ffufFindings.Count -gt 0) {
    [void]$md.AppendLine("| Status | Length | URL |")
    [void]$md.AppendLine("| :--- | :--- | :--- |")
    foreach ($f in $ffufFindings) {
        [void]$md.AppendLine("| $($f.Status) | $($f.Length) | $($f.Url) |")
    }
} else {
    [void]$md.AppendLine("No directories/files matched by ffuf.")
}
[void]$md.AppendLine("")

[void]$md.AppendLine("## 4. Nuclei Findings (SSL/TLS + Web + CVEs)")
if ($nucleiFindings.Count -gt 0) {
    [void]$md.AppendLine("| Severity | Template | Name | Matched |")
    [void]$md.AppendLine("| :--- | :--- | :--- | :--- |")
    foreach ($n in $nucleiFindings) {
        [void]$md.AppendLine("| $($n.Severity) | $($n.Template) | $($n.Name) | $($n.Matched) |")
    }
} else {
    [void]$md.AppendLine("No Nuclei findings reported.")
}
[void]$md.AppendLine("")

[void]$md.AppendLine("## 5. OWASP ZAP Alerts")
if ($zapAlerts.Count -gt 0) {
    [void]$md.AppendLine("| Risk | Alert | Instances |")
    [void]$md.AppendLine("| :--- | :--- | :--- |")
    foreach ($z in $zapAlerts) {
        [void]$md.AppendLine("| $($z.Risk) | $($z.Alert) | $($z.Count) |")
    }
} else {
    [void]$md.AppendLine("No OWASP ZAP alerts parsed (see ``zap-report.html`` if generated).")
}
[void]$md.AppendLine("")
[void]$md.AppendLine("## 6. Raw Output Files")
foreach ($file in (Get-ChildItem $reportDir -File | Sort-Object Name)) {
    [void]$md.AppendLine("- ``$($file.Name)``")
}
$md.ToString() | Set-Content -Path $summaryMd -Encoding UTF8

# Build standalone HTML summary
$portRowsHtml   = ($nmapPortsList | ForEach-Object { "<tr><td>$(HtmlEncode $_.Port)</td><td>$(HtmlEncode $_.Service)</td><td>$(HtmlEncode $_.Version)</td></tr>" }) -join "`n"
$cipherRowsHtml = ($cipherRows | ForEach-Object { "<tr><td>$(HtmlEncode $_.Port)</td><td>$(HtmlEncode $_.Protocol)</td><td>$(HtmlEncode $_.Cipher)</td><td>$(HtmlEncode $_.Grade)</td></tr>" }) -join "`n"
$ffufRowsHtml   = ($ffufFindings | ForEach-Object { "<tr><td>$(HtmlEncode $_.Status)</td><td>$(HtmlEncode $_.Length)</td><td>$(HtmlEncode $_.Url)</td></tr>" }) -join "`n"
$nucleiRowsHtml = ($nucleiFindings | ForEach-Object { "<tr><td>$(HtmlEncode $_.Severity)</td><td>$(HtmlEncode $_.Template)</td><td>$(HtmlEncode $_.Name)</td><td>$(HtmlEncode $_.Matched)</td></tr>" }) -join "`n"
$zapRowsHtml    = ($zapAlerts | ForEach-Object { "<tr><td>$(HtmlEncode $_.Risk)</td><td>$(HtmlEncode $_.Alert)</td><td>$(HtmlEncode $_.Count)</td></tr>" }) -join "`n"
$fileLinksHtml  = (Get-ChildItem $reportDir -File | Sort-Object Name | ForEach-Object { "<li><a href='$(HtmlEncode $_.Name)'>$(HtmlEncode $_.Name)</a></li>" }) -join "`n"

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Security Scan Summary - $(HtmlEncode $targetHost)</title>
<style>
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 24px; background: #f7f9fc; color: #1e293b; }
  h1, h2 { color: #0f172a; }
  .meta { background: #fff; padding: 14px 18px; border-radius: 8px; border: 1px solid #e2e8f0; margin-bottom: 20px; }
  table { width: 100%; border-collapse: collapse; background: #fff; margin-bottom: 24px; border: 1px solid #e2e8f0; }
  th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid #e2e8f0; font-size: 14px; }
  th { background: #f1f5f9; }
</style>
</head>
<body>
  <h1>Unified Security Scan Summary</h1>
  <div class="meta">
    <div><strong>Target Input:</strong> $(HtmlEncode $rawTarget)</div>
    <div><strong>Host / IP:</strong> $(HtmlEncode $targetHost)</div>
    <div><strong>Web URL:</strong> $(HtmlEncode $(if ($baseUrl) { $baseUrl } else { 'N/A' }))</div>
    <div><strong>Timestamp:</strong> $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</div>
  </div>

  <h2>1. Open Ports, Services &amp; Versions (Nmap)</h2>
  <table><thead><tr><th>Port</th><th>Service</th><th>Product / Version</th></tr></thead><tbody>$portRowsHtml</tbody></table>

  <h2>2. SSL/TLS Protocols &amp; Ciphers (Nmap)</h2>
  <table><thead><tr><th>Port</th><th>Protocol</th><th>Cipher Suite</th><th>Grade</th></tr></thead><tbody>$cipherRowsHtml</tbody></table>

  <h2>3. Discovered Directories &amp; Files (ffuf)</h2>
  <table><thead><tr><th>Status</th><th>Length</th><th>URL</th></tr></thead><tbody>$ffufRowsHtml</tbody></table>

  <h2>4. Nuclei Findings (SSL/TLS + Web + CVEs)</h2>
  <table><thead><tr><th>Severity</th><th>Template</th><th>Name</th><th>Matched</th></tr></thead><tbody>$nucleiRowsHtml</tbody></table>

  <h2>5. OWASP ZAP Alerts</h2>
  <table><thead><tr><th>Risk</th><th>Alert</th><th>Instances</th></tr></thead><tbody>$zapRowsHtml</tbody></table>

  <h2>6. Raw Report Files</h2>
  <ul>$fileLinksHtml</ul>
</body>
</html>
"@
$html | Set-Content -Path $summaryHtml -Encoding UTF8

Write-Host "`n============================================================" -ForegroundColor Green
Write-Host " All Scans Complete!" -ForegroundColor Green
Write-Host " Unified HTML Summary : $summaryHtml" -ForegroundColor Green
Write-Host " Unified MD Summary   : $summaryMd" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
