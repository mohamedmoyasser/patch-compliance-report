#Requires -Version 5.1
<#
.SYNOPSIS
    Reports Windows patch compliance from a server inventory export: how long since each
    server last took a hotfix, which servers are waiting for a reboot, and which have not
    rebooted in months.

.DESCRIPTION
    Reads a CSV export of Get-HotFix / Win32_OperatingSystem per server (see README.md for
    the collection one-liner) and prints the servers that are behind, with a severity based
    on the age of the newest installed update.

.PARAMETER ServerCsv
    Path to the inventory export.

.PARAMETER WarnDays
    Days since the last hotfix that counts as a warning (default 35).

.PARAMETER CriticalDays
    Days since the last hotfix that counts as critical (default 60).

.PARAMETER UptimeDays
    Uptime above this many days is reported as a hint that the server may not have
    rebooted for its patches (default 90).

.PARAMETER OutCsv
    Optional path for a findings CSV.

.PARAMETER Html
    Optional path for a standalone HTML report.

.PARAMETER SelfTest
    Runs the built-in checks against an embedded fixture and exits.

.EXAMPLE
    .\Invoke-PatchComplianceReport.ps1 -ServerCsv .\patch-inventory.csv

.NOTES
    Exit codes: 0 = everything current, 2 = warnings, 3 = at least one critical finding.
#>
[CmdletBinding()]
param(
    [string]$ServerCsv,
    [int]$WarnDays = 35,
    [int]$CriticalDays = 60,
    [int]$UptimeDays = 90,
    [string]$OutCsv,
    [string]$Html,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

function Get-RowValue {
    param($Row, [string[]]$Names)
    foreach ($name in $Names) {
        $property = $Row.PSObject.Properties | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if ($null -ne $property) {
            $value = [string]$property.Value
            if (-not [string]::IsNullOrWhiteSpace($value)) { return $value.Trim() }
        }
    }
    return ''
}

function ConvertTo-Flag {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    return ($Value.Trim() -in @('True', 'TRUE', 'true', '1', 'Yes', 'YES'))
}

function ConvertTo-Date {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $text = $Value.Trim()
    if ($text -in @('-', 'n/a', 'never')) { return $null }
    $parsed = [datetime]::MinValue
    $formats = @(
        'M/d/yyyy h:mm:ss tt',
        'M/d/yyyy h:mm tt',
        'M/d/yyyy',
        'MM/dd/yyyy HH:mm:ss',
        'yyyy-MM-ddTHH:mm:ss',
        'yyyy-MM-dd HH:mm:ss',
        'yyyy-MM-dd',
        'dd/MM/yyyy HH:mm:ss',
        'dd/MM/yyyy'
    )
    if ([datetime]::TryParseExact($text, $formats, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$parsed)) {
        return $parsed
    }
    if ([datetime]::TryParse($text, [ref]$parsed)) { return $parsed }
    return $null
}

function Read-Servers {
    param([string]$Path)

    $rows = Import-Csv -LiteralPath $Path
    $servers = New-Object System.Collections.ArrayList

    foreach ($row in $rows) {
        $name = Get-RowValue $row @('ComputerName', 'Name', 'Server', 'Host')
        if ([string]::IsNullOrWhiteSpace($name)) { continue }

        [void]$servers.Add([pscustomobject]@{
            ComputerName  = $name
            OS            = Get-RowValue $row @('OS', 'OperatingSystem', 'Caption')
            Version       = Get-RowValue $row @('Version', 'OSVersion', 'Build')
            LastHotFix    = Get-RowValue $row @('LastHotFix', 'HotFixID', 'LastUpdate', 'KB')
            LastHotFixAt  = ConvertTo-Date (Get-RowValue $row @('LastHotFixDate', 'InstalledOn', 'LastUpdateDate'))
            LastBoot      = ConvertTo-Date (Get-RowValue $row @('LastBoot', 'LastBootUpTime', 'LastBootTime'))
            PendingReboot = ConvertTo-Flag (Get-RowValue $row @('PendingReboot', 'RebootPending', 'NeedsReboot'))
        })
    }
    return $servers
}

function Invoke-Audit {
    param($Servers, [datetime]$Now, [int]$Warn, [int]$Critical, [int]$Uptime)

    $findings = New-Object System.Collections.ArrayList
    $rows = New-Object System.Collections.ArrayList

    foreach ($server in $Servers) {
        $patchAge = $null
        if ($null -ne $server.LastHotFixAt) { $patchAge = [int][math]::Floor(($Now - $server.LastHotFixAt).TotalDays) }
        $uptimeDays = $null
        if ($null -ne $server.LastBoot) { $uptimeDays = [int][math]::Floor(($Now - $server.LastBoot).TotalDays) }

        [void]$rows.Add([pscustomobject]@{
            ComputerName = $server.ComputerName
            OS           = $server.OS
            LastHotFix   = $server.LastHotFix
            PatchAgeDays = $patchAge
            UptimeDays   = $uptimeDays
            PendingReboot = $server.PendingReboot
        })

        if ($null -eq $patchAge) {
            [void]$findings.Add([pscustomobject]@{
                Severity = 'CRITICAL'
                Code     = 'NEVER_PATCHED'
                Target   = $server.ComputerName
                Message  = 'No installed hotfix could be read: the server has no patch history in the export'
            })
        }
        elseif ($patchAge -ge $Critical) {
            [void]$findings.Add([pscustomobject]@{
                Severity = 'CRITICAL'
                Code     = 'NOT_PATCHED'
                Target   = $server.ComputerName
                Message  = ('Last hotfix {0} was {1} days ago ({2})' -f $server.LastHotFix, $patchAge, $server.LastHotFixAt.ToString('yyyy-MM-dd'))
            })
        }
        elseif ($patchAge -ge $Warn) {
            [void]$findings.Add([pscustomobject]@{
                Severity = 'WARNING'
                Code     = 'NOT_PATCHED'
                Target   = $server.ComputerName
                Message  = ('Last hotfix {0} was {1} days ago ({2})' -f $server.LastHotFix, $patchAge, $server.LastHotFixAt.ToString('yyyy-MM-dd'))
            })
        }

        if ($server.PendingReboot) {
            [void]$findings.Add([pscustomobject]@{
                Severity = 'WARNING'
                Code     = 'PENDING_REBOOT'
                Target   = $server.ComputerName
                Message  = 'Updates are installed but the server has not restarted: the fixes are not active yet'
            })
        }

        if ($null -ne $uptimeDays -and $uptimeDays -ge $Uptime) {
            [void]$findings.Add([pscustomobject]@{
                Severity = 'INFO'
                Code     = 'LONG_UPTIME'
                Target   = $server.ComputerName
                Message  = ('Up for {0} days without a restart: check that patching actually completes' -f $uptimeDays)
            })
        }
    }

    $rank = @{ CRITICAL = 3; WARNING = 2; INFO = 1 }
    return [pscustomobject]@{
        Servers  = $Servers.Count
        Rows     = @($rows | Sort-Object @{ Expression = { if ($null -eq $_.PatchAgeDays) { 9999 } else { $_.PatchAgeDays } }; Descending = $true })
        Findings = @($findings | Sort-Object @{ Expression = { $rank[$_.Severity] }; Descending = $true }, Target, Code)
    }
}

function Get-ExitCode {
    param($Findings)
    if (($Findings | Where-Object { $_.Severity -eq 'CRITICAL' }).Count -gt 0) { return 3 }
    if (($Findings | Where-Object { $_.Severity -eq 'WARNING' }).Count -gt 0) { return 2 }
    return 0
}

function Format-Age {
    param($Days)
    if ($null -eq $Days) { return '-' }
    return ('{0} d' -f $Days)
}

function Write-Report {
    param($Result, [string]$Source)

    Write-Host ('=' * 78)
    Write-Host ' Patch compliance report'
    Write-Host ('=' * 78)
    Write-Host (' Source   : {0}' -f $Source)
    Write-Host (' Time     : {0}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm'))
    Write-Host (' Servers  : {0}' -f $Result.Servers)
    Write-Host ''

    Write-Host ' Servers by patch age'
    Write-Host ('   {0,-24} {1,-12} {2,-10} {3,8} {4,8}  {5}' -f 'SERVER', 'LAST FIX', 'OS', 'PATCH', 'UPTIME', 'REBOOT')
    foreach ($row in $Result.Rows) {
        $os = $row.OS -replace '^Windows Server\s*', ''
        if ($os.Length -gt 10) { $os = $os.Substring(0, 10) }
        $name = $row.ComputerName
        if ($name.Length -gt 24) { $name = $name.Substring(0, 24) }
        Write-Host ('   {0,-24} {1,-12} {2,-10} {3,8} {4,8}  {5}' -f $name, $row.LastHotFix, $os, (Format-Age $row.PatchAgeDays), (Format-Age $row.UptimeDays), $(if ($row.PendingReboot) { 'yes' } else { '' }))
    }
    Write-Host ''

    Write-Host ' Findings'
    if ($Result.Findings.Count -eq 0) {
        Write-Host '   None. Every server took an update inside the warning window.'
    }
    else {
        foreach ($finding in $Result.Findings) {
            Write-Host ('   [{0}] {1}  {2}' -f $finding.Severity, $finding.Code, $finding.Target)
            Write-Host ('      {0}' -f $finding.Message)
        }
    }
    Write-Host ''
    Write-Host (' Result: {0} finding(s); exit code {1}' -f $Result.Findings.Count, (Get-ExitCode $Result.Findings))
}

function Write-HtmlReport {
    param($Result, [string]$Path, [string]$Source)

    $style = @'
<style>
 body { font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif; margin: 0; padding: 32px; background: #f6f7f9; color: #1d232b; }
 h1 { font-size: 22px; margin: 0 0 4px; }
 .meta { color: #5b6773; font-size: 13px; margin-bottom: 24px; }
 table { border-collapse: collapse; width: 100%; background: #fff; border: 1px solid #e2e6ea; }
 th, td { padding: 8px 12px; text-align: left; font-size: 13px; border-bottom: 1px solid #eef1f4; vertical-align: top; }
 th { background: #f0f3f6; font-size: 12px; text-transform: uppercase; color: #5b6773; }
 td.critical { color: #b3261e; font-weight: 600; }
 td.warning { color: #a86400; }
 td.info { color: #3a7bbf; }
 td.num { text-align: right; font-variant-numeric: tabular-nums; }
</style>
'@

    $rank = @{ CRITICAL = 3; WARNING = 2; INFO = 1 }
    $rows = $Result.Findings | Sort-Object @{ Expression = { $rank[$_.Severity] }; Descending = $true }, Target | ForEach-Object {
        [pscustomobject]@{ Severity = $_.Severity; Code = $_.Code; Server = $_.Target; Message = $_.Message }
    }

    $header = @"
<h1>Patch compliance report</h1>
<div class="meta">$Source &middot; $(Get-Date -Format 'yyyy-MM-dd HH:mm') &middot; $($Result.Servers) servers &middot; $($Result.Findings.Count) findings</div>
"@

    if ($rows) {
        $table = $rows | ConvertTo-Html -Fragment
        $table = $table -replace '<td>CRITICAL</td>', '<td class="critical">CRITICAL</td>'
        $table = $table -replace '<td>WARNING</td>', '<td class="warning">WARNING</td>'
        $table = $table -replace '<td>INFO</td>', '<td class="info">INFO</td>'
        $body = $header + $table
    }
    else {
        $body = $header + '<p>No findings.</p>'
    }

    $document = "<!DOCTYPE html><html lang=`"en`"><head><meta charset=`"utf-8`"><title>Patch compliance report</title>$style</head><body>$body</body></html>"
    Set-Content -LiteralPath $Path -Value $document -Encoding UTF8
}

function Invoke-SelfTest {
    $script:checks = 0
    $script:failures = 0

    function Assert($name, $condition) {
        $script:checks++
        if ($condition) { Write-Host ('PASS  {0}' -f $name) }
        else { $script:failures++; Write-Host ('FAIL  {0}' -f $name) }
    }

    $fixture = @'
ComputerName,OS,Version,LastHotFix,LastHotFixDate,LastBoot,PendingReboot
DC01,Windows Server 2022,10.0.20348,KB5041234,12/10/2026,12/10/2026,False
APP01,Windows Server 2019,10.0.17763,KB5039876,11/05/2026,11/05/2026,True
APP02,Windows Server 2019,10.0.17763,KB5030000,09/15/2026,06/01/2026,False
FILE01,Windows Server 2016,10.0.14393,,,01/01/2026,False
WEB01,Windows Server 2022,10.0.20348,KB5041999,12/28/2026,12/28/2026,False
'@

    $temp = [System.IO.Path]::GetTempFileName()
    try {
        Set-Content -LiteralPath $temp -Value $fixture -Encoding UTF8
        $servers = Read-Servers -Path $temp
        Assert 'servers are read' ($servers.Count -eq 5)
        Assert 'date parsed' ($servers[0].LastHotFixAt -ne $null)
        Assert 'missing date is null' ($servers[3].LastHotFixAt -eq $null)
        Assert 'reboot flag parsed' ($servers[1].PendingReboot -eq $true)

        $now = Get-Date '2026-12-31 09:00:00'
        $result = Invoke-Audit -Servers $servers -Now $now -Warn 35 -Critical 60 -Uptime 90
        $codes = $result.Findings | ForEach-Object { $_.Code }

        Assert 'current server is clean' (($result.Findings | Where-Object { $_.Target -eq 'DC01' }).Count -eq 0)
        Assert 'server inside the warning window' ((($result.Findings | Where-Object { $_.Target -eq 'WEB01' }).Count) -eq 0)
        Assert 'stale server is critical' ((($result.Findings | Where-Object { $_.Target -eq 'APP02' -and $_.Code -eq 'NOT_PATCHED' }).Severity) -eq 'CRITICAL')
        Assert 'server without history is critical' ((($result.Findings | Where-Object { $_.Target -eq 'FILE01' -and $_.Code -eq 'NEVER_PATCHED' }).Count) -eq 1)
        Assert 'pending reboot reported' ((($result.Findings | Where-Object { $_.Target -eq 'APP01' -and $_.Code -eq 'PENDING_REBOOT' }).Count) -eq 1)
        Assert 'long uptime reported' ((($result.Findings | Where-Object { $_.Target -eq 'APP02' -and $_.Code -eq 'LONG_UPTIME' }).Count) -eq 1)
        Assert 'critical exit code' ((Get-ExitCode $result.Findings) -eq 3)
        Assert 'findings sorted critical first' ($result.Findings[0].Severity -eq 'CRITICAL')
        Assert 'rows sorted by patch age' ($result.Rows[0].ComputerName -in @('APP02', 'FILE01'))

        $cleanServers = @([pscustomobject]@{
            ComputerName = 'CLEAN01'; OS = 'Windows Server 2022'; Version = '10.0.20348'
            LastHotFix = 'KB5042000'; LastHotFixAt = (Get-Date '2026-12-20'); LastBoot = (Get-Date '2026-12-20')
            PendingReboot = $false
        })
        $clean = Invoke-Audit -Servers $cleanServers -Now $now -Warn 35 -Critical 60 -Uptime 90
        Assert 'clean server has no findings' ($clean.Findings.Count -eq 0)
        Assert 'clean server exits 0' ((Get-ExitCode $clean.Findings) -eq 0)

        $htmlPath = [System.IO.Path]::GetTempFileName() + '.html'
        Write-HtmlReport -Result $result -Path $htmlPath -Source 'selftest'
        Assert 'html report written' ((Test-Path $htmlPath) -and ((Get-Content -LiteralPath $htmlPath -Raw) -match '<table'))
        Remove-Item -LiteralPath $htmlPath -ErrorAction SilentlyContinue
    }
    finally {
        Remove-Item -LiteralPath $temp -ErrorAction SilentlyContinue
    }

    Write-Host ''
    Write-Host ('{0} checks, {1} failure(s)' -f $script:checks, $script:failures)
    if ($script:failures -gt 0) { exit 1 }
    exit 0
}

if ($SelfTest) {
    Invoke-SelfTest
}

if ([string]::IsNullOrWhiteSpace($ServerCsv)) {
    Write-Host 'error: -ServerCsv is required (or use -SelfTest)'
    exit 1
}

$servers = Read-Servers -Path $ServerCsv
if ($servers.Count -eq 0) {
    Write-Host ('error: no servers found in {0}. Expected a CSV from the collection one-liner in the README.' -f $ServerCsv)
    exit 1
}

$result = Invoke-Audit -Servers $servers -Now (Get-Date) -Warn $WarnDays -Critical $CriticalDays -Uptime $UptimeDays
Write-Report -Result $result -Source $ServerCsv

if ($OutCsv) {
    $result.Findings | Select-Object Severity, Code, Target, Message | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8
    Write-Host (' Wrote findings to {0}' -f $OutCsv)
}
if ($Html) {
    Write-HtmlReport -Result $result -Path $Html -Source $ServerCsv
    Write-Host (' Wrote HTML report to {0}' -f $Html)
}

exit (Get-ExitCode $result.Findings)
