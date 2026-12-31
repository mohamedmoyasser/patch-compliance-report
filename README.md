# patch-compliance-report

A PowerShell script that reads a server inventory export and reports patch compliance: how
many days since each server last took a hotfix, which servers are waiting for a reboot,
and which have been up for months without one.

One table for the monthly report, one exit code for the alert.

## The problem

"Are the servers patched?" is a question with a different answer on every server. Windows
Update, WSUS, Intune and a vendor's own updater all keep their own state, and the only
thing they agree on is what actually got installed.

The date of the newest installed update is the honest answer, and it is one line per
server in an export nobody looks at. This script turns that export into the list of
servers that are behind, sorted by how far behind they are.

![Example HTML report](report-example.png)

## What it reports

| Code | Severity | Meaning |
| --- | --- | --- |
| `NOT_PATCHED` | critical past `-CriticalDays`, warning past `-WarnDays` | Days since the newest installed hotfix |
| `NEVER_PATCHED` | critical | No hotfix date could be read for that server |
| `PENDING_REBOOT` | warning | Updates are installed but the machine has not restarted, so the fixes are not active |
| `LONG_UPTIME` | info | Up longer than `-UptimeDays`: a hint that patching never completes |

Exit codes: `0` everything current, `2` warnings, `3` at least one critical finding.

## Requirements

Windows PowerShell 5.1 or PowerShell 7, and WinRM access to the servers for the collection
step. The script itself reads one CSV and changes nothing.

## Quick start

Collect the inventory once a month:

```powershell
$servers = Get-Content C:\tools\servers.txt

Invoke-Command -ComputerName $servers -ScriptBlock {
    $os     = Get-CimInstance Win32_OperatingSystem
    $hotfix = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
    [pscustomobject]@{
        ComputerName   = $env:COMPUTERNAME
        OS             = $os.Caption
        Version        = $os.Version
        LastHotFix     = $hotfix.HotFixID
        LastHotFixDate = $hotfix.InstalledOn
        LastBoot       = $os.LastBootUpTime
        PendingReboot  = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                         (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    }
} | Select-Object ComputerName, OS, Version, LastHotFix, LastHotFixDate, LastBoot, PendingReboot |
    Export-Csv C:\tools\patch-inventory.csv -NoTypeInformation -Encoding UTF8
```

Then run the report:

```powershell
.\Invoke-PatchComplianceReport.ps1 -ServerCsv C:\tools\patch-inventory.csv
```

Try it with the included sample:

```powershell
.\Invoke-PatchComplianceReport.ps1 -ServerCsv .\sample-servers.csv -Html .\report.html
```

## Example output

From the included sample (9 servers, fictional names):

```
==============================================================================
 Patch compliance report
==============================================================================
 Source   : sample-servers.csv
 Time     : 2026-12-31 09:08
 Servers  : 9

 Servers by patch age
   SERVER                   LAST FIX     OS            PATCH   UPTIME  REBOOT
   FILE01                                2016              -    364 d
   APP02                    KB5030000    2019           95 d    200 d
   PRINT01                  KB5035000    2016           70 d     70 d
   APP01                    KB5039876    2019           55 d     55 d
   SQL01                    KB5038000    2019           40 d     40 d
   DC01                     KB5041234    2022           21 d     21 d
   DC02                     KB5041999    2022           12 d     12 d
   MAIL01                   KB5041990    2022            8 d      8 d
   WEB01                    KB5042001    2022            3 d     11 d  yes

 Findings
   [CRITICAL] NOT_PATCHED  APP02
      Last hotfix KB5030000 was 95 days ago (2026-09-27)
   [CRITICAL] NEVER_PATCHED  FILE01
      No installed hotfix could be read: the server has no patch history in the export
   [CRITICAL] NOT_PATCHED  PRINT01
      Last hotfix KB5035000 was 70 days ago (2026-10-22)
   [WARNING] NOT_PATCHED  APP01
      Last hotfix KB5039876 was 55 days ago (2026-11-06)
   [WARNING] NOT_PATCHED  SQL01
      Last hotfix KB5038000 was 40 days ago (2026-11-21)
   [WARNING] PENDING_REBOOT  WEB01
      Updates are installed but the server has not restarted: the fixes are not active yet
   [INFO] LONG_UPTIME  APP02
      Up for 200 days without a restart: check that patching actually completes
   [INFO] LONG_UPTIME  FILE01
      Up for 364 days without a restart: check that patching actually completes

 Result: 8 finding(s); exit code 3
```

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `-ServerCsv FILE` | required | Inventory export |
| `-WarnDays N` | 35 | Days since the last hotfix that count as a warning |
| `-CriticalDays N` | 60 | Days that count as critical |
| `-UptimeDays N` | 90 | Uptime that earns an info hint |
| `-OutCsv FILE` | none | Also write the findings as a CSV |
| `-Html FILE` | none | Also write a standalone HTML report |
| `-SelfTest` | off | Run the built-in checks (16 of them) and exit |

The 35 and 60 day defaults assume a monthly patch cycle with room for one missed month. If
your cycle is different, pass the numbers.

## Putting it on a schedule

```powershell
& C:\tools\Invoke-PatchComplianceReport.ps1 -ServerCsv C:\tools\patch-inventory.csv -OutCsv C:\tools\patch-findings.csv -Html C:\tools\patch.html
if ($LASTEXITCODE -ne 0) {
    Send-MailMessage -SmtpServer mail.example.com -From it@example.com -To it@example.com `
        -Subject "Patch compliance: $LASTEXITCODE" -Attachments C:\tools\patch-findings.csv
}
```

## How it decides

- Patch age is the number of whole days between the newest `InstalledOn` value and today.
  A server patched yesterday is `0 d`, not "current"; the thresholds decide the severity.
- A server with no readable hotfix date is `NEVER_PATCHED`, critical, rather than skipped:
  in practice that means the collection failed or the machine really has no history, and
  both are worth knowing.
- `PENDING_REBOOT` comes from the two registry keys Windows itself uses: the servicing
  stack key and the Windows Update key.
- `LONG_UPTIME` is deliberately only info. A server can be patched and up for a year, but
  the combination of a stale hotfix and a long uptime is what a stalled patch cycle looks
  like.
- Dates are read in both `M/d/yyyy` and ISO form, so an export from either PowerShell
  culture works.
- `-SelfTest` runs 16 checks against an embedded fixture: date parsing, each finding code,
  the thresholds, the exit codes and the HTML.

## Limitations

- It reports what `Get-HotFix` shows, which is the update history as Windows records it.
  A server that takes updates through a tool that does not register them there will look
  stale even when it is not.
- It does not compare against a catalogue, so it cannot say which updates are missing,
  only how long ago the last one landed. For "which KB is missing", use WSUS or Intune.
- `-ServerCsv` must come from a machine you trust to have collected the data. A server
  that was offline during collection is simply absent from the export, not reported as
  failed; check the server list count against your list.
- The report lists server names and KB numbers. Treat the CSV and the HTML as internal
  documents.

## License

MIT. See `LICENSE`.
