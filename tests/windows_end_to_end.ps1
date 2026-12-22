<#
Create three harmless events on a throwaway Windows machine, export the real
logs, hunt them, and check that each event is found. Runs only on a GitHub
Actions runner, because it turns on process auditing for the machine.
#>
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This changes the audit policy. It only runs on a CI runner.' }

$hunt = Join-Path (Split-Path $PSScriptRoot) 'hunt'
$work = Join-Path $env:RUNNER_TEMP 'hunt'
New-Item -ItemType Directory -Force -Path $work | Out-Null

function Invoke-Checked {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments | Out-Host
    if ($LASTEXITCODE) { throw "$Program failed with $LASTEXITCODE" }
}

# Process creation and scheduled task auditing, by GUID: names are localised.
Invoke-Checked auditpol @('/set', '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}', '/success:enable')
Invoke-Checked auditpol @('/set', '/subcategory:{0CCE9227-69AE-11D9-BED3-505054503030}', '/success:enable')
Invoke-Checked reg @('add', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit',
    '/v', 'ProcessCreationIncludeCmdLine_Enabled', '/t', 'REG_DWORD', '/d', '1', '/f')

# A unique word, so that a hit can only come from this run.
$mark = 'triage' + [guid]::NewGuid().ToString('N')
$text = "Write-Output $mark"
$code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($text))
Invoke-Checked powershell.exe @('-NoProfile', '-enc', $code)

# Neither of these is ever started.
Invoke-Checked schtasks @('/create', '/f', '/tn', $mark, '/sc', 'once', '/st', '23:59', '/tr', 'cmd.exe /c rem')
Invoke-Checked schtasks @('/delete', '/f', '/tn', $mark)
New-Service -Name $mark -BinaryPathName 'C:\Users\Public\none.exe' -StartupType Disabled | Out-Null
Invoke-Checked sc.exe @('delete', $mark)
# A control character in a command line, which XML does not allow.
Invoke-Checked cmd.exe @('/c', "rem ctl$mark$([char]1)end")
Start-Sleep -Seconds 5

function Assert-Found {
    param([string]$Json, [string]$Label)
    if (-not (Select-String -Quiet -SimpleMatch "ctl$mark" $Json)) { throw "${Label}: the event with a control character is missing" }
    $alerts = Join-Path $work "$Label-alerts.json"
    & (Join-Path $hunt 'Invoke-WindowsHunt.ps1') -Path $Json -OutFile $alerts
    $mine = @(Get-Content -Raw $alerts | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.raw -like "*$mark*" })
    $mine | Format-List technique_id, severity, signature, raw | Out-Host
    foreach ($technique in 'T1059', 'T1053', 'T1543') {
        $n = @($mine | Where-Object { $_.technique_id -eq $technique }).Count
        if ($n -ne 1) { throw "${Label}: $technique found $n times, expected 1" }
    }
    # Exit code 1 means a Critical incident, which the runner's own events could be.
    $report = & python -m triage.cli $alerts
    $report | Out-Host
    if ("$report" -notmatch 'correlated into') { throw 'triage gave no report' }
}

$live = Join-Path $work 'live.json'
& (Join-Path $hunt 'Export-WindowsEvents.ps1') -Hours 1 -OutFile $live
Assert-Found $live 'live'

# The same logs again, as files copied from another machine would be.
$security = Join-Path $work 'Security.evtx'
$system = Join-Path $work 'System.evtx'
Invoke-Checked wevtutil @('epl', 'Security', $security, '/ow:true')
Invoke-Checked wevtutil @('epl', 'System', $system, '/ow:true')
$copied = Join-Path $work 'evtx.json'
& (Join-Path $hunt 'Export-WindowsEvents.ps1') -EvtxPath $security, $system -OutFile $copied
Assert-Found $copied 'evtx'

Write-Host 'Found every event, live and from .evtx files.'
exit 0
