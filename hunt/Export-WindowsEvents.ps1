<#
.SYNOPSIS
Export the Windows events the hunts need, as JSON.

.DESCRIPTION
Reads the live logs, or .evtx files copied from another machine, and writes
one flat JSON array that Invoke-WindowsHunt.ps1 reads on any platform. Read
only: it changes nothing on the host.

Security events need an elevated prompt. Event 4688 needs "Audit Process
Creation" with command lines included; without it, Sysmon event 1 is used if
Sysmon is installed. A log that is missing or unreadable is reported and
skipped, because "no events" and "could not look" are different answers.
The exit code is 2 when the Security log, or any .evtx file, was not read.

.EXAMPLE
.\Export-WindowsEvents.ps1 -Hours 24 -OutFile web-01.json

.EXAMPLE
.\Export-WindowsEvents.ps1 -EvtxPath .\case42\Security.evtx, .\case42\System.evtx -OutFile case42.json
#>
[CmdletBinding(DefaultParameterSetName = 'Live')]
param(
    [Parameter(ParameterSetName = 'Live')]
    [ValidateRange(1, 8760)]
    [int]$Hours = 24,

    [Parameter(ParameterSetName = 'File', Mandatory = $true)]
    [string[]]$EvtxPath,

    [Parameter(Mandatory = $true)]
    [string]$OutFile
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# Log -> event ids. 4624/4625 logons, 4688 process, 4698 scheduled task,
# 1102 audit log cleared, 7045 service installed, Sysmon 1 process.
$Wanted = @{
    'Security'                             = @(1102, 4624, 4625, 4688, 4698)
    'System'                               = @(7045)
    'Microsoft-Windows-Sysmon/Operational' = @(1)
}

# Characters XML does not allow, raw or as a reference. A command line can hold
# them, and one such event must not stop the export of the others.
$NotXml = '[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]|&#(?:0*(?:[0-8]|1[124-9]|2\d|3[01])|x0*(?:[0-8bcef]|1[0-9a-f]|fff[ef]));'
$script:damaged = 0

function ConvertTo-FlatEvent {
    param([Parameter(ValueFromPipeline = $true)]$Event)
    process {
        $data = [ordered]@{}
        try {
            $xml = [xml]($Event.ToXml() -replace $NotXml, '?')
            foreach ($node in $xml.SelectNodes("//*[local-name()='EventData']/*[@Name]")) {
                $data[$node.GetAttribute('Name')] = $node.InnerText
            }
            # Event 1102 keeps its fields in UserData, one element per field.
            foreach ($node in $xml.SelectNodes("//*[local-name()='UserData']/*/*")) {
                $data[$node.LocalName] = $node.InnerText
            }
        } catch {
            $script:damaged++   # exported without its fields
        }
        [pscustomobject][ordered]@{
            TimeCreated = $Event.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ', [Globalization.CultureInfo]::InvariantCulture)
            Computer    = $Event.MachineName
            Log         = $Event.LogName
            Id          = $Event.Id
            Data        = [pscustomobject]$data
        }
    }
}

$events = New-Object System.Collections.Generic.List[object]
$missing = @()

$queries = if ($PSCmdlet.ParameterSetName -eq 'File') {
    foreach ($path in $EvtxPath) {
        $ids = $Wanted.Values | ForEach-Object { $_ }
        @{ Name = $path; Filter = @{ Path = (Resolve-Path -LiteralPath $path).ProviderPath; Id = $ids } }
    }
} else {
    foreach ($log in ($Wanted.Keys | Sort-Object)) {
        @{ Name = $log; Filter = @{ LogName = $log; Id = $Wanted[$log]; StartTime = (Get-Date).AddHours(-$Hours) } }
    }
}

foreach ($q in $queries) {
    try {
        $found = @(Get-WinEvent -FilterHashtable $q.Filter | ConvertTo-FlatEvent)
        $events.AddRange($found)
        Write-Host ("{0}: {1} events" -f $q.Name, $found.Count)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            Write-Host ("{0}: 0 events" -f $q.Name)
        } else {
            $missing += $q.Name
            Write-Warning ("{0}: not read. {1}" -f $q.Name, $_.Exception.Message)
        }
    }
}

# -InputObject keeps a one-event export an array. UTF-8 without a BOM, which
# Windows PowerShell's Out-File cannot write.
$sorted = @($events | Sort-Object TimeCreated)
$json = if ($sorted.Count) { ConvertTo-Json -InputObject $sorted -Depth 5 } else { '[]' }
$full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
[System.IO.File]::WriteAllText($full, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ("{0} events written to {1}" -f $sorted.Count, $OutFile)
if ($script:damaged) { Write-Warning ("{0} events were exported without their fields: unreadable XML" -f $script:damaged) }
if ($missing -contains 'Security' -or ($PSCmdlet.ParameterSetName -eq 'File' -and $missing.Count)) { exit 2 }
