<#
.SYNOPSIS
Hunt exported Windows events and write the hits as triage alerts.

.DESCRIPTION
Three hunts for what a network sensor cannot see. The output is triage's
native JSON, so the correlator and the scorer treat a hit like any alert.

  Encoded commands   Decodes every PowerShell -EncodedCommand (any spelling
                     PowerShell accepts, whatever the binary is called) and
                     rates what it finds: medium for an encoded command, high
                     if the decoded text downloads or runs code, critical if a
                     web server or an Office program started it.  T1059
  Password attacks   Failed logons per source address in a sliding window:
                     many accounts is a spray, many failures on one account is
                     brute force. A later success from that address on a
                     targeted account is critical.  T1110, T1078
  Persistence        A new service or scheduled task that runs a script
                     interpreter or a file from a user-writable folder, and a
                     cleared audit log.  T1543, T1053, T1070

Runs on Windows PowerShell 5.1 and PowerShell 7, on any platform. It never
executes what it decodes.

.EXAMPLE
.\Invoke-WindowsHunt.ps1 -Path web-01.json -OutFile alerts.json
triage alerts.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Path,

    [Parameter(Mandatory = $true)]
    [string]$OutFile,

    [ValidateRange(1, 1440)][int]$WindowMinutes = 10,
    [ValidateRange(2, 100000)][int]$SprayAccounts = 8,
    [ValidateRange(2, 100000)][int]$BruteFailures = 10,
    [ValidateRange(1, 10080)][int]$SuccessWithinMinutes = 60
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# Programs that have no business starting a shell.
$ServerOrOffice = '^(w3wp|httpd|apache|nginx|php-cgi|tomcat\d*|java|sqlservr|winword|excel|powerpnt|outlook|msaccess|onenote)(\.exe)?$'
# Decoded text that downloads, unpacks or runs more code.
$RunsMoreCode = '(?i)\b(iex|invoke-expression|downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer|frombase64string|virtualalloc|reflection\.assembly|add-type)\b'
$Interpreter = '(?i)(^|[\\/"\s])(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?(["\s]|$)|%comspec%'
$WritableFolder = '(?i)(\\users\\|\\programdata\\|\\windows\\temp\\|\\temp\\|%temp%|%appdata%|%localappdata%|%public%|\\perflogs\\|\\\$recycle\.bin\\)'

# Defender runs its own service from ProgramData, in a folder only administrators
# can write to.
$AdminOnlyFolder = '(?i)^"?[a-z]:\\programdata\\microsoft\\windows defender\\'
# Ids are only unique inside a log: System has an event 1 of its own.
$LogOf = @{ 1 = '*Sysmon*'; 1102 = 'Security'; 4624 = 'Security'; 4625 = 'Security'
    4688 = 'Security'; 4698 = 'Security'; 7045 = 'System' }

function Get-Field {
    # A field of the event, '' when it is absent or Windows wrote '-'.
    param($Event, [string]$Name)
    $p = $Event.Data.PSObject.Properties[$Name]
    if ($null -eq $p -or $null -eq $p.Value -or [string]$p.Value -eq '-') { return '' }
    return ([string]$p.Value).Trim()
}

function Get-Leaf {
    param([string]$FilePath)
    return ($FilePath -split '[\\/]')[-1].Trim('"')
}

function New-TriageAlert {
    param($Event, [string]$Signature, [string]$Severity, [string]$Technique,
        [string]$SourceIp = '', [string]$Evidence = '')
    if ($Evidence.Length -gt 1000) { $Evidence = $Evidence.Substring(0, 1000) + '...' }
    [pscustomobject][ordered]@{
        timestamp    = $Event.Time.ToString('yyyy-MM-ddTHH:mm:ss')
        host         = $Event.Computer
        signature    = $Signature
        severity     = $Severity
        technique_id = $Technique
        category     = 'windows-hunt'
        src_ip       = $SourceIp
        raw          = $Evidence
    }
}

function ConvertFrom-EncodedCommand {
    <# The decoded text of a -EncodedCommand argument, or $null. PowerShell
       takes any prefix of the parameter name, "ec", and -, / or a typographic
       dash in front, so all of them count. The binary's name is not checked:
       a renamed powershell.exe decodes the same way. #>
    param([string]$CommandLine)
    $dash = '[-/\u2013\u2014\u2015]'
    foreach ($m in [regex]::Matches($CommandLine, "(?:^|[\s""'])$dash([A-Za-z]+)[\s:]+[""']?([A-Za-z0-9+/]{16,}={0,2})")) {
        $name = $m.Groups[1].Value.ToLowerInvariant()
        if ($name -ne 'ec' -and -not 'encodedcommand'.StartsWith($name)) { continue }
        try { $bytes = [Convert]::FromBase64String($m.Groups[2].Value) } catch { continue }
        if ($bytes.Length -lt 2) { continue }
        $text = [System.Text.Encoding]::Unicode.GetString($bytes)
        # Any base64 decodes to something. A command is mostly plain text.
        $plain = [regex]::Matches($text, '[\x09\x0a\x0d\x20-\x7e]').Count
        if ($plain / $text.Length -ge 0.8) { return $text.Trim() }
    }
    return $null
}

function Find-EncodedCommand {
    param([object[]]$Events)
    $seen = @{}   # host and command line -> the last event reported
    foreach ($e in $Events) {
        if ($e.Id -ne 4688 -and $e.Id -ne 1) { continue }
        $commandLine = Get-Field $e 'CommandLine'
        $decoded = ConvertFrom-EncodedCommand $commandLine
        if ($null -eq $decoded) { continue }

        # A host with Sysmon and process auditing logs one process twice.
        $key = "$($e.Computer)|$commandLine"
        $last = $seen[$key]
        if ($last -and $last.Id -ne $e.Id -and ($e.Time - $last.Time).TotalSeconds -le 2) { continue }
        $seen[$key] = $e

        $parentField = 'ParentImage'
        if ($e.Id -eq 4688) { $parentField = 'ParentProcessName' }
        $parent = Get-Leaf (Get-Field $e $parentField)
        $severity = 'medium'; $what = 'Encoded PowerShell command'
        if ($decoded -match $RunsMoreCode) { $severity = 'high'; $what = 'Encoded PowerShell command that runs downloaded or packed code' }
        if ($parent -match $ServerOrOffice) { $severity = 'critical'; $what = "Encoded PowerShell command started by $parent" }
        New-TriageAlert -Event $e -Signature $what -Severity $severity -Technique 'T1059' `
            -Evidence ("parent: {0}; decoded: {1}" -f $parent, $decoded)
    }
}

function Find-PasswordAttack {
    param([object[]]$Events, [int]$WindowMinutes, [int]$SprayAccounts, [int]$BruteFailures, [int]$SuccessWithinMinutes)
    $window = [TimeSpan]::FromMinutes($WindowMinutes)
    $logons = @($Events | Where-Object { $_.Id -eq 4624 -or $_.Id -eq 4625 } | ForEach-Object {
            $ip = (Get-Field $_ 'IpAddress') -replace '^::ffff:', ''
            if ($ip -and $ip -ne '::1' -and $ip -notlike '127.*') {
                [pscustomobject]@{ Event = $_; Key = "$($_.Computer)|$ip"; Ip = $ip
                    User = (Get-Field $_ 'TargetUserName').ToLowerInvariant(); Failed = $_.Id -eq 4625 }
            }
        })
    foreach ($group in ($logons | Group-Object Key)) {
        $recent = New-Object System.Collections.Generic.Queue[object]
        $targets = @{}
        $raised = $null      # time of the last alert for this source
        $quietUntil = [DateTime]::MinValue
        foreach ($l in $group.Group) {
            $now = $l.Event.Time
            if (-not $l.Failed) {
                if ($raised -and $targets.ContainsKey($l.User) -and ($now - $raised).TotalMinutes -le $SuccessWithinMinutes) {
                    New-TriageAlert -Event $l.Event -Severity 'critical' -Technique 'T1078' -SourceIp $l.Ip `
                        -Signature 'Successful logon after a password attack from the same address' `
                        -Evidence ("account: {0}; logon type: {1}" -f $l.User, (Get-Field $l.Event 'LogonType'))
                    $targets.Remove($l.User)   # once per account
                }
                continue
            }
            $recent.Enqueue($l)
            while (($now - $recent.Peek().Event.Time) -gt $window) { [void]$recent.Dequeue() }
            if ($raised) { $targets[$l.User] = $true }
            if ($now -lt $quietUntil) { continue }

            $users = @($recent | ForEach-Object { $_.User } | Sort-Object -Unique)
            $worst = $recent | Group-Object User | Sort-Object Count -Descending | Select-Object -First 1
            $signature = $null
            if ($users.Count -ge $SprayAccounts) { $signature = 'Password spray' }
            elseif ($worst.Count -ge $BruteFailures) { $signature = 'Password brute force' }
            if ($signature) {
                foreach ($u in $users) { $targets[$u] = $true }
                $raised = $now
                $quietUntil = $now + $window   # one alert per window, not one per failure
                New-TriageAlert -Event $l.Event -Severity 'medium' -Technique 'T1110' -SourceIp $l.Ip -Signature $signature `
                    -Evidence ("{0} failures on {1} accounts in {2} minutes" -f $recent.Count, $users.Count, $WindowMinutes)
            }
        }
    }
}

function Test-SuspiciousCommand {
    # Why a persisted command line is worth a look, or '' when it is not.
    param([string]$CommandLine)
    if ($null -ne (ConvertFrom-EncodedCommand $CommandLine)) { return 'encoded command' }
    if ($CommandLine -match $WritableFolder -and $CommandLine -notmatch $AdminOnlyFolder) { return 'runs from a user-writable folder' }
    if ($CommandLine -match $Interpreter) { return 'runs a script interpreter' }
    return ''
}

function Find-Persistence {
    param([object[]]$Events)
    foreach ($e in $Events) {
        if ($e.Id -eq 7045) {
            $cmd = Get-Field $e 'ImagePath'
            $why = Test-SuspiciousCommand $cmd
            if ($why) {
                New-TriageAlert -Event $e -Severity 'high' -Technique 'T1543' -Signature "New service $why" `
                    -Evidence ("service: {0}; command: {1}" -f (Get-Field $e 'ServiceName'), $cmd)
            }
        } elseif ($e.Id -eq 4698) {
            $content = Get-Field $e 'TaskContent'
            $parts = foreach ($tag in 'Command', 'Arguments') {
                foreach ($m in [regex]::Matches($content, "(?s)<$tag>(.*?)</$tag>")) {
                    [System.Net.WebUtility]::HtmlDecode($m.Groups[1].Value)
                }
            }
            $cmd = $parts -join ' '
            $why = Test-SuspiciousCommand $cmd
            if ($why) {
                New-TriageAlert -Event $e -Severity 'high' -Technique 'T1053' -Signature "New scheduled task $why" `
                    -Evidence ("task: {0}; command: {1}" -f (Get-Field $e 'TaskName'), $cmd)
            }
        } elseif ($e.Id -eq 1102) {
            New-TriageAlert -Event $e -Severity 'high' -Technique 'T1070' -Signature 'Security audit log cleared' `
                -Evidence ("account: {0}" -f (Get-Field $e 'SubjectUserName'))
        }
    }
}

$events = foreach ($file in $Path) {
    $text = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $file).ProviderPath)
    # Windows PowerShell returns a JSON array as one object; the pipeline unrolls it.
    ConvertFrom-Json $text | ForEach-Object { $_ } | ForEach-Object {
        # PowerShell 7 parses ISO dates by itself, 5.1 leaves a string.
        $t = $_.TimeCreated
        if ($t -isnot [DateTime]) {
            $t = [DateTime]::Parse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
        }
        [pscustomobject]@{ Time = $t.ToUniversalTime(); Computer = ([string]$_.Computer).ToLowerInvariant()
            Log = [string]$_.Log; Id = [int]$_.Id; Data = $_.Data }
    }
}
$events = @($events | Where-Object { $LogOf.ContainsKey($_.Id) -and $_.Log -like $LogOf[$_.Id] } | Sort-Object Time)

$alerts = @(
    if ($events.Count) {
        Find-EncodedCommand $events
        Find-PasswordAttack $events $WindowMinutes $SprayAccounts $BruteFailures $SuccessWithinMinutes
        Find-Persistence $events
    }
) | Sort-Object timestamp
$alerts = @($alerts)

$json = if ($alerts.Count) { ConvertTo-Json -InputObject $alerts -Depth 3 } else { '[]' }
$full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
[System.IO.File]::WriteAllText($full, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ("{0} events read, {1} alerts written to {2}" -f $events.Count, $alerts.Count, $OutFile)
foreach ($g in ($alerts | Group-Object signature | Sort-Object Name)) { Write-Host ("  {0} x {1}" -f $g.Count, $g.Name) }
