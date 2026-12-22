<#
.SYNOPSIS
Hunt exported Windows events and write the hits as triage alerts.

.DESCRIPTION
Three hunts for what a network sensor cannot see. The output is triage's
native JSON, so the correlator and the scorer treat a hit like any alert.

  Encoded commands   Decodes the -EncodedCommand argument of any program, since
                     powershell.exe can be renamed. Medium, high if the text
                     holds a word from a list of ways to download or run more
                     code or if Java started it, critical if a web server, SQL
                     Server or an Office program did.  T1059
  Password attacks   Failed logons per host and source address in a sliding
                     window: many accounts is a spray, many failures on one
                     account is brute force, both medium. A logon that works
                     is critical, or high if the account had logged on from
                     that address before the first failure.  T1110, T1078
  Persistence        A new service or scheduled task that starts a script
                     interpreter, a file on a network share, or a file in an
                     unusual folder (outside Program Files and the folders
                     under Windows); a cleared audit log.
                     T1543, T1053, T1070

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

# Programs that have no business starting a shell. Java does it on build servers.
$ServerOrOffice = '^(w3wp|httpd|apache|nginx|php-cgi|tomcat\d*|sqlservr|winword|excel|powerpnt|outlook|msaccess|onenote)(\.exe)?$'
$Java = '^javaw?(\.exe)?$'
# Words that download, unpack or run more code. A list, so a determined author
# gets around it; the encoded command is still reported, as medium.
$RunsMoreCode = '(?i)\b(iex|invoke-expression|downloadstring|downloadfile|downloaddata|net\.webclient|httpclient|tcpclient|invoke-webrequest|iwr|wget|curl|invoke-restmethod|irm|start-bitstransfer|bitsadmin|certutil|frombase64string|scriptblock\]::create|virtualalloc|reflection\.assembly|add-type)\b'
$Interpreter = '^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|msiexec|installutil)(\.exe)?$'

# Where a program normally lives: Program Files, or a folder under Windows but
# not C:\Windows itself, where remote execution tools drop theirs (Explorer is
# the exception). Users can
# write to the Windows folders listed second. Defender runs from its own
# ProgramData folder, which only administrators can write to.
$SystemFolder = '^[a-z]:\\program files( \(x86\))?\\|^c:\\windows\\([^\\]+\\|explorer\.exe$)|^c:\\programdata\\microsoft\\windows defender\\'
$OpenWindowsFolder = '^c:\\windows\\(temp|tasks|tracing|debug|system32\\tasks|system32\\spool\\drivers\\color)\\'
$Variables = @{
    '%systemdrive%' = 'c:'; '%systemroot%' = 'c:\windows'; '%windir%' = 'c:\windows'
    '%comspec%' = 'c:\windows\system32\cmd.exe'
    '%programfiles%' = 'c:\program files'; '%programw6432%' = 'c:\program files'
    '%programfiles(x86)%' = 'c:\program files (x86)'
    '%commonprogramfiles%' = 'c:\program files\common files'
    '%commonprogramfiles(x86)%' = 'c:\program files (x86)\common files'
}   # anything else, %temp% or %programdata%, is an unusual place

# Ids are only unique inside a log: System has an event 1 of its own.
$LogOf = @{ 1 = '*Sysmon*'; 1102 = 'Security'; 4624 = 'Security'; 4625 = 'Security'
    4688 = 'Security'; 4698 = 'Security'; 7045 = 'System' }

function Get-Field {
    # A field of the event, '' when it is absent or Windows wrote '-'.
    param($Event, [string]$Name)
    if ($null -eq $Event.Data) { return '' }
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
        timestamp    = $Event.Time.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        host         = $Event.Computer
        signature    = $Signature
        severity     = $Severity
        technique_id = $Technique
        category     = 'windows-hunt'
        src_ip       = $SourceIp
        raw          = $Evidence
    }
}

function Split-CommandLine {
    # Arguments as Windows splits them: on spaces, except between quotes, and
    # the quotes themselves are dropped, so -e"n"c is -enc.
    param([string]$CommandLine)
    foreach ($m in [regex]::Matches($CommandLine, '(?:[^\s"]|"[^"]*(?:"|$))+')) { $m.Value.Replace('"', '') }
}

function ConvertFrom-EncodedCommand {
    <# The decoded text of a -EncodedCommand argument, or $null. PowerShell
       takes any prefix of the parameter name, "ec", and one or two dashes,
       a typographic dash or a slash in front. #>
    param([string]$CommandLine, [switch]$Nested)
    $arguments = @(Split-CommandLine $CommandLine)
    for ($i = 0; $i -lt $arguments.Count; $i++) {
        $argument = $arguments[$i]
        if ($argument -match '^(?:[-\u2013\u2014\u2015]{1,2}|/)([a-z]+)$' -and $i + 1 -lt $arguments.Count) {
            $name = $Matches[1].ToLowerInvariant()
            if ($name -eq 'ec' -or 'encodedcommand'.StartsWith($name)) {
                try { $bytes = [Convert]::FromBase64String($arguments[$i + 1]) } catch { continue }
                $text = [System.Text.Encoding]::Unicode.GetString($bytes)
                # Any base64 decodes to something. Three plain characters in a
                # row is a word; random bytes almost never give one.
                if ($text -match '[\x20-\x7e]{3}') { return $text.Trim() }
            }
        } elseif (-not $Nested -and $argument -match '\s') {
            # cmd /c "powershell -enc ..." is one argument.
            $inner = ConvertFrom-EncodedCommand $argument -Nested
            if ($null -ne $inner) { return $inner }
        }
    }
    return $null
}

function Find-EncodedCommand {
    param([object[]]$Events)
    $rank = @{ medium = 1; high = 2; critical = 3 }
    $seen = @{}   # host and decoded text -> the last alert's time and rank
    foreach ($e in $Events) {
        if ($e.Id -ne 4688 -and $e.Id -ne 1) { continue }
        $decoded = ConvertFrom-EncodedCommand (Get-Field $e 'CommandLine')
        if ($null -eq $decoded) { continue }

        $parentField = 'ParentImage'
        if ($e.Id -eq 4688) { $parentField = 'ParentProcessName' }
        $parent = Get-Leaf (Get-Field $e $parentField)
        $severity = 'medium'; $what = 'Encoded PowerShell command'
        # A backtick inside a word changes nothing for PowerShell.
        if ($decoded.Replace('`', '') -match $RunsMoreCode) { $severity = 'high'; $what = 'Encoded PowerShell command that downloads or runs more code' }
        if ($parent -match $Java) { $severity = 'high'; $what = "Encoded PowerShell command started by $parent" }
        if ($parent -match $ServerOrOffice) { $severity = 'critical'; $what = "Encoded PowerShell command started by $parent" }

        # Sysmon and process auditing log one process twice, and a command that
        # goes through cmd.exe shows up in both processes. The second one only
        # counts if it says something worse.
        $key = "$($e.Computer)|$decoded"
        if ($seen.ContainsKey($key) -and ($e.Time - $seen[$key].Time).TotalSeconds -le 2 -and $rank[$severity] -le $seen[$key].Rank) { continue }
        $seen[$key] = @{ Time = $e.Time; Rank = $rank[$severity] }
        New-TriageAlert -Event $e -Signature $what -Severity $severity -Technique 'T1059' `
            -Evidence ("parent: {0}; decoded: {1}" -f $parent, $decoded)
    }
}

function Get-Account {
    # The account name alone. A failed logon keeps the name as it was typed,
    # user@domain or DOMAIN\user; a successful one has the short name.
    param($Event)
    return ((Get-Field $Event 'TargetUserName') -replace '^.*\\', '' -replace '@.*$', '').ToLowerInvariant()
}

function New-LogonAlert {
    param($Logon, [bool]$Known)
    $severity = 'critical'; $what = 'Successful logon from an address attacking passwords'
    if ($Known) { $severity = 'high'; $what = 'Successful logon from an address attacking passwords, account seen there before' }
    New-TriageAlert -Event $Logon.Event -Severity $severity -Technique 'T1078' -SourceIp $Logon.Ip -Signature $what `
        -Evidence ("account: {0}; logon type: {1}" -f $Logon.User, (Get-Field $Logon.Event 'LogonType'))
}

function Find-PasswordAttack {
    param([object[]]$Events, [int]$WindowMinutes, [int]$SprayAccounts, [int]$BruteFailures, [int]$SuccessWithinMinutes)
    $window = [TimeSpan]::FromMinutes($WindowMinutes)
    $logons = @($Events | Where-Object { $_.Id -eq 4624 -or $_.Id -eq 4625 } | ForEach-Object {
            $ip = (Get-Field $_ 'IpAddress') -replace '^::ffff:', ''
            if ($ip -and $ip -ne '::1' -and $ip -notlike '127.*') {
                [pscustomobject]@{ Event = $_; Key = "$($_.Computer)|$ip"; Ip = $ip
                    User = Get-Account $_; Failed = $_.Id -eq 4625 }
            }
        })
    foreach ($group in ($logons | Group-Object Key)) {
        $failed = New-Object System.Collections.Generic.Queue[object]   # failures in the window
        $worked = New-Object System.Collections.Generic.Queue[object]   # logons in the window
        # Account names come from the attacker. On a hashtable, a key named
        # "count" hides the Count property, hence PSBase; the rest are sets.
        $count = @{}                                                           # account -> failures in the window
        $known = New-Object System.Collections.Generic.HashSet[string]         # logged on before the first failure
        $tried = New-Object System.Collections.Generic.HashSet[string]         # failed in the attack
        $reported = New-Object System.Collections.Generic.HashSet[string]
        $raised = $null    # time of the last alert on this source
        $sprayed = $null   # time of the last spray alert
        foreach ($l in $group.Group) {
            $now = $l.Event.Time
            while ($failed.Count -and ($now - $failed.Peek().Event.Time) -gt $window) {
                $old = $failed.Dequeue().User
                if ($count[$old] -gt 1) { $count[$old]-- } else { $count.Remove($old) }
            }
            while ($worked.Count -and ($now - $worked.Peek().Event.Time) -gt $window) {
                $u = $worked.Dequeue().User
                if (-not $reported.Contains($u)) { [void]$known.Add($u) }
            }
            if ($raised -and ($now - $raised).TotalMinutes -gt $SuccessWithinMinutes) {
                $raised = $null; $sprayed = $null; $tried.Clear(); $reported.Clear()
            }

            $hits = @()
            if ($l.Failed) {
                $failed.Enqueue($l)
                $count[$l.User] = 1 + [int]$count[$l.User]
                if ($raised) { [void]$tried.Add($l.User) }
                # One alert per window, not one per failure. A brute force does
                # not silence the spray that follows it.
                $accounts = $count.PSBase.Count
                if ($accounts -ge $SprayAccounts -and (-not $sprayed -or ($now - $sprayed) -ge $window)) {
                    $sprayed = $now
                    $signature = 'Password spray'
                    $evidence = "{0} failures on {1} accounts in {2} minutes" -f $failed.Count, $accounts, $WindowMinutes
                } elseif ($count[$l.User] -ge $BruteFailures -and (-not $raised -or ($now - $raised) -ge $window)) {
                    $signature = 'Password brute force'
                    $evidence = "{0} failures on {1} in {2} minutes" -f $count[$l.User], $l.User, $WindowMinutes
                } else { continue }
                $raised = $now
                foreach ($u in $count.PSBase.Keys) { [void]$tried.Add($u) }
                New-TriageAlert -Event $l.Event -Severity 'medium' -Technique 'T1110' -SourceIp $l.Ip -Signature $signature -Evidence $evidence

                # The right password may have worked before the threshold. A
                # logon before the first failure is an ordinary one, or the
                # first guess of a spray.
                $first = $failed.Peek().Event.Time
                foreach ($w in $worked) {
                    $early = $w.Event.Time -lt $first
                    if ($early -and -not $reported.Contains($w.User)) { [void]$known.Add($w.User) }
                    if (-not $early -or $signature -eq 'Password spray') { $hits += $w }
                }
            } else {
                if ($l.User -eq 'anonymous logon' -or $l.User -like '*$') { continue }   # not a person's password
                $worked.Enqueue($l)
                if ($raised) { $hits = @($l) }
            }
            foreach ($h in $hits) {
                # In a spray the account with the right password never fails, so
                # any logon close to it counts. Otherwise it has to be an
                # account the attack tried.
                $close = $sprayed -and ($h.Event.Time - $sprayed) -le $window
                if (($close -or $tried.Contains($h.User)) -and $reported.Add($h.User)) {
                    New-LogonAlert $h ($known.Contains($h.User))
                }
            }
        }
    }
}

function Resolve-CommandPath {
    # One spelling per path: lower case, backslashes, variables replaced.
    param([string]$FilePath)
    $p = $FilePath.Trim().Trim('"').ToLowerInvariant().Replace('/', '\')
    foreach ($name in $Variables.Keys) { $p = $p.Replace($name, $Variables[$name]) }
    $p = $p -replace '^\\\\\?\\unc\\', '\\' -replace '^\\(\?\?|\\\?|\\\.)\\', '' -replace '^\\systemroot\\', 'c:\windows\'
    return $p -replace '\\progra~1\\', '\program files\' -replace '\\progra~2\\', '\program files (x86)\' -replace '\\progra~3\\', '\programdata\'
}

function Split-Executable {
    # The program of a command line. Services often leave a path with spaces
    # unquoted, so the first program extension ends it.
    param([string]$CommandLine)
    $c = $CommandLine.Trim()
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    $first = ($c -split '\s')[0]
    if ((Get-Leaf $first) -match $Interpreter) { return $first }
    if ($c -match '^(.+?\.(?:exe|com|bat|cmd|scr|sys|ps1|vbs|js|pif))(?=[\s/"]|$)') { return $Matches[1] }
    return $first
}

function Test-SuspiciousCommand {
    # Why a persisted command is worth a look, or '' when it is not. Only the
    # program is judged: a log file in ProgramData is no reason.
    param([string]$Program, [string]$CommandLine)
    if ($null -ne (ConvertFrom-EncodedCommand $CommandLine)) { return 'holds an encoded command' }
    $path = Resolve-CommandPath $Program
    if ((Get-Leaf $path) -match $Interpreter) { return 'starts a script interpreter' }
    if ($path.StartsWith('\\')) { return 'runs from a network share' }
    if ($path -match '(^|\\)\.\.\\') { return 'runs from an unusual folder' }   # hides where it goes
    # A bare name, or a driver path relative to the Windows folder.
    if ($path -notmatch '^([a-z]:|%)') { return '' }
    if ($path -notmatch $SystemFolder -or $path -match $OpenWindowsFolder) { return 'runs from an unusual folder' }
    return ''
}

function Find-Persistence {
    param([object[]]$Events)
    foreach ($e in $Events) {
        if ($e.Id -eq 7045) {
            $cmd = Get-Field $e 'ImagePath'
            $why = Test-SuspiciousCommand (Split-Executable $cmd) $cmd
            if ($why) {
                New-TriageAlert -Event $e -Severity 'high' -Technique 'T1543' -Signature "New service $why" `
                    -Evidence ("service: {0}; command: {1}" -f (Get-Field $e 'ServiceName'), $cmd)
            }
        } elseif ($e.Id -eq 4698) {
            # A task can hold several actions, each with a command of its own.
            foreach ($m in [regex]::Matches((Get-Field $e 'TaskContent'), '(?s)<Exec\b[^>]*>(.*?)</Exec>')) {
                $program, $arguments, $folder = foreach ($tag in 'Command', 'Arguments', 'WorkingDirectory') {
                    [System.Net.WebUtility]::HtmlDecode([regex]::Match($m.Groups[1].Value, "(?s)<$tag>(.*?)</$tag>").Groups[1].Value)
                }
                $cmd = "$program $arguments".Trim()
                # A bare name is looked up in the working directory first.
                if ($folder -and (Get-Leaf $program) -notmatch $Interpreter -and $program -notmatch '[\\/:%]') {
                    $program = "$($folder.Trim().Trim('"'))\$($program.Trim().Trim('"'))"
                    $cmd = "$program $arguments".Trim()
                }
                $why = Test-SuspiciousCommand $program $cmd
                if ($why) {
                    New-TriageAlert -Event $e -Severity 'high' -Technique 'T1053' -Signature "New scheduled task $why" `
                        -Evidence ("task: {0}; command: {1}" -f (Get-Field $e 'TaskName'), $cmd)
                    break   # one alert per task
                }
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
