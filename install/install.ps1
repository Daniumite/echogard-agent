# EchoGard agent installer for Windows (monagent). Run in PowerShell as
# Administrator, with the command the app shows:
#
#   & ([scriptblock]::Create((irm https://HUB/install.ps1))) -Url https://HUB -Code CODE
#
# What it does:
#   1. Downloads monagent-windows-amd64.exe from the hub and checks its
#      SHA-256 against the hub's checksums.txt (HTTPS only).
#   2. Installs it in "C:\Program Files\EchoGard" and keeps its settings in
#      "C:\ProgramData\monagent", readable only by SYSTEM, Administrators
#      and the agent's own account (NT AUTHORITY\LocalService).
#   3. Enrolls with the one-time code, then runs it as the "monagent"
#      service under LocalService (not an administrator), restarted on failure.
#      The service gets its own SID (NT SERVICE\monagent), and only that SID
#      is allowed to read the Security event log (logins, RDP, lockouts).
#   4. Unless -NoAutoUpdate: a scheduled task runs "monagent self-update
#      --if-due" as SYSTEM every 15 minutes. It asks the hub every 6 hours or
#      right after "Update now", installs only releases signed with the
#      EchoGard release key, and rolls back if the new agent does not report.
#   5. Only with -Actions (Runbooks and Quick Fix): see "Runbooks" below.
#
# Options:
#   -Actions         turn on Runbooks: run scripts you list in
#                    C:\ProgramData\monagent\actions.d, only for requests
#                    signed by an iPhone you paired
#   -Pair KEY        with -Actions: pair the iPhone whose public key the app
#                    put in this command, so it can sign requests right away
#   -PairName NAME   the name shown for that iPhone (default "iPhone")
#   -NoAutoUpdate    do not create the update task (update by reinstalling)
#   -Uninstall       remove the agent, its service, task and settings
#   -Download URL    where to download binaries (default: URL/download)
#   -Yes             do not ask for confirmation
#
# Files downloaded by PowerShell carry no "downloaded from the internet"
# mark, so Windows SmartScreen does not stop the agent.
#
# Runbooks (-Actions):
#   - actions.d (one YAML file per script) and devices.d (paired iPhones)
#     inside C:\ProgramData\monagent: owned by Administrators, changeable
#     only by SYSTEM and Administrators, readable by the agent.
#   - Three actions, active only once you pair an iPhone: update-defender
#     (Defender signatures), flush-dns (DNS client cache), and
#     restart-service.yml.example (rename it and list your services). Their
#     scripts are in C:\Program Files\EchoGard\actions.
#   - The "monagent-actions" service runs as LocalSystem and listens on the
#     named pipe \\.\pipe\monagent-actions, which only SYSTEM, Administrators
#     and NT SERVICE\monagent can open, never from the network. It checks
#     every request again (signature of a paired iPhone, this server,
#     2-minute expiry, nonce never seen, action and options from your file)
#     with its own nonce store in C:\ProgramData\monagent-actions, so neither
#     the hub nor the agent alone can run anything.
#   - Trade-off: "write" scripts run AS LocalSystem and can do anything an
#     administrator can. Only .exe and .ps1 files are accepted (.bat and .cmd
#     re-read their arguments through cmd.exe); a script that takes too long
#     is stopped together with every process it started. Every run is
#     written to C:\ProgramData\monagent\audit.log.

[CmdletBinding()]
param(
	[string]$Url = "",
	[string]$Code = "",
	[string]$Download = "",
	[switch]$Actions,
	[string]$Pair = "",
	[string]$PairName = "iPhone",
	[string]$PairExpect = "",
	[switch]$NoAutoUpdate,
	[switch]$Uninstall,
	[switch]$Yes
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$ServiceName = "monagent"
$TaskName = "EchoGard agent update"
$InstallDir = Join-Path $env:ProgramFiles "EchoGard"
$Bin = Join-Path $InstallDir "monagent.exe"
$DataDir = Join-Path $env:ProgramData "monagent"
$StateDir = Join-Path $DataDir "state"
$UpdateDir = Join-Path $env:ProgramData "monagent-update"
$AgentAccount = "NT AUTHORITY\LocalService"
$RunnerName = "monagent-actions"
$ActionsDir = Join-Path $DataDir "actions.d"
$DevicesDir = Join-Path $DataDir "devices.d"
$RunnerDir = Join-Path $env:ProgramData "monagent-actions"
$ScriptsDir = Join-Path $InstallDir "actions"

function Fail([string]$msg) {
	Write-Host "monagent install: $msg" -ForegroundColor Red
	exit 1
}

function Test-Admin {
	$id = [Security.Principal.WindowsIdentity]::GetCurrent()
	return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Remove-ServiceNamed([string]$name) {
	$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
	if ($svc) {
		if ($svc.Status -ne "Stopped") { Stop-Service -Name $name -Force -ErrorAction SilentlyContinue }
		& sc.exe delete $name | Out-Null
		Start-Sleep -Seconds 2
	}
}

# The SID of NT SERVICE\monagent ("" when the service does not exist).
function Get-AgentSid {
	try {
		return (New-Object Security.Principal.NTAccount("NT SERVICE\$ServiceName")).Translate([Security.Principal.SecurityIdentifier]).Value
	} catch { return "" }
}

function Get-SecurityLogAccess {
	foreach ($line in (& wevtutil.exe gl Security)) {
		if ($line -match '^\s*channelAccess:\s*(.+)$') { return $Matches[1].Trim() }
	}
	return ""
}

# Lets the agent's own service SID (and nothing else new) read the Security log.
function Grant-SecurityLog([string]$sid) {
	$ca = Get-SecurityLogAccess
	if ($ca -eq "") { Write-Host "!   Could not read the Security log permissions: login events stay off" -ForegroundColor Yellow; return }
	$ace = "(A;;0x1;;;$sid)"
	if ($ca.Contains($ace)) { return }
	# Add it to the DACL, before an audit part (S:) if there is one.
	$i = $ca.IndexOf("S:")
	if ($i -ge 0) { $ca = $ca.Insert($i, $ace) } else { $ca = $ca + $ace }
	& wevtutil.exe sl Security "/ca:$ca"
	if ($LASTEXITCODE -ne 0) { Write-Host "!   Could not give the agent read access to the Security log: login events stay off" -ForegroundColor Yellow; return }
	Write-Host "OK  The agent can read the Security log (read only)"
}

function Revoke-SecurityLog([string]$sid) {
	if ($sid -eq "") { return }
	$ca = Get-SecurityLogAccess
	$ace = "(A;;0x1;;;$sid)"
	if ($ca.Contains($ace)) { & wevtutil.exe sl Security ("/ca:" + $ca.Replace($ace, "")) | Out-Null }
}

function Remove-Agent {
	Revoke-SecurityLog (Get-AgentSid)
	Remove-ServiceNamed $RunnerName
	Remove-ServiceNamed $ServiceName
	Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
	foreach ($p in @($InstallDir, $UpdateDir, $RunnerDir)) {
		if (Test-Path $p) { Remove-Item -Recurse -Force $p -ErrorAction SilentlyContinue }
	}
	# Your action files are yours: keep them if there are any (the samples
	# this script adds do not count).
	$samples = @("update-defender.yml", "flush-dns.yml", "restart-service.yml.example")
	if ((Test-Path $ActionsDir) -and (Get-ChildItem -Force $ActionsDir | Where-Object { $samples -notcontains $_.Name } | Select-Object -First 1)) {
		Get-ChildItem -Force $DataDir | Where-Object { $_.Name -ne "actions.d" } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
		Write-Host "Kept your action files in $ActionsDir (delete that folder if you do not need it)"
	} elseif (Test-Path $DataDir) {
		Remove-Item -Recurse -Force $DataDir -ErrorAction SilentlyContinue
	}
}

# Owned by Administrators, changeable only by SYSTEM and Administrators;
# $agentRead lets the agent read it. Nothing inherited from the parent
# (C:\ProgramData\monagent lets the agent write).
function Set-AdminOnlyAcl([string]$path, [bool]$agentRead) {
	& icacls.exe $path /setowner "*S-1-5-32-544" | Out-Null
	if ($LASTEXITCODE -ne 0) { Fail "could not set the owner of $path" }
	& icacls.exe $path /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
	if ($LASTEXITCODE -ne 0) { Fail "could not set permissions on $path" }
	if ($agentRead) {
		& icacls.exe $path /grant:r "*S-1-5-19:(OI)(CI)RX" | Out-Null
		if ($LASTEXITCODE -ne 0) { Fail "could not give the agent read access to $path" }
	}
}

# Writes a file without a byte order mark, only if it is not there yet (your
# edits are kept on reinstall).
function Write-NewFile([string]$path, [string]$text) {
	if (Test-Path $path) { return }
	[IO.File]::WriteAllText($path, $text.Replace("`r`n", "`n"))
}

function Install-Actions {
	foreach ($d in @($ActionsDir, $DevicesDir, $RunnerDir, $ScriptsDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
	Set-AdminOnlyAcl $ActionsDir $true
	Set-AdminOnlyAcl $DevicesDir $true
	Set-AdminOnlyAcl $RunnerDir $false

	$scripts = @{
		"update-defender.ps1" = @'
# Updates Microsoft Defender's signatures (EchoGard Quick Fix).
$ErrorActionPreference = "Stop"
Update-MpSignature
$s = Get-MpComputerStatus
Write-Output ("Defender signatures " + $s.AntivirusSignatureVersion + ", " + $s.AntivirusSignatureAge + " days old")
'@
		"flush-dns.ps1" = @'
# Empties the DNS client cache.
$ErrorActionPreference = "Stop"
Clear-DnsClientCache
Write-Output "DNS client cache cleared"
'@
		"restart-service.ps1" = @'
# Restarts one Windows service. The service names it may get are listed in
# actions.d\restart-service.yml.
param([Parameter(Mandatory = $true)][string]$Service)
$ErrorActionPreference = "Stop"
Restart-Service -Name $Service -Force
$s = Get-Service -Name $Service
Write-Output ($s.DisplayName + " is " + $s.Status)
'@
	}
	foreach ($k in $scripts.Keys) {
		$p = Join-Path $ScriptsDir $k
		# Scripts are ours: always the current version.
		[IO.File]::WriteAllText($p, $scripts[$k].Replace("`r`n", "`n"))
	}
	& icacls.exe $ScriptsDir /setowner "*S-1-5-32-544" /T /C | Out-Null

	Write-NewFile (Join-Path $ActionsDir "update-defender.yml") @"
name: update-defender
title: Update Defender signatures
description: Download the latest Microsoft Defender signatures now.
mode: write
command: $ScriptsDir\update-defender.ps1
timeout: 300
"@
	Write-NewFile (Join-Path $ActionsDir "flush-dns.yml") @"
name: flush-dns
title: Flush the DNS cache
description: Empty the DNS client cache of this server.
mode: write
command: $ScriptsDir\flush-dns.ps1
timeout: 60
"@
	# Not active until you rename it to restart-service.yml and list your services.
	Write-NewFile (Join-Path $ActionsDir "restart-service.yml.example") @"
name: restart-service
title: Restart a service
description: Restart one of the services listed below.
mode: write
command: $ScriptsDir\restart-service.ps1
timeout: 120
args:
  - name: service
    values: [W3SVC, Spooler]
"@
	Get-ChildItem -Force $ActionsDir | ForEach-Object { & icacls.exe $_.FullName /setowner "*S-1-5-32-544" | Out-Null }

	$runnerPath = '"' + $Bin + '" actions-runner'
	New-Service -Name $RunnerName -BinaryPathName $runnerPath -DisplayName "EchoGard actions" -StartupType Automatic `
		-Description "Runs the write actions in C:\ProgramData\monagent\actions.d, only for requests signed by a paired iPhone." | Out-Null
	& sc.exe failure $RunnerName reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
	Start-Service -Name $RunnerName
	Write-Host "OK  Runbooks on: service '$RunnerName' (LocalSystem) on \\.\pipe\monagent-actions"
}

# Only SYSTEM, Administrators and (when $agent) the agent's account; nothing
# inherited, so ordinary users cannot read the agent's token.
function Set-PrivateAcl([string]$path, [bool]$agent) {
	& icacls.exe $path /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
	if ($LASTEXITCODE -ne 0) { Fail "could not set permissions on $path" }
	if ($agent) {
		& icacls.exe $path /grant:r "*S-1-5-19:(OI)(CI)M" | Out-Null
		if ($LASTEXITCODE -ne 0) { Fail "could not give the agent access to $path" }
	}
}

if (-not (Test-Admin)) { Fail "run PowerShell as Administrator (right click, Run as administrator)" }

if ($Uninstall) {
	Remove-Agent
	Write-Host "monagent removed"
	exit 0
}

if ($Url -eq "") { Fail "-Url is required" }
if ($Code -eq "") { Fail "-Code is required" }
$Url = $Url.TrimEnd("/")
if (-not $Url.StartsWith("https://")) { Fail "the hub URL must start with https://" }
if ($Download -eq "") { $Download = "$Url/download" }
$Download = $Download.TrimEnd("/")
if (-not $Download.StartsWith("https://")) { Fail "the download URL must start with https://" }

$arch = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
# ARM64 Windows runs the amd64 build through its x64 emulation.
if ($arch -ne "AMD64" -and $arch -ne "ARM64") { Fail "this agent needs 64-bit Windows (found $arch)" }
$Name = "monagent-windows-amd64.exe"
# Go (the agent's language) runs on Windows 10 / Server 2016 and newer only.
$osv = [Environment]::OSVersion.Version
if ($osv.Major -lt 10) { Fail "this is Windows $osv (Server 2008 R2 or 2012): use the legacy agent instead (in the app: Add server > Older Windows, or $Url/install-legacy.ps1)" }

if ($Pair -ne "") {
	# A P-256 public key, base64url (the app writes it); checked again by the agent.
	if ($Pair -notmatch '^[A-Za-z0-9_-]{60,120}$') { Fail "-Pair is not a device key from the app" }
	if ($PairName.Length -lt 1 -or $PairName.Length -gt 40) { Fail "-PairName must be 1-40 characters" }
	if ($PairExpect -ne "" -and $PairExpect -notmatch '^[0-9A-Fa-f]{16,64}$') { Fail "-PairExpect is not a fingerprint from the app" }
	$Actions = [switch]$true
}

Write-Host ""
Write-Host "EchoGard agent for Windows will:"
Write-Host "  - install $Bin (checked against the hub's SHA-256)"
Write-Host "  - keep its settings in $DataDir (SYSTEM, Administrators and the agent only)"
Write-Host "  - run as the '$ServiceName' service under $AgentAccount, outbound HTTPS only"
Write-Host "  - let only its own service SID read the Security log (logins, RDP, lockouts)"
if ($Actions) {
	Write-Host "  - turn on Runbooks (-Actions): actions.d and devices.d changeable only by Administrators,"
	Write-Host "    and the '$RunnerName' service as LocalSystem on a local-only named pipe. Your"
	Write-Host "    'write' scripts run as LocalSystem, only for requests a paired iPhone signs."
	if ($Pair -ne "") { Write-Host "  - pair the iPhone '$PairName' so it can sign Runbook requests (Face ID)" }
}
if ($NoAutoUpdate) {
	Write-Host "  - not update itself (-NoAutoUpdate): reinstall to update"
} else {
	Write-Host "  - update itself with releases signed by EchoGard, rolling back on failure"
}
Write-Host ""
if (-not $Yes) {
	$answer = Read-Host "Continue? [y/N]"
	if ($answer -notmatch "^[yYsS]") { Fail "cancelled" }
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("monagent-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
	$exe = Join-Path $tmp $Name
	$sums = Join-Path $tmp "checksums.txt"
	Invoke-WebRequest -UseBasicParsing -Uri "$Download/$Name" -OutFile $exe
	Invoke-WebRequest -UseBasicParsing -Uri "$Download/checksums.txt" -OutFile $sums
	$want = ""
	foreach ($line in Get-Content $sums) {
		$parts = $line -split "\s+"
		if ($parts.Count -ge 2 -and $parts[1].TrimStart("*") -eq $Name) { $want = $parts[0].ToLower() }
	}
	if ($want -eq "") { Fail "no checksum for $Name" }
	$got = (Get-FileHash -Algorithm SHA256 -Path $exe).Hash.ToLower()
	if ($got -ne $want) { Fail "checksum mismatch for $Name (got $got)" }
	Write-Host "OK  Downloaded and verified $Name"

	# Both services run monagent.exe: stop them before replacing it.
	$hadRunner = [bool](Get-Service -Name $RunnerName -ErrorAction SilentlyContinue)
	Remove-ServiceNamed $RunnerName
	Remove-ServiceNamed $ServiceName

	New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
	Copy-Item -Force $exe $Bin
	foreach ($d in @($DataDir, $StateDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
	Set-PrivateAcl $DataDir $true
	New-Item -ItemType Directory -Force -Path $UpdateDir | Out-Null
	Set-PrivateAcl $UpdateDir $false

	if (Test-Path (Join-Path $DataDir 'config.json')) { Write-Host '  This computer already has the EchoGard agent: it stays the same server in your account.' }
	& $Bin enroll --url $Url --code $Code --dir $DataDir
	if ($LASTEXITCODE -ne 0) { Fail "enrollment failed (the code works once and expires: make a new one in the app)" }
	Write-Host "OK  Enrolled"

	$binPath = '"' + $Bin + '" run'
	New-Service -Name $ServiceName -BinaryPathName $binPath -DisplayName "EchoGard agent" -StartupType Automatic `
		-Description "Sends this server's health to EchoGard (outbound HTTPS only)." | Out-Null
	$wmi = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
	$r = Invoke-CimMethod -InputObject $wmi -MethodName Change -Arguments @{ StartName = $AgentAccount; StartPassword = "" }
	if ($r.ReturnValue -ne 0) { Fail "could not set the service account (error $($r.ReturnValue))" }
	& sc.exe failure $ServiceName reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
	# Its own SID in its token: the Security log and the Runbooks pipe grant
	# that SID, not every LocalService service.
	& sc.exe sidtype $ServiceName unrestricted | Out-Null
	if ($LASTEXITCODE -ne 0) { Fail "could not give the service its own SID" }
	$agentSid = Get-AgentSid
	if ($agentSid -eq "") { Fail "could not find NT SERVICE\$ServiceName" }
	Grant-SecurityLog $agentSid

	if ($Actions) {
		Install-Actions
	} elseif ($hadRunner) {
		Write-Host "!   Runbooks are now off (reinstall with -Actions to keep them)" -ForegroundColor Yellow
	}
	if ($Actions -and $Pair -ne "") {
		if ($PairExpect -ne "") { & $Bin pair-device $Pair --name $PairName --expect $PairExpect --yes }
		else { & $Bin pair-device $Pair --name $PairName --yes }
		if ($LASTEXITCODE -eq 0) { Write-Host "OK  iPhone '$PairName' paired" }
		else { Write-Host "!   Pairing failed: in the app, Runbooks > Pair this iPhone" -ForegroundColor Yellow }
	}
	Start-Service -Name $ServiceName
	Write-Host "OK  Service '$ServiceName' running as $AgentAccount"

	Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
	if (-not $NoAutoUpdate) {
		$action = New-ScheduledTaskAction -Execute $Bin -Argument "self-update --if-due"
		$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(15) -RepetitionInterval (New-TimeSpan -Minutes 15)
		$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
		$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -StartWhenAvailable -MultipleInstances IgnoreNew
		Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
			-Description "Installs signed EchoGard agent releases and rolls back on failure." | Out-Null
		Write-Host "OK  Automatic updates on (signed releases only, rollback on failure)"
	}
}
finally {
	Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

Write-Host ""
if ($Actions) {
	Write-Host "Runbooks: pair your iPhone in the app (server > Runbooks > Pair this iPhone),"
	Write-Host "then check your action files with: & `"$Bin`" actions check"
}
Write-Host "Done. The server appears in the app within a minute."
Write-Host "To remove it: & ([scriptblock]::Create((irm $Url/install.ps1))) -Uninstall"
