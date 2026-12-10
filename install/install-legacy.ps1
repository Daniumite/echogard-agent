# EchoGard agent installer for Windows Server 2008 R2 and 2012 (legacy agent).
# Read it before running it: it prints what it will do and asks first.
#
# For Windows Server 2016 and newer use install.ps1 instead.
#
# Works in PowerShell 2.0 (no irm, Invoke-WebRequest, Get-FileHash, CIM or
# ScheduledTasks cmdlets). Run PowerShell as Administrator:
#
#   [Net.ServicePointManager]::SecurityProtocol = 3072; & ([scriptblock]::Create((New-Object Net.WebClient).DownloadString('https://HUB/install-legacy.ps1'))) -Url https://HUB -Code ABCD2345
#
# The legacy agent sends the same metrics as the normal one but has no
# Runbooks (Quick Fix): nothing runs scripts on a system that no longer gets
# security updates. It talks to the hub with its own TLS 1.2+ (not the
# system's), so only this download needs TLS 1.2 in PowerShell. PowerShell 3
# or newer (with .NET 4.5) has it. PowerShell 2.0 runs on the .NET 2.0
# runtime and does NOT, even with .NET 4.5 installed, unless Microsoft's
# "TLS 1.2 for .NET 3.5.1" update (KB3154518 on 2008 R2 SP1) or WMF 5.1 is
# installed. Then download install-legacy.ps1, download/checksums.txt and
# download/monagent-windows-legacy-amd64.exe on another PC into C:\echogard,
# copy that folder to the server and, in the same PowerShell window (some
# old servers have no `powershell` on PATH):
#
#   Set-ExecutionPolicy -Scope Process Bypass -Force; & C:\echogard\install-legacy.ps1 -Url https://HUB -Code ABCD2345 -From C:\echogard
#
# What it does:
#   1. Downloads monagent-windows-legacy-amd64.exe and checks its SHA-256.
#   2. Installs it to C:\Program Files\EchoGard\monagent.exe.
#   3. Keeps settings in C:\ProgramData\monagent (SYSTEM, Administrators and
#      the agent only).
#   4. Runs it as the "monagent" service under NT AUTHORITY\LocalService,
#      with its own service SID, outbound HTTPS only.
#   5. Lets only that SID read the Security log (logins, RDP, lockouts).
#   6. Unless -NoAutoUpdate: a scheduled task (SYSTEM, every 15 minutes)
#      installs signed legacy releases and rolls back on failure.
#
# Options:
#   -From DIR        install from files you copied (no download)
#   -NoAutoUpdate    do not create the update task
#   -Uninstall       remove the agent, its service, task and settings
#   -Yes             do not ask for confirmation

param(
	[string]$Url = "",
	[string]$Code = "",
	[string]$Download = "",
	[string]$From = "",
	[switch]$NoAutoUpdate,
	[switch]$Uninstall,
	[switch]$Yes
)

$ErrorActionPreference = "Stop"

$ServiceName = "monagent"
$TaskName = "EchoGard agent update"
$InstallDir = Join-Path $env:ProgramFiles "EchoGard"
$Bin = Join-Path $InstallDir "monagent.exe"
$DataDir = Join-Path $env:ProgramData "monagent"
$StateDir = Join-Path $DataDir "state"
$UpdateDir = Join-Path $env:ProgramData "monagent-update"
$AgentAccount = "NT AUTHORITY\LocalService"
$Name = "monagent-windows-legacy-amd64.exe"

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

function Grant-SecurityLog([string]$sid) {
	$ca = Get-SecurityLogAccess
	if ($ca -eq "") { Write-Host "!   Could not read the Security log permissions: login events stay off" -ForegroundColor Yellow; return }
	$ace = "(A;;0x1;;;$sid)"
	if ($ca.Contains($ace)) { return }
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

function Remove-UpdateTask {
	# With "Stop", PowerShell turns schtasks' "cannot find the file" on stderr
	# (no task yet: the normal case) into an error that ends the script.
	$ErrorActionPreference = "Continue"
	& schtasks.exe /Query /TN $TaskName 2>$null | Out-Null
	if ($LASTEXITCODE -eq 0) { & schtasks.exe /Delete /TN $TaskName /F | Out-Null }
}

function Remove-Agent {
	Revoke-SecurityLog (Get-AgentSid)
	Remove-ServiceNamed $ServiceName
	Remove-UpdateTask
	foreach ($p in @($InstallDir, $UpdateDir, $DataDir)) {
		if (Test-Path $p) { Remove-Item -Recurse -Force $p -ErrorAction SilentlyContinue }
	}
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

function Get-Sha256([string]$path) {
	$sha = [Security.Cryptography.SHA256]::Create()
	$fs = [IO.File]::OpenRead($path)
	try { $bytes = $sha.ComputeHash($fs) } finally { $fs.Close() }
	return ([BitConverter]::ToString($bytes) -replace "-", "").ToLower()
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
if ($arch -ne "AMD64") { Fail "the legacy agent needs 64-bit Windows Server 2008 R2 or 2012 (found $arch)" }
$ver = [Environment]::OSVersion.Version
if ($ver.Major -lt 6 -or ($ver.Major -eq 6 -and $ver.Minor -lt 1)) { Fail "the legacy agent needs Windows Server 2008 R2 or newer (found $ver)" }
if ($ver.Major -ge 10) { Write-Host "!   This is Windows 10 / Server 2016 or newer: install.ps1 (the normal agent, with Runbooks) is the better fit." -ForegroundColor Yellow }

Write-Host ""
Write-Host "EchoGard legacy agent (Windows Server 2008 R2 and 2012) will:"
Write-Host "  - install $Bin (checked against the hub's SHA-256)"
Write-Host "  - keep its settings in $DataDir (SYSTEM, Administrators and the agent only)"
Write-Host "  - run as the '$ServiceName' service under $AgentAccount, outbound HTTPS only"
Write-Host "  - let only its own service SID read the Security log (logins, RDP, lockouts)"
Write-Host "  - have no Runbooks / Quick Fix: it never runs scripts"
if ($NoAutoUpdate) {
	Write-Host "  - not update itself (-NoAutoUpdate): reinstall to update"
} else {
	Write-Host "  - update itself with legacy releases signed by EchoGard, rolling back on failure"
}
Write-Host ""
if (-not $Yes) {
	$answer = Read-Host "Continue? [y/N]"
	if ($answer -notmatch "^[yYsS]") { Fail "cancelled" }
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("monagent-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
	$exe = Join-Path $tmp $Name
	$sums = Join-Path $tmp "checksums.txt"
	if ($From -ne "") {
		Copy-Item -Force (Join-Path $From $Name) $exe
		Copy-Item -Force (Join-Path $From "checksums.txt") $sums
	} else {
		try {
			[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]3072
		} catch {
			Fail ("PowerShell " + $PSVersionTable.PSVersion.Major + " on this server cannot use TLS 1.2 to download. On another PC, download $Url/install-legacy.ps1, $Download/checksums.txt and $Download/$Name into C:\echogard, copy that folder here and run (new code from the app): Set-ExecutionPolicy -Scope Process Bypass -Force; & C:\echogard\install-legacy.ps1 -Url $Url -Code NEWCODE -From C:\echogard")
		}
		$wc = New-Object Net.WebClient
		$wc.DownloadFile("$Download/$Name", $exe)
		$wc.DownloadFile("$Download/checksums.txt", $sums)
	}
	$want = ""
	foreach ($line in Get-Content $sums) {
		$parts = $line -split "\s+"
		if ($parts.Count -ge 2 -and $parts[1].TrimStart("*") -eq $Name) { $want = $parts[0].ToLower() }
	}
	if ($want -eq "") { Fail "no checksum for $Name" }
	$got = Get-Sha256 $exe
	if ($got -ne $want) { Fail "checksum mismatch for $Name (got $got)" }
	Write-Host "OK  Got and verified $Name"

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
	# WMI, not sc.exe: PowerShell 2.0 drops the empty password argument.
	$wmi = Get-WmiObject -Class Win32_Service -Filter "Name='$ServiceName'"
	$r = $wmi.Change($null, $null, $null, $null, $null, $null, $AgentAccount, "")
	if ($r.ReturnValue -ne 0) { Fail "could not set the service account (error $($r.ReturnValue))" }
	& sc.exe failure $ServiceName reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
	& sc.exe sidtype $ServiceName unrestricted | Out-Null
	if ($LASTEXITCODE -ne 0) { Fail "could not give the service its own SID" }
	$agentSid = Get-AgentSid
	if ($agentSid -eq "") { Fail "could not find NT SERVICE\$ServiceName" }
	Grant-SecurityLog $agentSid

	Start-Service -Name $ServiceName
	Write-Host "OK  Service '$ServiceName' running as $AgentAccount"

	Remove-UpdateTask
	if (-not $NoAutoUpdate) {
		# \" keeps the quotes around the path (it has a space) through schtasks.
		$run = '\"' + $Bin + '\" self-update --if-due'
		& schtasks.exe /Create /TN $TaskName /TR $run /SC MINUTE /MO 15 /RU SYSTEM /RL HIGHEST /F | Out-Null
		if ($LASTEXITCODE -ne 0) {
			Write-Host "!   Could not create the update task: update by running this installer again" -ForegroundColor Yellow
		} else {
			Write-Host "OK  Automatic updates on (signed legacy releases only, rollback on failure)"
		}
	}
}
finally {
	Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Done. The server appears in the app within a minute."
Write-Host "To remove it, run this script again with -Uninstall."
