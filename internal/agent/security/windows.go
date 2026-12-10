package security

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// WindowsTimeout bounds the Windows check: the Windows Update search can
// take a minute or two on a busy server.
const WindowsTimeout = 3 * time.Minute

// windowsScript reads, without changing anything: pending updates from
// Windows Update's last scan (offline: no download, no new scan), whether a
// restart is pending, and Microsoft Defender's state.
const windowsScript = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$out = [ordered]@{ updates = @(); reboot = $false; defender = $null; errors = @() }
try {
  $q = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $q.Online = $false
  $r = $q.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  foreach ($u in $r.Updates) {
    $sec = $false
    foreach ($c in $u.Categories) { if ($c.Name -eq 'Security Updates' -or $c.Name -eq 'Critical Updates') { $sec = $true } }
    $kb = (@($u.KBArticleIDs) | ForEach-Object { 'KB' + $_ }) -join ','
    $out.updates += [ordered]@{ title = [string]$u.Title; kb = $kb; severity = [string]$u.MsrcSeverity; security = $sec }
  }
} catch { $out.errors += 'windows update: ' + $_.Exception.Message }
try { if ((New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired) { $out.reboot = $true } } catch { }
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
  if (Test-Path $k) { $out.reboot = $true }
}
try {
  $m = Get-MpComputerStatus
  $t = @(Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.IsActive })
  $out.defender = [ordered]@{ mode = [string]$m.AMRunningMode; enabled = [bool]$m.AntivirusEnabled; realtime = [bool]$m.RealTimeProtectionEnabled;
    signature_age = [int]$m.AntivirusSignatureAge; threats = $t.Count; threat = $(if ($t.Count) { [string]$t[0].ThreatName } else { '' }) }
} catch { }
$out | ConvertTo-Json -Depth 4 -Compress
`

// windowsReport is what the script prints.
type windowsReport struct {
	Updates []struct {
		Title, KB, Severity string
		Security            bool
	} `json:"updates"`
	Reboot   bool              `json:"reboot"`
	Defender *payload.Defender `json:"defender"`
	Errors   []string          `json:"errors"`
}

func systemRoot() string {
	if r := os.Getenv("SystemRoot"); r != "" {
		return r
	}
	return `C:\Windows`
}

// PowerShellPath is Windows PowerShell 5.1, present on every supported
// Windows Server.
func PowerShellPath() string {
	return filepath.Join(systemRoot(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}

// EncodeScript turns a script into -EncodedCommand's argument (UTF-16LE,
// base64): no quoting problems and nothing written to disk.
func EncodeScript(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// ParseWindowsReport turns the script's output into the report fields.
func ParseWindowsReport(out []byte) (ups []payload.Update, reboot bool, def *payload.Defender, errs []string, err error) {
	var r windowsReport
	s := strings.TrimSpace(strings.TrimPrefix(string(out), "\ufeff"))
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		return nil, false, nil, nil, err
	}
	for _, u := range r.Updates {
		name := strings.TrimSpace(u.Title)
		if name == "" {
			continue
		}
		ups = append(ups, payload.Update{Name: clip(name, 200), Available: clip(u.KB, 64), Security: u.Security, Severity: strings.ToLower(strings.TrimSpace(u.Severity))})
		if len(ups) >= payload.MaxUpdates {
			break
		}
	}
	if def := r.Defender; def != nil {
		def.Mode = clip(def.Mode, 40)
		def.Threat = clip(cleanUser(def.Threat), 120)
	}
	return ups, r.Reboot, r.Defender, r.Errors, nil
}

func (c *Collector) collectWindows(ctx context.Context, sec *payload.Security, errs *[]string) {
	ctx, cancel := context.WithTimeout(ctx, WindowsTimeout)
	defer cancel()
	out, err := c.Exec(ctx, PowerShellPath(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", EncodeScript(windowsScript))
	if err != nil {
		*errs = append(*errs, "powershell: "+err.Error())
		return
	}
	ups, reboot, def, perrs, err := ParseWindowsReport(out)
	if err != nil {
		*errs = append(*errs, "powershell: unreadable output")
		return
	}
	*errs = append(*errs, perrs...)
	if !strings.Contains(strings.Join(perrs, " "), "windows update:") {
		c.updates, c.checkedAt = ups, c.now().Unix()
	}
	sec.RebootRequired = reboot
	if reboot {
		sec.RebootReason = "Windows updates"
	}
	sec.Defender = def
}
