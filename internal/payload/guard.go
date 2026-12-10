package payload

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// Website Guard wire format: a reporter (monagent on the site's server, or
// the WordPress plugin on shared hosting) sends the site's file manifest and
// WordPress state to POST /v1/guard/report. See docs/website-guard-api.md.

// Report kinds.
const (
	GuardFull  = "full"  // every file, with hashes of code files
	GuardDelta = "delta" // only files added or changed since Base, plus Removed
)

// Limits on one report.
const (
	GuardMaxFiles    = 200_000
	GuardMaxPathLen  = 1024
	GuardMaxValueLen = 120
	GuardMaxErrors   = 20
	GuardMaxUsers    = 5_000
	GuardMaxPlugins  = 1_000
)

// GuardReport is one report from a reporter.
type GuardReport struct {
	V        int    `json:"v"`                 // Version
	SiteID   string `json:"site_id,omitempty"` // required when sent with an agent token
	Kind     string `json:"kind"`              // GuardFull or GuardDelta
	TS       int64  `json:"ts"`                // Unix seconds
	Reporter string `json:"reporter"`          // e.g. "monagent/1.2.0", "wp-plugin/0.1.0"
	// Base is, for a delta, GuardHash of the files the hub last confirmed
	// (GuardResponse.StateHash). A mismatch makes the hub ask for a full report.
	Base string `json:"base,omitempty"`
	// Files maps a path relative to the site root ("/" separators, no
	// leading "/") to GuardFileValue. Full: every file not excluded. Delta:
	// files added or changed.
	Files map[string]string `json:"files"`
	// Removed lists paths gone since Base (delta only).
	Removed []string `json:"removed,omitempty"`
	// WP is the WordPress state; nil when the reporter cannot read it.
	WP *WPState `json:"wp,omitempty"`
	// CMS is the state of Joomla, Drupal, Magento or PrestaShop, sent by
	// that platform's extension. Never together with WP.
	CMS *CMSState `json:"cms,omitempty"`
	// Event names the platform event that triggered an early delta, e.g.
	// "user_register" (WordPress), "onUserAfterSave" (Joomla).
	Event  string   `json:"event,omitempty"`
	Errors []string `json:"errors,omitempty"` // unreadable files etc., each up to 200 chars
}

// WPState is the part of WordPress that attackers change without touching
// files. It is always complete, in full and delta reports alike.
type WPState struct {
	Version string `json:"version"`
	Theme   string `json:"theme"`
	// RegistrationOpen is the "Anyone can register" setting.
	RegistrationOpen bool `json:"registration_open"`
	// DefaultRole is the role new registrations get.
	DefaultRole string `json:"default_role"`
	// AdminEmailHash is GuardEmailHash of the site's admin email (the
	// address itself never leaves the site).
	AdminEmailHash string `json:"admin_email_hash"`
	// Users maps login to its roles, sorted and joined by ",".
	Users map[string]string `json:"users"`
	// Plugins maps the plugin file (e.g. "akismet/akismet.php") to
	// "<version>|active" or "<version>|inactive". Must-use plugins are
	// "<version>|mu".
	Plugins map[string]string `json:"plugins"`
}

// CMSState is what attackers change in Joomla, Drupal, Magento or
// PrestaShop without touching files. Always complete, like WPState. Fields a
// platform does not have are left empty and are not watched.
type CMSState struct {
	// Platform is "joomla", "drupal", "magento" or "prestashop" and must
	// match the site's platform.
	Platform string `json:"platform"`
	Version  string `json:"version"` // the platform's own version
	Theme    string `json:"theme"`   // default site template / theme
	// Registration is "open", "approval", "closed", or "" when the platform
	// has no such setting.
	Registration string `json:"registration"`
	// DefaultRole is the group or role new registrations get ("" = n/a).
	DefaultRole string `json:"default_role"`
	// AdminEmailHash is GuardEmailHash of the site's admin or sender email.
	AdminEmailHash string `json:"admin_email_hash"`
	// AdminRoles names the groups, roles or profiles with full control
	// (Joomla groups with core.admin, Drupal roles with is_admin, Magento
	// roles with Magento_Backend::all, the PrestaShop SuperAdmin profile).
	// A user who gains one of them is an "admin_added" change.
	AdminRoles []string `json:"admin_roles"`
	// Users maps login to its groups/roles, sorted and joined by ",".
	// Which users: see the contract (staff accounts, not shop customers).
	Users map[string]string `json:"users"`
	// Extensions maps an extension id (e.g. "plugin:system:sef",
	// "module:views", "Magento_Catalog", "ps_facetedsearch") to
	// "<version>|active" or "<version>|inactive".
	Extensions map[string]string `json:"extensions"`
}

// CMSPlatforms are the platforms that may send CMSState.
var CMSPlatforms = map[string]bool{"joomla": true, "drupal": true, "magento": true, "prestashop": true}

// GuardResponse tells the reporter how to behave; sent on enroll and after
// every report.
type GuardResponse struct {
	OK bool `json:"ok"`
	// NeedFull asks for a full report now (no baseline yet, or Base did not
	// match). The delta that got this answer was not applied.
	NeedFull bool `json:"need_full,omitempty"`
	// StateHash is GuardHash of the hub's copy of the files after this
	// report: the next delta's Base.
	StateHash     string   `json:"state_hash"`
	DeltaEverySec int      `json:"delta_every_s"` // e.g. 600
	FullEverySec  int      `json:"full_every_s"`  // e.g. 86400
	Exclude       []string `json:"exclude"`       // path prefixes to skip, e.g. "wp-content/cache/"
	MediaExt      []string `json:"media_ext"`     // lowercase extensions listed without hash, e.g. "jpg"
}

// GuardEnrollRequest is sent by the WordPress plugin with the one-time code
// shown in the app or web console.
type GuardEnrollRequest struct {
	Code     string `json:"code"`
	SiteURL  string `json:"site_url"`
	Reporter string `json:"reporter"`
}

// GuardEnrollResponse returns the plugin's token (shown once).
type GuardEnrollResponse struct {
	Token  string        `json:"token"`
	SiteID string        `json:"site_id"`
	Config GuardResponse `json:"config"`
}

// GuardSite tells monagent to guard a folder on its server (sent in
// IngestResponse.GuardSites).
type GuardSite struct {
	SiteID        string   `json:"site_id"`
	Root          string   `json:"root"` // absolute path of the site on the server
	DeltaEverySec int      `json:"delta_every_s"`
	FullEverySec  int      `json:"full_every_s"`
	Exclude       []string `json:"exclude"`
	MediaExt      []string `json:"media_ext"`
}

// GuardFileValue is "<sha256 hex>|<size>|<mtime>". Media files (by
// extension) and files the reporter could not read have an empty hash.
func GuardFileValue(sha256hex string, size, mtime int64) string {
	return sha256hex + "|" + itoa(size) + "|" + itoa(mtime)
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// GuardHash is the canonical hash of a file manifest: SHA-256 (lowercase
// hex) of every "<path>\t<value>\n" line, paths sorted bytewise. An empty
// manifest hashes the empty string. The WordPress plugin implements the
// same function in PHP; both are tested against the same vectors.
func GuardHash(files map[string]string) string {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{'\t'})
		h.Write([]byte(files[k]))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// GuardEmailHash is SHA-256 hex of the trimmed, lowercased address.
func GuardEmailHash(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(sum[:])
}

// DefaultGuardExclude are path prefixes skipped on WordPress sites (caches,
// backups and logs change all the time and run no code by themselves).
var DefaultGuardExclude = []string{
	".git/", "wp-content/cache/", "wp-content/upgrade/", "wp-content/upgrade-temp-backup/",
	"wp-content/backups/", "wp-content/updraft/", "wp-content/ai1wm-backups/",
	"wp-content/wflogs/", "wp-content/et-cache/", "wp-content/litespeed/",
}

// DefaultGuardMediaExt are listed by size and time only (not hashed).
var DefaultGuardMediaExt = []string{
	"jpg", "jpeg", "png", "gif", "webp", "avif", "svg", "ico", "bmp", "tif", "tiff", "heic",
	"mp4", "mov", "webm", "mp3", "wav", "ogg", "m4a", "pdf", "zip", "gz", "woff", "woff2", "ttf", "eot",
}
