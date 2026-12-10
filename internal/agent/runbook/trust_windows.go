//go:build windows

package runbook

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func ownerUID(os.FileInfo) (uint32, bool) { return 0, false }

// Who may own or change a trusted file on Windows: SYSTEM, Administrators,
// TrustedInstaller and OWNER RIGHTS (the owner, already one of these).
var adminSIDs = []string{
	"S-1-5-18",     // SYSTEM
	"S-1-5-32-544", // Administrators
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
	"S-1-3-4", // OWNER RIGHTS
}

// RootOwned is the real check on Windows: owned by SYSTEM, Administrators
// or TrustedInstaller, and nobody else may write, delete or re-permission it.
var RootOwned Trust = TrustSIDs()

// fileDeleteChild lets a folder's holder delete what is inside it.
const fileDeleteChild = 0x40

// writeMask is every right that lets someone change what a file or folder
// holds or who may change it.
const writeMask = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | fileDeleteChild |
	windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

// TrustSIDs trusts files owned by an administrator SID (or one of extra)
// whose access list lets nobody else change them. Tests pass the current
// user so they do not need to be an administrator.
func TrustSIDs(extra ...*windows.SID) Trust {
	var ok []*windows.SID
	for _, s := range adminSIDs {
		if sid, err := windows.StringToSid(s); err == nil {
			ok = append(ok, sid)
		}
	}
	ok = append(ok, extra...)
	allowed := func(sid *windows.SID) bool {
		for _, s := range ok {
			if windows.EqualSid(s, sid) {
				return true
			}
		}
		return false
	}
	return func(path string, _ os.FileInfo) error {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return errors.New("permissions cannot be read")
		}
		owner, _, err := sd.Owner()
		if err != nil || owner == nil {
			return errors.New("owner cannot be read")
		}
		if !allowed(owner) {
			return errors.New("is not owned by Administrators or SYSTEM (fix: icacls <file> /setowner *S-1-5-32-544)")
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			return errors.New("permissions cannot be read")
		}
		if dacl == nil {
			return errors.New("has no access list (anyone may change it)")
		}
		for i := uint32(0); i < uint32(dacl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil {
				return errors.New("permissions cannot be read")
			}
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
				continue // applies only to new children, which are checked themselves
			}
			switch ace.Header.AceType {
			case windows.ACCESS_ALLOWED_ACE_TYPE:
			case windows.ACCESS_DENIED_ACE_TYPE, 6, 10, 12, 13: // every kind of deny
				continue
			default:
				return errors.New("has an access entry this agent does not understand")
			}
			if ace.Mask&writeMask == 0 {
				continue
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !allowed(sid) {
				return errors.New("is writable by " + accountName(sid))
			}
		}
		return nil
	}
}

func accountName(sid *windows.SID) string {
	if a, d, _, err := sid.LookupAccount(""); err == nil {
		if d != "" {
			return d + `\` + a
		}
		return a
	}
	return sid.String()
}

// claimFile gives a file an administrator just wrote to the Administrators
// group. Windows 10/11 make the user the owner of new files, and RootOwned
// refuses that. Best effort: without an elevated token it fails, and the
// trust check then says why.
func claimFile(path string) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return
	}
	windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil)
}
