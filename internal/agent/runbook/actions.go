// Package runbook is shared by the agent and the root runner: action files,
// paired devices, signed-request verification, the nonce store and command
// execution. Contract: docs/m5-runbooks-api.md.
package runbook

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Folder names inside the config directory (/etc/monagent).
const (
	ActionsDir = "actions.d"
	DevicesDir = "devices.d"
)

// Limits from the contract.
const (
	MaxTitle       = 60
	MaxDescription = 300
	MaxTimeout     = 600
	DefaultTimeout = 60
	MaxFileSize    = 16 << 10
)

var (
	nameRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	argNameRE  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,19}$`)
	argValueRE = regexp.MustCompile(`^[A-Za-z0-9._:@/-]{1,64}$`)
)

// ValidActionName reports whether s is a legal action name.
func ValidActionName(s string) bool { return nameRE.MatchString(s) }

// Action is one parsed action file. Command never leaves the server.
type Action struct {
	Name        string
	Title       string
	Description string
	Mode        string
	Command     string
	Timeout     int
	Args        []payload.ActionArg
}

// Info is the part of the action the hub and the app may see.
func (a Action) Info() payload.ActionInfo {
	return payload.ActionInfo{Name: a.Name, Title: a.Title, Description: a.Description, Mode: a.Mode, Timeout: a.Timeout, Args: a.Args}
}

type yamlArg struct {
	Name   string   `yaml:"name"`
	Values []string `yaml:"values"`
}

type yamlAction struct {
	Name        string    `yaml:"name"`
	Title       string    `yaml:"title"`
	Description string    `yaml:"description"`
	Mode        string    `yaml:"mode"`
	Command     string    `yaml:"command"`
	Timeout     *int      `yaml:"timeout"`
	Args        []yamlArg `yaml:"args"`
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return true
		}
	}
	return false
}

// ParseAction parses and validates one action file. file is the file name
// ("restart-nginx.yml"); the action name must equal it without ".yml". It
// does not look at the file system.
func ParseAction(file string, data []byte) (Action, error) {
	var a Action
	if len(data) > MaxFileSize {
		return a, errors.New("file is larger than 16 KB")
	}
	var y yamlAction
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&y); err != nil {
		return a, fmt.Errorf("not valid YAML for an action: %s", firstLine(err.Error()))
	}
	if !nameRE.MatchString(y.Name) {
		return a, errors.New("name must match [a-z0-9][a-z0-9-]{0,39}")
	}
	if want := strings.TrimSuffix(file, ".yml"); y.Name != want {
		return a, fmt.Errorf("name %q must equal the file name %q", y.Name, want)
	}
	if n := utf8.RuneCountInString(y.Title); n < 1 || n > MaxTitle || hasControl(y.Title) {
		return a, errors.New("title must be 1-60 characters")
	}
	if utf8.RuneCountInString(y.Description) > MaxDescription || (y.Description != "" && hasControlExceptNewline(y.Description)) {
		return a, errors.New("description must be 0-300 characters")
	}
	if y.Mode != payload.ModeRead && y.Mode != payload.ModeWrite {
		return a, errors.New("mode must be read or write")
	}
	if err := checkCommandPath(y.Command); err != nil {
		return a, err
	}
	timeout := DefaultTimeout
	if y.Timeout != nil {
		timeout = *y.Timeout
	}
	if timeout < 1 || timeout > MaxTimeout {
		return a, errors.New("timeout must be 1-600 seconds")
	}
	if len(y.Args) > payload.MaxActionArgs {
		return a, errors.New("at most 4 args")
	}
	seen := map[string]bool{}
	var args []payload.ActionArg
	for _, ya := range y.Args {
		if !argNameRE.MatchString(ya.Name) {
			return a, fmt.Errorf("arg name %q must match [a-z][a-z0-9_]{0,19}", ya.Name)
		}
		if seen[ya.Name] {
			return a, fmt.Errorf("arg %q is listed twice", ya.Name)
		}
		seen[ya.Name] = true
		if len(ya.Values) < 1 || len(ya.Values) > payload.MaxActionValues {
			return a, fmt.Errorf("arg %q needs 1-20 values", ya.Name)
		}
		vals := map[string]bool{}
		for _, v := range ya.Values {
			if !argValueRE.MatchString(v) {
				return a, fmt.Errorf("arg %q: value %q must match [A-Za-z0-9._:@/-]{1,64}", ya.Name, truncRunes(v, 20))
			}
			if vals[v] {
				return a, fmt.Errorf("arg %q: value %q is listed twice", ya.Name, v)
			}
			vals[v] = true
		}
		args = append(args, payload.ActionArg{Name: ya.Name, Values: slices.Clone(ya.Values)})
	}
	return Action{Name: y.Name, Title: y.Title, Description: y.Description, Mode: y.Mode, Command: y.Command, Timeout: timeout, Args: args}, nil
}

func hasControlExceptNewline(s string) bool {
	for _, r := range s {
		if r != '\n' && (unicode.IsControl(r) || r == utf8.RuneError) {
			return true
		}
	}
	return false
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return truncRunes(s, 120)
}

func truncRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// LoadResult is what reading actions.d produced.
type LoadResult struct {
	Actions []Action // sorted by name
	Errors  []string // "restart-nginx.yml: command is group-writable"
}

// Find returns the action with that name.
func (r LoadResult) Find(name string) (Action, bool) {
	for _, a := range r.Actions {
		if a.Name == name {
			return a, true
		}
	}
	return Action{}, false
}

// LoadActions reads every *.yml in dir. The folder, each file and each
// command must pass trust (root-owned and not group/world writable on a real
// server); anything that does not is ignored and reported in Errors. Missing
// dir yields no actions and no error.
func LoadActions(dir string, trust Trust) LoadResult {
	var res LoadResult
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return res
	}
	if err != nil {
		res.Errors = append(res.Errors, ActionsDir+": "+shortErr(err))
		return res
	}
	if !fi.IsDir() {
		res.Errors = append(res.Errors, ActionsDir+": not a folder")
		return res
	}
	if err := trust(dir, fi); err != nil {
		res.Errors = append(res.Errors, ActionsDir+": "+err.Error()+"; all actions ignored")
		return res
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		res.Errors = append(res.Errors, ActionsDir+": "+shortErr(err))
		return res
	}
	for _, e := range ents {
		file := e.Name()
		if strings.HasPrefix(file, ".") || !strings.HasSuffix(file, ".yml") {
			continue
		}
		a, err := loadActionFile(filepath.Join(dir, file), file, trust)
		if err != nil {
			res.Errors = append(res.Errors, file+": "+err.Error())
			continue
		}
		if len(res.Actions) >= payload.MaxActions {
			res.Errors = append(res.Errors, file+": more than 50 actions, ignored")
			continue
		}
		res.Actions = append(res.Actions, a)
	}
	slices.SortFunc(res.Actions, func(a, b Action) int { return strings.Compare(a.Name, b.Name) })
	res.Errors = clipErrors(res.Errors)
	return res
}

func loadActionFile(path, file string, trust Trust) (Action, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return Action{}, errors.New(shortErr(err))
	}
	if !fi.Mode().IsRegular() {
		return Action{}, errors.New("not a regular file")
	}
	if err := trust(path, fi); err != nil {
		return Action{}, errors.New("file " + err.Error())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Action{}, errors.New(shortErr(err))
	}
	a, err := ParseAction(file, data)
	if err != nil {
		return a, err
	}
	// The command: a regular file (symlinks are followed on purpose: the
	// target is what runs, and it is what is checked), root-owned, not
	// group or world writable, and executable.
	cfi, err := os.Stat(a.Command)
	if err != nil {
		return a, errors.New("command: " + shortErr(err))
	}
	if !cfi.Mode().IsRegular() {
		return a, errors.New("command is not a regular file")
	}
	if !executable(cfi) {
		return a, errors.New("command is not executable")
	}
	if err := trust(a.Command, cfi); err != nil {
		return a, errors.New("command " + err.Error())
	}
	return a, nil
}

func shortErr(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return truncRunes(err.Error(), 100)
}

func clipErrors(in []string) []string {
	var out []string
	for i, e := range in {
		if i >= payload.MaxCatalogErrors {
			break
		}
		out = append(out, truncRunes(e, payload.MaxCatalogErrLen))
	}
	return out
}

// Enabled reports whether install.sh --actions was run: both folders exist.
func Enabled(dir string) bool {
	for _, n := range []string{ActionsDir, DevicesDir} {
		if fi, err := os.Stat(filepath.Join(dir, n)); err != nil || !fi.IsDir() {
			return false
		}
	}
	return true
}

// BuildCatalog reads actions.d and devices.d under dir and returns the
// catalog the hub gets, with its hash. Without the folders it is
// {Enabled:false}.
func BuildCatalog(dir string, trust Trust) payload.ActionCatalog {
	cat := payload.ActionCatalog{Actions: []payload.ActionInfo{}, Devices: []payload.PairedDevice{}}
	if Enabled(dir) {
		cat.Enabled = true
		cat.Install = InstallSupported()
		la := LoadActions(filepath.Join(dir, ActionsDir), trust)
		for _, a := range la.Actions {
			cat.Actions = append(cat.Actions, a.Info())
		}
		ld := LoadDevices(filepath.Join(dir, DevicesDir), trust)
		for _, d := range ld.Devices {
			cat.Devices = append(cat.Devices, d.Paired())
		}
		cat.Errors = clipErrors(append(la.Errors, ld.Errors...))
	}
	cat.Hash = CatalogHash(cat)
	return cat
}

// CatalogHash is the SHA-256 of the catalog's canonical JSON without Hash.
func CatalogHash(c payload.ActionCatalog) string {
	c.Hash = ""
	if c.Actions == nil {
		c.Actions = []payload.ActionInfo{}
	}
	if c.Devices == nil {
		c.Devices = []payload.PairedDevice{}
	}
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
