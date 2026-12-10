// Package guard is the Website Guard reporter of monagent: it lists the files
// of a website folder (names, sizes, times, SHA-256 of code files) and sends
// the manifest to the hub. It only reads; file contents are hashed, never kept
// or sent.
package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// maxErrLen is the longest error line sent.
const maxErrLen = 200

// ErrTooManyFiles is returned when the folder holds more than payload.GuardMaxFiles files.
var ErrTooManyFiles = errors.New("guard: too many files")

// Scan lists root and returns path -> payload.GuardFileValue. Paths are
// relative, with "/" separators. Symlinks are not followed (and not listed).
// Files whose extension is in mediaExt get an empty hash. With hashAll false,
// a file whose size and mtime equal its value in prev keeps prev's hash.
// Unreadable files get an empty hash and a line in errs.
func Scan(root string, exclude, mediaExt []string, prev map[string]string, hashAll bool) (files map[string]string, errs []string, err error) {
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, nil, err
	}
	if st, err := os.Stat(real); err != nil {
		return nil, nil, err
	} else if !st.IsDir() {
		return nil, nil, errors.New("guard: root is not a folder")
	}
	media := make(map[string]bool, len(mediaExt))
	for _, e := range mediaExt {
		media[strings.ToLower(strings.TrimPrefix(e, "."))] = true
	}
	addErr := func(format string, a ...any) {
		if len(errs) >= payload.GuardMaxErrors {
			return
		}
		m := fmt.Sprintf(format, a...)
		if len(m) > maxErrLen {
			m = strings.ToValidUTF8(m[:maxErrLen], "")
		}
		errs = append(errs, m)
	}
	files = map[string]string{}
	walkErr := filepath.WalkDir(real, func(p string, d fs.DirEntry, werr error) error {
		rel, _ := filepath.Rel(real, p)
		rel = filepath.ToSlash(rel)
		if werr != nil {
			if rel == "." {
				return werr
			}
			addErr("list %s: %v", rel, innerErr(werr))
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if excluded(rel+"/", exclude) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || excluded(rel, exclude) {
			return nil // symlinks, sockets, devices
		}
		if len(rel) > payload.GuardMaxPathLen || !utf8.ValidString(rel) {
			addErr("skipped a file with an invalid or too long name (%d bytes)", len(rel))
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			addErr("stat %s: %v", rel, innerErr(ierr))
			files[rel] = payload.GuardFileValue("", 0, 0)
			return nil
		}
		size, mtime := info.Size(), info.ModTime().Unix()
		if len(files) >= payload.GuardMaxFiles {
			return ErrTooManyFiles
		}
		if media[ext(rel)] {
			files[rel] = payload.GuardFileValue("", size, mtime)
			return nil
		}
		if !hashAll {
			if old, ok := prev[rel]; ok {
				if h, s, m, ok := parseValue(old); ok && h != "" && s == size && m == mtime {
					files[rel] = old
					return nil
				}
			}
		}
		h, herr := hashFile(p)
		if herr != nil {
			addErr("read %s: %v", rel, innerErr(herr))
		}
		files[rel] = payload.GuardFileValue(h, size, mtime)
		return nil
	})
	if walkErr != nil {
		return nil, errs, walkErr
	}
	return files, errs, nil
}

func innerErr(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

func excluded(rel string, exclude []string) bool {
	for _, x := range exclude {
		if x != "" && strings.HasPrefix(rel, x) {
			return true
		}
	}
	return false
}

func ext(rel string) string {
	base := rel[strings.LastIndexByte(rel, '/')+1:]
	i := strings.LastIndexByte(base, '.')
	if i < 0 {
		return ""
	}
	return strings.ToLower(base[i+1:])
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// parseValue splits "<hash>|<size>|<mtime>".
func parseValue(v string) (hash string, size, mtime int64, ok bool) {
	parts := strings.Split(v, "|")
	if len(parts) != 3 {
		return "", 0, 0, false
	}
	var e1, e2 error
	size, e1 = strconv.ParseInt(parts[1], 10, 64)
	mtime, e2 = strconv.ParseInt(parts[2], 10, 64)
	return parts[0], size, mtime, e1 == nil && e2 == nil
}
