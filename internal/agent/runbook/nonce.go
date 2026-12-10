package runbook

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// MaxNonces is how many live nonces a store keeps. Requests live at most
// 2 minutes and the hub limits runs to 10 a minute, so this is never reached
// in normal use; past it the store refuses new nonces (fails closed).
const MaxNonces = 5000

// ErrNonceFull means the store holds MaxNonces live nonces.
var ErrNonceFull = errors.New("runbook: nonce store is full")

// NonceStore remembers the nonces it has seen until a given time, on disk,
// so a replay is refused even after a restart. The agent and the root runner
// each use their own file.
type NonceStore struct {
	mu   sync.Mutex
	path string
	seen map[string]int64 // nonce -> keep until (unix seconds)
	f    *os.File
	app  int // lines appended since the file was last rewritten
}

// OpenNonces opens (creating it, 0600, and its folder, 0700) the store at path.
func OpenNonces(path string, now int64) (*NonceStore, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	s := &NonceStore{path: path, seen: map[string]int64{}}
	if data, err := os.ReadFile(path); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			n, exp, ok := strings.Cut(sc.Text(), " ")
			until, err := strconv.ParseInt(exp, 10, 64)
			if ok && err == nil && until >= now && ValidNonce(n) {
				s.seen[n] = until
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := s.rewrite(); err != nil {
		return nil, err
	}
	return s, nil
}

// ValidNonce reports whether n is 16-64 lowercase hex characters.
func ValidNonce(n string) bool {
	if len(n) < 16 || len(n) > 64 {
		return false
	}
	for _, c := range n {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// rewrite replaces the file with the live nonces (caller holds the lock or
// has exclusive use).
func (s *NonceStore) rewrite() error {
	if s.f != nil {
		s.f.Close()
		s.f = nil
	}
	tmp := s.path + ".tmp"
	var b strings.Builder
	for n, until := range s.seen {
		fmt.Fprintf(&b, "%s %d\n", n, until)
	}
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	s.f, s.app = f, 0
	return nil
}

// Use records a nonce until `until`. It returns false when the nonce was
// already seen and has not yet expired (a replay). The nonce is on disk
// before Use returns true.
func (s *NonceStore) Use(nonce string, until, now int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp, ok := s.seen[nonce]; ok && exp >= now {
		return false, nil
	}
	if len(s.seen) >= MaxNonces || s.app >= 2000 { // compact: drop the expired
		for n, exp := range s.seen {
			if exp < now {
				delete(s.seen, n)
			}
		}
		if len(s.seen) >= MaxNonces {
			return false, ErrNonceFull
		}
		if err := s.rewrite(); err != nil {
			return false, err
		}
	}
	if _, err := fmt.Fprintf(s.f, "%s %d\n", nonce, until); err != nil {
		return false, err
	}
	if err := s.f.Sync(); err != nil {
		return false, err
	}
	s.seen[nonce] = until
	s.app++
	return true, nil
}

// Len is how many nonces are held (including expired ones not yet purged).
func (s *NonceStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seen)
}

// Close closes the file.
func (s *NonceStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}
