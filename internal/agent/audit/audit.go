// Package audit keeps a local, append-only record of everything the agent
// sends or runs, so the server admin can check it without trusting us.
package audit

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Log is a JSON-lines file rotated to path+".1" when it grows past maxBytes.
type Log struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	now      func() time.Time
}

// Open prepares the log at path. The file is created on first write.
func Open(path string, maxBytes int64) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	f.Close()
	return &Log{path: path, maxBytes: maxBytes, now: time.Now}, nil
}

// Write appends one line: {"ts":..., "kind":..., fields...}.
func (l *Log) Write(kind string, fields map[string]any) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	rec := map[string]any{}
	for k, v := range fields {
		rec[k] = v
	}
	rec["ts"] = l.now().UTC().Format(time.RFC3339)
	rec["kind"] = kind
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if fi, err := os.Stat(l.path); err == nil && fi.Size()+int64(len(b))+1 > l.maxBytes {
		if err := os.Rename(l.path, l.path+".1"); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}
