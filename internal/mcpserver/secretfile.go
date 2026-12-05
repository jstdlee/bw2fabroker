package mcpserver

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// secretFileTTL is how long an approved value stays on disk. The janitor
// removes older files; process exit removes the whole directory.
const secretFileTTL = 10 * time.Minute

// secretStore keeps approved values in 0600 files inside one 0700 directory,
// so a value never enters the conversation. The tool result names the file;
// the agent reads it into a command argument with $(cat ...). Files are
// removed when the server exits and by the janitor after secretFileTTL.
type secretStore struct {
	dir string
	now func() time.Time
	mu  sync.Mutex
}

// newSecretStore creates this server's secret directory under dir, or the
// system temp dir when dir is empty. The directory is removed on Wipe.
func newSecretStore(dir string) (*secretStore, error) {
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "bw2f-secrets")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	sub, err := os.MkdirTemp(dir, "srv-")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sub, 0o700); err != nil {
		os.RemoveAll(sub)
		return nil, err
	}
	return &secretStore{dir: sub, now: time.Now}, nil
}

// Put writes one approved value and returns its path. The file carries the
// request id in its name, sanitized, so a second write replaces the first.
func (s *secretStore) Put(requestID, value string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := strings.NewReplacer("/", "_", "\\", "_", ".", "_").Replace(requestID)
	if name == "" {
		name = "value"
	}
	path := filepath.Join(s.dir, name+".secret")
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// Wipe removes every secret file and the directory itself.
func (s *secretStore) Wipe() {
	s.mu.Lock()
	defer s.mu.Unlock()
	os.RemoveAll(s.dir)
}

// Janitor removes secret files older than secretFileTTL until ctx ends.
func (s *secretStore) Janitor(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sweep()
		}
	}
}

// sweep removes one round of expired files. It is the janitor's tick, split
// out so tests can run it directly with a faked clock.
func (s *secretStore) sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	cutoff := s.now().Add(-secretFileTTL)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			os.Remove(filepath.Join(s.dir, e.Name()))
		}
	}
}
