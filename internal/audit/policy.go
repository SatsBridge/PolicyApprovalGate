package audit

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
)

// configDir sits beside the log and keeps every policy a decision was made
// under.
const configDir = "configs"

// SaveConfig keeps a copy of a policy beside the log, named after the SHA-256
// of its bytes, and returns that hash. The hash is returned even if the copy
// could not be written.
func SaveConfig(logPath string, data []byte) (string, error) {
	hash := fmt.Sprintf("%x", sha256.Sum256(data))
	if _, err := LoadConfigCopy(logPath, hash); err == nil {
		return hash, nil
	}
	dir, err := ensureDir(filepath.Join(filepath.Dir(logPath), configDir))
	if err != nil {
		return hash, err
	}
	// A rename replaces whatever holds the name, a symlink included, and never
	// leaves half a copy behind.
	tmp, err := os.CreateTemp(dir, ".config-*")
	if err != nil {
		return hash, fmt.Errorf("create policy copy: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	err = tmp.Chmod(filePerm)
	if err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(dir, hash+".yaml"))
	}
	if err != nil {
		return hash, fmt.Errorf("write policy copy: %w", err)
	}
	return hash, nil
}

// LoadConfigCopy returns the policy with the given hash and refuses a copy that
// no longer matches it.
func LoadConfigCopy(logPath, hash string) ([]byte, error) {
	if len(hash) != 2*sha256.Size || !isLowerHex(hash) {
		return nil, fmt.Errorf("%q is not a policy hash", hash)
	}
	path := filepath.Join(filepath.Dir(logPath), configDir, hash+".yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy copy: %w", err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != hash {
		return nil, fmt.Errorf("policy copy %s does not match its name", path)
	}
	return data, nil
}

func isLowerHex(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
