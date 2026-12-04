package audit

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveConfigKeepsACopyUnderItsHash(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "state", "audit.jsonl")
	data := []byte("mode: enforce\n")
	hash := fmt.Sprintf("%x", sha256.Sum256(data))
	path := filepath.Join(filepath.Dir(logPath), "configs", hash+".yaml")

	for _, before := range []string{"missing", "present", "damaged"} {
		if before == "damaged" {
			if err := os.WriteFile(path, []byte("mode: observe\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		got, err := SaveConfig(logPath, data)
		if err != nil || got != hash {
			t.Fatalf("%s: SaveConfig() = %q, %v, want %q", before, got, err, hash)
		}
		saved, err := LoadConfigCopy(logPath, hash)
		if err != nil || string(saved) != string(data) {
			t.Fatalf("%s: copy = %q, %v", before, saved, err)
		}
	}
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != filePerm) {
		t.Errorf("copy mode = %v, %v", info.Mode(), err)
	}
}

func TestLoadConfigCopyRefusesWhatDoesNotMatch(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	hash, err := SaveConfig(logPath, []byte("a: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(logPath), "configs", hash+".yaml"), []byte("a: 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{hash, "", "../audit", hash[:10]} {
		if _, err := LoadConfigCopy(logPath, bad); err == nil {
			t.Errorf("LoadConfigCopy(%q) succeeded", bad)
		}
	}
}
