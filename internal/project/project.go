// Package project locates project roots and manages the allow database.
//
// A project is a directory containing .envrc. The allow database records,
// per project root, a hash of the .envrc content the user approved. Entering
// a project whose .envrc changed since approval is blocked until the user
// runs `sandix allow` again — the same contract direnv has, enforced by
// sandix because direnv itself runs inside the sandbox with everything
// whitelisted.
package project

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// FindRoot walks upward from dir looking for a .envrc file. It returns the
// containing directory, or "" when no project is found. The user's home
// directory itself and anything above it are rejected as roots: the sandbox
// binds the root read-write, and binding $HOME (or /) would hand the project
// the very filesystem the sandbox exists to protect.
func FindRoot(dir, home string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	home = filepath.Clean(home)
	for {
		if dir == home || dir == "/" || home == "" {
			return "", nil
		}
		info, err := os.Stat(filepath.Join(dir, ".envrc"))
		if err == nil && info.Mode().IsRegular() {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", nil
		}
		dir = parent
	}
}

// Hash returns the stable identifier for a project root, used to key runtime
// state, the sandbox home, and the allow database.
func Hash(root string) string {
	sum := sha256.Sum256([]byte(root))
	return hex.EncodeToString(sum[:])[:24]
}

func envrcHash(root string) (string, error) {
	content, err := os.ReadFile(filepath.Join(root, ".envrc"))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:]), nil
}

type allowRecord struct {
	Root       string `json:"root"`
	EnvrcSHA256 string `json:"envrcSha256"`
}

func allowPath(root string) (string, error) {
	dir, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, ".local", "share", "sandix", "allow", Hash(root)+".json"), nil
}

// Allowed reports whether the project's current .envrc matches what the user
// approved. Any read or decode error means "not allowed".
func Allowed(root string) bool {
	path, err := allowPath(root)
	if err != nil {
		return false
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var record allowRecord
	if err := json.Unmarshal(content, &record); err != nil {
		return false
	}
	current, err := envrcHash(root)
	if err != nil {
		return false
	}
	return record.Root == root && record.EnvrcSHA256 == current
}

// Allow approves the project's current .envrc content.
func Allow(root string) error {
	current, err := envrcHash(root)
	if err != nil {
		return fmt.Errorf("failed to read %s/.envrc: %w", root, err)
	}
	path, err := allowPath(root)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	content, err := json.Marshal(allowRecord{Root: root, EnvrcSHA256: current})
	if err != nil {
		return err
	}
	return os.WriteFile(path, content, 0o600)
}

// Deny removes the project's approval.
func Deny(root string) error {
	path, err := allowPath(root)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
