package mcpgw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

// Secret staging (`kennel mcp-secrets`, ADR 0011).
//
// An MCP server is third-party code and runs as its own unprivileged uid, never as the user's. The
// user's secret files are typically 0600 and owned by the user, so they cannot simply be
// bind-mounted into the server: either the server would need the user's uid, or the files would
// have to be loosened. Instead a separate container runs this step: it reads the files from a
// read-only mount (/in), copies them into a volume (/out) owned by the server's uid with mode 0400
// in a 0500 directory, and removes anything else there. The server mounts that volume read-only at
// /run/secrets; the user's files never reach it.
//
// The step needs root with exactly CAP_CHOWN (to hand the copies to the server's uid) and
// CAP_DAC_READ_SEARCH (to read the user's 0600 files). It has no network, a read-only root and
// no-new-privileges, and runs only this code.

// Limits for staged files.
const (
	MaxStagedFiles = 32
	MaxStagedBytes = 64 << 10
)

// stagedNameRe matches kennel secret names and the CA file name.
var stagedNameRe = regexp.MustCompile(`^([a-z][a-z0-9_]{0,40}|ca\.pem)$`)

// StageOptions configures StageSecrets.
type StageOptions struct {
	From, To string // source directory (read-only mount) and destination (the volume)
	UID, GID int    // the reading container's uid and gid
	// chown is replaced in tests, which cannot run as root.
	chown func(path string, uid, gid int) error
}

// StageSecrets copies every regular file in From to To, owned by UID:GID with mode 0400, removes
// everything else in To, and leaves To owned by UID:GID with mode 0500. Symlinks, directories and
// oversized files in From are refused rather than skipped: a secret that silently fails to arrive
// is worse than a container that does not start.
func StageSecrets(o StageOptions) ([]string, error) {
	if o.UID <= 0 || o.GID <= 0 {
		return nil, errors.New("mcp-secrets: the reader uid and gid must be positive (never root)")
	}
	chown := o.chown
	if chown == nil {
		chown = os.Lchown
	}
	entries, err := os.ReadDir(o.From)
	if err != nil {
		return nil, fmt.Errorf("mcp-secrets: read %s: %w", o.From, err)
	}
	if len(entries) > MaxStagedFiles {
		return nil, fmt.Errorf("mcp-secrets: more than %d files in %s", MaxStagedFiles, o.From)
	}
	type file struct {
		name string
		data []byte
	}
	var files []file
	for _, e := range entries {
		name := e.Name()
		if !stagedNameRe.MatchString(name) {
			return nil, fmt.Errorf("mcp-secrets: unexpected file name %q in %s", name, o.From)
		}
		p := filepath.Join(o.From, name)
		fi, err := os.Lstat(p)
		if err != nil {
			return nil, fmt.Errorf("mcp-secrets: %s: %w", name, err)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("mcp-secrets: %s is not a regular file", name)
		}
		data, err := readLimited(p, MaxStagedBytes)
		if err != nil {
			return nil, fmt.Errorf("mcp-secrets: %s: %w", name, err) // never the content
		}
		files = append(files, file{name, data})
	}

	// Take the directory back (a previous run handed it to the reader), empty it, fill it.
	if err := chown(o.To, 0, 0); err != nil {
		return nil, fmt.Errorf("mcp-secrets: take ownership of %s: %w", o.To, err)
	}
	if err := os.Chmod(o.To, 0o700); err != nil { //nolint:gosec // a directory: owner-only, and it needs x to be entered
		return nil, fmt.Errorf("mcp-secrets: chmod %s: %w", o.To, err)
	}
	old, err := os.ReadDir(o.To)
	if err != nil {
		return nil, fmt.Errorf("mcp-secrets: read %s: %w", o.To, err)
	}
	for _, e := range old {
		if err := os.RemoveAll(filepath.Join(o.To, e.Name())); err != nil {
			return nil, fmt.Errorf("mcp-secrets: remove stale %s: %w", e.Name(), err)
		}
	}
	var names []string
	for _, f := range files {
		dst := filepath.Join(o.To, f.name)
		if err := writeExclusive(dst, f.data); err != nil {
			return nil, fmt.Errorf("mcp-secrets: write %s: %w", f.name, err)
		}
		if err := chown(dst, o.UID, o.GID); err != nil {
			return nil, fmt.Errorf("mcp-secrets: chown %s: %w", f.name, err)
		}
		names = append(names, f.name)
	}
	if err := os.Chmod(o.To, 0o500); err != nil { //nolint:gosec // a directory: read-only for its one reader, which needs x to enter it
		return nil, fmt.Errorf("mcp-secrets: chmod %s: %w", o.To, err)
	}
	if err := chown(o.To, o.UID, o.GID); err != nil {
		return nil, fmt.Errorf("mcp-secrets: hand %s to the reader: %w", o.To, err)
	}
	sort.Strings(names)
	return names, nil
}

// CheckStaged reports whether To is ready for the reader: owned by UID:GID, mode 0500, and every
// file in it a regular 0400 file owned by UID:GID. It is the staging container's health check.
func CheckStaged(to string, uid, gid int) error {
	if err := checkOwner(to, uid, gid, fs.ModeDir|0o500); err != nil {
		return err
	}
	entries, err := os.ReadDir(to)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := checkOwner(filepath.Join(to, e.Name()), uid, gid, 0o400); err != nil {
			return err
		}
	}
	return nil
}

// HoldStaged blocks until ctx ends. The staging container stays up (idle, no network) so that
// `docker compose up --wait` and service_healthy dependencies treat it like any other service.
func HoldStaged(ctx context.Context) { <-ctx.Done() }

func readLimited(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p) // #nosec G304 -- a mounted secret file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, errors.New("read failed")
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return b, nil
}

func writeExclusive(p string, data []byte) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400) // #nosec G304 -- inside the staging volume
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
