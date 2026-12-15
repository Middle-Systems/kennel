// Package version holds build metadata injected via -ldflags, or read from the VCS information the
// Go toolchain records in every binary built inside a git checkout.
package version

import (
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
)

// These are set at link time (see Makefile and .goreleaser.yaml).
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Info is the structured form of the build metadata.
type Info struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
	// Dirty is true when the binary was built from a checkout with uncommitted changes, so the
	// commit alone does not identify it.
	Dirty bool   `json:"dirty,omitempty"`
	Go    string `json:"go"`
	OS    string `json:"os"`
	Arch  string `json:"arch"`
}

// Known reports whether the build can be identified at all (a commit is recorded).
func (i Info) Known() bool { return i.Commit != "" && i.Commit != "none" }

// Same reports whether two builds came from the same source: the same dirty flag and commits that
// agree on their common prefix (ldflags record 7 characters, the VCS stamp 12).
func (i Info) Same(o Info) bool {
	if !i.Known() || !o.Known() || i.Dirty != o.Dirty {
		return false
	}
	n := min(len(i.Commit), len(o.Commit))
	return n >= 7 && i.Commit[:n] == o.Commit[:n]
}

// ID identifies the source a binary was built from: the commit, plus "-dirty" for uncommitted
// changes. Two binaries with the same ID came from the same commit (exactly, unless dirty).
func (i Info) ID() string {
	if !i.Known() {
		return "unknown"
	}
	if i.Dirty {
		return i.Commit + "-dirty"
	}
	return i.Commit
}

var (
	once sync.Once
	info Info
)

// Get returns the build metadata for this binary. A source build (`go build`/`go install` in the
// repository) has no -ldflags, so the commit, its time and the dirty flag come from the toolchain's
// VCS stamp instead: that is what lets `kennel up` tell a CLI and a gateway image apart.
func Get() Info {
	once.Do(func() {
		info = Info{Version: Version, Commit: Commit, Date: Date, Go: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH}
		bi, ok := debug.ReadBuildInfo()
		if !ok {
			return
		}
		vcs := map[string]string{}
		for _, s := range bi.Settings {
			vcs[s.Key] = s.Value
		}
		rev := vcs["vcs.revision"]
		if !info.Known() && rev != "" {
			info.Commit, info.Date = short(rev), vcs["vcs.time"]
		}
		// The dirty flag comes from the stamp even when -ldflags set the commit (make, releases), as
		// long as the stamp describes that same commit.
		if rev != "" && strings.HasPrefix(rev, info.Commit) {
			info.Dirty = vcs["vcs.modified"] == "true"
		}
	})
	return info
}

func short(rev string) string {
	if len(rev) > 12 {
		return rev[:12]
	}
	return rev
}
