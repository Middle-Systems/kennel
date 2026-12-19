// Package pins holds every externally sourced artifact the generated images depend on, pinned by
// content: base and toolchain images by digest, and the agent by a lockfile whose integrity
// hashes make `npm ci` fail if the registry serves different bytes.
//
// Nothing here is fetched at run time. Refresh with scripts/update-pins.sh (images; it prints the constants below), by hand for
// the agent's lockfile, with scripts/update-browser-lock.sh for the browser's, and with
// scripts/update-openspec-lock.sh for OpenSpec's; each is reviewed
// like any other dependency change, and TestPinsAreWellFormed rejects tag-only references.
package pins

import (
	"embed"
	"fmt"
	"regexp"
)

// ClaudeCodeVersion is the agent version kennel ships a verified lockfile for. Choosing another
// agent.version is allowed but is installed without a kennel-held integrity pin (init warns).
const ClaudeCodeVersion = "2.1.286"

//go:embed claude/package.json claude/package-lock.json
var claudeFS embed.FS

// ClaudeLock returns the package.json and package-lock.json that pin Claude Code at version, or
// ok=false when kennel does not hold a lockfile for that version.
func ClaudeLock(version string) (pkgJSON, lockJSON []byte, ok bool) {
	if version != ClaudeCodeVersion {
		return nil, nil, false
	}
	p, err1 := claudeFS.ReadFile("claude/package.json")
	l, err2 := claudeFS.ReadFile("claude/package-lock.json")
	if err1 != nil || err2 != nil {
		return nil, nil, false
	}
	return p, l, true
}

// BrowserMCPVersion is the Playwright MCP the browser capability installs (decisions/0015), pinned
// with its dependencies (Playwright, which fixes the Chromium build) by the lockfile below.
const BrowserMCPVersion = "0.0.87"

//go:embed browser/package.json browser/package-lock.json
var browserFS embed.FS

// BrowserLock returns the package.json and package-lock.json that pin Playwright MCP.
func BrowserLock() (pkgJSON, lockJSON []byte) {
	p, err1 := browserFS.ReadFile("browser/package.json")
	l, err2 := browserFS.ReadFile("browser/package-lock.json")
	if err1 != nil || err2 != nil {
		panic("pins: the browser lockfile is not embedded") // a build problem, caught by the tests
	}
	return p, l
}

// OpenSpecVersion is the OpenSpec CLI every agent image carries, pinned with its dependencies by the
// lockfile below (scripts/update-openspec-lock.sh).
const OpenSpecVersion = "PENDING-update-openspec-lock"

//go:embed openspec/package.json openspec/package-lock.json
var openspecFS embed.FS

// OpenSpecLock returns the package.json and package-lock.json that pin OpenSpec.
func OpenSpecLock() (pkgJSON, lockJSON []byte) {
	p, err1 := openspecFS.ReadFile("openspec/package.json")
	l, err2 := openspecFS.ReadFile("openspec/package-lock.json")
	if err1 != nil || err2 != nil {
		panic("pins: the openspec lockfile is not embedded") // a build problem, caught by the tests
	}
	return p, l
}

// Toolchain versions inside the pinned images, for warnings when a repository asks for something
// newer (the generated image sets GOTOOLCHAIN=local, so it never downloads a toolchain itself).
const (
	GoVersion     = "1.27.5"
	NodeVersion   = "24.21.0"
	RustVersion   = "1.100.1"
	DotnetVersion = "10.0.405"
)

// Image names. Each value is "repository:tag@sha256:digest": the tag documents intent, the digest
// is what is actually pulled (the tag can move; the digest cannot). Every image is on the Debian
// release of the base (13, trixie, since 2026-12-18), except the .NET SDK image, which only donates
// its portable SDK tree (see Dotnet).
const (
	// Debian is the base of the agent image.
	Debian = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
	// Node supplies Node.js 24 LTS both for node projects and to install the agent. Pinned by major
	// version, never `lts`: a refresh must not move projects to a new Node major (25 dropped corepack,
	// which provides pnpm and yarn here). Only its portable /usr/local is copied, so the image's own
	// Debian release does not matter; this is the 24.21.0 pin that built every project before trixie.
	Node = "node:lts-bookworm-slim@sha256:0e0ff40c39bc087845bfb27465a0df4ea419520094bc35842ff83dd8cbe6f9b6"
	// Golang supplies the Go toolchain (1.27.5 at pin time).
	Golang = "golang:trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c"
	// Rust supplies the Rust toolchain (1.100.1 at pin time).
	Rust = "rust:slim-trixie@sha256:996ea1f6b13cbc7c6af06cca5e109a178aadc9717bfcd58ca64240f9bbc15e7c"
	// Dotnet supplies the .NET SDK (10.0.405 at pin time). Only its portable SDK tree is copied into
	// the agent image, so it comes from Ubuntu: Microsoft publishes no trixie image for .NET 10, and
	// scripts/update-pins.sh proves the copy builds and runs an app on the Debian base.
	Dotnet = "mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e"
)

// All lists every pinned image, for validation and for the update script.
func All() map[string]string {
	return map[string]string{"debian": Debian, "node": Node, "golang": Golang, "rust": Rust, "dotnet": Dotnet}
}

var digestRef = regexp.MustCompile(`^[a-z0-9][a-z0-9./_-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)

// Validate reports the first pinned image that is not a tag-plus-digest reference.
func Validate() error {
	for name, ref := range All() {
		if !digestRef.MatchString(ref) {
			return fmt.Errorf("pin %q is not repository:tag@sha256:<64 hex>: %q", name, ref)
		}
	}
	return nil
}
