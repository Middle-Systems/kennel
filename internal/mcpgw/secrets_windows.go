package mcpgw

import (
	"errors"
	"io/fs"
)

// The staging step only ever runs in a Linux container.
func checkOwner(string, int, int, fs.FileMode) error {
	return errors.New("mcp-secrets: not supported on Windows")
}
