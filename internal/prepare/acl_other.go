//go:build !linux

package prepare

// grantDir is a no-op off Linux: Docker Desktop's file sharing on macOS and Windows does not
// enforce host ownership inside containers, so kennel's uid can already write the audit directory.
func grantDir(string, int) error { return nil }
