package prepare

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func readACL(t *testing.T, p string) []aclEntry {
	t.Helper()
	buf := make([]byte, 256)
	n, err := syscall.Getxattr(p, aclXattr, buf)
	if err != nil {
		t.Fatalf("getxattr %s: %v", p, err)
	}
	b := buf[:n]
	if binary.LittleEndian.Uint32(b) != aclVersion {
		t.Fatalf("version %d", binary.LittleEndian.Uint32(b))
	}
	var out []aclEntry
	for b = b[4:]; len(b) >= 8; b = b[8:] {
		out = append(out, aclEntry{binary.LittleEndian.Uint16(b), binary.LittleEndian.Uint16(b[2:]), binary.LittleEndian.Uint32(b[4:])})
	}
	return out
}

func TestEncodeACLSortsAndKeepsModeBits(t *testing.T) {
	got := encodeACL(aclFor(0o750, 65532, 7))
	want := encodeACL([]aclEntry{
		{aclOther, 0, aclUndefined}, {aclMask, 7, aclUndefined}, {aclGroupObj, 5, aclUndefined},
		{aclUser, 7, 65532}, {aclUserObj, 7, aclUndefined},
	})
	if !bytes.Equal(got, want) || len(got) != 4+5*8 {
		t.Errorf("encoding differs:\n got %x\nwant %x", got, want)
	}
}

// grantDir must give uid 65532 exactly what it needs on the directory and on our existing files,
// and change nothing for anyone else.
func TestGrantDirAddsOnlyKennelsUID(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := grantDir(dir, 65532); err != nil {
		if errors.Is(err, syscall.ENOTSUP) || bytes.Contains([]byte(err.Error()), []byte("does not support POSIX ACLs")) {
			t.Skip("this test filesystem has no ACL support")
		}
		t.Fatal(err)
	}
	check := func(p string, named uint16, owner, group, other uint16) {
		t.Helper()
		for _, e := range readACL(t, p) {
			switch e.tag {
			case aclUser:
				if e.id != 65532 || e.perm != named {
					t.Errorf("%s: named entry %+v", p, e)
				}
			case aclUserObj:
				if e.perm != owner {
					t.Errorf("%s: owner perm %o", p, e.perm)
				}
			case aclGroupObj:
				if e.perm != group {
					t.Errorf("%s: group perm %o", p, e.perm)
				}
			case aclOther:
				if e.perm != other {
					t.Errorf("%s: other perm %o, must be unchanged", p, e.perm)
				}
			}
		}
	}
	check(dir, 7, 7, 5, 5)
	check(filepath.Join(dir, "audit.jsonl"), 6, 6, 4, 4)
}

func TestCheckMCPUIDsRefusesYourUID(t *testing.T) {
	c := mcpOnlyConfig(t, `user: "1000"`)
	if err := checkMCPUIDs(c, 1000); err == nil {
		t.Error("a server running as the sandbox user's uid must be refused")
	}
	if err := checkMCPUIDs(c, 1001); err != nil {
		t.Error(err)
	}
}
