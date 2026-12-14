package prepare

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"syscall"
)

// POSIX ACL extended-attribute encoding (linux/posix_acl_xattr.h): a little-endian version header,
// then {tag uint16, perm uint16, id uint32} entries sorted by tag, then id.
const (
	aclXattr     = "system.posix_acl_access"
	aclVersion   = 2
	aclUserObj   = 0x01
	aclUser      = 0x02
	aclGroupObj  = 0x04
	aclMask      = 0x10
	aclOther     = 0x20
	aclUndefined = 0xFFFFFFFF
)

type aclEntry struct {
	tag, perm uint16
	id        uint32
}

func encodeACL(entries []aclEntry) []byte {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].tag != entries[j].tag {
			return entries[i].tag < entries[j].tag
		}
		return entries[i].id < entries[j].id
	})
	b := make([]byte, 4, 4+8*len(entries))
	binary.LittleEndian.PutUint32(b, aclVersion)
	for _, e := range entries {
		b = binary.LittleEndian.AppendUint16(b, e.tag)
		b = binary.LittleEndian.AppendUint16(b, e.perm)
		b = binary.LittleEndian.AppendUint32(b, e.id)
	}
	return b
}

// aclFor keeps the owner, group and other permissions of mode and adds uid with perm. The mask is
// the group class's ceiling, so it must cover both the owning group and the named user.
func aclFor(mode os.FileMode, uid uint32, perm uint16) []aclEntry {
	g := uint16(mode>>3) & 7
	return []aclEntry{
		{aclUserObj, uint16(mode>>6) & 7, aclUndefined},
		{aclUser, perm, uid},
		{aclGroupObj, g, aclUndefined},
		{aclMask, g | perm, aclUndefined},
		{aclOther, uint16(mode) & 7, aclUndefined},
	}
}

// grantDir lets uid create, rename and append to files in dir (the audit log and its rotations),
// and write the files already there that this process owns (a log written before kennel's
// containers moved off your uid). Nobody else gains anything.
func grantDir(dir string, uid int) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if err := syscall.Setxattr(dir, aclXattr, encodeACL(aclFor(fi.Mode().Perm(), uint32(uid), 7)), 0); err != nil { // #nosec G115 -- uid is a small constant
		return aclError(dir, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	me := os.Getuid()
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != me {
			continue // written by the container itself: it owns it already
		}
		if err := syscall.Setxattr(p, aclXattr, encodeACL(aclFor(fi.Mode().Perm(), uint32(uid), 6)), 0); err != nil { // #nosec G115
			return aclError(p, err)
		}
	}
	return nil
}

func aclError(p string, err error) error {
	if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) {
		return fmt.Errorf("%s: this filesystem does not support POSIX ACLs, which kennel uses to let its containers (uid 65532) write their audit logs without running as you. Move the project to a filesystem with ACLs (ext4, xfs, btrfs), or set unsafe.kennel_runs_as_user: true in .kennel/config.yaml", p)
	}
	return fmt.Errorf("%s: grant kennel's uid access: %w", p, err)
}
