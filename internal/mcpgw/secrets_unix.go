//go:build !windows

package mcpgw

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

func checkOwner(p string, uid, gid int, want fs.FileMode) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: no ownership information", p)
	}
	if int(st.Uid) != uid || int(st.Gid) != gid {
		return fmt.Errorf("%s is owned by %d:%d, want %d:%d", p, st.Uid, st.Gid, uid, gid)
	}
	if got := fi.Mode() & (fs.ModeType | fs.ModePerm); got != want {
		return fmt.Errorf("%s has mode %v, want %v", p, got, want)
	}
	return nil
}
