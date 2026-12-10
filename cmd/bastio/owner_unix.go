//go:build unix

package main

import (
	"os"
	"syscall"
)

// fileOwnerID is an owner to preserve across an atomic binary replacement.
type fileOwnerID struct {
	uid, gid int
}

// fileOwner reports the uid/gid that owns fi. The second return value is false
// on platforms/filesystems without POSIX ownership.
func fileOwner(fi os.FileInfo) (int, int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}
