//go:build unix

package keychain

import (
	"os"
	"syscall"
)

// fileOwner reports the uid/gid that owns fi.
func fileOwner(fi os.FileInfo) (int, int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}
