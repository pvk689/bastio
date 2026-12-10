//go:build unix

package main

import (
	"os"
	"syscall"
)

// openNoFollow opens path for writing without following a final symlink. Root
// must never truncate a file a user pointed at through wg.key/wg.conf.
func openNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag|syscall.O_NOFOLLOW, perm)
}
