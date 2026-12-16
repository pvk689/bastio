//go:build unix

package main

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func lockFile(f *os.File) error   { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
func unlockFile(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_UN) }
func isLockBusy(err error) bool {
	return errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN)
}
func chownLockFile(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }
func validateLockFile(f *os.File, expectedUID int) (int, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !fi.Mode().IsRegular() {
		return 0, errors.New("not a regular file")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		return 0, errors.New("lock file must have exactly one hard link")
	}
	if expectedUID >= 0 && int(st.Uid) != expectedUID && int(st.Uid) != 0 {
		return 0, errors.New("lock file has an unexpected owner")
	}
	return int(st.Uid), nil
}

func secureLockFile(f *os.File) error { return f.Chmod(0600) }
