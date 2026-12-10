//go:build !unix

package main

import "os"

// openNoFollow has no O_NOFOLLOW outside Unix; Windows has no POSIX symlinks
// in the client config path and the updater/extractor keep their own checks.
func openNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag, perm)
}
