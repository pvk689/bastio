//go:build !unix

package main

import "os"

type fileOwnerID struct {
	uid, gid int
}

// fileOwner has no POSIX owner to preserve outside Unix; the replacement keeps
// the current user, which is the only owner a Windows install has.
func fileOwner(os.FileInfo) (int, int, bool) { return 0, 0, false }
