//go:build !unix

package keychain

import "os"

// fileOwner has no POSIX owner outside Unix.
func fileOwner(os.FileInfo) (int, int, bool) { return 0, 0, false }
