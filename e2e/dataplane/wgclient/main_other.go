//go:build !linux

// The data-plane E2E helper only runs on Linux (netlink/WireGuard kernel
// interface). This stub keeps `go build ./...` working on other platforms.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "wgclient: data-plane E2E requires Linux")
	os.Exit(1)
}
