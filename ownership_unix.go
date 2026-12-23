//go:build unix

package main

import (
	"fmt"
	"os"
	"syscall"
)

func validateOwned(path string, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot inspect ownership")
	}
	if stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s is owned by uid %d, not uid %d", path, stat.Uid, os.Geteuid())
	}
	return nil
}
