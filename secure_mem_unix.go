//go:build !windows

package main

import (
	"log"

	"golang.org/x/sys/unix"
)

// lockMemory calls mlockall so the entire process address space is excluded
// from OS swapping, keeping private keys off disk even if the system is under
// memory pressure. Failure is non-fatal but logged so the user knows.
func lockMemory() {
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE); err != nil {
		log.Printf("  提示：内存锁定不可用 (%v)，启用 FileVault/LUKS 全盘加密可提供等效保护", err)
	}
}
