//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func privateACL(path string, directory bool) error {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	inherit := ""
	if directory {
		inherit = "OICI"
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;" + inherit + ";FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
func protectDirectory(path string, created bool) error {
	if created {
		return privateACL(path, true)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if acl == nil {
		return fmt.Errorf("密钥目录允许其他用户访问，请使用新的专用子目录")
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !sid.Equals(user.User.Sid) {
			return fmt.Errorf("密钥目录 ACL 不仅属于当前用户，请使用新的专用子目录")
		}
	}
	return nil
}
func protectFile(path string) error { return privateACL(path, false) }
func openPrivate(path string, flags int) (*os.File, error) {
	if err := regularFile(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, err
	}
	if err := protectFile(path); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func tryFileLock(f *os.File) (bool, error) {
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if err == windows.ERROR_LOCK_VIOLATION {
		return false, nil
	}
	return err == nil, err
}
func unlockFile(f *os.File) {
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &windows.Overlapped{})
}
func syncDirectory(string) error { return nil }

// lockMemory attempts to prevent the process working set from being paged out.
// Called via kernel32 directly because SetProcessWorkingSetSize was added to
// golang.org/x/sys/windows after v0.48.0.
func lockMemory() {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("SetProcessWorkingSetSize")
	const minLock = 64 << 20 // 64 MB
	r, _, err := proc.Call(
		uintptr(^uintptr(0)), // GetCurrentProcess() pseudo-handle
		uintptr(minLock),
		uintptr(minLock*4),
	)
	if r == 0 {
		log.Printf("  提示：内存锁定不可用 (%v)，建议开启 BitLocker 全盘加密以防私钥被换出", err)
	}
}

func hideVaultDirectory(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attributes, err := windows.GetFileAttributes(p)
	if err != nil {
		return err
	}
	return windows.SetFileAttributes(p, attributes|windows.FILE_ATTRIBUTE_HIDDEN)
}
