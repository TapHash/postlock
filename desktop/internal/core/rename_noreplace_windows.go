//go:build windows

package core

import "golang.org/x/sys/windows"

// renameDirNoReplace uses MoveFileW without a replace-existing flag. Windows
// fails the operation when any destination entry already exists.
func renameDirNoReplace(old, new string) error {
	oldp, err := windows.UTF16PtrFromString(old)
	if err != nil {
		return wrapDirRenameError(old, new, err)
	}
	newp, err := windows.UTF16PtrFromString(new)
	if err != nil {
		return wrapDirRenameError(old, new, err)
	}
	return wrapDirRenameError(old, new, windows.MoveFile(oldp, newp))
}
