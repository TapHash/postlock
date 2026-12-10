//go:build darwin

package core

import "golang.org/x/sys/unix"

// renameDirNoReplace uses macOS's exclusive rename operation. Filesystems that
// do not support it fail closed rather than falling back to a racy rename.
func renameDirNoReplace(old, new string) error {
	err := unix.RenamexNp(old, new, unix.RENAME_EXCL)
	return wrapDirRenameError(old, new, err)
}
