//go:build linux

package core

import "golang.org/x/sys/unix"

// renameDirNoReplace atomically renames a directory only when new does not
// already exist. Older kernels or filesystems that lack this operation fail
// closed; a racy os.Rename fallback would violate the no-overwrite guarantee.
func renameDirNoReplace(old, new string) error {
	err := unix.Renameat2(unix.AT_FDCWD, old, unix.AT_FDCWD, new, unix.RENAME_NOREPLACE)
	return wrapDirRenameError(old, new, err)
}
