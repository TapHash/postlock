//go:build !linux && !darwin && !windows

package core

import "errors"

// renameDirNoReplace is deliberately unavailable on platforms for which this
// package has no verified atomic no-replace directory rename implementation.
func renameDirNoReplace(old, new string) error {
	return wrapDirRenameError(old, new, errors.New("atomic no-replace directory rename is not supported on this platform"))
}
