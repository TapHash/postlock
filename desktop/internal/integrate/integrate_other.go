//go:build !windows && !linux

package integrate

// On macOS, use the Postlock app (or drop files onto it) for now.

import "errors"

func Supported() bool          { return false }
func Installed() bool          { return false }
func InstalledMessage() string { return "" }

func Install() error {
	return errors.New("right-click integration isn't available on this system yet; open the Postlock app or drop files onto it")
}

func Uninstall() error { return nil }
