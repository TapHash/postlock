//go:build windows

package integrate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Everything is registered per user under HKCU: no administrator rights,
// nothing system-wide, and uninstall removes exactly what install added.
const (
	progID       = "Postlock.LockedFile"
	fileVerb     = `Software\Classes\*\shell\Postlock.Lock`
	dirVerb      = `Software\Classes\Directory\shell\Postlock.Lock`
	extKey       = `Software\Classes\.age`
	progIDKey    = `Software\Classes\` + progID
	installSub   = `Programs\Postlock`
	lockLnk      = "Postlock - Lock.lnk"
	unlockLnk    = "Postlock - Unlock.lnk"
	startMenuLnk = "Postlock.lnk"
)

func Supported() bool { return true }

func Installed() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, fileVerb+`\command`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	k.Close()
	return true
}

func InstalledMessage() string {
	return "Done. Right-click a file or folder and choose \"Lock with Postlock\" " +
		"(on Windows 11 it's under \"Show more options\"). Double-click a .age file to unlock it.\n\n" +
		"To lock many files at once: select them, right-click → Send to → Postlock - Lock."
}

// installDir is %LOCALAPPDATA%\Programs\Postlock, the standard per-user location.
func installDir() (string, error) {
	local, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(local, installSub), nil
}

// installSelf copies postlock.exe (and postlock-cli.exe if it sits next to
// it) into installDir, so the menu keeps working after the download folder is
// cleaned up. It returns the path of the installed GUI executable.
func installSelf() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	self, _ = filepath.EvalSymlinks(self)
	dir, err := installDir()
	if err != nil {
		return "", err
	}
	if strings.EqualFold(filepath.Dir(self), dir) {
		return filepath.Join(dir, "postlock.exe"), nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	srcDir := filepath.Dir(self)
	gui := filepath.Join(srcDir, "postlock.exe")
	if _, err := os.Stat(gui); err != nil {
		gui = self // renamed binary: install whatever is running
	}
	if err := copyFile(gui, filepath.Join(dir, "postlock.exe")); err != nil {
		return "", fmt.Errorf("couldn't copy Postlock to %s (is it running?): %w", dir, err)
	}
	if cli := filepath.Join(srcDir, "postlock-cli.exe"); fileExists(cli) {
		copyFile(cli, filepath.Join(dir, "postlock-cli.exe"))
	}
	return filepath.Join(dir, "postlock.exe"), nil
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func setString(path, name, value string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(name, value)
}

func Install() error {
	exe, err := installSelf()
	if err != nil {
		return err
	}
	lockCmd := fmt.Sprintf(`"%s" gui-lock "%%1"`, exe)
	unlockCmd := fmt.Sprintf(`"%s" gui-unlock "%%1"`, exe)

	steps := []struct{ path, name, value string }{
		{fileVerb, "", "Lock with Postlock"},
		{fileVerb, "Icon", exe},
		{fileVerb + `\command`, "", lockCmd},
		{dirVerb, "", "Lock folder with Postlock"},
		{dirVerb, "Icon", exe},
		{dirVerb + `\command`, "", lockCmd},
		{progIDKey, "", "Postlock locked file"},
		{progIDKey + `\DefaultIcon`, "", exe + ",0"},
		{progIDKey + `\shell`, "", "open"},
		{progIDKey + `\shell\open`, "", "Unlock with Postlock"},
		{progIDKey + `\shell\open\command`, "", unlockCmd},
		{extKey + `\OpenWithProgids`, progID, ""},
	}
	for _, s := range steps {
		if err := setString(s.path, s.name, s.value); err != nil {
			return fmt.Errorf("registry: %w", err)
		}
	}
	// Become the default for .age only if nothing else claimed it.
	if k, err := registry.OpenKey(registry.CURRENT_USER, extKey, registry.QUERY_VALUE|registry.SET_VALUE); err == nil {
		if cur, _, err := k.GetStringValue(""); err != nil || cur == "" {
			k.SetStringValue("", progID)
		}
		k.Close()
	}

	// "Send to" shortcuts pass all selected files in one go (the right-click
	// verbs above start one Postlock per file). Shortcut failures aren't fatal.
	if sendTo, err := windows.KnownFolderPath(windows.FOLDERID_SendTo, 0); err == nil {
		createShortcut(filepath.Join(sendTo, lockLnk), exe, "gui-lock")
		createShortcut(filepath.Join(sendTo, unlockLnk), exe, "gui-unlock")
	}
	if programs, err := windows.KnownFolderPath(windows.FOLDERID_Programs, 0); err == nil {
		createShortcut(filepath.Join(programs, startMenuLnk), exe, "")
	}
	notifyShell()
	return nil
}

func Uninstall() error {
	var errs []error
	for _, k := range []string{fileVerb, dirVerb, progIDKey} {
		if err := deleteTree(registry.CURRENT_USER, k); err != nil {
			errs = append(errs, err)
		}
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, extKey, registry.QUERY_VALUE|registry.SET_VALUE); err == nil {
		if cur, _, err := k.GetStringValue(""); err == nil && cur == progID {
			k.DeleteValue("")
		}
		k.Close()
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, extKey+`\OpenWithProgids`, registry.SET_VALUE); err == nil {
		k.DeleteValue(progID)
		k.Close()
	}
	if sendTo, err := windows.KnownFolderPath(windows.FOLDERID_SendTo, 0); err == nil {
		os.Remove(filepath.Join(sendTo, lockLnk))
		os.Remove(filepath.Join(sendTo, unlockLnk))
	}
	if programs, err := windows.KnownFolderPath(windows.FOLDERID_Programs, 0); err == nil {
		os.Remove(filepath.Join(programs, startMenuLnk))
	}
	notifyShell()
	return errors.Join(errs...)
}

// deleteTree removes a registry key and all its subkeys.
func deleteTree(root registry.Key, path string) error {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	subs, err := k.ReadSubKeyNames(-1)
	k.Close()
	if err != nil {
		return err
	}
	for _, s := range subs {
		if err := deleteTree(root, path+`\`+s); err != nil {
			return err
		}
	}
	return registry.DeleteKey(root, path)
}

// createShortcut writes a .lnk via the built-in WScript.Shell COM object.
// The script text is constant; all values travel in environment variables,
// so paths can't inject PowerShell code.
func createShortcut(lnk, target, args string) error {
	const script = `$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:POSTLOCK_LNK); ` +
		`$s.TargetPath = $env:POSTLOCK_TARGET; $s.Arguments = $env:POSTLOCK_ARGS; ` +
		`$s.WorkingDirectory = [Environment]::GetFolderPath('UserProfile'); $s.Save()`
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	ps := filepath.Join(sysRoot, `System32\WindowsPowerShell\v1.0\powershell.exe`)
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Env = append(os.Environ(), "POSTLOCK_LNK="+lnk, "POSTLOCK_TARGET="+target, "POSTLOCK_ARGS="+args)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd.Run()
}

// notifyShell tells Explorer that file associations changed.
func notifyShell() {
	const shcneAssocChanged = 0x08000000
	proc := windows.NewLazySystemDLL("shell32.dll").NewProc("SHChangeNotify")
	if proc.Find() == nil {
		proc.Call(shcneAssocChanged, 0, 0, 0)
	}
}
