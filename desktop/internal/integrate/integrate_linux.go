//go:build linux

package integrate

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed icon.svg
var iconSVG []byte

// marker identifies files Postlock created, so uninstall never removes
// anything it didn't write.
const marker = "Postlock-Integration"

type target struct {
	path    string
	content func(exe string) string
	mode    os.FileMode
	needDir string // only install if this folder exists ("" = always)
}

func dataHome() string {
	if d := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(d) {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share")
}

func configHome() string {
	if d := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(d) {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config")
}

// shellQuote quotes s for /bin/sh.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// desktopQuote quotes s for an Exec= line (Desktop Entry Specification).
func desktopQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\\\`, `"`, `\\"`, "`", "\\\\`", `$`, `\\$`, `%`, `%%`)
	return `"` + r.Replace(s) + `"`
}

func script(verb string) func(string) string {
	return func(exe string) string {
		return fmt.Sprintf("#!/bin/sh\n# %s\nexec %s %s \"$@\"\n", marker, shellQuote(exe), verb)
	}
}

func targets() []target {
	data, cfg := dataHome(), configHome()
	var t []target
	t = append(t,
		target{filepath.Join(data, "applications", "postlock.desktop"), func(exe string) string {
			return "[Desktop Entry]\n# " + marker + "\nType=Application\nName=Postlock\n" +
				"Comment=Post-quantum file encryption\nExec=" + desktopQuote(exe) + " gui %F\n" +
				"Icon=postlock\nTerminal=false\nCategories=Utility;Security;\n" +
				"MimeType=application/x-age-encrypted;\n"
		}, 0o644, ""},
		target{filepath.Join(data, "mime", "packages", "postlock.xml"), func(string) string {
			return `<?xml version="1.0" encoding="UTF-8"?>
<!-- ` + marker + ` -->
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="application/x-age-encrypted">
    <comment>Locked file (age encrypted)</comment>
    <glob pattern="*.age"/>
  </mime-type>
</mime-info>
`
		}, 0o644, ""},
		target{filepath.Join(data, "icons", "hicolor", "scalable", "apps", "postlock.svg"), func(string) string {
			return string(iconSVG)
		}, 0o644, ""},
		target{filepath.Join(data, "kio", "servicemenus", "postlock.desktop"), func(exe string) string {
			return "[Desktop Entry]\n# " + marker + "\nType=Service\nMimeType=all/allfiles;inode/directory;\n" +
				"Actions=lock;unlock\nX-KDE-Priority=TopLevel\n\n" +
				"[Desktop Action lock]\nName=Lock with Postlock\nIcon=postlock\nExec=" + desktopQuote(exe) + " gui-lock %F\n\n" +
				"[Desktop Action unlock]\nName=Unlock with Postlock\nIcon=postlock\nExec=" + desktopQuote(exe) + " gui-unlock %F\n"
		}, 0o755, ""},
	)
	for _, fm := range []struct{ dir, need string }{
		{filepath.Join(data, "nautilus", "scripts"), ""},
		{filepath.Join(data, "nemo", "scripts"), filepath.Join(data, "nemo")},
		{filepath.Join(cfg, "caja", "scripts"), filepath.Join(cfg, "caja")},
	} {
		t = append(t,
			target{filepath.Join(fm.dir, "Lock with Postlock"), script("gui-lock"), 0o755, fm.need},
			target{filepath.Join(fm.dir, "Unlock with Postlock"), script("gui-unlock"), 0o755, fm.need},
		)
	}
	return t
}

func Supported() bool { return true }

func Installed() bool {
	_, err := os.Stat(filepath.Join(dataHome(), "applications", "postlock.desktop"))
	return err == nil
}

func InstalledMessage() string {
	return "Done. Postlock is in your applications menu, and in your file manager's right-click menu " +
		"(Nautilus/Files: Scripts → Lock with Postlock; Dolphin, Nemo and Caja too). " +
		"Double-click a .age file to unlock it. You may need to log out and back in for the menu to appear."
}

// installSelf copies the running binary to ~/.local/bin/postlock.
func installSelf() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	self, _ = filepath.EvalSymlinks(self)
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dst := filepath.Join(home, ".local", "bin", "postlock")
	if self == dst {
		return dst, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	in, err := os.Open(self)
	if err != nil {
		return "", err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return dst, os.Rename(tmp, dst)
}

func Install() error {
	exe, err := installSelf()
	if err != nil {
		return err
	}
	for _, t := range targets() {
		if t.needDir != "" {
			if _, err := os.Stat(t.needDir); err != nil {
				continue
			}
		}
		if err := os.MkdirAll(filepath.Dir(t.path), 0o755); err != nil {
			return err
		}
		if existing, err := os.ReadFile(t.path); err == nil && !strings.Contains(string(existing), marker) && filepath.Ext(t.path) != ".svg" {
			continue // someone else's file with the same name: leave it alone
		}
		if err := os.WriteFile(t.path, []byte(t.content(exe)), t.mode); err != nil {
			return err
		}
		os.Chmod(t.path, t.mode)
	}
	refreshCaches()
	return nil
}

func Uninstall() error {
	var errs []error
	for _, t := range targets() {
		data, err := os.ReadFile(t.path)
		if err != nil {
			continue
		}
		if strings.Contains(string(data), marker) || filepath.Base(t.path) == "postlock.svg" {
			if err := os.Remove(t.path); err != nil {
				errs = append(errs, err)
			}
		}
	}
	refreshCaches()
	return errors.Join(errs...)
}

func refreshCaches() {
	data := dataHome()
	if p, err := exec.LookPath("update-mime-database"); err == nil {
		exec.Command(p, filepath.Join(data, "mime")).Run()
	}
	if p, err := exec.LookPath("update-desktop-database"); err == nil {
		exec.Command(p, filepath.Join(data, "applications")).Run()
	}
}
