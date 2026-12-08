package core

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// tempPrefix marks Postlock's in-progress files. They are written next to the
// final destination (same filesystem) so the final step is an atomic link or
// rename, and they are removed on every error path.
const tempPrefix = ".postlock-"

// ErrExists is returned when the destination already exists and the caller
// did not ask for an automatically numbered name.
var ErrExists = errors.New("destination already exists")

// createTemp creates a new, empty, private (0600) file in dir.
func createTemp(dir string) (*os.File, error) {
	return os.CreateTemp(dir, tempPrefix+"*.tmp")
}

// discard closes and removes a temporary file. Used on every failure path so
// partial plaintext or ciphertext is never left behind.
func discard(f *os.File) {
	name := f.Name()
	f.Close()
	os.Remove(name)
}

// commitNoClobber moves tmp to dst without ever overwriting an existing file.
// It prefers a hard link (atomic "create if not exists") and falls back to a
// checked rename on filesystems without hard links (FAT/exFAT).
func commitNoClobber(tmp, dst string) error {
	err := os.Link(tmp, dst)
	if err == nil {
		os.Remove(tmp)
		syncDir(filepath.Dir(dst))
		return nil
	}
	if errors.Is(err, fs.ErrExist) {
		return ErrExists
	}
	if _, statErr := os.Lstat(dst); statErr == nil {
		return ErrExists
	} else if !errors.Is(statErr, fs.ErrNotExist) {
		return statErr
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	syncDir(filepath.Dir(dst))
	return nil
}

// commitAutoName commits tmp to dst, or to "name (1).ext", "name (2).ext", …
// if dst is taken. It returns the path actually used.
func commitAutoName(tmp, dst string, auto bool) (string, error) {
	for n := 0; n < 1000; n++ {
		candidate := dst
		if n > 0 {
			candidate = filepath.Join(filepath.Dir(dst), numbered(filepath.Base(dst), n))
		}
		err := commitNoClobber(tmp, candidate)
		if err == nil {
			return candidate, nil
		}
		if !errors.Is(err, ErrExists) || !auto {
			return "", err
		}
	}
	return "", fmt.Errorf("%w: too many files named like %s", ErrExists, filepath.Base(dst))
}

// numbered turns "report.pdf.plk" into "report (n).pdf.plk" and
// "photos.tar.plk" into "photos (n).tar.plk", so the inner extension survives.
func numbered(name string, n int) string {
	suffix := ""
	if strings.HasSuffix(strings.ToLower(name), Ext) {
		suffix = name[len(name)-len(Ext):]
		name = name[:len(name)-len(Ext)]
	}
	ext := filepath.Ext(name)
	if ext == name { // dotfile like ".bashrc"
		ext = ""
	}
	stem := strings.TrimSuffix(name, ext)
	return fmt.Sprintf("%s (%d)%s%s", stem, n, ext, suffix)
}

// freeDirName returns dst, or "dst (n)" if it is taken.
func freeDirName(dst string) (string, error) {
	for n := 0; n < 1000; n++ {
		candidate := dst
		if n > 0 {
			candidate = fmt.Sprintf("%s (%d)", dst, n)
		}
		if _, err := os.Lstat(candidate); errors.Is(err, fs.ErrNotExist) {
			return candidate, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("%w: too many folders named like %s", ErrExists, filepath.Base(dst))
}

// syncDir flushes directory metadata so a committed rename survives a crash.
// It is a no-op where directories can't be opened for sync (Windows).
func syncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// sameFileState reports whether a file still looks exactly like it did when
// we read it. Originals are only removed if nothing changed in between.
func sameFileState(path string, before fs.FileInfo) bool {
	now, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return now.Mode().IsRegular() && now.Size() == before.Size() && now.ModTime().Equal(before.ModTime())
}

// countingReader reports progress as bytes flow through it.
type countingReader struct {
	r     io.Reader
	n     int64
	total int64
	fn    func(done, total int64)
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.fn != nil && n > 0 {
		c.fn(c.n, c.total)
	}
	return n, err
}

// isInside reports whether path is dir itself or anything below it.
func isInside(path, dir string) bool {
	p, err1 := filepath.Abs(path)
	d, err2 := filepath.Abs(dir)
	if err1 != nil || err2 != nil {
		return false
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		p, d = strings.ToLower(p), strings.ToLower(d)
	}
	rel, err := filepath.Rel(d, p)
	if err != nil {
		return false
	}
	return rel == "." || filepath.IsLocal(rel)
}
