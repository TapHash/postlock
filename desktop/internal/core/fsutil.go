package core

import (
	"bytes"
	"crypto/sha256"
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
const (
	tempPrefix          = ".postlock-"
	maxArchiveEntries   = 100_000
	maxArchivePathBytes = 4096
	maxArchiveBytes     = int64(1 << 40)
)

type archiveLimits struct {
	entries int
	bytes   int64
}

func (l *archiveLimits) addEntry() error {
	if l.entries >= maxArchiveEntries {
		return fmt.Errorf("archive contains more than %d entries", maxArchiveEntries)
	}
	l.entries++
	return nil
}

func (l *archiveLimits) addBytes(n int64) error {
	if n < 0 || n > maxArchiveBytes-l.bytes {
		return fmt.Errorf("archive exceeds the %d-byte limit", maxArchiveBytes)
	}
	l.bytes += n
	return nil
}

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
// The hard link is an atomic "create if not exists". If the filesystem does not
// support that operation, fail closed instead of falling back to a racy rename.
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
	return fmt.Errorf("cannot safely commit output without hard-link support: %w", err)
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
}

// commitDirAutoName publishes a completed directory without replacing any
// existing filesystem entry. The platform implementation performs one atomic
// no-replace rename per candidate; no Lstat-then-Rename check is used.
func commitDirAutoName(from, dst string) (string, error) {
	for n := 0; n < 1000; n++ {
		candidate := dst
		if n > 0 {
			candidate = fmt.Sprintf("%s (%d)", dst, n)
		}
		if err := renameDirNoReplace(from, candidate); err == nil {
			return candidate, nil
		} else if !errors.Is(err, ErrExists) {
			return "", err
		}
	}
	return "", fmt.Errorf("%w: too many folders named like %s", ErrExists, filepath.Base(dst))
}

// wrapDirRenameError normalizes platform-specific already-exists errors so
// callers can retry with another name while retaining useful path context.
func wrapDirRenameError(old, new string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, fs.ErrExist) {
		err = ErrExists
	}
	return &os.LinkError{Op: "rename", Old: old, New: new, Err: err}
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
func sameFileInfo(before, now fs.FileInfo) bool {
	return before != nil && now != nil && before.Mode().IsRegular() && now.Mode().IsRegular() &&
		os.SameFile(before, now) && before.Mode() == now.Mode() && before.Size() == now.Size() && before.ModTime().Equal(now.ModTime())
}

func sameFileState(path string, before fs.FileInfo, wantHash []byte) bool {
	now, err := os.Lstat(path)
	if err != nil || !sameFileInfo(before, now) {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !sameFileInfo(before, opened) {
		return false
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	after, err := f.Stat()
	if err != nil || !sameFileInfo(before, after) {
		return false
	}
	now, err = os.Lstat(path)
	return err == nil && sameFileInfo(before, now) && bytes.Equal(h.Sum(nil), wantHash)
}

func removeOriginalIfUnchanged(path string, before fs.FileInfo, wantHash []byte) (bool, error) {
	if !sameFileState(path, before, wantHash) {
		return false, nil
	}
	dir, err := os.MkdirTemp(filepath.Dir(path), tempPrefix+"remove-*")
	if err != nil {
		return false, err
	}
	quarantine := filepath.Join(dir, filepath.Base(path))
	if err := os.Rename(path, quarantine); err != nil {
		os.Remove(dir)
		return false, nil
	}
	if sameFileState(quarantine, before, wantHash) {
		if err := os.Remove(quarantine); err != nil {
			return false, fmt.Errorf("could not remove verified original; it is preserved at %s: %w", quarantine, err)
		}
		os.Remove(dir)
		syncDir(filepath.Dir(path))
		return true, nil
	}
	if err := os.Link(quarantine, path); err == nil {
		os.Remove(quarantine)
		os.Remove(dir)
		syncDir(filepath.Dir(path))
		return false, nil
	}
	return false, fmt.Errorf("source changed during removal and was preserved at %s", quarantine)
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
