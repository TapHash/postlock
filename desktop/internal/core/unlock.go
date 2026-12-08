package core

import (
	"archive/tar"
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"postlock/internal/plk"
)

// ErrWrongSecret means the password or key doesn't open this file.
var ErrWrongSecret = errors.New("wrong password or key for this file")

// ErrNotLocked means the file isn't a Postlock file.
var ErrNotLocked = errors.New("not a Postlock (.plk) file")

// UnlockOptions control decryption.
type UnlockOptions struct {
	// Extract unpacks locked folders (.tar.plk) back into a folder.
	Extract bool
	// AutoRename picks "name (1).ext" instead of failing if the output exists.
	AutoRename bool
	// RemoveEncrypted deletes the .plk file after a successful unlock.
	RemoveEncrypted bool
	// Progress, if set, is called as encrypted bytes are processed.
	Progress func(done, total int64)
}

// Kind is what a file needs to be unlocked.
type Kind int

const (
	KindNotLocked Kind = iota
	KindPassword
	KindKey
	KindDual
)

func (k Kind) String() string {
	switch k {
	case KindPassword:
		return "password"
	case KindKey:
		return "post-quantum key"
	case KindDual:
		return "post-quantum key and password"
	}
	return "not a Postlock file"
}

// InspectReader reads only the outer header to learn what a file needs.
func InspectReader(r io.Reader) (Kind, error) {
	src, err := maybeUnarmor(r)
	if err != nil {
		return KindNotLocked, nil
	}
	k, err := plk.Inspect(src)
	if err != nil {
		return KindNotLocked, nil
	}
	switch k {
	case plk.KindPassword:
		return KindPassword, nil
	case plk.KindDual:
		return KindDual, nil
	case plk.KindKeys:
		return KindKey, nil
	default:
		return KindNotLocked, nil
	}
}

// Inspect reports what the file at path needs to be unlocked.
func Inspect(p string) (Kind, error) {
	f, err := os.Open(p)
	if err != nil {
		return KindNotLocked, err
	}
	defer f.Close()
	return InspectReader(f)
}

// IsArchive reports whether a name looks like a locked folder.
func IsArchive(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), ArchiveExt)
}

// plainName returns the output name for an encrypted file name.
func plainName(name string) string {
	if strings.HasSuffix(strings.ToLower(name), Ext) && len(name) > len(Ext) {
		return name[:len(name)-len(Ext)]
	}
	return name + ".decrypted"
}

// Unlock decrypts src next to itself. Output only appears once the entire
// file (both layers) has been authenticated; on any error nothing is left behind.
func Unlock(src string, opener Opener, o UnlockOptions) (Result, error) {
	res := Result{Src: src}
	fi, err := os.Lstat(src)
	if err != nil {
		return res, err
	}
	if !fi.Mode().IsRegular() {
		return res, fmt.Errorf("%s is not a regular file", filepath.Base(src))
	}
	f, err := os.Open(src)
	if err != nil {
		return res, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !sameFileInfo(fi, opened) {
		return res, errors.New("encrypted file changed before it could be unlocked")
	}

	cipherHash := sha256.New()
	cr := &countingReader{r: io.TeeReader(f, cipherHash), total: fi.Size(), fn: o.Progress}
	r, err := openLayers(cr, opener)
	if err != nil {
		if errors.Is(err, ErrWrongSecret) || errors.Is(err, ErrNotLocked) {
			return res, err
		}
		return res, fmt.Errorf("%s: %w", filepath.Base(src), err)
	}
	if closer, ok := r.(io.Closer); ok {
		defer closer.Close()
	}

	dir := filepath.Dir(src)
	if o.Extract && IsArchive(src) {
		base := filepath.Base(src)
		dst, err := extractArchive(r, dir, base[:len(base)-len(ArchiveExt)], &res)
		if err != nil {
			return res, err
		}
		res.Dst = dst
	} else {
		tmp, err := createTemp(dir)
		if err != nil {
			return res, err
		}
		bw := bufio.NewWriterSize(tmp, 1<<20)
		if _, err := io.Copy(bw, r); err != nil {
			discard(tmp)
			return res, fmt.Errorf("%s is damaged or was tampered with: %w", filepath.Base(src), err)
		}
		if err := bw.Flush(); err != nil {
			discard(tmp)
			return res, err
		}
		if err := tmp.Sync(); err != nil {
			discard(tmp)
			return res, err
		}
		if err := tmp.Close(); err != nil {
			discard(tmp)
			return res, err
		}
		dst, err := commitAutoName(tmp.Name(), filepath.Join(dir, plainName(filepath.Base(src))), o.AutoRename)
		if err != nil {
			os.Remove(tmp.Name())
			return res, err
		}
		res.Dst = dst
	}

	if o.RemoveEncrypted {
		f.Close()
		removed, err := removeOriginalIfUnchanged(src, fi, cipherHash.Sum(nil))
		if err != nil {
			res.Note = "encrypted original kept: " + err.Error()
		} else if removed {
			res.Removed = true
		} else {
			res.Note = "encrypted original kept: it changed while being unlocked"
		}
	}
	return res, nil
}

// extractArchive unpacks a tar stream into a fresh temporary folder and only
// moves it into place after the whole archive decrypted and authenticated.
// All writes go through os.Root, which makes escaping the folder (via "..",
// absolute paths or symlinks) impossible; paths are also validated up front.
func extractArchive(r io.Reader, parent, stem string, res *Result) (string, error) {
	tmpDir, err := os.MkdirTemp(parent, tempPrefix+"*.tmp")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmpDir)
		}
	}()
	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		return "", err
	}
	defer root.Close()

	tr := tar.NewReader(r)
	var limits archiveLimits
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("damaged archive: %w", err)
		}
		if err := limits.addEntry(); err != nil {
			return "", err
		}
		name, err := safeArchivePath(hdr.Name)
		if err != nil {
			return "", err
		}
		if name == "." {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			// Extracted plaintext stays private after it is moved out of the
			// 0700 staging directory. Never let archive metadata widen access.
			if err := root.MkdirAll(name, 0o700); err != nil {
				return "", err
			}
		case tar.TypeReg:
			if err := limits.addBytes(hdr.Size); err != nil {
				return "", err
			}
			if d := filepath.Dir(name); d != "." {
				if err := root.MkdirAll(d, 0o700); err != nil {
					return "", err
				}
			}
			perm := fs.FileMode(0o600)
			if hdr.Mode&0o111 != 0 {
				perm = 0o700
			}
			out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
			if err != nil {
				return "", fmt.Errorf("archive entry %q: %w", hdr.Name, err)
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return "", fmt.Errorf("damaged or tampered archive: %w", err)
			}
			if err := out.Sync(); err != nil {
				out.Close()
				return "", err
			}
			if err := out.Close(); err != nil {
				return "", err
			}
			root.Chtimes(name, hdr.ModTime, hdr.ModTime)
		default:
			res.Skipped = append(res.Skipped, hdr.Name)
		}
	}
	// Drain to make sure the age stream authenticated to the very end
	// (tar stops reading at its end-of-archive marker).
	if _, err := io.Copy(io.Discard, r); err != nil {
		return "", fmt.Errorf("damaged or tampered archive: %w", err)
	}

	// If the archive holds a single top-level folder (how Postlock creates
	// them), move that folder into place; otherwise move the whole temp folder.
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return "", err
	}
	from, want := tmpDir, filepath.Join(parent, stem)
	if len(entries) == 1 && entries[0].IsDir() {
		from = filepath.Join(tmpDir, entries[0].Name())
		want = filepath.Join(parent, entries[0].Name())
	}
	dst, err := freeDirName(want)
	if err != nil {
		return "", err
	}
	root.Close()
	if err := os.Rename(from, dst); err != nil {
		return "", err
	}
	if from != tmpDir {
		os.Remove(tmpDir)
	}
	ok = true
	syncDir(parent)
	return dst, nil
}

// safeArchivePath validates a tar entry name and converts it to a local path.
func safeArchivePath(name string) (string, error) {
	bad := func() (string, error) { return "", fmt.Errorf("unsafe path in archive: %q", name) }
	if name == "" || len(name) > maxArchivePathBytes || strings.ContainsRune(name, 0) || strings.HasPrefix(name, "/") {
		return bad()
	}
	if strings.Contains(name, "//") {
		return bad()
	}
	for _, part := range strings.Split(strings.TrimSuffix(name, "/"), "/") {
		if part == ".." {
			return bad()
		}
		if runtime.GOOS == "windows" {
			if strings.ContainsAny(part, `\\:`) || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
				return bad()
			}
			base := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
			switch base {
			case "CON", "CONIN$", "CONOUT$", "PRN", "AUX", "NUL",
				"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
				"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
				"COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³":
				return bad()
			}
		}
	}
	clean := path.Clean(strings.TrimSuffix(name, "/"))
	if clean == "." {
		return ".", nil
	}
	for _, part := range strings.Split(clean, "/") {
		if part == ".." {
			return bad()
		}
	}
	local := filepath.FromSlash(clean)
	if !filepath.IsLocal(local) {
		return bad()
	}
	return local, nil
}
