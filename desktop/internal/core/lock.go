// Package core implements Postlock's file and folder encryption on top of the
// age v1 format (https://age-encryption.org/v1), using filippo.io/age.
//
// Postlock never implements cryptography itself. Its job is the file handling
// around it, which is where most real-world data loss happens:
//
//   - output is written to a temporary file next to the destination, fsynced,
//     then committed with a no-clobber link/rename, so nothing is ever
//     overwritten and a crash never leaves a half-written file under a real name;
//   - every encrypted file is decrypted again and compared (SHA-256) with what
//     was read before the operation reports success;
//   - originals are only removed after that verification, and only if they did
//     not change while being encrypted;
//   - decryption output appears only after the whole file authenticated.
package core

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
)

const (
	// Ext is appended to locked files. Postlock files are standard age files,
	// so they also open with the official age tool (age -d).
	Ext = ".age"
	// ArchiveExt marks a locked folder (a tar archive inside an age file).
	ArchiveExt = ".tar.age"
)

// LockOptions control how files and folders are locked.
type LockOptions struct {
	// RemoveOriginal deletes the plaintext only after the encrypted copy was
	// verified, and only if the original didn't change in the meantime.
	// Deleting is not secure erasure: see SECURITY.md.
	RemoveOriginal bool
	// AutoRename picks "name (1).ext.age" instead of failing if the output exists.
	AutoRename bool
	// Progress, if set, is called as bytes are processed.
	Progress func(done, total int64)
	// Protected lists paths that must never be locked or removed (for example
	// the directory holding the user's key). Locking anything inside them, or a
	// folder containing them, is refused.
	Protected []string
}

// Result describes a completed operation.
type Result struct {
	Src, Dst string
	// Removed is true if the original was deleted.
	Removed bool
	// Skipped lists entries left out of a folder archive (symlinks, devices…).
	Skipped []string
	// Note is a human-readable remark (for example why an original was kept).
	Note string
}

// captureRecipient wraps the first real recipient so Postlock can learn the
// random file key age generates, and use it to verify the output with
// age.NewInjectedFileKeyIdentity. It forwards WrapWithLabels so age's safety
// rules (for example "post-quantum recipients can't be mixed with classic
// ones" and "a password must be the only recipient") still apply unchanged.
type captureRecipient struct {
	inner   age.Recipient
	fileKey []byte
}

func (c *captureRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	s, _, err := c.WrapWithLabels(fileKey)
	return s, err
}

func (c *captureRecipient) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	c.fileKey = bytes.Clone(fileKey)
	if rl, ok := c.inner.(age.RecipientWithLabels); ok {
		return rl.WrapWithLabels(fileKey)
	}
	s, err := c.inner.Wrap(fileKey)
	return s, nil, err
}

func (c *captureRecipient) wipe() { clear(c.fileKey) }

// RequirePostQuantum rejects recipient sets that are not post-quantum secure.
// Passwords (scrypt) are symmetric and therefore post-quantum; age public keys
// must be hybrid ML-KEM-768 + X25519 (age1pq1…).
func RequirePostQuantum(recipients []age.Recipient) error {
	if len(recipients) == 0 {
		return errors.New("no password or key given")
	}
	for _, r := range recipients {
		switch r.(type) {
		case *age.HybridRecipient, *age.ScryptRecipient:
		default:
			return errors.New("only post-quantum keys (age1pq1…) and passwords are allowed")
		}
	}
	return nil
}

func checkProtected(target string, protected []string) error {
	for _, p := range protected {
		if p == "" {
			continue
		}
		if isInside(target, p) || isInside(p, target) {
			return fmt.Errorf("refusing to lock %s: it contains your Postlock key, which you need to unlock files", target)
		}
	}
	return nil
}

// LockFile encrypts the regular file src to src+".age" in the same folder.
func LockFile(src string, recipients []age.Recipient, o LockOptions) (Result, error) {
	res := Result{Src: src}
	if err := RequirePostQuantum(recipients); err != nil {
		return res, err
	}
	if err := checkProtected(src, o.Protected); err != nil {
		return res, err
	}
	before, err := os.Lstat(src)
	if err != nil {
		return res, err
	}
	if !before.Mode().IsRegular() {
		return res, fmt.Errorf("%s is not a regular file", filepath.Base(src))
	}
	if strings.HasSuffix(strings.ToLower(src), Ext) {
		return res, fmt.Errorf("%s is already locked", filepath.Base(src))
	}

	in, err := os.Open(src)
	if err != nil {
		return res, err
	}
	defer in.Close()

	dir := filepath.Dir(src)
	tmp, err := createTemp(dir)
	if err != nil {
		return res, err
	}
	committed := false
	defer func() {
		if !committed {
			discard(tmp)
		}
	}()

	capture := &captureRecipient{inner: recipients[0]}
	defer capture.wipe()
	all := append([]age.Recipient{capture}, recipients[1:]...)

	plainHash := sha256.New()
	bw := bufio.NewWriterSize(tmp, 1<<20)
	w, err := age.Encrypt(bw, all...)
	if err != nil {
		return res, err
	}
	counter := &countingReader{r: in, total: before.Size(), fn: o.Progress}
	if _, err := io.Copy(w, io.TeeReader(counter, plainHash)); err != nil {
		return res, fmt.Errorf("reading %s: %w", filepath.Base(src), err)
	}
	if err := w.Close(); err != nil {
		return res, err
	}
	if err := bw.Flush(); err != nil {
		return res, err
	}
	if err := tmp.Sync(); err != nil {
		return res, err
	}

	if err := verify(tmp, capture.fileKey, plainHash.Sum(nil)); err != nil {
		return res, err
	}
	if err := tmp.Close(); err != nil {
		return res, err
	}

	dst, err := commitAutoName(tmp.Name(), src+Ext, o.AutoRename)
	if err != nil {
		return res, err
	}
	committed = true
	res.Dst = dst

	if o.RemoveOriginal {
		in.Close()
		if !sameFileState(src, before) {
			res.Note = "original kept: it changed while being locked"
		} else if err := os.Remove(src); err != nil {
			res.Note = "original kept: " + err.Error()
		} else {
			res.Removed = true
		}
	}
	return res, nil
}

// verify re-reads the encrypted file from disk, decrypts it with the captured
// file key (this checks the header MAC and every payload chunk), and compares
// the plaintext hash with what was encrypted.
func verify(f *os.File, fileKey, wantHash []byte) error {
	if len(fileKey) == 0 {
		return errors.New("verification failed: file key not captured")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	r, err := age.Decrypt(bufio.NewReaderSize(f, 1<<20), age.NewInjectedFileKeyIdentity(fileKey))
	if err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), wantHash) != 1 {
		return errors.New("verification failed: decrypted data doesn't match the original")
	}
	return nil
}

// LockFolder packs dir into a tar archive and encrypts it to dir+".tar.age"
// next to the folder. File names, sizes and structure are hidden inside the
// encrypted archive. Symlinks and special files are skipped (never followed).
func LockFolder(dir string, recipients []age.Recipient, o LockOptions) (Result, error) {
	dir = filepath.Clean(dir)
	res := Result{Src: dir}
	if err := RequirePostQuantum(recipients); err != nil {
		return res, err
	}
	if err := checkProtected(dir, o.Protected); err != nil {
		return res, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return res, err
	}
	if !fi.IsDir() {
		return res, fmt.Errorf("%s is not a folder", filepath.Base(dir))
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return res, err
	}
	parent := filepath.Dir(abs)
	if parent == abs {
		return res, errors.New("refusing to lock the root of a drive")
	}
	if home, err := os.UserHomeDir(); err == nil && isInside(home, abs) {
		return res, errors.New("refusing to lock your whole home folder (or a folder containing it); lock the folders inside it instead")
	}

	// Collect entries first so progress has a total and we know exactly which
	// files we archived (only those are ever removed).
	type entry struct {
		rel  string
		info fs.FileInfo
	}
	var entries []entry
	var total int64
	walkErr := filepath.WalkDir(abs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == abs {
			return nil
		}
		rel, err := filepath.Rel(abs, p)
		if err != nil {
			return err
		}
		if strings.HasPrefix(d.Name(), tempPrefix) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case info.IsDir(), info.Mode().IsRegular():
			entries = append(entries, entry{rel, info})
			if info.Mode().IsRegular() {
				total += info.Size()
			}
		default:
			res.Skipped = append(res.Skipped, rel)
		}
		return nil
	})
	if walkErr != nil {
		return res, walkErr
	}

	tmp, err := createTemp(parent)
	if err != nil {
		return res, err
	}
	committed := false
	defer func() {
		if !committed {
			discard(tmp)
		}
	}()

	capture := &captureRecipient{inner: recipients[0]}
	defer capture.wipe()
	all := append([]age.Recipient{capture}, recipients[1:]...)

	tarHash := sha256.New()
	bw := bufio.NewWriterSize(tmp, 1<<20)
	w, err := age.Encrypt(bw, all...)
	if err != nil {
		return res, err
	}
	tw := tar.NewWriter(io.MultiWriter(w, tarHash))
	top := filepath.Base(abs)
	var done int64
	progress := func(n, _ int64) {
		if o.Progress != nil {
			o.Progress(done+n, total)
		}
	}

	if err := tw.WriteHeader(dirHeader(top, fi)); err != nil {
		return res, err
	}
	for _, e := range entries {
		name := path.Join(top, filepath.ToSlash(e.rel))
		if e.info.IsDir() {
			if err := tw.WriteHeader(dirHeader(name, e.info)); err != nil {
				return res, err
			}
			continue
		}
		if err := addFile(tw, filepath.Join(abs, e.rel), name, e.info, progress); err != nil {
			return res, err
		}
		done += e.info.Size()
	}
	if err := tw.Close(); err != nil {
		return res, err
	}
	if err := w.Close(); err != nil {
		return res, err
	}
	if err := bw.Flush(); err != nil {
		return res, err
	}
	if err := tmp.Sync(); err != nil {
		return res, err
	}
	if err := verify(tmp, capture.fileKey, tarHash.Sum(nil)); err != nil {
		return res, err
	}
	if err := tmp.Close(); err != nil {
		return res, err
	}
	dst, err := commitAutoName(tmp.Name(), abs+ArchiveExt, o.AutoRename)
	if err != nil {
		return res, err
	}
	committed = true
	res.Dst = dst

	if o.RemoveOriginal {
		kept := 0
		// Remove only the files we archived, and only if unchanged.
		for _, e := range entries {
			if e.info.Mode().IsRegular() {
				p := filepath.Join(abs, e.rel)
				if !sameFileState(p, e.info) || os.Remove(p) != nil {
					kept++
				}
			}
		}
		// Then remove now-empty folders, deepest first. os.Remove refuses
		// non-empty folders, so anything new or skipped stays put.
		dirs := []string{abs}
		for _, e := range entries {
			if e.info.IsDir() {
				dirs = append(dirs, filepath.Join(abs, e.rel))
			}
		}
		slices.SortFunc(dirs, func(a, b string) int { return len(b) - len(a) })
		for _, d := range dirs {
			os.Remove(d)
		}
		if _, err := os.Lstat(abs); errors.Is(err, fs.ErrNotExist) {
			res.Removed = true
		} else {
			res.Note = "some items were kept in the original folder"
			if kept > 0 {
				res.Note = fmt.Sprintf("%d file(s) changed while locking and were kept in the original folder", kept)
			} else if len(res.Skipped) > 0 {
				res.Note = "links and special files were not locked and were left in the original folder"
			}
		}
	}
	return res, nil
}

func dirHeader(name string, fi fs.FileInfo) *tar.Header {
	return &tar.Header{
		Typeflag: tar.TypeDir,
		Name:     name + "/",
		Mode:     0o755,
		ModTime:  fi.ModTime().Truncate(time.Second),
		Format:   tar.FormatPAX,
	}
}

func addFile(tw *tar.Writer, p, name string, info fs.FileInfo, progress func(int64, int64)) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	mode := int64(0o644)
	if info.Mode().Perm()&0o111 != 0 {
		mode = 0o755
	}
	hdr := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     name,
		Size:     info.Size(),
		Mode:     mode,
		ModTime:  info.ModTime().Truncate(time.Second),
		Format:   tar.FormatPAX,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	cr := &countingReader{r: f, total: info.Size(), fn: progress}
	n, err := io.CopyN(tw, cr, info.Size())
	if err != nil {
		return fmt.Errorf("%s changed while being locked (read %d of %d bytes): %w", name, n, info.Size(), err)
	}
	// If the file grew while we read it, fail rather than archive a truncated copy.
	var probe [1]byte
	if k, _ := f.Read(probe[:]); k > 0 {
		return fmt.Errorf("%s changed while being locked", name)
	}
	return nil
}
