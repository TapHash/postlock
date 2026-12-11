// Package core implements Postlock's file and folder locking.
//
// Every locked file has two independent encryption layers:
//
//	outer: PLK1 (package plk) — ML-KEM-1024 or Argon2id, AES-256-GCM, 256-bit keys
//	inner: age v1 (filippo.io/age) — X-Wing (ML-KEM-768 + X25519) or scrypt, ChaCha20-Poly1305
//
// Each layer has its own keys, so an attacker must break both. Around the
// cryptography, core does the file handling where real-world data loss happens:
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

	"postlock/internal/plk"
)

const (
	// Ext is appended to locked files.
	Ext = ".plk"
	// ArchiveExt marks a locked folder (a tar archive inside a Postlock file).
	ArchiveExt = ".tar.plk"
)

// LockOptions control how files and folders are locked.
type LockOptions struct {
	// RemoveOriginal deletes the plaintext only after the encrypted copy was
	// verified, and only if the original didn't change in the meantime.
	// Deleting is not secure erasure: see SECURITY.md.
	RemoveOriginal bool
	// AutoRename picks "name (1).ext.plk" instead of failing if the output exists.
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

// LockFile encrypts the regular file src to src+".plk" in the same folder.
func LockFile(src string, secret Secret, o LockOptions) (Result, error) {
	res := Result{Src: src}
	outerRs, innerRs, err := secret.layers()
	if err != nil {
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
	opened, err := in.Stat()
	if err != nil || !sameFileInfo(before, opened) {
		return res, errors.New("source file changed before it could be locked")
	}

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

	plainHash := sha256.New()
	bw := bufio.NewWriterSize(tmp, 1<<20)
	w, keys, err := encryptLayers(bw, outerRs, innerRs, secret.Password != "" && len(secret.Keys) > 0)
	if err != nil {
		return res, err
	}
	defer keys.wipe()
	counter := &countingReader{r: in, total: before.Size(), fn: o.Progress}
	if _, err := io.Copy(w, io.TeeReader(counter, plainHash)); err != nil {
		return res, fmt.Errorf("reading %s: %w", filepath.Base(src), err)
	}
	afterRead, err := in.Stat()
	if err != nil || !sameFileInfo(before, afterRead) {
		return res, errors.New("source file changed while being locked")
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

	if err := verify(tmp, keys, plainHash.Sum(nil)); err != nil {
		return res, err
	}
	if !sameFileState(src, before, plainHash.Sum(nil)) {
		return res, errors.New("source file changed while being locked")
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
		removed, err := removeOriginalIfUnchanged(src, before, plainHash.Sum(nil))
		if err != nil {
			res.Note = "original kept: " + err.Error()
		} else if removed {
			res.Removed = true
		} else {
			res.Note = "original kept: it changed while being locked"
		}
	}
	return res, nil
}

// layerKeys are the two random file keys of a file being written, kept only
// long enough to verify it.
type layerKeys struct {
	outer []byte
	inner *captureRecipient
}

func (k layerKeys) wipe() {
	clear(k.outer)
	k.inner.wipe()
}

// layeredWriter closes the inner layer, then the outer one.
type layeredWriter struct{ inner, outer io.WriteCloser }

func (l layeredWriter) Write(p []byte) (int, error) { return l.inner.Write(p) }
func (l layeredWriter) Close() error {
	if err := l.inner.Close(); err != nil {
		return err
	}
	return l.outer.Close()
}

// encryptLayers returns a writer that encrypts with age (inner) and then
// with PLK1 (outer) into dst.
func encryptLayers(dst io.Writer, outerRs []plk.Recipient, innerRs []age.Recipient, dual bool) (io.WriteCloser, layerKeys, error) {
	var ow io.WriteCloser
	var outerKey []byte
	var err error
	if dual {
		ow, outerKey, err = plk.EncryptDual(dst, outerRs...)
	} else {
		ow, outerKey, err = plk.Encrypt(dst, outerRs...)
	}
	if err != nil {
		return nil, layerKeys{}, err
	}
	capture := &captureRecipient{inner: innerRs[0]}
	keys := layerKeys{outer: outerKey, inner: capture}
	iw, err := age.Encrypt(ow, append([]age.Recipient{capture}, innerRs[1:]...)...)
	if err != nil {
		keys.wipe()
		return nil, layerKeys{}, err
	}
	return layeredWriter{inner: iw, outer: ow}, keys, nil
}

// verify re-reads the locked file from disk and decrypts both layers with
// the file keys captured while writing. That checks both header MACs and
// every chunk of both layers; then the plaintext hash must match what was
// read from the original.
func verify(f *os.File, keys layerKeys, wantHash []byte) error {
	if len(keys.outer) == 0 || len(keys.inner.fileKey) == 0 {
		return errors.New("verification failed: file keys not captured")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	outer, err := plk.Decrypt(bufio.NewReaderSize(f, 1<<20), plk.FileKeyIdentity(keys.outer))
	if err != nil {
		return fmt.Errorf("verification failed (outer layer): %w", err)
	}
	inner, err := age.Decrypt(outer, age.NewInjectedFileKeyIdentity(keys.inner.fileKey))
	if err != nil {
		return fmt.Errorf("verification failed (inner layer): %w", err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, inner); err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), wantHash) != 1 {
		return errors.New("verification failed: decrypted data doesn't match the original")
	}
	return nil
}

// LockFolder packs dir into a tar archive and encrypts it to dir+".tar.plk"
// next to the folder. File names, sizes and structure are hidden inside the
// encrypted archive. Symlinks and special files are skipped (never followed).
func LockFolder(dir string, secret Secret, o LockOptions) (Result, error) {
	dir = filepath.Clean(dir)
	res := Result{Src: dir}
	outerRs, innerRs, err := secret.layers()
	if err != nil {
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
		hash []byte
	}
	var entries []entry
	var total int64
	var limits archiveLimits
	walkErr := filepath.WalkDir(abs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == abs {
			return nil
		}
		if err := limits.addEntry(); err != nil {
			return err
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
			entries = append(entries, entry{rel: rel, info: info})
			if info.Mode().IsRegular() {
				if err := limits.addBytes(info.Size()); err != nil {
					return err
				}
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

	tarHash := sha256.New()
	bw := bufio.NewWriterSize(tmp, 1<<20)
	w, keys, err := encryptLayers(bw, outerRs, innerRs, secret.Password != "" && len(secret.Keys) > 0)
	if err != nil {
		return res, err
	}
	defer keys.wipe()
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
	for i := range entries {
		e := &entries[i]
		name := path.Join(top, filepath.ToSlash(e.rel))
		if e.info.IsDir() {
			if err := tw.WriteHeader(dirHeader(name, e.info)); err != nil {
				return res, err
			}
			continue
		}
		hash, err := addFile(tw, filepath.Join(abs, e.rel), name, e.info, progress)
		if err != nil {
			return res, err
		}
		e.hash = hash
		done += e.info.Size()
	}
	for _, e := range entries {
		if e.info.Mode().IsRegular() && !sameFileState(filepath.Join(abs, e.rel), e.info, e.hash) {
			return res, fmt.Errorf("%s changed while being locked", e.rel)
		}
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
	if err := verify(tmp, keys, tarHash.Sum(nil)); err != nil {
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
				removed, err := removeOriginalIfUnchanged(p, e.info, e.hash)
				if err != nil || !removed {
					kept++
				}
			}
		}
		// Then remove now-empty folders, deepest first. os.Remove refuses
		// non-empty folders, so anything new or skipped stays put.
		type directory struct {
			path string
			info fs.FileInfo
		}
		dirs := []directory{{path: abs, info: fi}}
		for _, e := range entries {
			if e.info.IsDir() {
				dirs = append(dirs, directory{path: filepath.Join(abs, e.rel), info: e.info})
			}
		}
		slices.SortFunc(dirs, func(a, b directory) int { return len(b.path) - len(a.path) })
		for _, d := range dirs {
			now, err := os.Lstat(d.path)
			if err == nil && now.IsDir() && os.SameFile(d.info, now) {
				os.Remove(d.path)
			}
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

func addFile(tw *tar.Writer, p, name string, info fs.FileInfo, progress func(int64, int64)) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !sameFileInfo(info, opened) {
		return nil, fmt.Errorf("%s changed before being locked", name)
	}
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
		return nil, err
	}
	h := sha256.New()
	cr := &countingReader{r: f, total: info.Size(), fn: progress}
	n, err := io.CopyN(io.MultiWriter(tw, h), cr, info.Size())
	if err != nil {
		return nil, fmt.Errorf("%s changed while being locked (read %d of %d bytes): %w", name, n, info.Size(), err)
	}
	// If the file grew while we read it, fail rather than archive a truncated copy.
	var probe [1]byte
	if k, _ := f.Read(probe[:]); k > 0 {
		return nil, fmt.Errorf("%s changed while being locked", name)
	}
	after, err := f.Stat()
	if err != nil || !sameFileInfo(info, after) {
		return nil, fmt.Errorf("%s changed while being locked", name)
	}
	now, err := os.Lstat(p)
	if err != nil || !sameFileInfo(info, now) {
		return nil, fmt.Errorf("%s was replaced while being locked", name)
	}
	return h.Sum(nil), nil
}
