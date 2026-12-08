package core

import (
	"archive/tar"
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// ErrWrongSecret means the password or key doesn't open this file.
var ErrWrongSecret = errors.New("wrong password or key for this file")

// UnlockOptions control decryption.
type UnlockOptions struct {
	// Extract unpacks locked folders (.tar.age) back into a folder.
	Extract bool
	// AutoRename picks "name (1).ext" instead of failing if the output exists.
	AutoRename bool
	// RemoveEncrypted deletes the .age file after a successful unlock.
	RemoveEncrypted bool
	// Progress, if set, is called as encrypted bytes are processed.
	Progress func(done, total int64)
}

// Kind is how a file was locked.
type Kind int

const (
	KindNotAge     Kind = iota // not an age file
	KindPassword               // scrypt (password)
	KindPQKey                  // hybrid ML-KEM-768 + X25519 (age1pq1…)
	KindClassicKey             // classic X25519 only (not post-quantum)
	KindOther                  // SSH keys, plugins, hardware tags…
)

func (k Kind) String() string {
	switch k {
	case KindPassword:
		return "password"
	case KindPQKey:
		return "post-quantum key"
	case KindClassicKey:
		return "classic (non-post-quantum) key"
	case KindOther:
		return "other age key type"
	}
	return "not an age file"
}

// openAge returns a reader over the binary age file, transparently removing
// ASCII armor if present.
func openAge(r io.Reader) (io.Reader, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	// Skip leading whitespace that copy/paste often adds.
	for {
		b, err := br.Peek(1)
		if err != nil {
			return br, nil // empty or short: let age report the error
		}
		if b[0] != ' ' && b[0] != '\t' && b[0] != '\r' && b[0] != '\n' {
			break
		}
		br.ReadByte()
	}
	if head, _ := br.Peek(len(armor.Header)); string(head) == armor.Header {
		return armor.NewReader(br), nil
	}
	return br, nil
}

// InspectReader reads only the header to learn how a file was locked.
// It is used to decide what to ask the user for; it decrypts nothing.
func InspectReader(r io.Reader) (Kind, error) {
	ar, err := openAge(r)
	if err != nil {
		return KindNotAge, err
	}
	br := bufio.NewReader(io.LimitReader(ar, 256*1024))
	first, err := br.ReadString('\n')
	if err != nil || first != "age-encryption.org/v1\n" {
		return KindNotAge, nil
	}
	kind := KindNotAge
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return KindNotAge, nil
		}
		if strings.HasPrefix(line, "---") {
			break
		}
		if !strings.HasPrefix(line, "-> ") {
			continue
		}
		typ := strings.Fields(line[3:])
		if len(typ) == 0 {
			continue
		}
		var k Kind
		switch typ[0] {
		case "scrypt":
			k = KindPassword
		case "mlkem768x25519":
			k = KindPQKey
		case "X25519":
			k = KindClassicKey
		default:
			// Grease stanzas (random types) are ignored; anything else is "other".
			if strings.HasSuffix(typ[0], "-grease") {
				continue
			}
			k = KindOther
		}
		if kind == KindNotAge || k == KindPQKey || k == KindPassword {
			kind = k
		}
	}
	if kind == KindNotAge {
		kind = KindOther
	}
	return kind, nil
}

// Inspect reports how the file at path was locked.
func Inspect(p string) (Kind, error) {
	f, err := os.Open(p)
	if err != nil {
		return KindNotAge, err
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
// file has been authenticated; on any error nothing is left behind.
func Unlock(src string, identities []age.Identity, o UnlockOptions) (Result, error) {
	res := Result{Src: src}
	if len(identities) == 0 {
		return res, errors.New("no password or key given")
	}
	fi, err := os.Stat(src)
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

	cr := &countingReader{r: f, total: fi.Size(), fn: o.Progress}
	ar, err := openAge(cr)
	if err != nil {
		return res, err
	}
	r, err := age.Decrypt(ar, identities...)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) {
			return res, ErrWrongSecret
		}
		return res, fmt.Errorf("%s: %w", filepath.Base(src), err)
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
		if err := os.Remove(src); err == nil {
			res.Removed = true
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
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("damaged archive: %w", err)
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
			if err := root.MkdirAll(name, 0o755); err != nil {
				return "", err
			}
		case tar.TypeReg:
			if d := filepath.Dir(name); d != "." {
				if err := root.MkdirAll(d, 0o755); err != nil {
					return "", err
				}
			}
			perm := fs.FileMode(0o644)
			if hdr.Mode&0o111 != 0 {
				perm = 0o755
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
	if name == "" || strings.ContainsRune(name, 0) {
		return bad()
	}
	// A backslash is an ordinary character in Unix file names, but a path
	// separator on Windows.
	if runtime.GOOS == "windows" && strings.Contains(name, `\`) {
		return bad()
	}
	if strings.HasPrefix(name, "/") {
		return bad()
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

// decryptSmall decrypts a small in-memory age file (used for key files).
func decryptSmall(data []byte, ids ...age.Identity) ([]byte, error) {
	ar, err := openAge(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(ar, ids...)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) {
			return nil, ErrWrongSecret
		}
		return nil, err
	}
	return io.ReadAll(io.LimitReader(r, 1<<20))
}
