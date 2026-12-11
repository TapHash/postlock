package core

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"

	"postlock/internal/plk"
)

const testPass = "correct-horse-battery-staple"

func TestMain(m *testing.M) {
	// Fast KDFs for tests; the app always uses Argon2id 256 MiB and scrypt 2^18.
	argonMemKiB, argonTime, argonThreads, scryptLogN = 64, 1, 1, 10
	os.Exit(m.Run())
}

var (
	pw     = Secret{Password: testPass}
	pwOpen = Opener{Password: testPass}
)

func keySecret(ids ...*Identity) Secret {
	var s Secret
	for _, id := range ids {
		s.Keys = append(s.Keys, id.PublicKey())
	}
	return s
}

func keyOpen(ids ...*Identity) Opener { return Opener{Identities: ids} }

func newID(t *testing.T) *Identity {
	t.Helper()
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func writeFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// noTemps fails if any Postlock temporary file was left behind.
func noTemps(t *testing.T, dir string) {
	t.Helper()
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), tempPrefix) {
			t.Errorf("temporary file left behind: %s", p)
		}
		return nil
	})
}

func TestPasswordRoundTrip(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "report.pdf")
	data := randBytes(3*64*1024 + 17)
	writeFile(t, src, data)

	res, err := LockFile(src, pw, LockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Dst != src+".plk" || res.Removed {
		t.Fatalf("unexpected result %+v", res)
	}
	if k, _ := Inspect(res.Dst); k != KindPassword {
		t.Fatalf("inspect: %v", k)
	}
	if _, err := Unlock(res.Dst, pwOpen, UnlockOptions{}); !errors.Is(err, ErrExists) {
		t.Fatalf("expected ErrExists, got %v", err)
	}
	out, err := Unlock(res.Dst, pwOpen, UnlockOptions{AutoRename: true})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(out.Dst) != "report (1).pdf" {
		t.Fatalf("got %s", out.Dst)
	}
	if got, _ := os.ReadFile(out.Dst); !bytes.Equal(got, data) {
		t.Fatal("round trip mismatch")
	}
	noTemps(t, dir)
}

// The two layers are real and independent: under the outer layer is a
// complete age file, and neither layer's key opens the other.
func TestTwoIndependentLayers(t *testing.T) {
	id := newID(t)
	sealed, err := LockBytes([]byte("layered secret"), keySecret(id))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(sealed, []byte(plk.Magic)) {
		t.Fatal("outer layer missing")
	}
	// Peel the outer layer only: the result must be an age file, not plaintext.
	outer, err := plk.Decrypt(bytes.NewReader(sealed), id.Outer)
	if err != nil {
		t.Fatal(err)
	}
	innerFile, _ := io.ReadAll(outer)
	if !bytes.HasPrefix(innerFile, []byte("age-encryption.org/v1\n")) || bytes.Contains(innerFile, []byte("layered secret")) {
		t.Fatal("inner layer missing")
	}
	r, err := age.Decrypt(bytes.NewReader(innerFile), id.Inner)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(r); string(got) != "layered secret" {
		t.Fatal("inner mismatch")
	}

	other := newID(t)
	// Right outer key, wrong inner key: fails.
	mixed := &Identity{Outer: id.Outer, Inner: other.Inner}
	if _, err := UnlockBytes(sealed, keyOpen(mixed)); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("inner layer opened without its key: %v", err)
	}
	// Right inner key, wrong outer key: fails.
	mixed = &Identity{Outer: other.Outer, Inner: id.Inner}
	if _, err := UnlockBytes(sealed, keyOpen(mixed)); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("outer layer opened without its key: %v", err)
	}
	if got, err := UnlockBytes(sealed, keyOpen(id)); err != nil || string(got) != "layered secret" {
		t.Fatal(err)
	}
}

func TestRemoveOriginalRejectsReplacement(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source.txt")
	replacement := filepath.Join(dir, "replacement.txt")
	original := []byte("secret")
	changed := []byte("public")
	if err := os.WriteFile(src, original, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(src)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(original)
	if err := os.WriteFile(replacement, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(replacement, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, src); err != nil {
		t.Fatal(err)
	}
	removed, err := removeOriginalIfUnchanged(src, before, sum[:])
	if err != nil || removed {
		t.Fatalf("replacement was removed: removed=%v err=%v", removed, err)
	}
	got, err := os.ReadFile(src)
	if err != nil || !bytes.Equal(got, changed) {
		t.Fatalf("replacement was not preserved: %v", err)
	}
}

func TestRemoveOriginalRejectsModeChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not fully represented on Windows")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "source.txt")
	if err := os.WriteFile(src, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(src)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("secret"))
	if err := os.Chmod(src, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(src, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	removed, err := removeOriginalIfUnchanged(src, before, sum[:])
	if err != nil || removed {
		t.Fatalf("file with changed permissions was removed: removed=%v err=%v", removed, err)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("file with changed permissions was not preserved: %v", err)
	}
}

func TestRemoveOriginalRejectsChangedContent(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source.txt")
	original := []byte("secret")
	changed := []byte("public")
	if err := os.WriteFile(src, original, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(src)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(original)
	if err := os.WriteFile(src, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(src, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	removed, err := removeOriginalIfUnchanged(src, before, sum[:])
	if err != nil || removed {
		t.Fatalf("changed file was removed: removed=%v err=%v", removed, err)
	}
	got, err := os.ReadFile(src)
	if err != nil || !bytes.Equal(got, changed) {
		t.Fatalf("changed file was not preserved: %v", err)
	}
}

func FuzzSafeArchivePath(f *testing.F) {
	for _, seed := range []string{"", ".", "../secret", "/etc/passwd", "a/../../b", "folder/file.txt", "folder\\\\file.txt", "žabe/file"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, name string) {
		path, err := safeArchivePath(name)
		if err != nil {
			return
		}
		if !filepath.IsLocal(path) || filepath.IsAbs(path) {
			t.Fatalf("accepted non-local path %q", path)
		}
	})
}

func TestRemoveOriginal(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	writeFile(t, src, []byte("secret"))
	res, err := LockFile(src, pw, LockOptions{RemoveOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Removed {
		t.Fatal("expected original removed")
	}
	if _, err := os.Stat(src); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("original still exists")
	}
	out, err := Unlock(res.Dst, pwOpen, UnlockOptions{RemoveEncrypted: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out.Dst); string(got) != "secret" || !out.Removed {
		t.Fatal("bad unlock")
	}
}

func TestWrongPasswordLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	writeFile(t, src, []byte("secret"))
	res, err := LockFile(src, pw, LockOptions{RemoveOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(res.Dst, Opener{Password: "wrong password!!"}, UnlockOptions{}); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("expected ErrWrongSecret, got %v", err)
	}
	if _, err := os.Stat(src); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("no output expected")
	}
	noTemps(t, dir)
}

func TestKeyRoundTripAndMultipleRecipients(t *testing.T) {
	dir := t.TempDir()
	a, b, stranger := newID(t), newID(t), newID(t)
	src := filepath.Join(dir, "photo.jpg")
	data := randBytes(200_000)
	writeFile(t, src, data)
	res, err := LockFile(src, keySecret(a, b), LockOptions{RemoveOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	if k, _ := Inspect(res.Dst); k != KindKey {
		t.Fatalf("inspect: got %v", k)
	}
	if _, err := Unlock(res.Dst, keyOpen(stranger), UnlockOptions{}); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("expected ErrWrongSecret, got %v", err)
	}
	if _, err := Unlock(res.Dst, pwOpen, UnlockOptions{}); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("password opened a key file: %v", err)
	}
	for _, id := range []*Identity{a, b} {
		out, err := Unlock(res.Dst, keyOpen(id), UnlockOptions{AutoRename: true})
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(out.Dst); !bytes.Equal(got, data) {
			t.Fatal("mismatch")
		}
		os.Remove(out.Dst)
	}
}

func TestDualFactorRoundTrip(t *testing.T) {
	id := newID(t)
	other := newID(t)
	plain := []byte("only the key and second-factor password can open this")
	secret := Secret{Password: testPass, Keys: []*PublicKey{id.PublicKey()}}
	sealed, err := LockBytes(plain, secret)
	if err != nil {
		t.Fatal(err)
	}
	if kind, err := InspectReader(bytes.NewReader(sealed)); err != nil || kind != KindDual {
		t.Fatalf("dual-factor kind: %v, %v", kind, err)
	}
	opener := Opener{Password: testPass, Identities: []*Identity{id}}
	if got, err := UnlockBytes(sealed, opener); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("dual-factor round trip: %v", err)
	}
	for name, partial := range map[string]Opener{
		"password only":  {Password: testPass},
		"key only":       {Identities: []*Identity{id}},
		"wrong password": {Password: "a different second-factor password", Identities: []*Identity{id}},
		"wrong key":      {Password: testPass, Identities: []*Identity{other}},
	} {
		if _, err := UnlockBytes(sealed, partial); !errors.Is(err, ErrWrongSecret) {
			t.Fatalf("%s opened a dual-factor file: %v", name, err)
		}
	}

	dir := t.TempDir()
	src := filepath.Join(dir, "dual.txt")
	writeFile(t, src, plain)
	res, err := LockFile(src, secret, LockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	plan := PlanUnlock([]string{res.Dst})
	if len(plan.Dual) != 1 || len(plan.Password)+len(plan.Key) != 0 {
		t.Fatalf("unexpected unlock plan: %+v", plan)
	}
	out, err := Unlock(res.Dst, opener, UnlockOptions{AutoRename: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(out.Dst); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("file round trip: %v", err)
	}
}

func TestDualFactorRequiresInnerScrypt(t *testing.T) {
	id := newID(t)
	var sealed bytes.Buffer
	outer, fileKey, err := plk.EncryptDual(&sealed, id.PublicKey().Outer)
	if err != nil {
		t.Fatal(err)
	}
	clear(fileKey)
	inner, err := age.Encrypt(outer, id.PublicKey().Inner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inner.Write([]byte("inner key only")); err != nil {
		t.Fatal(err)
	}
	if err := inner.Close(); err != nil {
		t.Fatal(err)
	}
	if err := outer.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = UnlockBytes(sealed.Bytes(), Opener{Password: testPass, Identities: []*Identity{id}})
	if err == nil {
		t.Fatal("dual-factor metadata accepted an inner key-only age layer")
	}
}

func TestDualFactorInnerHeaderLimit(t *testing.T) {
	header := append([]byte("age-encryption.org/v1\n"), bytes.Repeat([]byte("x"), maxInnerAgeHeaderBytes+1)...)
	header = append(header, '\n')
	if _, err := requireInnerScrypt(bytes.NewReader(header)); err == nil {
		t.Fatal("accepted an oversized inner age header line")
	}
}

func FuzzRequireInnerScrypt(f *testing.F) {
	f.Add([]byte("age-encryption.org/v1\n-> scrypt c2FsdA 18\n--- bWFj\n"))
	f.Add([]byte("age-encryption.org/v1\n-> mlkem768x25519 abc\n--- bWFj\n"))
	f.Add([]byte("age-encryption.org/v1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = requireInnerScrypt(bytes.NewReader(data))
	})
}

func TestEmptySecretAndWeakPasswordAreRejected(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	writeFile(t, src, []byte("x"))
	if _, err := LockFile(src, Secret{}, LockOptions{}); err == nil {
		t.Fatal("empty secret accepted")
	}
	if _, err := LockFile(src, Secret{Password: "short"}, LockOptions{}); err == nil {
		t.Fatal("weak password accepted")
	}
	noTemps(t, dir)
	if _, err := os.Stat(src + ".plk"); err == nil {
		t.Fatal("no output expected")
	}
}

func TestTamperAndTruncationDetected(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.bin")
	writeFile(t, src, randBytes(150_000))
	res, err := LockFile(src, pw, LockOptions{RemoveOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	orig, _ := os.ReadFile(res.Dst)
	for _, off := range []int{20, 100, len(orig) / 2, len(orig) - 100} {
		flipped := bytes.Clone(orig)
		flipped[off] ^= 1
		os.WriteFile(res.Dst, flipped, 0o600)
		if _, err := Unlock(res.Dst, pwOpen, UnlockOptions{}); err == nil {
			t.Fatalf("tampering at %d not detected", off)
		}
	}
	for _, cut := range []int{1, 1000, 64*1024 + 16} {
		os.WriteFile(res.Dst, orig[:len(orig)-cut], 0o600)
		if _, err := Unlock(res.Dst, pwOpen, UnlockOptions{}); err == nil {
			t.Fatalf("truncation by %d not detected", cut)
		}
	}
	if _, err := os.Stat(src); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("no plaintext may be left after a failed unlock")
	}
	noTemps(t, dir)
}

func TestArmoredInput(t *testing.T) {
	dir := t.TempDir()
	sealed, err := LockBytes([]byte("armored hello"), pw)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "msg.txt.plk")
	writeFile(t, p, []byte("\n  "+plk.Armor(sealed)))
	if k, _ := Inspect(p); k != KindPassword {
		t.Fatalf("inspect: %v", k)
	}
	out, err := Unlock(p, pwOpen, UnlockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out.Dst); string(got) != "armored hello" {
		t.Fatal("mismatch")
	}
}

func TestNotLocked(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "plain.plk")
	writeFile(t, p, []byte("just text"))
	if k, _ := Inspect(p); k != KindNotLocked {
		t.Fatal("plain file reported as locked")
	}
	if _, err := Unlock(p, pwOpen, UnlockOptions{}); !errors.Is(err, ErrNotLocked) {
		t.Fatalf("got %v", err)
	}
}

func TestFolderRoundTrip(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "Taxes 2026")
	files := map[string][]byte{
		"a.txt":              []byte("alpha"),
		"sub/b.bin":          randBytes(100_000),
		"sub/deeper/c.txt":   []byte("gamma"),
		"unicode/žabe ✓.txt": []byte("ok"),
		"empty.txt":          {},
	}
	for name, data := range files {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(name)), data)
	}
	os.MkdirAll(filepath.Join(dir, "emptydir"), 0o755)
	if runtime.GOOS != "windows" {
		os.Symlink("/etc/passwd", filepath.Join(dir, "link"))
	}
	id := newID(t)
	res, err := LockFolder(dir, keySecret(id), LockOptions{RemoveOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Dst != dir+ArchiveExt {
		t.Fatalf("dst %s", res.Dst)
	}
	if runtime.GOOS != "windows" {
		if len(res.Skipped) != 1 || res.Removed {
			t.Fatalf("symlink should be skipped and kept: %+v", res)
		}
		os.Remove(filepath.Join(dir, "link"))
		os.Remove(dir)
	} else if !res.Removed {
		t.Fatal("folder should be removed")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("folder should be gone")
	}
	out, err := Unlock(res.Dst, keyOpen(id), UnlockOptions{Extract: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Dst != dir {
		t.Fatalf("extracted to %s", out.Dst)
	}
	for name, data := range files {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s mismatch: %v", name, err)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, "emptydir")); err != nil || !fi.IsDir() {
		t.Fatal("empty dir lost")
	}
	out2, err := Unlock(res.Dst, keyOpen(id), UnlockOptions{Extract: true})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(out2.Dst) != "Taxes 2026 (1)" {
		t.Fatalf("got %s", out2.Dst)
	}
	noTemps(t, base)
}

// lockTar builds a two-layer file containing a hand-crafted tar archive.
func lockTar(t *testing.T, p string, entries []tar.Header, body string) {
	t.Helper()
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for _, h := range entries {
		h := h
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(body))
		}
	}
	tw.Close()
	sealed, err := LockBytes(tb.Bytes(), pw)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, sealed)
}

func TestSafeArchivePathLimits(t *testing.T) {
	if _, err := safeArchivePath(strings.Repeat("a", maxArchivePathBytes+1)); err == nil {
		t.Fatal("accepted an overlong archive path")
	}
	if _, err := safeArchivePath("folder/../outside.txt"); err == nil {
		t.Fatal("accepted a path containing traversal")
	}
	if runtime.GOOS == "windows" {
		for _, name := range []string{"file.txt:stream", "CON", "CONIN$", "COM¹", "LPT³", "folder/NUL.txt", "trailing."} {
			if _, err := safeArchivePath(name); err == nil {
				t.Fatalf("accepted unsafe Windows path %q", name)
			}
		}
	}
}

func TestArchiveLimits(t *testing.T) {
	var limits archiveLimits
	for range maxArchiveEntries {
		if err := limits.addEntry(); err != nil {
			t.Fatal(err)
		}
	}
	if err := limits.addEntry(); err == nil {
		t.Fatal("accepted too many archive entries")
	}
	if err := limits.addBytes(maxArchiveBytes); err != nil {
		t.Fatal(err)
	}
	if err := limits.addBytes(1); err == nil {
		t.Fatal("accepted archive data over the size limit")
	}
	var invalid archiveLimits
	if err := invalid.addBytes(-1); err == nil {
		t.Fatal("accepted a negative archive size")
	}
	if maxArchivePathBytes != 4096 {
		t.Fatal("archive path limit changed unexpectedly")
	}
}

func TestMaliciousArchivesRejected(t *testing.T) {
	cases := map[string][]tar.Header{
		"dotdot":   {{Name: "../evil.txt", Typeflag: tar.TypeReg, Mode: 0o644}},
		"nested":   {{Name: "ok/../../evil.txt", Typeflag: tar.TypeReg, Mode: 0o644}},
		"absolute": {{Name: "/tmp/evil.txt", Typeflag: tar.TypeReg, Mode: 0o644}},
	}
	if runtime.GOOS == "windows" {
		cases["backslash"] = []tar.Header{{Name: `..\evil.txt`, Typeflag: tar.TypeReg, Mode: 0o644}}
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			work := filepath.Join(base, "work")
			os.Mkdir(work, 0o755)
			p := filepath.Join(work, "x.tar.plk")
			lockTar(t, p, entries, "pwned")
			if _, err := Unlock(p, pwOpen, UnlockOptions{Extract: true}); err == nil {
				t.Fatal("malicious archive accepted")
			}
			if _, err := os.Stat(filepath.Join(base, "evil.txt")); err == nil {
				t.Fatal("file written outside the destination")
			}
			noTemps(t, base)
		})
	}
}

// On Unix a backslash is just a character: the file must land inside the
// destination folder under that literal name.
func TestBackslashNameStaysInside(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	base := t.TempDir()
	work := filepath.Join(base, "work")
	os.Mkdir(work, 0o755)
	p := filepath.Join(work, "x.tar.plk")
	lockTar(t, p, []tar.Header{{Name: `x/..\evil.txt`, Typeflag: tar.TypeReg, Mode: 0o644}}, "ok")
	res, err := Unlock(p, pwOpen, UnlockOptions{Extract: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(res.Dst, `..\evil.txt`)); err != nil || string(got) != "ok" {
		t.Fatalf("expected the literal file inside the folder: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "evil.txt")); err == nil {
		t.Fatal("escaped")
	}
}

func TestSymlinkInArchiveIsNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	os.Mkdir(outside, 0o755)
	work := filepath.Join(base, "work")
	os.Mkdir(work, 0o755)
	p := filepath.Join(work, "x.tar.plk")
	lockTar(t, p, []tar.Header{
		{Name: "x/link", Typeflag: tar.TypeSymlink, Linkname: outside},
		{Name: "x/link/evil.txt", Typeflag: tar.TypeReg, Mode: 0o644},
	}, "pwned")
	res, err := Unlock(p, pwOpen, UnlockOptions{Extract: true})
	if err == nil {
		if fi, err := os.Lstat(filepath.Join(res.Dst, "link")); err != nil || !fi.IsDir() {
			t.Fatal("expected a real directory")
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "evil.txt")); err == nil {
		t.Fatal("wrote through a symlink")
	}
}

func TestPublicKeyEncoding(t *testing.T) {
	id := newID(t)
	s := id.PublicKey().String()
	if !strings.HasPrefix(s, "plk1") {
		t.Fatal(s[:10])
	}
	got, err := ParsePublicKey("  " + s + "\n")
	if err != nil || got.String() != s {
		t.Fatalf("round trip: %v", err)
	}
	// Any single-character change or truncation is caught by the checksum.
	for _, bad := range []string{s[:len(s)-1], s[:len(s)/2], s[:100] + flip(s[100]) + s[101:], s[:len(s)-3] + flip(s[len(s)-3]) + s[len(s)-2:]} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Fatal("damaged public key accepted")
		}
	}
	classic, _ := age.GenerateX25519Identity()
	hybrid, _ := age.GenerateHybridIdentity()
	for _, bad := range []string{classic.Recipient().String(), hybrid.Recipient().String(), classic.String(), "ssh-ed25519 AAAA"} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Fatalf("accepted %q", bad[:12])
		}
	}
}

func flip(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}

func TestIdentityText(t *testing.T) {
	id := newID(t)
	got, err := ParseIdentityText("# comment\n" + id.Text())
	if err != nil || got.PublicKey().String() != id.PublicKey().String() {
		t.Fatalf("round trip: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(id.Text()), "\n")
	for _, partial := range []string{lines[0], lines[1]} {
		if _, err := ParseIdentityText(partial); err == nil {
			t.Fatal("a key file needs both secret keys")
		}
	}
	damagedLine := lines[1][:len(secretPrefix)] + flip(lines[1][len(secretPrefix)]) + lines[1][len(secretPrefix)+1:]
	damaged := strings.Replace(id.Text(), lines[1], damagedLine, 1)
	if _, err := ParseIdentityText(damaged); err == nil {
		t.Fatal("damaged secret key accepted")
	}
}

func TestIdentityTextRejectsEverySeedAndChecksumByteMutation(t *testing.T) {
	id := newID(t)
	text := id.Text()
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], secretPrefix) {
		t.Fatal("unexpected identity text encoding")
	}
	raw, err := b64.DecodeString(strings.TrimPrefix(lines[1], secretPrefix))
	if err != nil || len(raw) != 64+checksumSize {
		t.Fatalf("decode seed: len=%d err=%v", len(raw), err)
	}
	defer clear(raw)

	for i := range raw {
		mutated := bytes.Clone(raw)
		mutated[i] ^= 1
		badLine := secretPrefix + b64.EncodeToString(mutated)
		clear(mutated)
		badText := strings.Replace(text, lines[1], badLine, 1)
		if _, err := ParseIdentityText(badText); err == nil {
			t.Fatalf("accepted a one-bit mutation at encoded seed/checksum byte %d", i)
		}
	}
}

func TestIdentityTextRejectsDuplicateSecretLines(t *testing.T) {
	id := newID(t)
	lines := strings.Split(strings.TrimSpace(id.Text()), "\n")
	for name, text := range map[string]string{
		"duplicate ML-KEM seed": lines[0] + "\n" + lines[1] + "\n" + lines[1],
		"duplicate X-Wing key":  lines[0] + "\n" + lines[0] + "\n" + lines[1],
	} {
		if _, err := ParseIdentityText(text); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func FuzzParseIdentityText(f *testing.F) {
	id, err := GenerateIdentity()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(id.Text())
	f.Add("")
	f.Add("POSTLOCK-SECRET-KEY-1")
	f.Fuzz(func(t *testing.T, text string) {
		parsed, err := ParseIdentityText(text)
		if err != nil {
			return
		}
		if parsed == nil || parsed.Outer == nil || parsed.Inner == nil {
			t.Fatal("parser returned an incomplete identity without an error")
		}
		seed := parsed.Outer.Seed()
		if len(seed) != 64 {
			t.Fatalf("successful parse returned a %d-byte ML-KEM seed", len(seed))
		}
		clear(seed)
	})
}

func TestKeyStore(t *testing.T) {
	ks := KeyStore{Dir: filepath.Join(t.TempDir(), "keys")}
	if _, err := ks.Create("short"); err == nil {
		t.Fatal("weak passphrase accepted")
	}
	pub, err := ks.Create(testPass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Create(testPass); !errors.Is(err, ErrExists) {
		t.Fatal("must not overwrite an existing key")
	}
	if _, err := ks.Unlock("not the passphrase"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	id, err := ks.Unlock(testPass)
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := ks.PublicKey()
	if id.PublicKey().String() != pub.String() || stored.String() != pub.String() {
		t.Fatal("key mismatch")
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(ks.IdentityPath())
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("identity perms %v", fi.Mode().Perm())
		}
	}
	data, _ := os.ReadFile(ks.IdentityPath())
	if !plk.IsArmored(data) || bytes.Contains(data, []byte("SECRET-KEY")) {
		t.Fatal("key file must be locked")
	}

	protected := LockOptions{Protected: []string{ks.Dir}}
	if _, err := LockFile(ks.IdentityPath(), pw, protected); err == nil {
		t.Fatal("locked the key file")
	}
	if _, err := LockFolder(filepath.Dir(ks.Dir), pw, protected); err == nil {
		t.Fatal("locked a folder containing the key")
	}

	bk := filepath.Join(t.TempDir(), "backup.plk")
	if err := ks.Backup(bk); err != nil {
		t.Fatal(err)
	}
	if err := ks.Backup(bk); !errors.Is(err, ErrExists) {
		t.Fatal("backup overwrote a file")
	}
	restored, err := LoadIdentity(mustRead(t, bk), testPass)
	if err != nil || restored.PublicKey().String() != pub.String() {
		t.Fatal("backup doesn't restore the key")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPasswords(t *testing.T) {
	for _, bad := range []string{"", "short", "aaaaaaaaaaaaaaa", " leadingspace123"} {
		if CheckPassword(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := CheckPassword("purple-otter-lamp-42"); err != nil {
		t.Error(err)
	}
	p := GeneratePassword()
	if len(p) != 29 || strings.Count(p, "-") != 4 || CheckPassword(p) != nil {
		t.Fatalf("bad generated password %q", p)
	}
	if GeneratePassword() == p {
		t.Fatal("not random")
	}
}

func TestNumbered(t *testing.T) {
	for in, want := range map[string]string{
		"report.pdf.plk": "report (2).pdf.plk",
		"photos.tar.plk": "photos (2).tar.plk",
		"notes":          "notes (2)",
		".bashrc":        ".bashrc (2)",
		"a.b.c":          "a.b (2).c",
	} {
		if got := numbered(in, 2); got != want {
			t.Errorf("numbered(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRefusesAlreadyLockedAndNonRegular(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.plk")
	writeFile(t, p, []byte("x"))
	if _, err := LockFile(p, pw, LockOptions{}); err == nil {
		t.Fatal("double-locking should be refused")
	}
	if _, err := LockFile(dir, pw, LockOptions{}); err == nil {
		t.Fatal("folder passed to LockFile")
	}
}

// The real (slow) parameters must be what the app uses.
func TestDefaultsAreStrong(t *testing.T) {
	if plk.DefaultArgonMemoryKiB < 256*1024 || plk.DefaultArgonTime < 3 {
		t.Fatal("Argon2id defaults weakened")
	}
}
