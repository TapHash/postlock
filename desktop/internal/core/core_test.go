package core

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const testPass = "correct-horse-battery-staple"

func pwRecipient(t *testing.T, pass string) []age.Recipient {
	t.Helper()
	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		t.Fatal(err)
	}
	r.SetWorkFactor(10) // fast tests; the app uses age's default (2^18)
	return []age.Recipient{r}
}

func pwIdentity(t *testing.T, pass string) []age.Identity {
	t.Helper()
	i, err := age.NewScryptIdentity(pass)
	if err != nil {
		t.Fatal(err)
	}
	return []age.Identity{i}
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
	data := randBytes(3*64*1024 + 17) // several age chunks plus a partial one
	writeFile(t, src, data)

	res, err := LockFile(src, pwRecipient(t, testPass), LockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Dst != src+".age" || res.Removed {
		t.Fatalf("unexpected result %+v", res)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatal("original should be kept by default")
	}
	// Unlocking next to the kept original must not overwrite it.
	if _, err := Unlock(res.Dst, pwIdentity(t, testPass), UnlockOptions{}); !errors.Is(err, ErrExists) {
		t.Fatalf("expected ErrExists, got %v", err)
	}
	out, err := Unlock(res.Dst, pwIdentity(t, testPass), UnlockOptions{AutoRename: true})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(out.Dst) != "report (1).pdf" {
		t.Fatalf("got %s", out.Dst)
	}
	got, _ := os.ReadFile(out.Dst)
	if !bytes.Equal(got, data) {
		t.Fatal("round trip mismatch")
	}
	noTemps(t, dir)
}

func TestRemoveOriginal(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	writeFile(t, src, []byte("secret"))
	res, err := LockFile(src, pwRecipient(t, testPass), LockOptions{RemoveOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Removed {
		t.Fatal("expected original removed")
	}
	if _, err := os.Stat(src); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("original still exists")
	}
	out, err := Unlock(res.Dst, pwIdentity(t, testPass), UnlockOptions{RemoveEncrypted: true})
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
	res, err := LockFile(src, pwRecipient(t, testPass), LockOptions{RemoveOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(res.Dst, pwIdentity(t, "wrong password!!"), UnlockOptions{}); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("expected ErrWrongSecret, got %v", err)
	}
	if _, err := os.Stat(src); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("no output expected")
	}
	noTemps(t, dir)
}

func TestPostQuantumKeyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "photo.jpg")
	data := randBytes(200_000)
	writeFile(t, src, data)
	res, err := LockFile(src, []age.Recipient{id.Recipient()}, LockOptions{RemoveOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	if k, _ := Inspect(res.Dst); k != KindPQKey {
		t.Fatalf("inspect: got %v", k)
	}
	// Interop: a plain age.Decrypt (what the official age tool does) opens it.
	f, _ := os.Open(res.Dst)
	r, err := age.Decrypt(f, id)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	f.Close()
	if !bytes.Equal(got, data) {
		t.Fatal("interop mismatch")
	}
	// Another key must not open it.
	other, _ := age.GenerateHybridIdentity()
	if _, err := Unlock(res.Dst, []age.Identity{other}, UnlockOptions{}); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("expected ErrWrongSecret, got %v", err)
	}
	out, err := Unlock(res.Dst, []age.Identity{id}, UnlockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out.Dst); !bytes.Equal(got, data) {
		t.Fatal("mismatch")
	}
}

func TestRefusesClassicKeysAndMixing(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	writeFile(t, src, []byte("x"))
	classic, _ := age.GenerateX25519Identity()
	if _, err := LockFile(src, []age.Recipient{classic.Recipient()}, LockOptions{}); err == nil {
		t.Fatal("classic key must be refused")
	}
	pq, _ := age.GenerateHybridIdentity()
	pw := pwRecipient(t, testPass)[0]
	// age itself refuses password + key mixing; the capture wrapper must keep that rule.
	if _, err := LockFile(src, []age.Recipient{pq.Recipient(), pw}, LockOptions{}); err == nil {
		t.Fatal("password mixed with key must be refused")
	}
	if _, err := LockFile(src, []age.Recipient{pw, pq.Recipient()}, LockOptions{}); err == nil {
		t.Fatal("password mixed with key must be refused (password first)")
	}
	noTemps(t, dir)
	if _, err := os.Stat(src + ".age"); err == nil {
		t.Fatal("no output expected")
	}
}

func TestMultipleRecipients(t *testing.T) {
	dir := t.TempDir()
	a, _ := age.GenerateHybridIdentity()
	b, _ := age.GenerateHybridIdentity()
	src := filepath.Join(dir, "shared.txt")
	writeFile(t, src, []byte("for both"))
	res, err := LockFile(src, []age.Recipient{a.Recipient(), b.Recipient()}, LockOptions{RemoveOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []age.Identity{a, b} {
		out, err := Unlock(res.Dst, []age.Identity{id}, UnlockOptions{AutoRename: true})
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(out.Dst)
	}
}

func TestTamperAndTruncationDetected(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.bin")
	writeFile(t, src, randBytes(150_000))
	res, err := LockFile(src, pwRecipient(t, testPass), LockOptions{RemoveOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	orig, _ := os.ReadFile(res.Dst)

	flipped := bytes.Clone(orig)
	flipped[len(flipped)-100] ^= 1
	os.WriteFile(res.Dst, flipped, 0o600)
	if _, err := Unlock(res.Dst, pwIdentity(t, testPass), UnlockOptions{}); err == nil {
		t.Fatal("tampering not detected")
	}
	os.WriteFile(res.Dst, orig[:len(orig)-1000], 0o600)
	if _, err := Unlock(res.Dst, pwIdentity(t, testPass), UnlockOptions{}); err == nil {
		t.Fatal("truncation not detected")
	}
	// Truncation exactly at a chunk boundary must also fail.
	os.WriteFile(res.Dst, orig[:len(orig)-(150_000-2*64*1024)-16], 0o600)
	if _, err := Unlock(res.Dst, pwIdentity(t, testPass), UnlockOptions{}); err == nil {
		t.Fatal("chunk-boundary truncation not detected")
	}
	if _, err := os.Stat(src); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("no plaintext may be left after a failed unlock")
	}
	noTemps(t, dir)
}

func TestArmoredInput(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, _ := age.Encrypt(aw, pwRecipient(t, testPass)...)
	w.Write([]byte("armored hello"))
	w.Close()
	aw.Close()
	p := filepath.Join(dir, "msg.txt.age")
	writeFile(t, p, append([]byte("\n  "), buf.Bytes()...))
	if k, _ := Inspect(p); k != KindPassword {
		t.Fatalf("inspect: %v", k)
	}
	out, err := Unlock(p, pwIdentity(t, testPass), UnlockOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out.Dst); string(got) != "armored hello" {
		t.Fatal("mismatch")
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

	res, err := LockFolder(dir, pwRecipient(t, testPass), LockOptions{RemoveOriginal: true})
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

	out, err := Unlock(res.Dst, pwIdentity(t, testPass), UnlockOptions{Extract: true})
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
	// Second extraction goes to "Taxes 2026 (1)".
	out2, err := Unlock(res.Dst, pwIdentity(t, testPass), UnlockOptions{Extract: true})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(out2.Dst) != "Taxes 2026 (1)" {
		t.Fatalf("got %s", out2.Dst)
	}
	noTemps(t, base)
}

// encryptTar builds an age file containing a hand-crafted tar archive.
func encryptTar(t *testing.T, p string, entries []tar.Header, body string) {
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
	f, _ := os.Create(p)
	w, _ := age.Encrypt(f, pwRecipient(t, testPass)...)
	w.Write(tb.Bytes())
	w.Close()
	f.Close()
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
			p := filepath.Join(work, "x.tar.age")
			encryptTar(t, p, entries, "pwned")
			if _, err := Unlock(p, pwIdentity(t, testPass), UnlockOptions{Extract: true}); err == nil {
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
	p := filepath.Join(work, "x.tar.age")
	encryptTar(t, p, []tar.Header{{Name: `x/..\evil.txt`, Typeflag: tar.TypeReg, Mode: 0o644}}, "ok")
	res, err := Unlock(p, pwIdentity(t, testPass), UnlockOptions{Extract: true})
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
	p := filepath.Join(work, "x.tar.age")
	encryptTar(t, p, []tar.Header{
		{Name: "x/link", Typeflag: tar.TypeSymlink, Linkname: outside},
		{Name: "x/link/evil.txt", Typeflag: tar.TypeReg, Mode: 0o644},
	}, "pwned")
	res, err := Unlock(p, pwIdentity(t, testPass), UnlockOptions{Extract: true})
	if err == nil {
		// Symlink skipped, so "link" became a plain folder inside x.
		if fi, err := os.Lstat(filepath.Join(res.Dst, "link")); err != nil || !fi.IsDir() {
			t.Fatal("expected a real directory")
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "evil.txt")); err == nil {
		t.Fatal("wrote through a symlink")
	}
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
	if !strings.HasPrefix(pub.String(), "age1pq1") {
		t.Fatal("not a post-quantum key")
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
	if id.Recipient().String() != pub.String() || stored.String() != pub.String() {
		t.Fatal("key mismatch")
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(ks.IdentityPath())
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("identity perms %v", fi.Mode().Perm())
		}
	}
	// The key file is a standard passphrase-protected age identity file.
	data, _ := os.ReadFile(ks.IdentityPath())
	sid, _ := age.NewScryptIdentity(testPass)
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(data)), sid)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := age.ParseIdentities(r)
	if err != nil || len(ids) != 1 {
		t.Fatalf("age can't parse the identity file: %v", err)
	}

	// Locking the key folder (or a folder containing it) is refused.
	protected := LockOptions{Protected: []string{ks.Dir}}
	if _, err := LockFile(ks.IdentityPath(), pwRecipient(t, testPass), protected); err == nil {
		t.Fatal("locked the key file")
	}
	if _, err := LockFolder(filepath.Dir(ks.Dir), pwRecipient(t, testPass), protected); err == nil {
		t.Fatal("locked a folder containing the key")
	}

	// Backup refuses to overwrite.
	bk := filepath.Join(t.TempDir(), "backup.age")
	if err := ks.Backup(bk); err != nil {
		t.Fatal(err)
	}
	if err := ks.Backup(bk); !errors.Is(err, ErrExists) {
		t.Fatal("backup overwrote a file")
	}
}

func TestLoadIdentityFormats(t *testing.T) {
	id, _ := age.GenerateHybridIdentity()
	plain := []byte("# comment\n" + id.String() + "\n")
	got, err := LoadIdentity(plain, "")
	if err != nil || got.String() != id.String() {
		t.Fatalf("plain: %v", err)
	}
	sealed, err := SealIdentity(plain, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentity(sealed, "nope nope nope"); err == nil {
		t.Fatal("wrong passphrase")
	}
	got, err = LoadIdentity(sealed, testPass)
	if err != nil || got.String() != id.String() {
		t.Fatalf("sealed: %v", err)
	}
	classic, _ := age.GenerateX25519Identity()
	if _, err := LoadIdentity([]byte(classic.String()), ""); err == nil {
		t.Fatal("classic key accepted")
	}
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
		"report.pdf.age": "report (2).pdf.age",
		"photos.tar.age": "photos (2).tar.age",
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
	p := filepath.Join(dir, "x.age")
	writeFile(t, p, []byte("x"))
	if _, err := LockFile(p, pwRecipient(t, testPass), LockOptions{}); err == nil {
		t.Fatal("double-locking should be refused")
	}
	if _, err := LockFile(dir, pwRecipient(t, testPass), LockOptions{}); err == nil {
		t.Fatal("folder passed to LockFile")
	}
}
