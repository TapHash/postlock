package plk

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"testing"
)

func fastPassword(pw string) *PasswordRecipient {
	r := NewPasswordRecipient(pw)
	r.SetParams(64, 1, 1) // tiny for tests; real files use 256 MiB
	return r
}

func seal(t *testing.T, data []byte, rs ...Recipient) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, fk, err := Encrypt(&buf, rs...)
	if err != nil {
		t.Fatal(err)
	}
	clear(fk)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func open(data []byte, ids ...Identity) ([]byte, error) {
	r, err := Decrypt(bytes.NewReader(data), ids...)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func rnd(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// Sizes around chunk boundaries are where STREAM bugs hide.
var sizes = []int{0, 1, 15, 16, 17, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2*ChunkSize - 1, 2 * ChunkSize, 3*ChunkSize + 7}

func TestPasswordRoundTrip(t *testing.T) {
	for _, n := range sizes {
		data := rnd(n)
		ct := seal(t, data, fastPassword("correct horse"))
		got, err := open(ct, NewPasswordIdentity("correct horse"))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("size %d: %v", n, err)
		}
		if _, err := open(ct, NewPasswordIdentity("wrong horse!!")); !errors.Is(err, ErrWrongSecret) {
			t.Fatalf("size %d: wrong password: %v", n, err)
		}
	}
}

func TestKEMRoundTripAndMultipleRecipients(t *testing.T) {
	a, _ := GenerateKEMIdentity()
	b, _ := GenerateKEMIdentity()
	c, _ := GenerateKEMIdentity()
	for _, n := range sizes {
		data := rnd(n)
		ct := seal(t, data, a.Recipient(), b.Recipient())
		for _, id := range []*KEMIdentity{a, b} {
			got, err := open(ct, id)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("size %d: %v", n, err)
			}
		}
		if _, err := open(ct, c); !errors.Is(err, ErrWrongSecret) {
			t.Fatalf("stranger opened the file: %v", err)
		}
		if _, err := open(ct, NewPasswordIdentity("x")); !errors.Is(err, ErrWrongSecret) {
			t.Fatalf("password opened a key file: %v", err)
		}
	}
}

func TestDualFactorOuterKind(t *testing.T) {
	id, err := GenerateKEMIdentity()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w, fileKey, err := EncryptDual(&buf, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	clear(fileKey)
	if _, err := w.Write([]byte("inner age payload")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	kind, err := Inspect(bytes.NewReader(buf.Bytes()))
	if err != nil || kind != KindDual {
		t.Fatalf("kind = %v, err = %v", kind, err)
	}
	got, err := open(buf.Bytes(), id)
	if err != nil || string(got) != "inner age payload" {
		t.Fatalf("dual outer round trip: %v", err)
	}
	if _, err := open(buf.Bytes(), NewPasswordIdentity("separate password")); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("password opened dual outer layer: %v", err)
	}
	if _, _, err := EncryptDual(&bytes.Buffer{}, fastPassword("not a key recipient")); err == nil {
		t.Fatal("dual-factor accepted a password recipient for the outer layer")
	}
}

func TestSeedRestoresKey(t *testing.T) {
	a, _ := GenerateKEMIdentity()
	b, err := NewKEMIdentity(a.Seed())
	if err != nil || !bytes.Equal(a.Recipient().Bytes(), b.Recipient().Bytes()) {
		t.Fatal("seed doesn't restore the same key")
	}
	ct := seal(t, []byte("hi"), a.Recipient())
	if got, err := open(ct, b); err != nil || string(got) != "hi" {
		t.Fatal(err)
	}
}

// Importing the same FIPS 203 d || z seed must reproduce the exact seed and
// the exact derived encapsulation key, not merely a key that happens to work.
func TestSeedImportIsByteForByteDeterministic(t *testing.T) {
	first, err := GenerateKEMIdentity()
	if err != nil {
		t.Fatal(err)
	}
	seed := first.Seed()
	defer clear(seed)
	if len(seed) != 64 {
		t.Fatalf("ML-KEM-1024 seed length = %d, want 64", len(seed))
	}

	second, err := NewKEMIdentity(seed)
	if err != nil {
		t.Fatal(err)
	}
	third, err := NewKEMIdentity(bytes.Clone(seed))
	if err != nil {
		t.Fatal(err)
	}

	for name, got := range map[string][]byte{
		"second seed": second.Seed(),
		"third seed":  third.Seed(),
	} {
		if !bytes.Equal(got, seed) {
			clear(got)
			t.Fatalf("%s differs byte-for-byte from imported seed", name)
		}
		clear(got)
	}
	wantEK := first.Recipient().Bytes()
	if !bytes.Equal(second.Recipient().Bytes(), wantEK) ||
		!bytes.Equal(third.Recipient().Bytes(), wantEK) {
		t.Fatal("identical seed imports produced different ML-KEM encapsulation keys")
	}

	// Matching public keys are not the only invariant: every imported private
	// key must decapsulate the same ciphertext to the same shared secret.
	shared, ciphertext := first.Recipient().ek.Encapsulate()
	defer clear(shared)
	for name, imported := range map[string]*KEMIdentity{
		"original": first,
		"second":   second,
		"third":    third,
	} {
		recovered, err := imported.dk.Decapsulate(ciphertext)
		if err != nil {
			t.Fatalf("%s decapsulation failed: %v", name, err)
		}
		if !bytes.Equal(recovered, shared) {
			clear(recovered)
			t.Fatalf("%s import derived a different decapsulation secret", name)
		}
		clear(recovered)
	}
}

// Seed returns caller-owned bytes: clearing or modifying the export must not
// mutate the live decapsulation key.
func TestSeedReturnsIndependentCopy(t *testing.T) {
	id, err := GenerateKEMIdentity()
	if err != nil {
		t.Fatal(err)
	}
	original := id.Seed()
	modified := id.Seed()
	modified[0] ^= 0xff
	clear(modified)

	got := id.Seed()
	defer clear(got)
	if !bytes.Equal(got, original) {
		t.Fatal("modifying an exported seed changed the live key")
	}
	restored, err := NewKEMIdentity(original)
	if err != nil || !bytes.Equal(id.Recipient().Bytes(), restored.Recipient().Bytes()) {
		t.Fatalf("original seed no longer restores the key: %v", err)
	}
	clear(original)
}

// NewKEMIdentity must reject malformed seeds without panicking or accepting
// a truncated/extended value.
func TestNewKEMIdentityRejectsInvalidSeedLengths(t *testing.T) {
	for _, n := range []int{0, 1, 31, 32, 63, 65, 96, 128} {
		t.Run(fmt.Sprintf("length_%d", n), func(t *testing.T) {
			seed := make([]byte, n)
			if id, err := NewKEMIdentity(seed); err == nil {
				if id != nil {
					t.Fatal("invalid seed unexpectedly returned an identity")
				}
				t.Fatal("invalid seed length was accepted")
			}
		})
	}
}

// Import must own the seed material: modifying the caller's input after import
// must not change the key already constructed from it.
func TestNewKEMIdentityDoesNotAliasInputSeed(t *testing.T) {
	input := rnd(64)
	want := bytes.Clone(input)
	id, err := NewKEMIdentity(input)
	if err != nil {
		t.Fatal(err)
	}
	clear(input)

	got := id.Seed()
	defer clear(got)
	if !bytes.Equal(got, want) {
		t.Fatal("imported identity retained an alias to the caller's seed buffer")
	}
	again, err := NewKEMIdentity(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(id.Recipient().Bytes(), again.Recipient().Bytes()) {
		t.Fatal("mutating the caller's seed changed the derived public key")
	}
	clear(want)
}

// Exercise determinism across many unrelated seed values, not just one key
// generated by the library itself.
func TestSeedImportDeterministicAcrossManySeeds(t *testing.T) {
	for i := 0; i < 32; i++ {
		seed := rnd(64)
		first, err := NewKEMIdentity(seed)
		if err != nil {
			clear(seed)
			t.Fatalf("seed %d: first import: %v", i, err)
		}
		second, err := NewKEMIdentity(seed)
		if err != nil {
			clear(seed)
			t.Fatalf("seed %d: second import: %v", i, err)
		}
		if got := first.Seed(); !bytes.Equal(got, seed) {
			clear(got)
			clear(seed)
			t.Fatalf("seed %d: first import changed seed bytes", i)
		} else {
			clear(got)
		}
		if got := second.Seed(); !bytes.Equal(got, seed) {
			clear(got)
			clear(seed)
			t.Fatalf("seed %d: second import changed seed bytes", i)
		} else {
			clear(got)
		}
		if !bytes.Equal(first.Recipient().Bytes(), second.Recipient().Bytes()) {
			clear(seed)
			t.Fatalf("seed %d: imports derived different encapsulation keys", i)
		}
		clear(seed)
	}
}

// Fuzz malformed and valid seed inputs. A successful import must be stable
// when exported and imported again; this also checks for parser panics.
func FuzzNewKEMIdentity(f *testing.F) {
	f.Add(make([]byte, 64))
	f.Add([]byte{})
	f.Add([]byte{1})
	f.Add(bytes.Repeat([]byte{0xa5}, 64))
	f.Fuzz(func(t *testing.T, seed []byte) {
		id, err := NewKEMIdentity(seed)
		if err != nil {
			return
		}
		if id == nil {
			t.Fatal("successful import returned a nil identity")
		}
		got := id.Seed()
		defer clear(got)
		if len(got) != 64 || !bytes.Equal(got, seed) {
			t.Fatalf("successful import did not preserve the exact 64-byte seed (got %d bytes)", len(got))
		}
		restored, err := NewKEMIdentity(got)
		if err != nil {
			t.Fatalf("re-import failed: %v", err)
		}
		if !bytes.Equal(restored.Seed(), seed) ||
			!bytes.Equal(restored.Recipient().Bytes(), id.Recipient().Bytes()) {
			t.Fatal("re-import changed seed or derived encapsulation key")
		}
	})
}

// Fuzz public-key decoding. Accepted encodings must round-trip to the same
// canonical encapsulation-key bytes.
func FuzzNewKEMRecipient(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 1568))
	f.Add(bytes.Repeat([]byte{0xff}, 1568))
	id, err := GenerateKEMIdentity()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(id.Recipient().Bytes())
	f.Fuzz(func(t *testing.T, encoded []byte) {
		recipient, err := NewKEMRecipient(encoded)
		if err != nil {
			return
		}
		if recipient == nil {
			t.Fatal("successful public-key parse returned nil")
		}
		got := recipient.Bytes()
		if len(got) != 1568 || !bytes.Equal(got, encoded) {
			t.Fatal("accepted public key did not round-trip canonically")
		}
	})
}

func TestEveryByteIsAuthenticated(t *testing.T) {
	id, _ := GenerateKEMIdentity()
	data := rnd(2*ChunkSize + 100)
	ct := seal(t, data, id.Recipient())
	// Flip one bit at a selection of offsets across header, MAC, salt and chunks.
	for off := 0; off < len(ct); off += 997 {
		bad := bytes.Clone(ct)
		bad[off] ^= 0x01
		if got, err := open(bad, id); err == nil {
			t.Fatalf("modification at byte %d not detected (%d bytes out)", off, len(got))
		}
	}
	// Same for password files, including the Argon2 parameters.
	pct := seal(t, data, fastPassword("pw pw pw pw pw"))
	for off := 0; off < 120; off++ {
		bad := bytes.Clone(pct)
		bad[off] ^= 0x01
		if _, err := open(bad, NewPasswordIdentity("pw pw pw pw pw")); err == nil {
			t.Fatalf("password header modification at byte %d not detected", off)
		}
	}
}

func TestTruncationAndExtensionDetected(t *testing.T) {
	id, _ := GenerateKEMIdentity()
	for _, n := range []int{ChunkSize, 2 * ChunkSize, 2*ChunkSize + 5} {
		data := rnd(n)
		ct := seal(t, data, id.Recipient())
		for _, cut := range []int{1, tagSize, encChunk, encChunk + 1, len(ct) - 100} {
			if cut >= len(ct) {
				continue
			}
			if _, err := open(ct[:len(ct)-cut], id); err == nil {
				t.Fatalf("size %d: truncation by %d not detected", n, cut)
			}
		}
		if _, err := open(append(bytes.Clone(ct), 0), id); err == nil {
			t.Fatalf("size %d: appended byte not detected", n)
		}
		if _, err := open(append(bytes.Clone(ct), ct[len(ct)-encChunk:]...), id); err == nil {
			t.Fatalf("size %d: appended chunk not detected", n)
		}
	}
}

func TestChunkSwapDetected(t *testing.T) {
	id, _ := GenerateKEMIdentity()
	ct := seal(t, rnd(3*ChunkSize), id.Recipient())
	start := len(ct) - 3*encChunk
	bad := bytes.Clone(ct)
	copy(bad[start:], ct[start+encChunk:start+2*encChunk])
	copy(bad[start+encChunk:], ct[start:start+encChunk])
	if _, err := open(bad, id); err == nil {
		t.Fatal("swapped chunks not detected")
	}
}

func TestStanzaSwapBetweenFilesDetected(t *testing.T) {
	id, _ := GenerateKEMIdentity()
	a := seal(t, []byte("file A"), id.Recipient())
	b := seal(t, []byte("file B"), id.Recipient())
	// Header of A with payload of B must not decrypt.
	hdrLen := 10 + 1 + 1568 + 48 + 32
	mixed := append(bytes.Clone(a[:hdrLen]), b[hdrLen:]...)
	if _, err := open(mixed, id); err == nil {
		t.Fatal("payload from another file accepted")
	}
}

func TestRejectsMixingAndBadParams(t *testing.T) {
	id, _ := GenerateKEMIdentity()
	var buf bytes.Buffer
	if _, _, err := Encrypt(&buf, id.Recipient(), fastPassword("pw")); err == nil {
		t.Fatal("mixed recipients accepted")
	}
	if _, _, err := Encrypt(&buf, fastPassword("pw"), id.Recipient()); err == nil {
		t.Fatal("mixed recipients accepted")
	}
	r := NewPasswordRecipient("pw")
	r.SetParams(2*1024*1024, 3, 4)
	if _, _, err := Encrypt(&buf, r); err == nil {
		t.Fatal("excessive Argon2 memory accepted")
	}
	if _, err := Decrypt(bytes.NewReader([]byte("age-encryption.org/v1\n")), id); !errors.Is(err, ErrNotPostlock) {
		t.Fatal("non-Postlock data not recognized")
	}
	// A hostile header asking for 4 GiB of Argon2 memory is refused before any work.
	ct := seal(t, []byte("x"), fastPassword("pw"))
	ct[10], ct[11], ct[12], ct[13] = 0xff, 0xff, 0xff, 0xff
	if _, err := Decrypt(bytes.NewReader(ct), NewPasswordIdentity("pw")); err == nil {
		t.Fatal("hostile Argon2 parameters accepted")
	}
}

func TestFileKeyIdentityVerifies(t *testing.T) {
	var buf bytes.Buffer
	id, _ := GenerateKEMIdentity()
	w, fk, err := Encrypt(&buf, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("verify me"))
	w.Close()
	if got, err := open(buf.Bytes(), FileKeyIdentity(fk)); err != nil || string(got) != "verify me" {
		t.Fatal(err)
	}
	wrong := bytes.Clone(fk)
	wrong[0] ^= 1
	if _, err := open(buf.Bytes(), FileKeyIdentity(wrong)); err == nil {
		t.Fatal("wrong file key accepted")
	}
}

func TestArmor(t *testing.T) {
	for _, n := range []int{0, 1, 47, 48, 49, 1000} {
		data := rnd(n)
		a := Armor(data)
		got, err := Unarmor("\r\n  " + a + "  \n")
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("n=%d: %v", n, err)
		}
	}
	a := Armor(rnd(100))
	for _, bad := range []string{a[1:], a[:len(a)-3], a[:40] + "!" + a[41:]} {
		if _, err := Unarmor(bad); err == nil {
			t.Fatalf("accepted malformed armor %q", bad)
		}
	}
}

func FuzzDecrypt(f *testing.F) {
	id, _ := GenerateKEMIdentity()
	var keyFile bytes.Buffer
	keyWriter, _, _ := Encrypt(&keyFile, id.Recipient())
	keyWriter.Write([]byte("key seed"))
	keyWriter.Close()
	var dualFile bytes.Buffer
	dualWriter, _, _ := EncryptDual(&dualFile, id.Recipient())
	dualWriter.Write([]byte("dual seed"))
	dualWriter.Close()
	f.Add(keyFile.Bytes())
	f.Add(dualFile.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Decrypt(bytes.NewReader(data), id)
		if err == nil {
			io.ReadAll(r) // must never panic
		}
	})
}
