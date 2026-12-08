package core

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"postlock/internal/plk"
)

// Cross-implementation vectors shared with the browser and RustCrypto oracle.
// Go writes web/test/vectors/go/, JavaScript writes web/test/vectors/js/,
// and the independent RustCrypto tool writes web/test/vectors/rust/.
//
//	POSTLOCK_WRITE_VECTORS=1 go test ./internal/core -run Interop   # regenerate Go vectors
//	node web/test/interop.mjs --write                                # regenerate JS vectors
var vectorDir = filepath.Join("..", "..", "..", "web", "test", "vectors")

const vectorPassword = "interop test password 1"

var vectorSizes = []int{0, 1, plk.ChunkSize, plk.ChunkSize + 1, 3*plk.ChunkSize + 5}

type mlkemSeedVector struct {
	Seed             string `json:"seed"`
	EncapsulationKey string `json:"encapsulation_key"`
}

// These deterministic seeds are shared with web/test/interop.mjs. They let
// both implementations independently derive and compare the same ML-KEM keys.
func deterministicMLKEMSeedVectors(t *testing.T) []mlkemSeedVector {
	t.Helper()
	vectors := make([]mlkemSeedVector, 0, 16)
	for sample := 0; sample < 16; sample++ {
		seed := make([]byte, 64)
		for i := range seed {
			seed[i] = byte((sample*73 + i*29 + (i >> 1)) & 255)
		}
		id, err := plk.NewKEMIdentity(seed)
		if err != nil {
			clear(seed)
			t.Fatalf("seed vector %d: %v", sample, err)
		}
		vectors = append(vectors, mlkemSeedVector{
			Seed:             base64.RawURLEncoding.EncodeToString(seed),
			EncapsulationKey: base64.RawURLEncoding.EncodeToString(id.Recipient().Bytes()),
		})
		clear(seed)
	}
	return vectors
}

func verifyMLKEMSeedVectors(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return // ordinary unit tests may run without generated cross-language vectors
		}
		t.Fatalf("read ML-KEM seed vectors %s: %v", path, err)
	}
	var vectors []mlkemSeedVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("decode ML-KEM seed vectors %s: %v", path, err)
	}
	if len(vectors) != 16 {
		t.Fatalf("%s contains %d vectors, want 16", path, len(vectors))
	}
	for i, vector := range vectors {
		seed, err := base64.RawURLEncoding.DecodeString(vector.Seed)
		if err != nil || len(seed) != 64 {
			t.Fatalf("%s vector %d has an invalid 64-byte seed: %v", path, i, err)
		}
		wantEK, err := base64.RawURLEncoding.DecodeString(vector.EncapsulationKey)
		if err != nil {
			clear(seed)
			t.Fatalf("%s vector %d has invalid encapsulation-key encoding: %v", path, i, err)
		}
		id, err := plk.NewKEMIdentity(seed)
		if err != nil {
			clear(seed)
			t.Fatalf("%s vector %d import failed: %v", path, i, err)
		}
		gotSeed := id.Seed()
		if !bytes.Equal(gotSeed, seed) {
			clear(seed)
			clear(gotSeed)
			t.Fatalf("%s vector %d changed the seed bytes", path, i)
		}
		clear(gotSeed)
		clear(seed)
		if !bytes.Equal(id.Recipient().Bytes(), wantEK) {
			t.Fatalf("%s vector %d produced a different ML-KEM-1024 encapsulation key", path, i)
		}
	}
}

func vectorPlain(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func TestInteropVectors(t *testing.T) {
	idPath := filepath.Join(vectorDir, "identity.txt")
	write := os.Getenv("POSTLOCK_WRITE_VECTORS") == "1"
	if write {
		if _, err := os.Stat(idPath); err != nil {
			id, _ := GenerateIdentity()
			os.MkdirAll(vectorDir, 0o755)
			os.WriteFile(idPath, []byte("# Test key for interop vectors only. Never use it for anything else.\n"+id.Text()), 0o644)
			os.WriteFile(filepath.Join(vectorDir, "public-key.txt"), []byte(id.PublicKey().String()+"\n"), 0o644)
		}
	}
	idText, err := os.ReadFile(idPath)
	if err != nil {
		t.Skip("no interop vectors yet")
	}
	id, err := ParseIdentityText(string(idText))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := os.ReadFile(filepath.Join(vectorDir, "public-key.txt"))
	if id.PublicKey().String() != strings.TrimSpace(string(pub)) {
		t.Fatal("identity.txt and public-key.txt don't match")
	}

	if write {
		dir := filepath.Join(vectorDir, "go")
		os.RemoveAll(dir)
		os.MkdirAll(dir, 0o755)
		for _, n := range vectorSizes {
			for _, mode := range []string{"pw", "key", "dual"} {
				s := Secret{Password: vectorPassword}
				if mode == "key" {
					s = Secret{Keys: []*PublicKey{id.PublicKey()}}
				}
				if mode == "dual" {
					s = Secret{Password: vectorPassword, Keys: []*PublicKey{id.PublicKey()}}
				}
				data, err := LockBytes(vectorPlain(n), s)
				if err != nil {
					t.Fatal(err)
				}
				os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s-%d.plk", mode, n)), data, 0o644)
			}
		}
		seedData, err := json.MarshalIndent(deterministicMLKEMSeedVectors(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		seedData = append(seedData, '\n')
		if err := os.WriteFile(filepath.Join(dir, "mlkem-seeds.json"), seedData, 0o644); err != nil {
			t.Fatal(err)
		}
		msg, _ := LockBytes([]byte("Hello from Go ✓"), Secret{Password: vectorPassword})
		os.WriteFile(filepath.Join(dir, "message.txt"), []byte(plk.Armor(msg)), 0o644)
		sealed, err := SealIdentity(id, vectorPassword)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "sealed-identity.plk"), sealed, 0o644)
	}

	outerRs, _, err := (Secret{Password: vectorPassword}).layers()
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{1}, 16)
	wrapped := bytes.Repeat([]byte{2}, 32)
	mac := bytes.Repeat([]byte{3}, 32)
	inner := fmt.Sprintf("age-encryption.org/v1\n-> scrypt %s 19\n%s\n--- %s\n",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(wrapped),
		base64.RawStdEncoding.EncodeToString(mac))
	var highScrypt bytes.Buffer
	outerWriter, fileKey, err := plk.Encrypt(&highScrypt, outerRs...)
	if err != nil {
		t.Fatal(err)
	}
	clear(fileKey)
	if _, err := io.WriteString(outerWriter, inner); err != nil {
		t.Fatal(err)
	}
	if err := outerWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if write {
		os.WriteFile(filepath.Join(vectorDir, "go", "pw-scrypt19.plk"), highScrypt.Bytes(), 0o644)
	}
	if _, err := UnlockBytes(highScrypt.Bytes(), Opener{Password: vectorPassword}); err == nil {
		t.Fatal("accepted an excessive inner scrypt work factor")
	}

	verifyMLKEMSeedVectors(t, filepath.Join(vectorDir, "go", "mlkem-seeds.json"))
	verifyMLKEMSeedVectors(t, filepath.Join(vectorDir, "js", "mlkem-seeds.json"))
	verifyMLKEMSeedVectors(t, filepath.Join(vectorDir, "rust", "mlkem-seeds.json"))

	// Open everything the JavaScript implementation wrote.
	jsDir := filepath.Join(vectorDir, "js")
	entries, err := os.ReadDir(jsDir)
	if err != nil {
		t.Skip("no JavaScript vectors yet")
	}
	checked := 0
	for _, e := range entries {
		name := e.Name()
		data, _ := os.ReadFile(filepath.Join(jsDir, name))
		switch {
		case name == "pw-scrypt19.plk":
			_, err := UnlockBytes(data, Opener{Password: vectorPassword})
			if err == nil {
				t.Fatal("accepted an excessive inner scrypt work factor")
			}
			continue
		case name == "sealed-identity.plk":
			got, err := LoadIdentity(data, vectorPassword)
			if err != nil || got.PublicKey().String() != id.PublicKey().String() {
				t.Fatalf("%s: %v", name, err)
			}
		case name == "message.txt":
			got, err := UnlockBytes(data, Opener{Password: vectorPassword})
			if err != nil || string(got) != "Hello from the browser ✓" {
				t.Fatalf("%s: %v %q", name, err, got)
			}
		case strings.HasSuffix(name, ".plk"):
			parts := strings.SplitN(strings.TrimSuffix(name, ".plk"), "-", 2)
			n, err := strconv.Atoi(parts[len(parts)-1])
			if err != nil {
				t.Fatalf("%s: unexpected vector name", name)
			}
			mode := strings.SplitN(name, "-", 2)[0]
			o := Opener{Password: vectorPassword}
			switch mode {
			case "key":
				o = Opener{Identities: []*Identity{id}}
			case "dual":
				o = Opener{Password: vectorPassword, Identities: []*Identity{id}}
			}
			got, err := UnlockBytes(data, o)
			if err != nil || !bytes.Equal(got, vectorPlain(n)) {
				t.Fatalf("%s: %v (got %d bytes)", name, err, len(got))
			}
			if mode == "dual" {
				for partialName, partial := range map[string]Opener{
					"password only": {Password: vectorPassword},
					"key only":      {Identities: []*Identity{id}},
				} {
					if _, err := UnlockBytes(data, partial); !errors.Is(err, ErrWrongSecret) {
						t.Fatalf("%s opened with %s: %v", name, partialName, err)
					}
				}
			} else {
				other := Opener{Identities: []*Identity{id}}
				if mode == "key" {
					other = Opener{Password: vectorPassword}
				}
				if _, err := UnlockBytes(data, other); err == nil {
					t.Fatalf("%s opened with the wrong kind of secret", name)
				}
			}
		default:
			continue
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no JavaScript vectors checked")
	}
	t.Logf("opened %d files written by the JavaScript implementation", checked)
}
