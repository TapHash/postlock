package core

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestIdentityTextRoundTripIsByteForByteCanonical(t *testing.T) {
	original := newID(t)
	text := original.Text()

	parsed, err := ParseIdentityText(text)
	if err != nil {
		t.Fatalf("parse generated identity: %v", err)
	}
	if got := parsed.Text(); got != text {
		t.Fatal("identity text changed after parse/serialize round trip")
	}

	wantSeed := original.Outer.Seed()
	gotSeed := parsed.Outer.Seed()
	defer clear(wantSeed)
	defer clear(gotSeed)
	if !bytes.Equal(gotSeed, wantSeed) {
		t.Fatal("ML-KEM seed changed after identity text round trip")
	}
	if !bytes.Equal(parsed.PublicKey().Outer.Bytes(), original.PublicKey().Outer.Bytes()) {
		t.Fatal("ML-KEM encapsulation key changed after identity text round trip")
	}
	if parsed.PublicKey().String() != original.PublicKey().String() {
		t.Fatal("Postlock public key changed after identity text round trip")
	}
}

func TestIdentityTextAcceptsCRLFAndCommentsWithoutChangingKey(t *testing.T) {
	original := newID(t)
	text := "# generated test identity\n" + strings.ReplaceAll(original.Text(), "\n", "\r\n")
	parsed, err := ParseIdentityText(text)
	if err != nil {
		t.Fatalf("parse CRLF identity: %v", err)
	}
	if parsed.PublicKey().String() != original.PublicKey().String() {
		t.Fatal("CRLF/comment handling changed the identity")
	}
}

func FuzzParsePublicKey(f *testing.F) {
	id, err := GenerateIdentity()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(id.PublicKey().String())
	f.Add("")
	f.Add("plk1")
	f.Add("plk1!!!!")
	f.Add("age1invalid")
	f.Fuzz(func(t *testing.T, encoded string) {
		parsed, err := ParsePublicKey(encoded)
		if err != nil {
			return
		}
		if parsed == nil || parsed.Outer == nil || parsed.Inner == nil {
			t.Fatal("successful public-key parse returned an incomplete key")
		}
		canonical := parsed.String()
		reparsed, err := ParsePublicKey(canonical)
		if err != nil {
			t.Fatalf("canonical key failed to parse: %v", err)
		}
		if reparsed.String() != canonical ||
			!bytes.Equal(reparsed.Outer.Bytes(), parsed.Outer.Bytes()) ||
			reparsed.Inner.String() != parsed.Inner.String() {
			t.Fatal("accepted public key did not round-trip canonically")
		}
	})
}


func TestKeyParsersRejectOversizedText(t *testing.T) {
	if _, err := ParsePublicKey(publicPrefix + strings.Repeat("A", maxPublicKeyTextBytes)); err == nil {
		t.Fatal("accepted an oversized public-key string")
	}
	if _, err := ParseIdentityText(strings.Repeat("x", maxIdentityTextBytes+1)); err == nil {
		t.Fatal("accepted an oversized private-key text")
	}
}

func TestDualFactorUsesMLKEMAndSeparatePasswordNotXWing(t *testing.T) {
	first := newID(t)
	second := newID(t)
	stranger := newID(t)
	plain := []byte("the outer ML-KEM key and separate inner password are required")

	sealed, err := LockBytes(plain, Secret{Password: testPass, Keys: []*PublicKey{first.PublicKey()}})
	if err != nil {
		t.Fatal(err)
	}

	// Dual-Factor deliberately does not use the identity's X-Wing component.
	// Replacing only that unused component must not affect the result.
	outerWithOtherInner := &Identity{Outer: first.Outer, Inner: second.Inner}
	got, err := UnlockBytes(sealed, Opener{Password: testPass, Identities: []*Identity{outerWithOtherInner}})
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("correct outer key and second factor failed when X-Wing component differed: %v", err)
	}

	// The correct second factor cannot compensate for a wrong outer ML-KEM key.
	wrongOuter := &Identity{Outer: stranger.Outer, Inner: first.Inner}
	if _, err := UnlockBytes(sealed, Opener{Password: testPass, Identities: []*Identity{wrongOuter}}); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("wrong outer key with correct second factor was not rejected: %v", err)
	}

	if _, err := UnlockBytes(sealed, Opener{Identities: []*Identity{first}}); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("correct outer key without second factor was not rejected: %v", err)
	}
}

func TestDualFactorSupportsMultipleOuterRecipients(t *testing.T) {
	first, second, stranger := newID(t), newID(t), newID(t)
	plain := []byte("multiple recipients still require the same second factor")
	secret := Secret{Password: testPass, Keys: []*PublicKey{first.PublicKey(), second.PublicKey()}}
	sealed, err := LockBytes(plain, secret)
	if err != nil {
		t.Fatal(err)
	}

	for name, id := range map[string]*Identity{"first": first, "second": second} {
		t.Run(name, func(t *testing.T) {
			got, err := UnlockBytes(sealed, Opener{Password: testPass, Identities: []*Identity{id}})
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("valid recipient failed to unlock: %v", err)
			}
		})
	}
	if _, err := UnlockBytes(sealed, Opener{Password: testPass, Identities: []*Identity{stranger}}); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("unknown recipient opened dual-factor file: %v", err)
	}
	if _, err := UnlockBytes(sealed, Opener{Identities: []*Identity{first}}); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("recipient key alone opened dual-factor file: %v", err)
	}
}

func TestRequireInnerScryptRejectsInvalidRecipientProfiles(t *testing.T) {
	valid := "age-encryption.org/v1\n-> scrypt c2FsdA 18\n--- bWFj\n"
	cases := map[string]string{
		"valid single scrypt": valid,
		"no recipient":        "age-encryption.org/v1\n--- bWFj\n",
		"two scrypt recipients": "age-encryption.org/v1\n" +
			"-> scrypt c2FsdA 18\nbWFj\n-> scrypt Zm9v 18\nYmFy\n--- bWFj\n",
		"mixed scrypt and hybrid": "age-encryption.org/v1\n" +
			"-> scrypt c2FsdA 18\nbWFj\n-> mlkem768x25519 abc 1\nYmFy\n--- bWFj\n",
		"non-password recipient":  "age-encryption.org/v1\n-> mlkem768x25519 abc 1\n--- bWFj\n",
		"malformed scrypt stanza": "age-encryption.org/v1\n-> scrypt c2FsdA\n--- bWFj\n",
		"wrong age version":       "age-encryption.org/v2\n-> scrypt c2FsdA 18\n--- bWFj\n",
		"missing MAC terminator":  "age-encryption.org/v1\n-> scrypt c2FsdA 18\n",
	}

	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := requireInnerScrypt(strings.NewReader(input))
			if name != "valid single scrypt" {
				if err == nil {
					t.Fatal("invalid inner recipient profile was accepted")
				}
				return
			}
			if err != nil {
				t.Fatalf("valid single-scrypt profile rejected: %v", err)
			}
			decoded, err := io.ReadAll(got)
			if err != nil {
				t.Fatal(err)
			}
			if string(decoded) != input {
				t.Fatal("validator changed bytes in the inner age stream")
			}
		})
	}
}
