// Package plk implements Postlock's outer encryption layer, format "PLK1".
//
// A Postlock file is two independent encryption layers:
//
//	PLK1( age( your data ) )
//
// The inner layer is a standard age v1 file (X-Wing = ML-KEM-768 + X25519,
// or scrypt). This package is the outer layer. It uses different algorithms
// and fully independent keys, so an attacker has to break both layers:
//
//   - keys:      ML-KEM-1024 (FIPS 203, NIST category 5), pure post-quantum
//   - passwords: Argon2id (RFC 9106), 256 MiB, 3 passes, 4 lanes
//   - file key:  256 bits, fresh per file
//   - payload:   AES-256-GCM in 64 KiB chunks (STREAM construction)
//   - KDF/MAC:   HKDF-SHA-512 and HMAC-SHA-512
//
// The structure deliberately mirrors age's well-analyzed design (random file
// key, wrapped per recipient, header MAC, chunked STREAM payload) with
// different primitives. Everything is built from Go's standard library
// (crypto/mlkem, crypto/aes, crypto/cipher, crypto/hkdf, crypto/hmac) plus
// golang.org/x/crypto/argon2. See docs/FORMAT.md for the byte-level spec.
package plk

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	Magic   = "POSTLOCK"
	version = 1

	kindPassword = 1
	kindKeys     = 2
	kindDual     = 3

	fileKeySize   = 32
	saltSize      = 32
	wrappedSize   = fileKeySize + 16 // AES-256-GCM tag
	macSize       = 32
	MaxRecipients = 16

	// Argon2id defaults (RFC 9106 style; about 1 s natively, 2 s in a browser).
	DefaultArgonMemoryKiB = 256 * 1024
	DefaultArgonTime      = 3
	DefaultArgonThreads   = 4

	// Limits accepted when reading, so a hostile file can't exhaust memory.
	maxArgonMemoryKiB = DefaultArgonMemoryKiB
	maxArgonTime      = DefaultArgonTime
	maxArgonThreads   = DefaultArgonThreads

	labelHeader  = "postlock/v1 header"
	labelPayload = "postlock/v1 payload"
	labelKEM     = "postlock/v1 mlkem1024"
)

var (
	// ErrWrongSecret means no supplied password or key opens the file.
	ErrWrongSecret = errors.New("plk: wrong password or key")
	// ErrNotPostlock means the data doesn't start with a Postlock header.
	ErrNotPostlock = errors.New("plk: not a Postlock file")
)

// Kind tells which secret a file needs.
type Kind int

const (
	KindPassword Kind = kindPassword
	KindKeys     Kind = kindKeys
	KindDual     Kind = kindDual
)

// ---- recipients and identities ----------------------------------------------

// A Recipient is someone (or a password) a file is locked for.
type Recipient interface{ isRecipient() }

// An Identity can unlock files.
type Identity interface {
	unwrap(h *header) ([]byte, error)
}

// PasswordRecipient locks with a password via Argon2id.
type PasswordRecipient struct {
	password      []byte
	memKiB        uint32
	time, threads uint8
}

func (*PasswordRecipient) isRecipient() {}

// NewPasswordRecipient uses the default Argon2id parameters.
func NewPasswordRecipient(password string) *PasswordRecipient {
	return &PasswordRecipient{[]byte(password), DefaultArgonMemoryKiB, DefaultArgonTime, DefaultArgonThreads}
}

// SetParams overrides Argon2id parameters (tests use small values).
func (r *PasswordRecipient) SetParams(memKiB uint32, time, threads uint8) {
	r.memKiB, r.time, r.threads = memKiB, time, threads
}

// PasswordIdentity unlocks password files.
type PasswordIdentity struct{ password []byte }

func NewPasswordIdentity(password string) *PasswordIdentity {
	return &PasswordIdentity{[]byte(password)}
}

// KEMRecipient locks to an ML-KEM-1024 public (encapsulation) key.
type KEMRecipient struct{ ek *mlkem.EncapsulationKey1024 }

func (*KEMRecipient) isRecipient() {}

// NewKEMRecipient parses a 1568-byte ML-KEM-1024 encapsulation key.
func NewKEMRecipient(ek []byte) (*KEMRecipient, error) {
	k, err := mlkem.NewEncapsulationKey1024(ek)
	if err != nil {
		return nil, fmt.Errorf("plk: invalid ML-KEM-1024 public key: %w", err)
	}
	return &KEMRecipient{k}, nil
}

// Bytes returns the encoded encapsulation key.
func (r *KEMRecipient) Bytes() []byte { return r.ek.Bytes() }

// KEMIdentity holds an ML-KEM-1024 private (decapsulation) key.
type KEMIdentity struct{ dk *mlkem.DecapsulationKey1024 }

// GenerateKEMIdentity makes a new random key pair.
func GenerateKEMIdentity() (*KEMIdentity, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	return &KEMIdentity{dk}, nil
}

// NewKEMIdentity restores a key from its 64-byte seed.
func NewKEMIdentity(seed []byte) (*KEMIdentity, error) {
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, fmt.Errorf("plk: invalid ML-KEM-1024 seed: %w", err)
	}
	return &KEMIdentity{dk}, nil
}

// Seed returns the 64-byte seed (d || z) the key is derived from.
func (i *KEMIdentity) Seed() []byte { return i.dk.Bytes() }

// Recipient returns the matching public key.
func (i *KEMIdentity) Recipient() *KEMRecipient { return &KEMRecipient{i.dk.EncapsulationKey()} }

// FileKeyIdentity unlocks with a known file key. Postlock uses it to verify
// a file right after writing it, without needing the password again.
type FileKeyIdentity []byte

// ---- header -------------------------------------------------------------------

type stanza struct {
	ct      []byte // ML-KEM-1024 ciphertext
	wrapped []byte
}

type header struct {
	kind byte
	// password
	memKiB        uint32
	time, threads uint8
	salt          []byte
	wrapped       []byte
	// keys
	stanzas []stanza

	raw []byte // every header byte before the MAC
	mac []byte
}

func aeadFor(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // key is always 32 bytes
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm
}

var zeroNonce = make([]byte, 12)

// Wrapping keys are single-use (fresh salt or fresh encapsulation per file),
// so a zero nonce is safe here.
func wrap(kek, fileKey, aad []byte) []byte { return aeadFor(kek).Seal(nil, zeroNonce, fileKey, aad) }

func unwrapKey(kek, wrapped, aad []byte) ([]byte, error) {
	return aeadFor(kek).Open(nil, zeroNonce, wrapped, aad)
}

func passwordKEK(password, salt []byte, memKiB uint32, time, threads uint8) []byte {
	return argon2.IDKey(password, salt, uint32(time), memKiB, threads, 32)
}

func kemKEK(sharedKey []byte) []byte {
	k, err := hkdf.Key(sha512.New, sharedKey, nil, labelKEM, 32)
	if err != nil {
		panic(err)
	}
	return k
}

func headerMAC(fileKey, raw []byte) []byte {
	key, err := hkdf.Key(sha512.New, fileKey, nil, labelHeader, 32)
	if err != nil {
		panic(err)
	}
	defer clear(key)
	m := hmac.New(sha512.New, key)
	m.Write(raw)
	return m.Sum(nil)[:macSize]
}

func (h *header) marshalRaw() []byte {
	var b bytes.Buffer
	b.WriteString(Magic)
	b.WriteByte(version)
	b.WriteByte(h.kind)
	switch h.kind {
	case kindPassword:
		binary.Write(&b, binary.BigEndian, h.memKiB)
		b.WriteByte(h.time)
		b.WriteByte(h.threads)
		b.Write(h.salt)
	case kindKeys, kindDual:
		b.WriteByte(byte(len(h.stanzas)))
	}
	return b.Bytes()
}

// passwordAAD covers magic, version, kind, Argon2 parameters and salt, so
// none of them can be changed without the wrap failing.
func (h *header) passwordAAD() []byte { return h.marshalRaw() }

// kemAAD binds each wrapped key to the header prefix and its own ciphertext.
func (h *header) kemAAD(ct []byte) []byte {
	return append(h.marshalRaw(), ct...)
}

func readHeader(r io.Reader) (*header, error) {
	var start [10]byte
	if _, err := io.ReadFull(r, start[:]); err != nil {
		return nil, ErrNotPostlock
	}
	if string(start[:8]) != Magic {
		return nil, ErrNotPostlock
	}
	if start[8] != version {
		return nil, fmt.Errorf("plk: unsupported format version %d (update Postlock)", start[8])
	}
	h := &header{kind: start[9]}
	switch h.kind {
	case kindPassword:
		var p [6]byte
		if _, err := io.ReadFull(r, p[:]); err != nil {
			return nil, errors.New("plk: truncated header")
		}
		h.memKiB = binary.BigEndian.Uint32(p[:4])
		h.time, h.threads = p[4], p[5]
		if h.threads < 1 || h.threads > maxArgonThreads || h.time < 1 || h.time > maxArgonTime ||
			h.memKiB < 8*uint32(h.threads) || h.memKiB > maxArgonMemoryKiB {
			return nil, errors.New("plk: password parameters out of range")
		}
		h.salt = make([]byte, saltSize)
		h.wrapped = make([]byte, wrappedSize)
		if _, err := io.ReadFull(r, h.salt); err != nil {
			return nil, errors.New("plk: truncated header")
		}
		if _, err := io.ReadFull(r, h.wrapped); err != nil {
			return nil, errors.New("plk: truncated header")
		}
	case kindKeys, kindDual:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return nil, errors.New("plk: truncated header")
		}
		if n[0] < 1 || n[0] > MaxRecipients {
			return nil, errors.New("plk: invalid recipient count")
		}
		for i := 0; i < int(n[0]); i++ {
			s := stanza{make([]byte, mlkem.CiphertextSize1024), make([]byte, wrappedSize)}
			if _, err := io.ReadFull(r, s.ct); err != nil {
				return nil, errors.New("plk: truncated header")
			}
			if _, err := io.ReadFull(r, s.wrapped); err != nil {
				return nil, errors.New("plk: truncated header")
			}
			h.stanzas = append(h.stanzas, s)
		}
	default:
		return nil, fmt.Errorf("plk: unknown header kind %d", h.kind)
	}
	h.raw = h.marshalRaw()
	for _, s := range h.stanzas {
		h.raw = append(h.raw, s.ct...)
		h.raw = append(h.raw, s.wrapped...)
	}
	if h.kind == kindPassword {
		h.raw = append(h.raw, h.wrapped...)
	}
	h.mac = make([]byte, macSize)
	if _, err := io.ReadFull(r, h.mac); err != nil {
		return nil, errors.New("plk: truncated header")
	}
	return h, nil
}

func (i *PasswordIdentity) unwrap(h *header) ([]byte, error) {
	if h.kind != kindPassword {
		return nil, ErrWrongSecret
	}
	kek := passwordKEK(i.password, h.salt, h.memKiB, h.time, h.threads)
	defer clear(kek)
	fk, err := unwrapKey(kek, h.wrapped, h.passwordAAD())
	if err != nil {
		return nil, ErrWrongSecret
	}
	return fk, nil
}

func (i *KEMIdentity) unwrap(h *header) ([]byte, error) {
	if h.kind != kindKeys && h.kind != kindDual {
		return nil, ErrWrongSecret
	}
	aadPrefix := h.marshalRaw()
	for _, s := range h.stanzas {
		ss, err := i.dk.Decapsulate(s.ct)
		if err != nil {
			continue
		}
		kek := kemKEK(ss)
		clear(ss)
		fk, err := unwrapKey(kek, s.wrapped, append(bytes.Clone(aadPrefix), s.ct...))
		clear(kek)
		if err == nil {
			return fk, nil
		}
	}
	return nil, ErrWrongSecret
}

func (k FileKeyIdentity) unwrap(*header) ([]byte, error) {
	if len(k) != fileKeySize {
		return nil, ErrWrongSecret
	}
	return bytes.Clone(k), nil
}

// ---- encrypt / decrypt -----------------------------------------------------------

// Encrypt writes a header to dst and returns a writer for the payload. The
// caller must Close it. fileKey is returned only so the caller can verify
// the output (see FileKeyIdentity); clear it when done.
func Encrypt(dst io.Writer, recipients ...Recipient) (io.WriteCloser, []byte, error) {
	return encrypt(dst, false, recipients...)
}

func EncryptDual(dst io.Writer, recipients ...Recipient) (io.WriteCloser, []byte, error) {
	return encrypt(dst, true, recipients...)
}

func encrypt(dst io.Writer, dual bool, recipients ...Recipient) (w io.WriteCloser, fileKey []byte, err error) {
	if len(recipients) == 0 {
		return nil, nil, errors.New("plk: no recipients")
	}

	// Keep the generated key local until the header and writer are ready.
	// Every error path before the successful return must wipe this buffer.
	fk := make([]byte, fileKeySize)
	if _, err := rand.Read(fk); err != nil {
		return nil, nil, fmt.Errorf("plk: generate file key: %w", err)
	}
	keepFileKey := false
	defer func() {
		if !keepFileKey {
			clear(fk)
		}
	}()

	h := &header{}
	switch r := recipients[0].(type) {
	case *PasswordRecipient:
		if dual {
			return nil, nil, errors.New("plk: dual-factor encryption requires key recipients")
		}
		if len(recipients) != 1 {
			return nil, nil, errors.New("plk: a password can't be combined with other recipients")
		}
		if r.threads < 1 || r.threads > maxArgonThreads || r.time < 1 || r.time > maxArgonTime ||
			r.memKiB < 8*uint32(r.threads) || r.memKiB > maxArgonMemoryKiB {
			return nil, nil, errors.New("plk: invalid Argon2id parameters")
		}
		h.kind = kindPassword
		h.memKiB, h.time, h.threads = r.memKiB, r.time, r.threads
		h.salt = make([]byte, saltSize)
		if _, err := rand.Read(h.salt); err != nil {
			return nil, nil, fmt.Errorf("plk: generate password salt: %w", err)
		}
		kek := passwordKEK(r.password, h.salt, h.memKiB, h.time, h.threads)
		h.wrapped = wrap(kek, fk, h.passwordAAD())
		clear(kek)
	case *KEMRecipient:
		if len(recipients) > MaxRecipients {
			return nil, nil, fmt.Errorf("plk: at most %d recipients", MaxRecipients)
		}
		h.kind = kindKeys
		if dual {
			h.kind = kindDual
		}
		h.stanzas = make([]stanza, len(recipients))
		prefix := h.marshalRaw() // includes the recipient count
		for i, rr := range recipients {
			kr, ok := rr.(*KEMRecipient)
			if !ok {
				return nil, nil, errors.New("plk: a password can't be combined with other recipients")
			}
			ss, ct := kr.ek.Encapsulate()
			kek := kemKEK(ss)
			clear(ss)
			h.stanzas[i] = stanza{ct: ct, wrapped: wrap(kek, fk, append(bytes.Clone(prefix), ct...))}
			clear(kek)
		}
	default:
		return nil, nil, errors.New("plk: unknown recipient type")
	}

	raw := h.marshalRaw()
	for _, s := range h.stanzas {
		raw = append(raw, s.ct...)
		raw = append(raw, s.wrapped...)
	}
	if h.kind == kindPassword {
		raw = append(raw, h.wrapped...)
	}
	raw = append(raw, headerMAC(fk, raw)...)
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, fmt.Errorf("plk: generate payload salt: %w", err)
	}
	raw = append(raw, salt...)
	if _, err := dst.Write(raw); err != nil {
		return nil, nil, err
	}
	payloadKey, err := hkdf.Key(sha512.New, fk, salt, labelPayload, 32)
	if err != nil {
		return nil, nil, err
	}
	writer := newWriter(dst, payloadKey)
	keepFileKey = true
	return writer, fk, nil
}

// Decrypt reads the header, finds the file key with one of the identities,
// checks the header MAC, and returns a reader for the payload. The reader
// returns an error (never unauthenticated data) if anything was changed,
// cut or reordered.
func Decrypt(src io.Reader, identities ...Identity) (io.Reader, error) {
	h, err := readHeader(src)
	if err != nil {
		return nil, err
	}
	var fileKey []byte
	for _, id := range identities {
		if fk, err := id.unwrap(h); err == nil {
			fileKey = fk
			break
		}
	}
	if fileKey == nil {
		return nil, ErrWrongSecret
	}
	defer clear(fileKey)
	if subtle.ConstantTimeCompare(headerMAC(fileKey, h.raw), h.mac) != 1 {
		return nil, errors.New("plk: the header was modified")
	}
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(src, salt); err != nil {
		return nil, errors.New("plk: truncated file")
	}
	payloadKey, err := hkdf.Key(sha512.New, fileKey, salt, labelPayload, 32)
	if err != nil {
		return nil, err
	}
	return newReader(src, payloadKey), nil
}

// Inspect reads just enough of a header to say what's needed to unlock it.
func Inspect(r io.Reader) (Kind, error) {
	h, err := readHeader(r)
	if err != nil {
		return 0, err
	}
	return Kind(h.kind), nil
}
