package core

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"

	"postlock/internal/plk"
)

// A Postlock key is two independent post-quantum key pairs, one per layer:
//
//	outer layer: ML-KEM-1024            (plk.KEMIdentity)
//	inner layer: X-Wing, ML-KEM-768 + X25519 (age.HybridIdentity)
//
// Breaking one of them, or both of the inner key's components, still leaves
// an attacker facing the other layer.
type Identity struct {
	Outer *plk.KEMIdentity
	Inner *age.HybridIdentity
}

// PublicKey is what people share so others can lock files for them.
type PublicKey struct {
	Outer *plk.KEMRecipient
	Inner *age.HybridRecipient
}

const (
	publicPrefix = "plk1"
	secretPrefix = "POSTLOCK-SECRET-KEY-1"
	checksumSize = 4
)

var b64 = base64.RawURLEncoding

const (
	maxPublicKeyTextBytes = 8192
	maxIdentityTextBytes  = 1 << 20
)

func checksum(prefix string, payload []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(prefix))
	_, _ = h.Write(payload)
	return h.Sum(nil)[:checksumSize]
}

// GenerateIdentity creates a new two-layer key.
func GenerateIdentity() (*Identity, error) {
	outer, err := plk.GenerateKEMIdentity()
	if err != nil {
		return nil, err
	}
	inner, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, err
	}
	return &Identity{Outer: outer, Inner: inner}, nil
}

// PublicKey returns the shareable half.
func (i *Identity) PublicKey() *PublicKey {
	return &PublicKey{Outer: i.Outer.Recipient(), Inner: i.Inner.Recipient()}
}

// Text returns the two secret key lines, as stored inside a key file.
// Temporary copies of the ML-KEM seed are cleared after encoding.
func (i *Identity) Text() string {
	seed := i.Outer.Seed()
	defer clear(seed)

	sum := checksum(secretPrefix, seed)
	payload := make([]byte, 0, len(seed)+len(sum))
	payload = append(payload, seed...)
	payload = append(payload, sum...)
	clear(sum)

	encoded := b64.EncodeToString(payload)
	clear(payload)
	return i.Inner.String() + "\n" + secretPrefix + encoded + "\n"
}

// String encodes the public key as "plk1" + base64url(ML-KEM-1024 key ||
// inner age1pq1… key || 4-byte checksum). The checksum catches incomplete
// copy-and-paste.
func (p *PublicKey) String() string {
	payload := append(bytes.Clone(p.Outer.Bytes()), p.Inner.String()...)
	return publicPrefix + b64.EncodeToString(append(payload, checksum(publicPrefix, payload)...))
}

// ParsePublicKey parses a plk1… public key.
func ParsePublicKey(s string) (*PublicKey, error) {
	s = strings.TrimSpace(s)
	if len(s) > maxPublicKeyTextBytes {
		return nil, errors.New("that public key is too large")
	}
	switch {
	case strings.HasPrefix(s, publicPrefix):
	case strings.HasPrefix(s, "age1"):
		return nil, errors.New("that's an age key, not a Postlock key; ask for their plk1… public key")
	case strings.HasPrefix(s, "ssh-"):
		return nil, errors.New("SSH keys aren't post-quantum; ask for a plk1… public key")
	case strings.HasPrefix(s, secretPrefix), strings.HasPrefix(s, "AGE-SECRET-KEY"):
		return nil, errors.New("that's a private key; never share it. Use a public key (plk1…)")
	default:
		return nil, errors.New("a Postlock public key starts with plk1")
	}
	raw, err := b64.DecodeString(s[len(publicPrefix):])
	const ekSize = 1568
	if err != nil || len(raw) < ekSize+len("age1pq1")+checksumSize {
		return nil, errors.New("that public key is incomplete or damaged; copy it again")
	}
	payload, sum := raw[:len(raw)-checksumSize], raw[len(raw)-checksumSize:]
	if !bytes.Equal(sum, checksum(publicPrefix, payload)) {
		return nil, errors.New("that public key is incomplete or damaged; copy it again")
	}
	outer, err := plk.NewKEMRecipient(payload[:ekSize])
	if err != nil {
		return nil, errors.New("that public key is damaged")
	}
	inner, err := age.ParseHybridRecipient(string(payload[ekSize:]))
	if err != nil {
		return nil, errors.New("that public key is damaged")
	}
	return &PublicKey{Outer: outer, Inner: inner}, nil
}

// ParseIdentityText reads the two secret key lines from a key file's text.
func ParseIdentityText(text string) (*Identity, error) {
	if len(text) > maxIdentityTextBytes {
		return nil, errors.New("the key file is too large")
	}
	var outer *plk.KEMIdentity
	var inner *age.HybridIdentity
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, secretPrefix):
			if outer != nil {
				return nil, errors.New("the key file contains more than one key")
			}
			raw, err := b64.DecodeString(line[len(secretPrefix):])
			if err != nil {
				return nil, errors.New("the key file is damaged")
			}
			defer clear(raw)
			if len(raw) != 64+checksumSize || !bytes.Equal(raw[64:], checksum(secretPrefix, raw[:64])) {
				return nil, errors.New("the key file is damaged")
			}
			if outer, err = plk.NewKEMIdentity(raw[:64]); err != nil {
				return nil, errors.New("the key file is damaged")
			}
		case strings.HasPrefix(line, "AGE-SECRET-KEY-PQ-1"):
			if inner != nil {
				return nil, errors.New("the key file contains more than one key")
			}
			id, err := age.ParseHybridIdentity(line)
			if err != nil {
				return nil, errors.New("the key file is damaged")
			}
			inner = id
		case strings.HasPrefix(line, "AGE-SECRET-KEY-1"):
			return nil, errors.New("that's a classic age key, not a Postlock key")
		}
	}
	if outer == nil || inner == nil {
		return nil, errors.New("no Postlock key found in that file (it needs both POSTLOCK-SECRET-KEY-1 and AGE-SECRET-KEY-PQ-1 lines)")
	}
	return &Identity{Outer: outer, Inner: inner}, nil
}

// Secret is how something gets locked: a password, or one or more public keys.
type Secret struct {
	Password string
	Keys     []*PublicKey
}

// KDF costs. Tests lower them; the app always uses the defaults.
var (
	argonMemKiB  uint32 = plk.DefaultArgonMemoryKiB
	argonTime    uint8  = plk.DefaultArgonTime
	argonThreads uint8  = plk.DefaultArgonThreads
	scryptLogN          = 18
)

// layers returns the recipients for the outer and inner layer. Each layer
// gets its own independent key material.
func (s Secret) layers() ([]plk.Recipient, []age.Recipient, error) {
	if s.Password != "" {
		if err := CheckPassword(s.Password); err != nil {
			return nil, nil, err
		}
		inner, err := age.NewScryptRecipient(s.Password)
		if err != nil {
			return nil, nil, err
		}
		inner.SetWorkFactor(scryptLogN)
		if len(s.Keys) > 0 {
			if len(s.Keys) > plk.MaxRecipients {
				return nil, nil, fmt.Errorf("at most %d public keys per file", plk.MaxRecipients)
			}
			outer := make([]plk.Recipient, 0, len(s.Keys))
			for _, k := range s.Keys {
				if k == nil || k.Outer == nil {
					return nil, nil, errors.New("invalid Postlock public key")
				}
				outer = append(outer, k.Outer)
			}
			return outer, []age.Recipient{inner}, nil
		}
		outer := plk.NewPasswordRecipient(s.Password)
		outer.SetParams(argonMemKiB, argonTime, argonThreads)
		return []plk.Recipient{outer}, []age.Recipient{inner}, nil
	}
	if len(s.Keys) > 0 {
		if len(s.Keys) > plk.MaxRecipients {
			return nil, nil, fmt.Errorf("at most %d public keys per file", plk.MaxRecipients)
		}
		outer := make([]plk.Recipient, 0, len(s.Keys))
		inner := make([]age.Recipient, 0, len(s.Keys))
		for _, k := range s.Keys {
			if k == nil || k.Outer == nil || k.Inner == nil {
				return nil, nil, errors.New("invalid Postlock public key")
			}
			outer = append(outer, k.Outer)
			inner = append(inner, k.Inner)
		}
		return outer, inner, nil
	}
	return nil, nil, errors.New("no password or key given")
}

// Opener holds what's available to unlock files.
type Opener struct {
	Password   string
	Identities []*Identity
}

func (o Opener) layers() ([]plk.Identity, []age.Identity, error) {
	var outer []plk.Identity
	var inner []age.Identity
	for _, id := range o.Identities {
		outer = append(outer, id.Outer)
		inner = append(inner, id.Inner)
	}
	if o.Password != "" {
		outer = append(outer, plk.NewPasswordIdentity(o.Password))
		sid, err := age.NewScryptIdentity(o.Password)
		if err != nil {
			return nil, nil, err
		}
		sid.SetMaxWorkFactor(18)
		inner = append(inner, sid)
	}
	if len(outer) == 0 {
		return nil, nil, errors.New("no password or key given")
	}
	return outer, inner, nil
}

// closeOnEOFReader keeps the outer PLK reader's plaintext buffers from
// surviving after the inner age stream is consumed or abandoned.
type closeOnEOFReader struct {
	r        io.Reader
	closer   io.Closer
	closed   bool
	terminal error
}

func (r *closeOnEOFReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.closed {
		if r.terminal != nil {
			return 0, r.terminal
		}
		return 0, io.ErrClosedPipe
	}
	n, err := r.r.Read(p)
	if err != nil {
		r.terminal = err
		_ = r.Close()
	}
	return n, err
}

func (r *closeOnEOFReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	r.r = nil
	closer := r.closer
	r.closer = nil
	if closer != nil {
		return closer.Close()
	}
	return nil
}

// openLayers peels both layers off r and returns the plaintext reader.
func openLayers(r io.Reader, o Opener) (io.Reader, error) {
	outerIDs, innerIDs, err := o.layers()
	if err != nil {
		return nil, err
	}
	src, err := maybeUnarmor(r)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(src, 64*1024)
	start, _ := br.Peek(10)
	dual := len(start) == 10 && string(start[:8]) == plk.Magic && start[9] == byte(plk.KindDual)
	outer, err := plk.Decrypt(br, outerIDs...)
	switch {
	case errors.Is(err, plk.ErrWrongSecret):
		return nil, ErrWrongSecret
	case errors.Is(err, plk.ErrNotPostlock):
		return nil, ErrNotLocked
	case err != nil:
		return nil, err
	}

	outerCloser, _ := outer.(io.Closer)
	keepOuterOpen := false
	defer func() {
		if !keepOuterOpen && outerCloser != nil {
			_ = outerCloser.Close()
		}
	}()
	// Make sure the PLK reader is closed even when age stops on an error.
	if outerCloser != nil {
		outer = &closeOnEOFReader{r: outer, closer: outerCloser}
	}

	if dual {
		outer, err = requireInnerScrypt(outer)
		if err != nil {
			return nil, err
		}
	}
	inner, err := age.Decrypt(outer, innerIDs...)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) {
			return nil, ErrWrongSecret
		}
		return nil, fmt.Errorf("inner layer: %w", err)
	}

	keepOuterOpen = true
	if outerCloser != nil {
		return &closeOnEOFReader{r: inner, closer: outerCloser}, nil
	}
	return inner, nil
}

// maybeUnarmor returns r unchanged for binary files and decodes armored text.
func maybeUnarmor(r io.Reader) (io.Reader, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	head, _ := br.Peek(256)
	if !plk.IsArmored(head) {
		return br, nil
	}
	text, err := io.ReadAll(io.LimitReader(br, plk.MaxArmored+1))
	if err != nil {
		return nil, err
	}
	data, err := plk.Unarmor(string(text))
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(data), nil
}

// LockBytes locks a small in-memory value (both layers).
func LockBytes(data []byte, s Secret) ([]byte, error) {
	outerRs, innerRs, err := s.layers()
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	var ow io.WriteCloser
	var fk []byte
	if s.Password != "" && len(s.Keys) > 0 {
		ow, fk, err = plk.EncryptDual(&buf, outerRs...)
	} else {
		ow, fk, err = plk.Encrypt(&buf, outerRs...)
	}
	if err != nil {
		return nil, err
	}
	clear(fk)
	iw, err := age.Encrypt(ow, innerRs...)
	if err != nil {
		return nil, err
	}
	if _, err := iw.Write(data); err != nil {
		return nil, err
	}
	if err := iw.Close(); err != nil {
		return nil, err
	}
	if err := ow.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// UnlockBytes opens a small in-memory value (binary or armored).
func UnlockBytes(data []byte, o Opener) ([]byte, error) {
	r, err := openLayers(bytes.NewReader(data), o)
	if err != nil {
		return nil, err
	}
	if closer, ok := r.(io.Closer); ok {
		defer closer.Close()
	}
	return io.ReadAll(r)
}

const maxInnerAgeHeaderBytes = 1 << 20

func readBoundedLine(r *bufio.Reader, remaining int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > remaining {
			return nil, errors.New("dual-factor inner header is too large")
		}
		line = append(line, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return nil, err
		}
		return line, nil
	}
}

func requireInnerScrypt(r io.Reader) (io.Reader, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	var header bytes.Buffer
	line, err := readBoundedLine(br, maxInnerAgeHeaderBytes)
	if err != nil || string(line) != "age-encryption.org/v1\n" {
		return nil, errors.New("dual-factor file has an invalid inner header")
	}
	header.Write(line)
	total := len(line)
	stanzas := 0
	for {
		line, err = readBoundedLine(br, maxInnerAgeHeaderBytes-total)
		if err != nil {
			return nil, errors.New("dual-factor inner header is incomplete or too large")
		}
		total += len(line)
		header.Write(line)
		trimmed := strings.TrimSpace(string(line))
		if strings.HasPrefix(trimmed, "--- ") {
			break
		}
		if strings.HasPrefix(trimmed, "-> ") {
			fields := strings.Fields(trimmed)
			if len(fields) != 4 || fields[1] != "scrypt" {
				return nil, errors.New("dual-factor file must use a password-protected inner age layer")
			}
			stanzas++
		}
	}
	if stanzas != 1 {
		return nil, errors.New("dual-factor file must contain exactly one inner scrypt recipient")
	}
	return io.MultiReader(bytes.NewReader(header.Bytes()), br), nil
}
