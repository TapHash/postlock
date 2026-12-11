package plk

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type shortChunkWriter struct {
	dst *bytes.Buffer
	max int
}

func (w shortChunkWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		p = p[:w.max]
	}
	return w.dst.Write(p)
}

type failAfterWriter struct {
	remaining int
	err       error
}

func (w *failAfterWriter) Write(p []byte) (int, error) {
	if w.remaining <= 0 {
		return 0, w.err
	}
	if len(p) > w.remaining {
		p = p[:w.remaining]
	}
	n := len(p)
	w.remaining -= n
	return n, nil
}

func TestWriterHandlesShortWrites(t *testing.T) {
	plain := bytes.Repeat([]byte("short-write-test-"), 9000)
	key := bytes.Repeat([]byte{0x5a}, 32)
	readKey := bytes.Clone(key)
	var ciphertext bytes.Buffer

	w := newWriter(shortChunkWriter{dst: &ciphertext, max: 7}, key)
	if !bytes.Equal(key, make([]byte, len(key))) {
		t.Fatal("writer did not clear the supplied payload key")
	}
	if n, err := w.Write(plain); err != nil || n != len(plain) {
		t.Fatalf("Write() = %d, %v; want %d, nil", n, err, len(plain))
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	r := newReader(bytes.NewReader(ciphertext.Bytes()), readKey)
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read ciphertext written through short writer: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("short-write output did not round-trip")
	}
}

func TestWriterClearsBufferedPlaintextAfterDestinationFailure(t *testing.T) {
	sinkErr := errors.New("simulated destination failure")
	dst := &failAfterWriter{remaining: 9, err: sinkErr}
	key := bytes.Repeat([]byte{0xa5}, 32)
	w := newWriter(dst, key)
	backing := w.buf[:cap(w.buf)]
	plain := bytes.Repeat([]byte{0x42}, ChunkSize+1)

	n, err := w.Write(plain)
	if !errors.Is(err, sinkErr) {
		t.Fatalf("Write() error = %v, want %v", err, sinkErr)
	}
	if n != ChunkSize {
		t.Fatalf("Write() consumed %d bytes, want %d before the failed flush", n, ChunkSize)
	}
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("plaintext remained in writer buffer at offset %d", i)
		}
	}
	if w.buf != nil || w.out != nil || w.aead != nil || w.dst != nil {
		t.Fatal("writer retained buffers or destination references after failure")
	}
	if n, err := w.Write([]byte("more")); n != 0 || !errors.Is(err, sinkErr) {
		t.Fatalf("Write after failure = %d, %v; want 0 and original error", n, err)
	}
	if err := w.Close(); !errors.Is(err, sinkErr) {
		t.Fatalf("Close after failure = %v; want original error", err)
	}
}

func TestReaderZeroLengthReadDoesNotConsumeAndClearsPlaintext(t *testing.T) {
	plain := []byte("decrypted bytes must not stay buffered")
	key := bytes.Repeat([]byte{0x3c}, 32)
	readKey := bytes.Clone(key)
	var ciphertext bytes.Buffer

	w := newWriter(&ciphertext, key)
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	src := bytes.NewReader(ciphertext.Bytes())
	r := newReader(src, readKey)
	if n, err := r.Read(nil); n != 0 || err != nil {
		t.Fatalf("zero-length Read() = %d, %v; want 0, nil", n, err)
	}
	if src.Len() != ciphertext.Len() {
		t.Fatal("zero-length Read consumed encrypted input")
	}

	out := make([]byte, len(plain))
	if n, err := r.Read(out); err != nil || n != len(plain) {
		t.Fatalf("Read() = %d, %v; want %d, nil", n, err, len(plain))
	}
	if !bytes.Equal(out, plain) {
		t.Fatal("decrypted plaintext changed")
	}
	if cap(r.plain) == 0 {
		t.Fatal("reader did not retain a reusable plaintext buffer")
	}
	for i, b := range r.plain[:cap(r.plain)] {
		if b != 0 {
			t.Fatalf("consumed plaintext remained buffered at offset %d", i)
		}
	}
	if n, err := r.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("Read after final chunk = %d, %v; want 0, EOF", n, err)
	}
	if r.plain != nil || r.enc != nil || r.aead != nil || r.src != nil {
		t.Fatal("reader retained sensitive state after EOF")
	}
}
