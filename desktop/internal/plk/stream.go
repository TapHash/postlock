package plk

import (
	"crypto/cipher"
	"errors"
	"io"
)

// ChunkSize is the plaintext size of every chunk except the last.
const ChunkSize = 64 * 1024

const (
	tagSize     = 16
	encChunk    = ChunkSize + tagSize
	lastFlagOff = 11
)

// The STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizár): the nonce is
// an 11-byte big-endian chunk counter followed by a byte that is 1 only for
// the final chunk. Reordering, dropping or truncating chunks makes
// authentication fail. Same layout as age's payload, with AES-256-GCM.
type nonce [12]byte

func (n *nonce) setLast() { n[lastFlagOff] = 1 }

func (n *nonce) increment() error {
	for i := lastFlagOff - 1; i >= 0; i-- {
		n[i]++
		if n[i] != 0 {
			return nil
		}
	}
	return errors.New("plk: file too large")
}

type writer struct {
	dst   io.Writer
	aead  cipher.AEAD
	n     nonce
	buf   []byte
	out   []byte
	err   error
	close bool
}

func newWriter(dst io.Writer, key []byte) *writer {
	a := aeadFor(key)
	clear(key)
	return &writer{dst: dst, aead: a, buf: make([]byte, 0, ChunkSize), out: make([]byte, 0, encChunk)}
}

func (w *writer) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if w.close {
		return 0, errors.New("plk: write after close")
	}
	total := len(p)
	for len(p) > 0 {
		// Only flush a full chunk once more data arrives, so the final chunk
		// (which carries the "last" flag) is never written early.
		if len(w.buf) == ChunkSize {
			if err := w.flush(false); err != nil {
				consumed := total - len(p)
				w.err = err
				w.clearBuffers()
				return consumed, err
			}
		}
		n := copy(w.buf[len(w.buf):ChunkSize], p)
		w.buf = w.buf[:len(w.buf)+n]
		p = p[n:]
	}
	return total, nil
}

// clearBuffers removes buffered plaintext and releases references to the
// chunk buffers. It is called on successful close and every write failure.
func (w *writer) clearBuffers() {
	clear(w.buf[:cap(w.buf)])
	clear(w.out[:cap(w.out)])
	w.buf = nil
	w.out = nil
	w.aead = nil
	w.dst = nil
}

// writeFull handles legal short writes and rejects a writer that makes no
// progress, so a partially written encrypted chunk is never treated as done.
func writeFull(dst io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := dst.Write(p)
		if n < 0 || n > len(p) {
			return errors.New("plk: destination returned an invalid write count")
		}
		p = p[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (w *writer) flush(last bool) error {
	n := w.n
	if last {
		n.setLast()
	}
	w.out = w.aead.Seal(w.out[:0], n[:], w.buf, nil)
	if err := writeFull(w.dst, w.out); err != nil {
		clear(w.buf)
		w.buf = w.buf[:0]
		return err
	}
	clear(w.buf)
	w.buf = w.buf[:0]
	return w.n.increment()
}

// Close writes the final chunk. It doesn't close the underlying writer.
func (w *writer) Close() error {
	if w.err != nil {
		w.clearBuffers()
		return w.err
	}
	if w.close {
		return nil
	}
	w.close = true
	err := w.flush(true)
	w.clearBuffers()
	if err != nil {
		w.err = err
	}
	return err
}

type reader struct {
	src   io.Reader
	aead  cipher.AEAD
	n     nonce
	enc   []byte
	plain []byte
	pos   int
	done  bool
	err   error
	first bool
}

func newReader(src io.Reader, key []byte) *reader {
	a := aeadFor(key)
	clear(key)
	return &reader{src: src, aead: a, enc: make([]byte, encChunk+1), first: true}
}

func (r *reader) clearBuffers() {
	clear(r.plain[:cap(r.plain)])
	clear(r.enc[:cap(r.enc)])
	r.plain = nil
	r.enc = nil
	r.aead = nil
	r.src = nil
	r.pos = 0
}

// Close discards any plaintext that has not yet been read.
func (r *reader) Close() error {
	if !r.done && r.err == nil {
		r.err = io.ErrClosedPipe
	}
	r.clearBuffers()
	return nil
}

func (r *reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for r.pos == len(r.plain) {
		if r.err != nil {
			err := r.err
			r.clearBuffers()
			return 0, err
		}
		if r.done {
			r.clearBuffers()
			return 0, io.EOF
		}
		if err := r.next(); err != nil {
			r.err = err
			r.clearBuffers()
			return 0, err
		}
	}
	n := copy(p, r.plain[r.pos:])
	r.pos += n
	if r.pos == len(r.plain) {
		// Once the caller has received a full authenticated chunk, no further
		// operation needs the plaintext retained in the reader's backing array.
		clear(r.plain)
		r.plain = r.plain[:0]
		r.pos = 0
	}
	return n, nil
}

// next reads one encrypted chunk plus one look-ahead byte to learn whether
// it is the last one.
func (r *reader) next() error {
	// r.enc[0] may hold the look-ahead byte from the previous chunk.
	have := 0
	if !r.first {
		have = 1
	}
	r.first = false
	n, err := io.ReadFull(r.src, r.enc[have:encChunk+1])
	n += have
	switch {
	case err == nil:
		// A full chunk and at least one more byte: not the last chunk.
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		r.done = true
	default:
		return err
	}
	chunk := r.enc[:min(n, encChunk)]
	if r.done {
		if len(chunk) < tagSize {
			return errors.New("plk: the file is truncated")
		}
		if len(chunk) == tagSize && !r.isFirstChunk() {
			return errors.New("plk: unexpected empty final chunk")
		}
	}
	nc := r.n
	if r.done {
		nc.setLast()
	}
	plain, err := r.aead.Open(r.plain[:0], nc[:], chunk, nil)
	if err != nil {
		if r.done {
			return errors.New("plk: the file is damaged, truncated or was modified")
		}
		return errors.New("plk: the file is damaged or was modified")
	}
	r.plain, r.pos = plain, 0
	if !r.done {
		r.enc[0] = r.enc[encChunk] // carry the look-ahead byte
		if err := r.n.increment(); err != nil {
			return err
		}
	}
	return nil
}

func (r *reader) isFirstChunk() bool {
	var zero nonce
	return r.n == zero
}
