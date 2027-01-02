// Package attachment encrypts photos and files for protocol v2
// (api/v2/PROTOCOL.md §10.1).
//
// A file is encrypted once, under a key of its own, in pieces of 64 KiB, and
// padded so that the server learns only a coarse size. The construction is
// STREAM with the chunk size and nonce layout of the age file format.
//
// Both directions are streaming: memory use does not depend on the file size.
// The server uses only the size functions.
package attachment

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"math/bits"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

const (
	// KeySize is the size of an attachment key.
	KeySize = 32
	// DigestSize is the size of the SHA-256 digest of an object.
	DigestSize = sha256.Size
	// PartSize is att_part_bytes: how an object is cut for upload.
	PartSize = 512 << 10
	// MaxObjectSize is att_max_bytes: the largest encrypted object.
	MaxObjectSize = 100 << 20

	chunkSize  = 64 << 10
	tagSize    = chacha20poly1305.Overhead
	sealedSize = chunkSize + tagSize
	lengthSize = 8
	minPadded  = 32 << 10
)

var (
	// ErrTooLarge means that the file does not fit into MaxObjectSize.
	ErrTooLarge = errors.New("attachment: file is too large")
	// ErrCorrupt means that an object is not the one its pointer describes:
	// a tag, the digest, the length or the padding is wrong.
	ErrCorrupt = errors.New("attachment: object is corrupt")
	// ErrLength means that the file has another length than announced. It
	// happens when a file changes while it is read: start again.
	ErrLength = errors.New("attachment: the file has another length than announced")

	errFinished = errors.New("attachment: already finished or failed")
)

// padme rounds n up so that only the top bits of its exponent's length remain:
// at most 12 % more, and far fewer different sizes (arXiv 1806.03160).
func padme(n uint64) uint64 {
	if n < 2 {
		return n
	}
	e := bits.Len64(n) - 1
	s := bits.Len(uint(e))
	mask := uint64(1)<<(e-s) - 1
	return (n + mask) &^ mask
}

// paddedSize is PadLen of §10.1 for a plaintext of size bytes.
func paddedSize(size uint64) uint64 { return max(padme(lengthSize+size), minPadded) }

func objectSize(padded uint64) uint64 {
	return padded + (padded+chunkSize-1)/chunkSize*tagSize
}

// ObjectSize returns the size of the encrypted object for a file of size bytes.
func ObjectSize(size int64) (int64, error) {
	if size < 0 {
		return 0, errors.New("attachment: negative size")
	}
	if size > MaxObjectSize {
		return 0, ErrTooLarge
	}
	n := objectSize(paddedSize(uint64(size)))
	if n > MaxObjectSize {
		return 0, ErrTooLarge
	}
	return int64(n), nil
}

// ValidObjectSize reports whether an object can have this size. The server
// checks it before it accepts an upload, which makes padding enforced (§10.2).
func ValidObjectSize(n int64) bool {
	if n < minPadded+tagSize || n > MaxObjectSize {
		return false
	}
	u := uint64(n)
	chunks := (u + sealedSize - 1) / sealedSize
	padded := u - chunks*tagSize
	return objectSize(padded) == u && padded >= minPadded && padme(padded) == padded
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	k, err := cryptocore.KDF(key, nil, quietly.DomainV2Attachment, nil, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer cryptocore.Wipe(k)
	return chacha20poly1305.New(k)
}

// nonce is the chunk number in 11 bytes, big-endian, and 0x01 for the last
// chunk. The flag is what detects a file that was cut off.
func nonce(i uint64, last bool) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(n[3:], i)
	if last {
		n[11] = 0x01
	}
	return n
}

// Encryptor encrypts one file.
type Encryptor struct {
	aead   cipher.AEAD
	digest hash.Hash
	buf    []byte // plaintext of the current chunk
	left   uint64 // file bytes still to come
	todo   uint64 // bytes of data, padding included, not sealed yet
	chunk  uint64
	done   bool
}

// NewEncryptor starts the encryption of a file of exactly size bytes and returns
// its fresh key. There is no way to pass in a key: a second file under the same
// key would repeat every nonce.
func NewEncryptor(size int64) (*Encryptor, []byte, error) {
	key := make([]byte, KeySize)
	if err := cryptocore.RandomBytes(key); err != nil {
		return nil, nil, err
	}
	e, err := newEncryptor(key, size)
	if err != nil {
		return nil, nil, err
	}
	return e, key, nil
}

func newEncryptor(key []byte, size int64) (*Encryptor, error) {
	if _, err := ObjectSize(size); err != nil {
		return nil, err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	e := &Encryptor{aead: aead, digest: sha256.New(), left: uint64(size), todo: paddedSize(uint64(size))}
	e.buf = make([]byte, lengthSize, chunkSize)
	binary.BigEndian.PutUint64(e.buf, uint64(size))
	return e, nil
}

// Update takes the next bytes of the file and returns the encrypted bytes that
// are ready, which may be none.
func (e *Encryptor) Update(p []byte) ([]byte, error) {
	if e.done {
		return nil, errFinished
	}
	if uint64(len(p)) > e.left {
		e.done = true
		return nil, ErrLength
	}
	e.left -= uint64(len(p))
	return e.fill(p, nil), nil
}

// Rest returns how many encrypted bytes Finish will return, given that the whole
// file has been passed to Update.
func (e *Encryptor) Rest() int { return int(objectSize(e.todo)) }

// Finish pads the file and returns the remaining encrypted bytes and the digest
// of the whole object.
func (e *Encryptor) Finish() (rest, digest []byte, err error) {
	if e.done {
		return nil, nil, errFinished
	}
	e.done = true
	if e.left != 0 {
		return nil, nil, ErrLength
	}
	var zeros [chunkSize]byte
	for e.todo > 0 {
		n := min(e.todo-uint64(len(e.buf)), chunkSize)
		rest = e.fill(zeros[:n], rest)
	}
	return rest, e.digest.Sum(nil), nil
}

// Close wipes the plaintext that the encryptor holds. It may be called at any
// time; the encryptor is of no use afterwards.
func (e *Encryptor) Close() {
	e.done = true
	cryptocore.Wipe(e.buf[:cap(e.buf)])
	e.buf, e.aead = nil, nil
}

// fill adds p to the data and seals every chunk that becomes complete.
func (e *Encryptor) fill(p, out []byte) []byte {
	for {
		want := int(min(e.todo, chunkSize))
		n := min(want-len(e.buf), len(p))
		e.buf = append(e.buf, p[:n]...)
		p = p[n:]
		if len(e.buf) < want || want == 0 {
			return out
		}
		e.todo -= uint64(want)
		start := len(out)
		out = e.aead.Seal(out, nonce(e.chunk, e.todo == 0), e.buf, nil)
		e.digest.Write(out[start:])
		e.chunk++
		cryptocore.Wipe(e.buf)
		e.buf = e.buf[:0]
	}
}

// Decryptor decrypts one object. What Update returns is authentic, but the file
// is complete only after Finish returned nil.
type Decryptor struct {
	aead   cipher.AEAD
	digest hash.Hash
	want   []byte
	buf    []byte // ciphertext of the current chunk
	plain  []byte // room for one decrypted chunk
	size   uint64
	left   uint64 // file bytes not returned yet
	todo   uint64 // bytes of the object not opened yet
	chunk  uint64
	done   bool
}

// NewDecryptor starts the decryption of an object. key, digest and size come
// from the pointer in the message (§10.3); an object of any other size than
// ObjectSize(size) is refused.
func NewDecryptor(key, digest []byte, size int64) (*Decryptor, error) {
	if len(key) != KeySize || len(digest) != DigestSize {
		return nil, errors.New("attachment: malformed key or digest")
	}
	n, err := ObjectSize(size)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return &Decryptor{
		aead: aead, digest: sha256.New(), want: bytes.Clone(digest),
		size: uint64(size), left: uint64(size), todo: uint64(n),
	}, nil
}

// Update takes the next bytes of the object and returns the bytes of the file
// that are now verified, which may be none. After an error the file must be
// thrown away.
func (d *Decryptor) Update(p []byte) ([]byte, error) {
	if d.done {
		return nil, errFinished
	}
	if uint64(len(p)) > d.todo-uint64(len(d.buf)) {
		d.done = true
		return nil, ErrCorrupt
	}
	// The whole output fits, so no half-filled copy of the file is left behind.
	out := make([]byte, 0, len(d.buf)+len(p))
	for len(p) > 0 {
		want := int(min(d.todo, sealedSize))
		n := min(want-len(d.buf), len(p))
		d.buf = append(d.buf, p[:n]...)
		p = p[n:]
		if len(d.buf) < want {
			break
		}
		d.digest.Write(d.buf)
		d.todo -= uint64(want)
		data, err := d.aead.Open(d.plain[:0], nonce(d.chunk, d.todo == 0), d.buf, nil)
		if err != nil {
			d.done = true
			cryptocore.Wipe(out)
			return nil, ErrCorrupt
		}
		d.plain = data[:0]
		if d.chunk == 0 {
			if binary.BigEndian.Uint64(data) != d.size {
				d.done = true
				return nil, ErrCorrupt
			}
			data = data[lengthSize:]
		}
		d.chunk++
		d.buf = d.buf[:0]
		file := min(d.left, uint64(len(data)))
		d.left -= file
		for _, b := range data[file:] {
			if b != 0 {
				d.done = true
				cryptocore.Wipe(out)
				return nil, ErrCorrupt
			}
		}
		out = append(out, data[:file]...)
	}
	return out, nil
}

// Finish reports whether the whole object was there and matches its digest.
func (d *Decryptor) Finish() error {
	if d.done {
		return errFinished
	}
	d.done = true
	if d.todo != 0 || len(d.buf) != 0 || subtle.ConstantTimeCompare(d.digest.Sum(nil), d.want) != 1 {
		return ErrCorrupt
	}
	return nil
}

// Close wipes the plaintext that the decryptor holds. It may be called at any
// time.
func (d *Decryptor) Close() {
	d.done = true
	cryptocore.Wipe(d.plain[:cap(d.plain)])
	d.buf, d.plain, d.aead = nil, nil, nil
}

// Encrypt encrypts size bytes of src to dst. It fails if src is shorter or
// longer, which happens when a file changes while it is read.
func Encrypt(dst io.Writer, src io.Reader, size int64) (key, digest []byte, err error) {
	e, key, err := NewEncryptor(size)
	if err != nil {
		return nil, nil, err
	}
	defer e.Close()
	if err := pump(dst, src, e.Update); err != nil {
		return nil, nil, err
	}
	rest, digest, err := e.Finish()
	if err != nil {
		return nil, nil, err
	}
	if _, err := dst.Write(rest); err != nil {
		return nil, nil, err
	}
	return key, digest, nil
}

// Decrypt decrypts src to dst. On an error, what was written must be deleted.
func Decrypt(dst io.Writer, src io.Reader, key, digest []byte, size int64) error {
	d, err := NewDecryptor(key, digest, size)
	if err != nil {
		return err
	}
	if err := pump(dst, src, d.Update); err != nil {
		return err
	}
	return d.Finish()
}

func pump(dst io.Writer, src io.Reader, update func([]byte) ([]byte, error)) error {
	buf := make([]byte, sealedSize)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			out, uerr := update(buf[:n])
			if uerr != nil {
				return uerr
			}
			if _, werr := dst.Write(out); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
