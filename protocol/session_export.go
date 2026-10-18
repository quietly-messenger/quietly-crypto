package protocol

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

// Session state export/import (TASK-003 Part A, prerequisite P1).
//
// The blob is an opaque, versioned, self-contained snapshot of a Session:
// everything Encrypt/Decrypt need to resume after a process restart, including
// the skipped-message-key store and its chain order, plus the peer's identity
// public keys so the client can rebuild its pins and safety numbers.
//
// It is integrity-protected (a SHA-256 trailer) but NOT confidential: the blob
// contains secret key material and MUST be stored only inside the client's
// encrypted database (CLIENT_DESIGN.md §8). The layout is an implementation
// detail of this repository; callers store and return blobs as-is.

// Session export format v1 (all integers big-endian):
//
//	u8   version (0x01)
//	u16  ad_len = 128, ad bytes
//	u16  rk_len = 32, rk bytes
//	u8   dhs_present = 1
//	     u16 pub_len = 32, pub bytes
//	     u16 priv_len = 32, priv bytes
//	u16  dhr_len (0 or 32), dhr bytes
//	u16  cks_len (0 or 32), cks bytes
//	u16  ckr_len (0 or 32), ckr bytes
//	u32  ns
//	u32  nr
//	u32  pn
//	u16  chain_count (<= maxSkippedChains), chain_count * 32 bytes
//	u16  skipped_count (<= sessionExportMaxSkippedKeys):
//	     skipped_count * { chain[32], n u32, key_len u16 = 44, key bytes }
//	u8[32] peerIKDH
//	u8[32] peerIKSig
//	u8[32] SHA-256 over every preceding byte
const (
	sessionExportVersion        = 0x01
	sessionExportSkippedKeyLen  = 44 // ratchet key || nonce
	sessionExportMaxSkippedKeys = maxSkippedChains * maxSkipPerChain
)

// errInvalidSessionBlob is returned for any blob that fails framing, bounds,
// or integrity checks. It is deliberately coarse so import failures do not
// act as an oracle over partially correct blobs.
var errInvalidSessionBlob = errors.New("protocol: invalid session export blob")

// SessionExportMaxBytes returns the size of the largest blob Export can ever
// produce, so a caller can allocate one output buffer up front. Sessions that
// hold more skipped message keys than the format supports fail Export with an
// error instead of producing a blob; see the skipped-key note on Export.
func SessionExportMaxBytes() int {
	return 1 + // version
		2 + 128 + // ad
		2 + 32 + // rk
		1 + 2 + 32 + 2 + 32 + // dhs present + public + private
		2 + 32 + // dhr
		2 + 32 + // cks
		2 + 32 + // ckr
		4 + 4 + 4 + // ns, nr, pn
		2 + maxSkippedChains*X25519KeySize + // chain order
		2 + sessionExportMaxSkippedKeys*(X25519KeySize+4+2+sessionExportSkippedKeyLen) + // skipped keys
		32 + 32 + // peer identity keys
		sha256.Size // checksum trailer
}

// Export serializes the session, including its skipped message keys, into a
// self-contained, versioned blob. It does not mutate the session. Export takes
// the same lock as Encrypt/Decrypt/Zeroize, so the snapshot is consistent with
// respect to concurrent operations on the same session; different sessions are
// independent.
//
// Export fails when the session holds more skipped message keys than one blob
// can carry (maxSkippedChains * maxSkipPerChain). That state is reachable only
// under sustained adversarial out-of-order delivery; §9.4 already treats such
// a session as one to tear down and re-establish, so the client contract is to
// treat an export error as "this session is not persistable" rather than to
// retry.
func (s *Session) Export() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.dhs == nil || len(s.dhs.PublicKey) != X25519KeySize || len(s.dhs.PrivateKey) != X25519KeySize {
		return nil, fmt.Errorf("protocol: session has no usable ratchet keypair")
	}
	if len(s.skipped) > sessionExportMaxSkippedKeys {
		return nil, fmt.Errorf("protocol: session holds %d skipped message keys (max %d)", len(s.skipped), sessionExportMaxSkippedKeys)
	}
	inOrder := make(map[[X25519KeySize]byte]bool, len(s.chainOrder))
	for _, c := range s.chainOrder {
		inOrder[c] = true
	}
	for k := range s.skipped {
		if !inOrder[k.chain] {
			return nil, fmt.Errorf("protocol: skipped message key for a chain missing from the chain order")
		}
	}

	var b bytes.Buffer
	b.WriteByte(sessionExportVersion)
	putBlobBytes(&b, s.ad)
	putBlobBytes(&b, s.rk)
	b.WriteByte(1) // dhs present
	putBlobBytes(&b, s.dhs.PublicKey)
	putBlobBytes(&b, s.dhs.PrivateKey)
	putBlobBytes(&b, s.dhr)
	putBlobBytes(&b, s.cks)
	putBlobBytes(&b, s.ckr)
	putBlobU32(&b, s.ns)
	putBlobU32(&b, s.nr)
	putBlobU32(&b, s.pn)
	putBlobU16(&b, len(s.chainOrder))
	for _, c := range s.chainOrder {
		b.Write(c[:])
	}

	// Skipped keys, grouped by chain in chain-order order and ascending n
	// within a chain, so the encoding is deterministic. A chain can repeat in
	// the chain order (a peer may reuse a ratchet key), so emit each chain's
	// keys only once.
	putBlobU16(&b, len(s.skipped))
	for _, c := range uniqueChains(s.chainOrder) {
		var ns []uint32
		for k := range s.skipped {
			if k.chain == c {
				ns = append(ns, k.n)
			}
		}
		sort.Slice(ns, func(i, j int) bool { return ns[i] < ns[j] })
		for _, n := range ns {
			v := s.skipped[skippedKey{chain: c, n: n}]
			if len(v) != sessionExportSkippedKeyLen {
				return nil, fmt.Errorf("protocol: skipped message key has %d bytes (want %d)", len(v), sessionExportSkippedKeyLen)
			}
			b.Write(c[:])
			putBlobU32(&b, n)
			putBlobBytes(&b, v)
		}
	}
	b.Write(s.peerIKDH[:])
	b.Write(s.peerIKSig[:])

	sum := sha256.Sum256(b.Bytes())
	b.Write(sum[:])
	return b.Bytes(), nil
}

// ImportSession parses an exported session blob and returns a fresh, unlocked
// session. It never panics on garbage: any framing, bounds, consistency, or
// checksum failure returns an error. The input is not modified and may be
// wiped by the caller as soon as ImportSession returns, because every parsed
// field is copied into the session.
func ImportSession(blob []byte) (*Session, error) {
	if len(blob) > SessionExportMaxBytes() {
		return nil, errInvalidSessionBlob
	}
	r := &blobReader{b: blob}
	if r.u8() != sessionExportVersion {
		return nil, errInvalidSessionBlob
	}
	ad := r.blob()
	rk := r.blob()
	if r.u8() != 1 { // dhs must be present
		return nil, errInvalidSessionBlob
	}
	dhsPub := r.blob()
	dhsPriv := r.blob()
	dhr := r.blob()
	cks := r.blob()
	ckr := r.blob()
	ns := r.u32()
	nr := r.u32()
	pn := r.u32()

	chainCount := r.u16()
	if r.err != nil || len(ad) != 128 || len(rk) != X25519KeySize ||
		len(dhsPub) != X25519KeySize || len(dhsPriv) != X25519KeySize ||
		!optionalKeyLen(dhr) || !optionalKeyLen(cks) || !optionalKeyLen(ckr) ||
		int(chainCount) > maxSkippedChains {
		return nil, errInvalidSessionBlob
	}
	chainOrder := make([][X25519KeySize]byte, 0, chainCount)
	inOrder := make(map[[X25519KeySize]byte]bool, chainCount)
	for i := 0; i < int(chainCount); i++ {
		c := toArray32(r.bytes(X25519KeySize))
		if r.err != nil {
			return nil, errInvalidSessionBlob
		}
		chainOrder = append(chainOrder, c)
		inOrder[c] = true
	}

	skippedCount := r.u16()
	if r.err != nil || int(skippedCount) > sessionExportMaxSkippedKeys {
		return nil, errInvalidSessionBlob
	}
	skipped := make(map[skippedKey][]byte, skippedCount)
	for i := 0; i < int(skippedCount); i++ {
		chain := toArray32(r.bytes(X25519KeySize))
		n := r.u32()
		key := r.blob()
		if r.err != nil || len(key) != sessionExportSkippedKeyLen {
			return nil, errInvalidSessionBlob
		}
		k := skippedKey{chain: chain, n: n}
		if !inOrder[chain] {
			return nil, errInvalidSessionBlob
		}
		if _, dup := skipped[k]; dup {
			return nil, errInvalidSessionBlob
		}
		skipped[k] = append([]byte(nil), key...)
	}

	peerDH := r.bytes(X25519KeySize)
	peerSig := r.bytes(X25519KeySize)
	sum := r.bytes(sha256.Size)
	if r.err != nil || r.off != len(blob) {
		return nil, errInvalidSessionBlob
	}
	got := sha256.Sum256(blob[:len(blob)-sha256.Size])
	if subtle.ConstantTimeCompare(got[:], sum) != 1 {
		return nil, errInvalidSessionBlob
	}

	return &Session{
		ad:  append([]byte(nil), ad...),
		rk:  append([]byte(nil), rk...),
		dhs: &cryptocore.PreKey{PublicKey: append([]byte(nil), dhsPub...), PrivateKey: append([]byte(nil), dhsPriv...)},
		dhr: cloneOrNil(dhr),
		cks: cloneOrNil(cks),
		ckr: cloneOrNil(ckr),
		ns:  ns,
		nr:  nr,
		pn:  pn,

		skipped:    skipped,
		chainOrder: chainOrder,

		peerIKDH:  toArray32(peerDH),
		peerIKSig: toArray32(peerSig),
	}, nil
}

// optionalKeyLen reports whether b is empty or a full-size key.
func optionalKeyLen(b []byte) bool {
	return len(b) == 0 || len(b) == X25519KeySize
}

// cloneOrNil copies b, mapping an empty slice to nil so a round trip preserves
// which fields were absent rather than turning them into zero-length slices.
func cloneOrNil(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return append([]byte(nil), b...)
}

// uniqueChains returns the distinct chains of order, preserving first-seen
// order.
func uniqueChains(order [][X25519KeySize]byte) [][X25519KeySize]byte {
	if len(order) == 0 {
		return nil
	}
	seen := make(map[[X25519KeySize]byte]bool, len(order))
	out := make([][X25519KeySize]byte, 0, len(order))
	for _, c := range order {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func putBlobU16(b *bytes.Buffer, v int) {
	b.WriteByte(byte(v >> 8))
	b.WriteByte(byte(v))
}

func putBlobU32(b *bytes.Buffer, v uint32) {
	b.WriteByte(byte(v >> 24))
	b.WriteByte(byte(v >> 16))
	b.WriteByte(byte(v >> 8))
	b.WriteByte(byte(v))
}

func putBlobBytes(b *bytes.Buffer, v []byte) {
	putBlobU16(b, len(v))
	b.Write(v)
}

// blobReader is a bounds-checked reader over an export blob. Any read past
// the end sets err and returns zero values; callers check err once per block.
type blobReader struct {
	b   []byte
	off int
	err error
}

func (r *blobReader) bytes(n int) []byte {
	if r.err != nil || n < 0 || r.off+n > len(r.b) {
		r.err = errInvalidSessionBlob
		return nil
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out
}

func (r *blobReader) blob() []byte {
	n := r.u16()
	if r.err != nil {
		return nil
	}
	return r.bytes(int(n))
}

func (r *blobReader) u8() byte {
	b := r.bytes(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *blobReader) u16() uint16 {
	b := r.bytes(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (r *blobReader) u32() uint32 {
	b := r.bytes(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}
