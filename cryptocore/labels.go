package cryptocore

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// LabelHash is LH(label, x) = SHA-256(label || 0x00 || x) of protocol v2 §1,
// where x is the concatenation of parts. Callers are responsible for making
// that concatenation unambiguous, which the fixed layouts of the protocol do.
func LabelHash(label string, parts ...[]byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write([]byte{0x00})
	for _, p := range parts {
		h.Write(p)
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// zeroSalt is Z32 of protocol v2 §1.
var zeroSalt [32]byte

// KDF is the key derivation of protocol v2 §1:
//
//	HKDF-SHA256(ikm, salt, info = label || 0x00 || suite_u16 || ctx, n)
//
// A nil salt means Z32, 32 zero bytes.
func KDF(ikm, salt []byte, label string, ctx []byte, n int) ([]byte, error) {
	if salt == nil {
		salt = zeroSalt[:]
	}
	info := make([]byte, 0, len(label)+1+2+len(ctx))
	info = append(info, label...)
	info = append(info, 0x00)
	info = binary.BigEndian.AppendUint16(info, quietly.SuiteV2)
	info = append(info, ctx...)
	return HKDFSHA256(ikm, salt, info, n)
}

// Wipe overwrites b with zeros. It is best effort: the Go runtime may hold
// copies of a value that was moved or grown.
func Wipe(b []byte) {
	clear(b)
}
