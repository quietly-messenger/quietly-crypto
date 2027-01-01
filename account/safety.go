package account

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

const safetyIterations = 5200

// SafetyNumber returns the 60 digits that two people compare (§3.4), without
// spaces: twelve groups of five, the lower fingerprint first. Both sides get
// the same value. It does not change when either side links or removes a device.
func SafetyNumber(a, b Fingerprint) string {
	if bytes.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	return safetyDigits(a) + safetyDigits(b)
}

func safetyDigits(fp Fingerprint) string {
	h := cryptocore.LabelHash(quietly.DomainV2SafetyNumber, fp[:])
	var buf [64]byte
	copy(buf[32:], fp[:])
	for range safetyIterations {
		copy(buf[:32], h[:])
		h = sha256.Sum256(buf[:])
	}
	// Each 5 bytes, big-endian, modulo 100000, as in v1 and in libsignal.
	var s strings.Builder
	for i := range 6 {
		var v uint64
		for _, c := range h[i*5 : i*5+5] {
			v = v<<8 | uint64(c)
		}
		fmt.Fprintf(&s, "%05d", v%100000)
	}
	return s.String()
}

// SafetyCodeSize is the size of the content of a safety number's QR code.
const SafetyCodeSize = 1 + 32 + 32

// SafetyCode returns the content of the QR code: the version byte and both full
// fingerprints, the lower one first, so both sides show the same code.
func SafetyCode(a, b Fingerprint) []byte {
	if bytes.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	out := append(make([]byte, 0, SafetyCodeSize), quietly.VersionByteV2)
	return append(append(out, a[:]...), b[:]...)
}

// MatchSafetyCode reports whether a scanned code is the one for a and b.
func MatchSafetyCode(scanned []byte, a, b Fingerprint) bool {
	return subtle.ConstantTimeCompare(scanned, SafetyCode(a, b)) == 1
}
