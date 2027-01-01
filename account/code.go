package account

import (
	"strings"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// Codes that people write down and type: the recovery code (§3.5) and the
// registration invite (§13.1). Both are random bytes in Crockford's base32 with
// two check characters, in groups of four.
const (
	// RecoveryCodeSize is the number of random bytes in a recovery code.
	RecoveryCodeSize = 20
	// InviteCodeSize is the number of random bytes in an invite.
	InviteCodeSize = 16
)

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewCode returns n fresh random bytes and their printed form. n is
// RecoveryCodeSize or InviteCodeSize.
func NewCode(n int) (code []byte, text string, err error) {
	code = make([]byte, n)
	if err := cryptocore.RandomBytes(code); err != nil {
		return nil, "", err
	}
	text, err = FormatCode(code)
	return code, text, err
}

// FormatCode prints a code.
func FormatCode(code []byte) (string, error) {
	if len(code) != RecoveryCodeSize && len(code) != InviteCodeSize {
		return "", malformed("a code has %d or %d bytes, not %d", RecoveryCodeSize, InviteCodeSize, len(code))
	}
	s := base32Encode(code) + checkCharacters(code)
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String(), nil
}

// ParseCode reads a code of n bytes as a person typed it: case, spaces and
// hyphens do not matter, O counts as 0 and I and L as 1. A wrong character is
// found by the check characters, except for one in 1024.
func ParseCode(text string, n int) ([]byte, error) {
	if n != RecoveryCodeSize && n != InviteCodeSize {
		return nil, malformed("a code has %d or %d bytes, not %d", RecoveryCodeSize, InviteCodeSize, n)
	}
	chars := (n*8 + 4) / 5
	var v []byte
	for _, r := range strings.ToUpper(text) {
		switch r {
		case ' ', '-', '\t', '\n', '\r':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		i := strings.IndexRune(crockford, r)
		if i < 0 {
			return nil, malformed("the code contains a character that is never used in one")
		}
		if len(v) == chars+2 {
			return nil, malformed("the code is too long")
		}
		v = append(v, byte(i))
	}
	if len(v) != chars+2 {
		return nil, malformed("the code is too short")
	}
	code := make([]byte, 0, n)
	var acc uint32
	var bits int
	for _, c := range v[:chars] {
		acc = acc<<5 | uint32(c)
		bits += 5
		if bits >= 8 {
			bits -= 8
			code = append(code, byte(acc>>bits))
			acc &= 1<<bits - 1
		}
	}
	check := checkCharacters(code)
	if acc != 0 || crockford[v[chars]] != check[0] || crockford[v[chars+1]] != check[1] {
		cryptocore.Wipe(code)
		return nil, malformed("the code has a typing error")
	}
	return code, nil
}

// base32Encode writes b most significant bit first. Spare bits are zero.
func base32Encode(b []byte) string {
	out := make([]byte, 0, (len(b)*8+4)/5)
	var acc uint32
	var bits int
	for _, c := range b {
		acc = acc<<8 | uint32(c)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, crockford[acc>>bits&31])
		}
		acc &= 1<<bits - 1
	}
	if bits > 0 {
		out = append(out, crockford[acc<<(5-bits)&31])
	}
	return string(out)
}

// checkCharacters returns the first 10 bits of LH("quietly/2 check", code).
func checkCharacters(code []byte) string {
	h := cryptocore.LabelHash(quietly.DomainV2Check, code)
	return string([]byte{crockford[h[0]>>3], crockford[h[0]&7<<2|h[1]>>6]})
}

// KeyFromRecoveryCode derives the account key from the bytes of a recovery code
// (§3.5). aik_alg and not the suite goes into the derivation, so a code on paper
// survives a change of suite.
func KeyFromRecoveryCode(code []byte) (*cryptocore.CompositePrivateKey, error) {
	if len(code) != RecoveryCodeSize {
		return nil, malformed("a recovery code has %d bytes, not %d", RecoveryCodeSize, len(code))
	}
	info := append([]byte(quietly.DomainV2AccountSeed), 0x00)
	info = append(info, aikAlg...)
	seed, err := cryptocore.HKDFSHA256(code, make([]byte, 32), info, cryptocore.CompositeSeedSize)
	if err != nil {
		return nil, err
	}
	defer cryptocore.Wipe(seed)
	return cryptocore.NewCompositePrivateKey(seed)
}
