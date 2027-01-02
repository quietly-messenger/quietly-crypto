// Package link implements the cryptography of linking a second device in
// protocol v2 (api/v2/PROTOCOL.md §12.1). Only clients use it.
//
// N is the new device and P the primary one. They exchange four fields through
// a mailbox on the server, each written once:
//
//	N: NewOffer              -> offer to the mailbox, Code as a QR code on the screen
//	P: ParseCode, ReadOffer  -> shows the device name from the code
//	P: Offer.Hello           -> hello to the mailbox
//	N: New.Hello             -> reveal to the mailbox; shows username and digits
//	P: Primary.Reveal        -> shows digits
//	   the user confirms on both devices that the digits are the same
//	P: Primary.Record        -> the new record, for the next device list
//	P: Primary.Grant         -> grant to the mailbox, after the list is published
//	N: New.Grant, New.Finish -> the content of the grant, the own verified device
//
// The digits protect against somebody who photographed the QR code. They do so
// because the reveal leaves N only after the hello is fixed: whoever writes a
// hello cannot aim for digits that they do not know yet. So N answers exactly
// one hello, and a state from before New.Hello must not be used again.
package link

import (
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// Sizes of the fields.
const (
	IDSize     = 16
	RevealSize = 32
	// MaxName is the longest device name in bytes.
	MaxName = 64
	// MaxField is link_max_bytes (§17), the most that one field may have.
	MaxField = 256 << 10
	// MaxContent is the most that a grant can carry.
	MaxContent = MaxField - cryptocore.AEADNonceSize - cryptocore.AEADTagSize - 4

	secretSize = 32
	codeFixed  = 1 + IDSize + secretSize + 32
	offerSize  = 2 + cryptocore.Hybrid768PublicSize + account.PublicKeySize + cryptocore.Hybrid768PublicSize + 32
	helloFixed = cryptocore.X25519PublicKeySize + cryptocore.KEM768CiphertextSize + cryptocore.AEADNonceSize
	// grantStep is what the size of a grant is a multiple of, so that the
	// server does not learn the number of contacts from it.
	grantStep = 32 << 10
)

var (
	// ErrOtherServer means that the code was made for another server.
	ErrOtherServer = errors.New("link: the code is for another server")
	// ErrUsed means that a step was taken twice or too early. For a second
	// hello it means that the mailbox has changed: cancel the linking.
	ErrUsed = errors.New("link: step out of order")
	// ErrState means that stored bytes are not a state of this package.
	ErrState = errors.New("link: damaged state")
)

func malformed(format string, args ...any) error {
	return fmt.Errorf("link: "+format, args...)
}

// Code is what the QR code on the new device says. Secret and Name never go to
// the server.
type Code struct {
	ID        [IDSize]byte
	Secret    [secretSize]byte
	OfferHash [32]byte
	Host      string
	Name      string // of the device, chosen by the other side: show it quoted
}

// Bytes returns the content of the QR code:
// 0x02 || link_id || link_secret || offer_hash || length of host || host ||
// length of name || name.
func (c *Code) Bytes() []byte {
	b := make([]byte, 0, codeFixed+2+len(c.Host)+len(c.Name))
	b = append(b, quietly.VersionByteV2)
	b = append(b, c.ID[:]...)
	b = append(b, c.Secret[:]...)
	b = append(b, c.OfferHash[:]...)
	b = append(append(b, byte(len(c.Host))), c.Host...)
	return append(append(b, byte(len(c.Name))), c.Name...)
}

// ParseCode reads a scanned code. host is the server of this account.
func ParseCode(b []byte, host string) (*Code, error) {
	bad := malformed("not a link code")
	if len(b) < codeFixed || b[0] != quietly.VersionByteV2 {
		return nil, bad
	}
	c := &Code{ID: [IDSize]byte(b[1:17]), Secret: [secretSize]byte(b[17:49]), OfferHash: [32]byte(b[49:81])}
	if !cutStrings(b[codeFixed:], &c.Host, &c.Name) || !account.ValidHost(c.Host) || !ValidName(c.Name) {
		return nil, bad
	}
	if c.Host != host {
		return nil, ErrOtherServer
	}
	return c, nil
}

// cutStrings reads strings that each follow a byte with their length, and
// reports whether b holds exactly them.
func cutStrings(b []byte, out ...*string) bool {
	for _, s := range out {
		if len(b) < 1 || len(b) < 1+int(b[0]) {
			return false
		}
		end := 1 + int(b[0])
		*s, b = string(b[1:end]), b[end:]
	}
	return len(b) == 0
}

// Account is what the hello says.
type Account struct {
	UserID   account.UserID
	Key      []byte // AIK_pub
	Username string
	Host     string
}

// ValidName reports whether s can be a device name: 1 to 64 bytes of UTF-8 with
// something visible in it, and without control characters, line breaks and
// characters that change the direction of text. The name is chosen by one side
// and shown to the other.
func ValidName(s string) bool {
	if len(s) < 1 || len(s) > MaxName || !utf8.ValidString(s) {
		return false
	}
	visible := false
	for _, r := range s {
		if unicode.In(r, unicode.Cc, unicode.Zl, unicode.Zp, unicode.Bidi_Control) {
			return false
		}
		// The Hangul fillers are letters that are drawn as nothing.
		filler := r == 0x115F || r == 0x1160 || r == 0x3164 || r == 0xFFA0
		if unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S) && !filler {
			visible = true
		}
	}
	return visible
}

func offerHash(id, offer []byte) [32]byte {
	return cryptocore.LabelHash(quietly.DomainV2LinkOffer, id, offer)
}

// digits are the six digits that both devices show.
func digits(offerHash, helloHash [32]byte, reveal, secret []byte) string {
	h := cryptocore.LabelHash(quietly.DomainV2LinkConfirm, offerHash[:], helloHash[:], reveal, secret)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(h[:4])%1_000_000)
}

// keys derives k1 || k2. It wipes ss and dh.
func keys(ss, dh, secret, ePub, ct, lk []byte, offerHash [32]byte) ([]byte, error) {
	h := sha256.New()
	for _, p := range [][]byte{ePub, ct, lk, offerHash[:]} {
		h.Write(p)
	}
	ikm := make([]byte, 0, 96)
	ikm = append(append(append(ikm, ss...), dh...), secret...)
	cryptocore.Wipe(ss)
	cryptocore.Wipe(dh)
	defer cryptocore.Wipe(ikm)
	return cryptocore.KDF(ikm, nil, quietly.DomainV2LinkGrant, h.Sum(nil), 64)
}

// grantAAD binds a grant to the whole exchange before it.
func grantAAD(offerHash, helloHash [32]byte) []byte {
	return append(append(make([]byte, 0, 64), offerHash[:]...), helloHash[:]...)
}

// entropy is every random choice of this package. The known-answer tests
// replace it, as in package session.
type entropy interface {
	bytes(n int) ([]byte, error)
	encaps768(ek *mlkem.EncapsulationKey768) (ss, ct []byte)
}

type systemEntropy struct{}

func (systemEntropy) bytes(n int) ([]byte, error) {
	b := make([]byte, n)
	return b, cryptocore.RandomBytes(b)
}

func (systemEntropy) encaps768(ek *mlkem.EncapsulationKey768) (ss, ct []byte) {
	return ek.Encapsulate()
}

func equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }
