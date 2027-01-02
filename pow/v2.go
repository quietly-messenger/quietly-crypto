package pow

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strconv"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// Proof of work of protocol v2: for registration (§13.4), with a challenge from
// the server, and for first contact (§11.2), bound to one sealed blob.

const (
	// ChallengeSize is issued_at (8) || random (16) || HMAC-SHA256 (32).
	ChallengeSize = 8 + 16 + 32
	// MaxDifficultyV2 is the most a server may ask for in v2. A client refuses
	// more, so that a hostile server cannot make it compute without end.
	MaxDifficultyV2 = 26
	// MaxIntroDifficulty is the same for first contact, where the work is done
	// for every message and device while the user waits. The usual value is 18.
	MaxIntroDifficulty = 22
)

var (
	// ErrDifficulty means that the difficulty is negative or above the limit.
	ErrDifficulty = errors.New("pow: difficulty out of range")
	// ErrNotFound means that the search gave up. With an honest difficulty the
	// chance of that is below 2^-90.
	ErrNotFound = errors.New("pow: no solution found")
)

// NewChallenge issues a registration challenge. The server keeps nothing but
// its secret, which must be at least 32 bytes.
func NewChallenge(secret []byte, issuedAtMS uint64) ([]byte, error) {
	if len(secret) < 32 {
		return nil, errors.New("pow: the server secret must be at least 32 bytes")
	}
	c := make([]byte, 24, ChallengeSize)
	binary.BigEndian.PutUint64(c, issuedAtMS)
	if err := cryptocore.RandomBytes(c[8:]); err != nil {
		return nil, err
	}
	return append(c, cryptocore.HMACSHA256(secret, c)...), nil
}

// CheckChallenge reports whether the server issued this challenge, and when.
// The caller checks the age and that it was not used before.
func CheckChallenge(secret, challenge []byte) (issuedAtMS uint64, ok bool) {
	if len(secret) < 32 || len(challenge) != ChallengeSize {
		return 0, false
	}
	if !hmac.Equal(challenge[24:], cryptocore.HMACSHA256(secret, challenge[:24])) {
		return 0, false
	}
	return binary.BigEndian.Uint64(challenge), true
}

func registrationPrefix(challenge []byte, username string) []byte {
	b := make([]byte, 0, len(quietly.DomainV2PoW)+1+len(challenge)+len(username)+1+20)
	b = append(b, quietly.DomainV2PoW...)
	b = append(b, 0x00)
	b = append(b, challenge...)
	b = append(b, username...)
	return append(b, 0x00)
}

// SolveRegistration finds the nonce for a registration.
func SolveRegistration(challenge []byte, username string, bits int) (uint64, error) {
	if len(challenge) != ChallengeSize {
		return 0, errors.New("pow: malformed challenge")
	}
	prefix := registrationPrefix(challenge, username)
	return search(bits, func(nonce uint64) [32]byte {
		return sha256.Sum256(strconv.AppendUint(prefix, nonce, 10))
	})
}

// VerifyRegistration checks the work of a registration. It does not check the
// challenge itself; see CheckChallenge.
func VerifyRegistration(challenge []byte, username string, nonce uint64, bits int) bool {
	if len(challenge) != ChallengeSize || bits < 0 || bits > MaxDifficultyV2 {
		return false
	}
	d := sha256.Sum256(strconv.AppendUint(registrationPrefix(challenge, username), nonce, 10))
	return leadingZeroBits(d[:]) >= bits
}

// Intro is what the proof of work of a first contact is bound to: one blob for
// one device at one time.
type Intro struct {
	TimestampMS uint64
	UserID      [16]byte
	DeviceID    uint16
	Sealed      []byte
}

func (in *Intro) prefix() []byte {
	h := sha256.Sum256(in.Sealed)
	b := make([]byte, 0, len(quietly.DomainV2IntroPoW)+1+8+16+2+32+8)
	b = append(b, quietly.DomainV2IntroPoW...)
	b = append(b, 0x00)
	b = binary.BigEndian.AppendUint64(b, in.TimestampMS)
	b = append(b, in.UserID[:]...)
	b = binary.BigEndian.AppendUint16(b, in.DeviceID)
	return append(b, h[:]...)
}

// Solve finds the nonce for a first contact.
func (in *Intro) Solve(bits int) (uint64, error) {
	if bits > MaxIntroDifficulty {
		return 0, ErrDifficulty
	}
	prefix := in.prefix()
	return search(bits, func(nonce uint64) [32]byte {
		return sha256.Sum256(binary.BigEndian.AppendUint64(prefix, nonce))
	})
}

// Verify checks the work of a first contact. The caller checks the timestamp.
func (in *Intro) Verify(nonce uint64, bits int) bool {
	if bits < 0 || bits > MaxIntroDifficulty {
		return false
	}
	d := sha256.Sum256(binary.BigEndian.AppendUint64(in.prefix(), nonce))
	return leadingZeroBits(d[:]) >= bits
}

func search(bits int, digest func(uint64) [32]byte) (uint64, error) {
	if bits < 0 || bits > MaxDifficultyV2 {
		return 0, ErrDifficulty
	}
	for nonce := uint64(0); nonce < 1<<(bits+6); nonce++ {
		if d := digest(nonce); leadingZeroBits(d[:]) >= bits {
			return nonce, nil
		}
	}
	return 0, ErrNotFound
}
