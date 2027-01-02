package account

import (
	"bytes"
	"encoding/binary"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// ResetSize is the size of a reset statement (§3.6).
const ResetSize = 16 + 2 + PublicKeySize + PublicKeySize + 32

// MaxResets bounds the chain that VerifyKeyChain follows, so that a server
// cannot make a client check signatures without end.
const MaxResets = 256

// Reset is the statement by which an old account key hands the account over to
// a new one.
type Reset struct {
	UserID   UserID
	OldKey   []byte
	NewKey   []byte
	ListHash [32]byte // ListHash of the first list signed by NewKey
}

// Encode returns user_id || aik_alg || AIK_old || AIK_new || H(new list).
func (r *Reset) Encode() ([]byte, error) {
	if len(r.OldKey) != PublicKeySize || len(r.NewKey) != PublicKeySize {
		return nil, malformed("reset statement without keys")
	}
	if bytes.Equal(r.OldKey, r.NewKey) {
		return nil, malformed("reset to the same account key")
	}
	b := make([]byte, 0, ResetSize)
	b = append(b, r.UserID[:]...)
	b = append(b, aikAlg...)
	b = append(b, r.OldKey...)
	b = append(b, r.NewKey...)
	return append(b, r.ListHash[:]...), nil
}

// ParseReset parses a statement without checking its signature.
func ParseReset(b []byte) (*Reset, error) {
	if len(b) != ResetSize || !bytes.Equal(b[16:18], aikAlg) {
		return nil, malformed("malformed reset statement")
	}
	r := &Reset{
		OldKey: append([]byte(nil), b[18:18+PublicKeySize]...),
		NewKey: append([]byte(nil), b[18+PublicKeySize:18+2*PublicKeySize]...),
	}
	copy(r.UserID[:], b)
	copy(r.ListHash[:], b[18+2*PublicKeySize:])
	if bytes.Equal(r.OldKey, r.NewKey) {
		return nil, malformed("reset to the same account key")
	}
	if err := cryptocore.CheckCompositePublicKey(r.NewKey); err != nil {
		return nil, err
	}
	return r, nil
}

// SignedReset is a statement with the signature of the old key, as the server
// keeps it and returns it with the identity.
type SignedReset struct {
	Statement []byte
	Signature []byte
}

// SignReset signs the change from oldKey to newPub. newList is the encoded list
// that newPub's key has signed.
func SignReset(oldKey *cryptocore.CompositePrivateKey, id UserID, newPub, newList []byte) (*SignedReset, error) {
	r := Reset{UserID: id, OldKey: oldKey.PublicKey(), NewKey: newPub, ListHash: ListHash(newList)}
	stmt, err := r.Encode()
	if err != nil {
		return nil, err
	}
	sig, err := oldKey.Sign(quietly.DomainV2IdentityReset, stmt)
	if err != nil {
		return nil, err
	}
	return &SignedReset{Statement: stmt, Signature: sig}, nil
}

// Verify checks the signature under the statement's own old key and parses it.
func (s *SignedReset) Verify() (*Reset, error) {
	r, err := ParseReset(s.Statement)
	if err != nil {
		return nil, err
	}
	if err := verify(r.OldKey, quietly.DomainV2IdentityReset, s.Statement, s.Signature); err != nil {
		return nil, err
	}
	return r, nil
}

// VerifyKeyChain checks that current is the account key of id (§3.1).
//
// With pinned == nil the account was never seen before: id must derive from the
// first key, and resets must lead from there to current. With a pinned key the
// chain starts at that key; statements before it are ignored, and a server that
// cannot continue from it is refused. resets are in the order in which they
// happened.
func VerifyKeyChain(id UserID, pinned, current []byte, resets []SignedReset) error {
	if err := cryptocore.CheckCompositePublicKey(current); err != nil {
		return err
	}
	if len(resets) > MaxResets {
		return malformed("more than %d identity resets", MaxResets)
	}
	parsed := make([]*Reset, len(resets))
	for i := range resets {
		r, err := ParseReset(resets[i].Statement)
		if err != nil {
			return err
		}
		if r.UserID != id || i > 0 && !bytes.Equal(parsed[i-1].NewKey, r.OldKey) {
			return ErrKeyChain
		}
		parsed[i] = r
	}

	start := pinned
	if pinned == nil {
		start = current
		if len(parsed) > 0 {
			start = parsed[0].OldKey
		}
		first, err := DeriveUserID(start)
		if err != nil {
			return err
		}
		if first != id {
			return ErrKeyChain
		}
	}

	// Find the key we start from, then walk forward. Keys never repeat in an
	// honest chain, because a reset always makes a new one.
	seen := map[string]bool{string(start): true}
	at, reached := start, false
	for i, r := range parsed {
		if !reached && !bytes.Equal(r.OldKey, start) {
			seen[string(r.OldKey)] = true
			continue
		}
		reached = true
		if _, err := resets[i].Verify(); err != nil {
			return err
		}
		if seen[string(r.NewKey)] {
			return ErrKeyChain
		}
		seen[string(r.NewKey)] = true
		at = r.NewKey
	}
	if !bytes.Equal(at, current) {
		return ErrKeyChain
	}
	return nil
}

func deleteMessage(id UserID, timestampMS uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte(nil), id[:]...), timestampMS)
}

// SignDelete signs the statement that deletes an account (§3.7).
func SignDelete(aik *cryptocore.CompositePrivateKey, id UserID, timestampMS uint64) ([]byte, error) {
	return aik.Sign(quietly.DomainV2AccountDelete, deleteMessage(id, timestampMS))
}

// VerifyDelete checks the statement that deletes an account.
func VerifyDelete(aikPub []byte, id UserID, timestampMS uint64, sig []byte) error {
	return verify(aikPub, quietly.DomainV2AccountDelete, deleteMessage(id, timestampMS), sig)
}

// VerifyDeletion is what a client does with a deletion statement (§3.7): pinned
// is the account key that it has stored, never one that came with the message,
// and resets lead from there to the key that signed. Without the chain, a
// device that missed a reset could not check the statement; without the pin,
// a server could make the client erase itself.
func VerifyDeletion(id UserID, pinned []byte, resets []SignedReset, timestampMS uint64, sig []byte) error {
	current := pinned
	if len(resets) > 0 {
		r, err := ParseReset(resets[len(resets)-1].Statement)
		if err != nil {
			return err
		}
		current = r.NewKey
	}
	if len(pinned) != PublicKeySize {
		return ErrPinned
	}
	if err := VerifyKeyChain(id, pinned, current, resets); err != nil {
		return err
	}
	return VerifyDelete(current, id, timestampMS, sig)
}
