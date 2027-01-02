package account

import (
	"bytes"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

// RecoveryStatus says what a recovery code means for an account (§3.5).
type RecoveryStatus int

const (
	// RecoveryForeign: the code gives no key this account ever had. Code and
	// username do not belong together.
	RecoveryForeign RecoveryStatus = iota
	// RecoveryReplaced: the code gives an earlier key. An identity reset has
	// replaced it with a newer code.
	RecoveryReplaced
	// RecoveryCurrent: the code gives the current account key.
	RecoveryCurrent
)

// CheckRecoveryCode is step 2 of a restore, and the first step of a reset by a
// device that does not hold the account key. It verifies the server's answer as
// VerifyIdentity does and compares the key derived from the code with the
// account's chain of keys.
//
// It runs on the device. Unless the status is RecoveryCurrent, nothing may be
// sent to the server, and the returned key is nil.
func CheckRecoveryCode(code []byte, q *IdentityQuery) (RecoveryStatus, *cryptocore.CompositePrivateKey, *Identity, error) {
	id, err := VerifyIdentity(q)
	if err != nil {
		return RecoveryForeign, nil, nil, err
	}
	key, err := KeyFromRecoveryCode(code)
	if err != nil {
		return RecoveryForeign, nil, nil, err
	}
	pub := key.PublicKey()
	if bytes.Equal(pub, q.Key) {
		return RecoveryCurrent, key, id, nil
	}
	key.Wipe()
	// A linked device starts the chain at its pinned key, so statements before
	// that one have not been verified yet. They only choose the message shown
	// to the user, but that message should be true.
	for i := range q.Resets {
		r, err := q.Resets[i].Verify()
		if err != nil {
			return RecoveryForeign, nil, nil, err
		}
		if bytes.Equal(pub, r.OldKey) {
			return RecoveryReplaced, nil, id, nil
		}
	}
	return RecoveryForeign, nil, id, nil
}
