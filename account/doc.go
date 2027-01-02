// Package account implements identity in protocol v2 (api/v2/PROTOCOL.md §3,
// §4, §13 and §14.1): the account key and its recovery code, device records, the
// signed device list, resets, prekey manifests and bundles, the safety number
// and request signatures.
//
// The client signs and the server verifies with the same code. Binary layouts
// live only here: neither side builds or takes them apart by hand.
//
// Two rules hold for every parser in this package. A structure is accepted only
// if it has exactly the length its layout gives, and a parsed value is complete:
// keys in it have been checked, ids are in range, and encoding it again gives
// the same bytes.
package account

import (
	"errors"
	"fmt"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// Errors that callers tell apart. Everything else is a malformed input.
var (
	// ErrSignature means that a signature does not verify.
	ErrSignature = errors.New("account: signature does not verify")
	// ErrSuite means that a structure has a suite this version does not know.
	ErrSuite = errors.New("account: unknown suite")
	// ErrKeyChain means that the account key offered for a user id is neither
	// its first key nor reachable from the pinned key by reset statements. The
	// server's answer is false (§3.1).
	ErrKeyChain = errors.New("account: account key does not belong to this user id")
	// ErrListOlder means that a list has a lower version than the known one.
	ErrListOlder = errors.New("account: device list is older than the known one")
	// ErrListFork means that two different lists carry the same version.
	ErrListFork = errors.New("account: two different device lists with one version")
	// ErrNumbers means that the version or the device ids of a list are used up.
	// Somebody with the account key has driven them up: a reset is needed.
	ErrNumbers = errors.New("account: list numbers are used up, the account needs a reset")
	// ErrManifestOlder means that a manifest has a lower id than one seen
	// before for the same device.
	ErrManifestOlder = errors.New("account: prekey manifest is older than the known one")
	// ErrManifestTime means that a manifest is too old or from the future.
	ErrManifestTime = errors.New("account: prekey manifest is out of its time window")
	// ErrPinned means that what the client had stored about an account is
	// damaged. It says nothing about the server.
	ErrPinned = errors.New("account: stored key or list is damaged")
)

func malformed(format string, args ...any) error {
	return fmt.Errorf("account: "+format, args...)
}

// verify checks a composite signature and maps every failure to ErrSignature.
func verify(pub []byte, ctx string, msg, sig []byte) error {
	if cryptocore.VerifyComposite(pub, ctx, msg, sig) != nil {
		return ErrSignature
	}
	return nil
}

// PublicKeySize and SignatureSize are the sizes of account and device signing
// keys and of their signatures.
const (
	PublicKeySize = cryptocore.CompositePublicKeySize
	SignatureSize = cryptocore.CompositeSignatureSize
)

var aikAlg = []byte{quietly.AccountKeyAlg >> 8, quietly.AccountKeyAlg & 0xff}
