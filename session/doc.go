// Package session implements the encrypted conversation between two devices in
// protocol v2 (api/v2/PROTOCOL.md §5 to §8): the hybrid handshake, the ratchet
// with an ML-KEM exchange in every step, sealed sender, and padding. Only
// clients use it.
//
// # Sending
//
//	s, err := Initiate(self, bundle, generation) // or a stored session, see Choose
//	blob, err := s.Seal(self, content, 0, now)
//	state, err := s.Export()
//	// commit state and blob in ONE database transaction, then send blob
//
// # Receiving
//
//	env, err := Open(self, blob)
//	// Find the session by (env.UserID, env.DeviceID, env.Tag), never by the tag
//	// alone. If there is none and env.Type is TypeInitial: env.Initial() tells
//	// which prekeys to load; verify the sender's identity; then Respond.
//	content, err := s.Open(self, env, now)
//	// commit the new state and the message in ONE transaction, then acknowledge
//
// Keys and nonces are derived from the state. A caller that loads one state
// twice and seals two different messages has used one key twice, so loading,
// sealing and storing must happen under one lock or in one transaction. After
// any error the session is unchanged.
//
// # Several sessions with one device
//
// Choose, AnswerDue and Evict decide for all sessions with one peer device. They
// need a History, which the client stores next to them. What they cannot do is
// the client's part: to hold content that is not confirmed, to send again, and
// to limit answers (§5.5 to §5.7).
//
// A Session is not safe for concurrent use.
package session

import (
	"errors"
	"fmt"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

// Message types (§5.2, §5.4, §6.2).
const (
	TypeInitial = 0x01
	TypeNormal  = 0x02
	TypeAccept  = 0x03
)

// Limits (§17).
const (
	MaxSkipPerChain  = 1000
	MaxSkippedChains = 5
	MaxAdvance       = 20000
	// MaxSessionsPerDevice is how many sessions a client keeps with one device.
	MaxSessionsPerDevice = 5
	// UnansweredMS is unanswered_session_h: how long after the bundle fetch
	// messages may be sent in a session that nobody has answered.
	UnansweredMS = 24 * 60 * 60 * 1000
	// MaxContent is the largest message content (§9).
	MaxContent = 60000

	maxGeneration = 1<<31 - 1
	// clockToleranceMS is how far a time of our own may lie in the future.
	clockToleranceMS = 5 * 60 * 1000
)

// Errors that a client tells apart (§5.6). Everything else means that the blob
// is not a valid message for this device; it is dropped and acknowledged.
var (
	// ErrDecrypt means that a message names this session but does not decrypt.
	// It counts towards a broken session.
	ErrDecrypt = errors.New("session: message does not decrypt")
	// ErrDuplicate means that the message's key has been used. The message is
	// acknowledged and not counted.
	ErrDuplicate = errors.New("session: message was already decrypted")
	// ErrKeyDropped means that the message is so late that its key may have been
	// dropped. It counts towards a broken session, unless the client knows the
	// envelope: a message that was read long ago can give this error too.
	ErrKeyDropped = errors.New("session: message key is no longer stored")
	// ErrOutOfReach means that a message of a confirmed session is more than
	// MaxAdvance ahead. The session is broken, and §5.6 says when to start
	// over (§6.4).
	ErrOutOfReach = errors.New("session: chain is out of reach")
	// ErrWrongSession means that the envelope does not belong to this session.
	ErrWrongSession = errors.New("session: envelope belongs to another session")
	// ErrWrongIdentity means that a first message carries another device
	// identity than the verified one of the sender it names (§5.3).
	ErrWrongIdentity = errors.New("session: first message does not come from the device it names")
	// ErrUnanswered means that nobody answered this session in time. It can
	// still decrypt, but a new one is needed for sending (§5.2).
	ErrUnanswered = errors.New("session: unanswered for too long")
	// ErrReceiveOnly means that the session comes from a restored old copy of the
	// store and must not send: start a new one.
	ErrReceiveOnly = errors.New("session: this session only receives")
	// ErrNotForUs means that a sealed blob does not open with this device's key.
	ErrNotForUs = errors.New("session: sealed blob does not open")
	// ErrTooLong means that content does not fit into any size bucket.
	ErrTooLong = errors.New("session: content is too long")
)

func malformed(format string, args ...any) error {
	return fmt.Errorf("session: "+format, args...)
}

// Self is this device: its verified public identity and its private KEM key.
type Self struct {
	UserID   account.UserID
	DeviceID uint16
	Ident    account.DeviceIdent
	IDK      *cryptocore.Hybrid768Private
}

// NewSelf combines this device's entry in its own signed list with its keys.
func NewSelf(d *account.Device, keys *account.DeviceKeys) (*Self, error) {
	if string(d.IDK.Bytes()) != string(keys.IDK.Public().Bytes()) {
		return nil, malformed("these keys do not belong to this device")
	}
	return &Self{UserID: d.UserID, DeviceID: d.DeviceID, Ident: d.Ident, IDK: keys.IDK}, nil
}
