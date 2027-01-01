package session

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// Sealed sender (§7).
const (
	tagSize = cryptocore.AEADTagSize

	// version || suite || E_pub || ct, which is also the AAD.
	sealedHeader = 1 + 2 + cryptocore.X25519PublicKeySize + cryptocore.KEM768CiphertextSize
	sealedPrefix = sealedHeader + cryptocore.AEADNonceSize
	payloadFixed = 1 + 16 + 2 + 1 + 16 + 1 + 8 + 4

	sealedOverhead = sealedPrefix + payloadFixed + tagSize
)

// Tag is session_tag: it finds the session of a message without trying each.
type Tag [8]byte

// Envelope is an opened sealed blob. Who sent it is only claimed: the names are
// proved when the message decrypts in a session with that device, and nothing
// may be shown, stored or announced before (§7).
type Envelope struct {
	UserID   account.UserID
	DeviceID uint16
	Type     byte
	Tag      Tag

	inner   []byte
	payload []byte
}

// Payload returns the opened payload, for callers that cannot hold an Envelope
// between Open and Session.Open. ParseEnvelope reads it back.
func (e *Envelope) Payload() []byte { return e.payload }

// ParseEnvelope restores an envelope from its payload. It checks the same as
// Open, except that it cannot know whether the payload came from a sealed blob.
func ParseEnvelope(self *Self, payload []byte) (*Envelope, error) {
	return parsePayload(self, payload)
}

func sealedKeys(ss, dh, ePub, ct, idkPub []byte, user account.UserID, device uint16) (kEnc, kNonce []byte, err error) {
	h := sha256.New()
	h.Write(ePub)
	h.Write(ct)
	h.Write(idkPub)
	h.Write(user[:])
	h.Write(binary.BigEndian.AppendUint16(nil, device))
	ikm := append(append(make([]byte, 0, 64), ss...), dh...)
	defer cryptocore.Wipe(ikm)
	k, err := cryptocore.KDF(ikm, nil, quietly.DomainV2SealedSender, h.Sum(nil), 64)
	if err != nil {
		return nil, nil, err
	}
	return k[:32], k[32:], nil
}

// seal hides the sender of inner from everyone but the recipient device.
func seal(ent entropy, self *Self, user account.UserID, device uint16, idk *cryptocore.Hybrid768Public, tag Tag, inner []byte) ([]byte, error) {
	payload := make([]byte, 0, payloadFixed+len(inner))
	payload = append(payload, quietly.VersionByteV2)
	payload = append(payload, self.UserID[:]...)
	payload = binary.BigEndian.AppendUint16(payload, self.DeviceID)
	payload = append(payload, 0x00)                // pairwise
	payload = append(payload, make([]byte, 16)...) // no group
	payload = append(payload, inner[1])
	payload = append(payload, tag[:]...)
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(inner)))
	payload = append(payload, inner...)

	// The ephemeral key and the nonce depend on the payload and on our own
	// private key as well, so that a stuck random generator does not repeat them.
	random, err := ent.bytes(32)
	if err != nil {
		return nil, err
	}
	defer cryptocore.Wipe(random)
	hash := sha256.Sum256(payload)
	x := self.IDK.X()
	ikm := append(append(append(make([]byte, 0, 96), random...), x...), hash[:]...)
	cryptocore.Wipe(x)
	defer cryptocore.Wipe(ikm)
	eX, err := cryptocore.KDF(ikm, nil, quietly.DomainV2SealedEphemeral, nil, 32)
	if err != nil {
		return nil, err
	}
	defer cryptocore.Wipe(eX)
	ePub, err := cryptocore.X25519PublicKey(eX)
	if err != nil {
		return nil, err
	}
	dh, err := cryptocore.X25519(eX, idk.X())
	if err != nil {
		return nil, err
	}
	defer cryptocore.Wipe(dh)
	ss, ct := ent.encaps768(idk.Encapsulator())
	defer cryptocore.Wipe(ss)
	kEnc, kNonce, err := sealedKeys(ss, dh, ePub, ct, idk.Bytes(), user, device)
	if err != nil {
		return nil, err
	}
	defer cryptocore.Wipe(kEnc)
	defer cryptocore.Wipe(kNonce)
	nonce := cryptocore.HMACSHA256(kNonce, append(append(make([]byte, 0, 32+len(payload)), random...), payload...))[:cryptocore.AEADNonceSize]

	blob := make([]byte, 0, sealedPrefix+len(payload)+tagSize)
	blob = append(blob, quietly.VersionByteV2)
	blob = binary.BigEndian.AppendUint16(blob, quietly.SuiteV2)
	blob = append(blob, ePub...)
	blob = append(blob, ct...)
	sealed, err := cryptocore.Seal(kEnc, nonce, payload, blob[:sealedHeader])
	if err != nil {
		return nil, err
	}
	blob = append(blob, nonce...)
	return append(blob, sealed...), nil
}

// Open opens a sealed blob addressed to this device. Any error means: drop the
// envelope and acknowledge it.
func Open(self *Self, blob []byte) (*Envelope, error) {
	if !ValidBlobSize(len(blob)) || blob[0] != quietly.VersionByteV2 || binary.BigEndian.Uint16(blob[1:]) != quietly.SuiteV2 {
		return nil, ErrNotForUs
	}
	ePub, ct := blob[3:35], blob[35:sealedHeader]
	dh, err := self.IDK.ECDH(ePub)
	if err != nil {
		return nil, ErrNotForUs
	}
	defer cryptocore.Wipe(dh)
	ss, err := self.IDK.Decapsulate(ct)
	if err != nil {
		return nil, ErrNotForUs
	}
	defer cryptocore.Wipe(ss)
	kEnc, kNonce, err := sealedKeys(ss, dh, ePub, ct, self.IDK.Public().Bytes(), self.UserID, self.DeviceID)
	if err != nil {
		return nil, err
	}
	defer cryptocore.Wipe(kEnc)
	defer cryptocore.Wipe(kNonce)
	p, err := cryptocore.Open(kEnc, blob[sealedHeader:sealedPrefix], blob[sealedPrefix:], blob[:sealedHeader])
	if err != nil {
		return nil, ErrNotForUs
	}
	return parsePayload(self, p)
}

func parsePayload(self *Self, p []byte) (*Envelope, error) {
	if len(p) < payloadFixed || p[0] != quietly.VersionByteV2 || uint64(binary.BigEndian.Uint32(p[45:])) != uint64(len(p)-payloadFixed) {
		return nil, malformed("malformed sealed payload")
	}
	e := &Envelope{DeviceID: binary.BigEndian.Uint16(p[17:]), Type: p[36], inner: p[payloadFixed:], payload: p}
	copy(e.UserID[:], p[1:])
	copy(e.Tag[:], p[37:])
	for _, c := range p[19:36] { // session_type and group_id
		if c != 0 {
			return nil, malformed("group messages are not supported")
		}
	}
	if e.DeviceID == 0 || e.UserID == self.UserID && e.DeviceID == self.DeviceID {
		return nil, malformed("envelope names an impossible sender")
	}
	n := headerSize(e.Type)
	if n == 0 || len(e.inner) < n+tagSize || e.inner[0] != quietly.VersionByteV2 || e.inner[1] != e.Type ||
		binary.BigEndian.Uint16(e.inner[2:]) != quietly.SuiteV2 {
		return nil, malformed("malformed message")
	}
	return e, nil
}
