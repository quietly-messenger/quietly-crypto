package session

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// Layout of the initial message (§5.2). The first initialPrefix bytes are the
// same in every message of the session's first chain.
const (
	offIdent      = 4
	offEK         = 36
	offGeneration = 68
	offSPK        = 72
	offOTPK       = 76
	offCT         = 80
	offRA         = offCT + cryptocore.KEM1024CiphertextSize
	initialPrefix = offRA + cryptocore.Hybrid768PublicSize
)

// InitialInfo is what a first message says about itself. None of it is proved
// before Respond succeeds.
type InitialInfo struct {
	Ident      account.DeviceIdent
	ReplayID   [32]byte // H(EK_A_pub), see Respond
	Generation uint32
	SignedID   uint32
	OneTimeID  uint32 // 0 if no one-time prekey was used
}

// Initial reads a first message, so that the client can load the prekeys it
// names and look for it in the replay cache.
func (e *Envelope) Initial() (*InitialInfo, error) {
	if e.Type != TypeInitial {
		return nil, malformed("not a first message")
	}
	m := e.inner
	info := &InitialInfo{
		Ident:      account.DeviceIdent(m[offIdent:offEK]),
		ReplayID:   sha256.Sum256(m[offEK:offGeneration]),
		Generation: binary.BigEndian.Uint32(m[offGeneration:]),
		SignedID:   binary.BigEndian.Uint32(m[offSPK:]),
		OneTimeID:  binary.BigEndian.Uint32(m[offOTPK:]),
	}
	if info.Generation == 0 || info.Generation > maxGeneration || info.SignedID == 0 {
		return nil, malformed("malformed first message")
	}
	return info, nil
}

func associatedData(initiator, responder account.DeviceIdent) [32]byte {
	return cryptocore.LabelHash(quietly.DomainV2SessionAD, initiator[:], responder[:])
}

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// transcript is TH of §5.1. prefix is the initial message up to RA_pub.
func transcript(ad [32]byte, prefix, spkPub, otpkPub []byte) [32]byte {
	return cryptocore.LabelHash(quietly.DomainV2Transcript,
		prefix[2:4], ad[:], prefix[offGeneration:offSPK], prefix[offEK:offGeneration],
		prefix[offSPK:offOTPK], spkPub, prefix[offOTPK:offCT], otpkPub,
		prefix[offCT:offRA], prefix[offRA:])
}

// handshakeKeys derives RK || CK_A. It wipes the secrets.
func handshakeKeys(th [32]byte, secrets ...[]byte) (rk, ck [32]byte, err error) {
	var ikm []byte
	ikm = make([]byte, 0, 5*32)
	for _, s := range secrets {
		ikm = append(ikm, s...)
		cryptocore.Wipe(s)
	}
	defer cryptocore.Wipe(ikm)
	k, err := cryptocore.KDF(ikm, nil, quietly.DomainV2Handshake, th[:], 64)
	if err != nil {
		return rk, ck, err
	}
	copy(rk[:], k[:32])
	copy(ck[:], k[32:])
	cryptocore.Wipe(k)
	return rk, ck, nil
}

func sessionTag(th [32]byte) Tag {
	h := cryptocore.LabelHash(quietly.DomainV2SessionTag, th[:])
	return Tag(h[:8])
}

// Initiate starts a session with the device of a verified bundle. generation is
// 1 for the first session with that device identity, and otherwise comes from
// NextGeneration. Nothing is sent yet: the first Seal makes the first message.
func Initiate(self *Self, b *account.Bundle, generation uint32) (*Session, error) {
	return initiate(systemEntropy{}, self, b, generation)
}

func initiate(ent entropy, self *Self, b *account.Bundle, generation uint32) (*Session, error) {
	if generation == 0 || generation > maxGeneration {
		return nil, malformed("generation %d out of range", generation)
	}
	if b.Device.Ident == self.Ident || b.Device.UserID == self.UserID && b.Device.DeviceID == self.DeviceID {
		return nil, malformed("a device has no session with itself")
	}
	ekPriv, err := ent.bytes(cryptocore.X25519PrivateKeySize)
	if err != nil {
		return nil, err
	}
	defer cryptocore.Wipe(ekPriv)
	ekPub, err := cryptocore.X25519PublicKey(ekPriv)
	if err != nil {
		return nil, err
	}
	ra, err := newHybrid768(ent)
	if err != nil {
		return nil, err
	}
	defer ra.Wipe()

	kp, otpkID := b.Signed.Key, uint32(0)
	var otpkPub []byte
	if b.OneTime != nil {
		kp, otpkID, otpkPub = b.OneTime.Key, b.OneTime.ID, b.OneTime.Key.Bytes()
	}
	ss, ct := ent.encaps1024(kp.Encapsulator())

	p := make([]byte, 0, initialPrefix)
	p = append(p, quietly.VersionByteV2, TypeInitial)
	p = binary.BigEndian.AppendUint16(p, quietly.SuiteV2)
	p = append(p, self.Ident[:]...)
	p = append(p, ekPub...)
	p = binary.BigEndian.AppendUint32(p, generation)
	p = binary.BigEndian.AppendUint32(p, b.Signed.ID)
	p = binary.BigEndian.AppendUint32(p, otpkID)
	p = append(p, ct...)
	p = append(p, ra.Public().Bytes()...)

	dh1, err := self.IDK.ECDH(b.Signed.Key.X())
	if err != nil {
		return nil, err
	}
	dh2, err := cryptocore.X25519(ekPriv, b.Device.IDK.X())
	if err != nil {
		return nil, err
	}
	dh3, err := cryptocore.X25519(ekPriv, b.Signed.Key.X())
	if err != nil {
		return nil, err
	}
	var dh4 []byte
	if b.OneTime != nil {
		if dh4, err = cryptocore.X25519(ekPriv, b.OneTime.Key.X()); err != nil {
			return nil, err
		}
	}

	s := &Session{
		role: initiator, generation: generation, self: self.Ident,
		peerUser: b.Device.UserID, peerDevice: b.Device.DeviceID, peer: b.Device.Ident, peerIDK: b.Device.IDK.Bytes(),
		ad: associatedData(self.Ident, b.Device.Ident), replayID: sha256.Sum256(ekPub), fetchedAt: b.FetchedAtMS,
		prefixHash: sha256.Sum256(p), sendType: TypeInitial, sendPart: p, own: ra.Bytes(),
	}
	s.th = transcript(s.ad, p, b.Signed.Key.Bytes(), otpkPub)
	s.tag = sessionTag(s.th)
	rk, ck, err := handshakeKeys(s.th, ss, dh1, dh2, dh3, dh4)
	if err != nil {
		return nil, err
	}
	s.rk, s.sendKey = rk, ck[:]
	return s, nil
}

// Prekeys are the private prekeys that a first message names.
type Prekeys struct {
	SignedID  uint32
	Signed    *cryptocore.Hybrid1024Private
	OneTimeID uint32 // 0 if the message names none
	OneTime   *cryptocore.Hybrid1024Private
}

// Respond answers a first message: it runs the handshake, decrypts the message
// and returns the new session with the content.
//
// peer is the sender's device from a verified identity (account.VerifyIdentity),
// never anything the envelope says. If the message carries another identity the
// result is ErrWrongIdentity: fetch the sender's identity once more, and refuse
// the message if it still differs (§5.3).
//
// The client must refuse a message whose ReplayID is in its replay cache, and
// add it in the transaction that stores the new session. If a session with this
// device already has the same ReplayID, the message belongs to that session.
func Respond(self *Self, e *Envelope, peer *account.Device, keys *Prekeys, nowMS uint64) (*Session, []byte, error) {
	info, err := e.Initial()
	if err != nil {
		return nil, nil, err
	}
	if peer.UserID != e.UserID || peer.DeviceID != e.DeviceID || peer.Ident != info.Ident {
		return nil, nil, ErrWrongIdentity
	}
	if keys.Signed == nil || keys.SignedID != info.SignedID || keys.OneTimeID != info.OneTimeID || (keys.OneTime == nil) != (info.OneTimeID == 0) {
		return nil, nil, malformed("prekeys do not match the first message")
	}
	prefix := e.inner[:initialPrefix]
	ek := prefix[offEK:offGeneration]
	ra, err := cryptocore.ParseHybrid768Public(prefix[offRA:])
	if err != nil {
		return nil, nil, err
	}

	kp := keys.Signed
	var otpkPub, dh4 []byte
	if keys.OneTime != nil {
		kp, otpkPub = keys.OneTime, keys.OneTime.Public().Bytes()
		if dh4, err = keys.OneTime.ECDH(ek); err != nil {
			return nil, nil, err
		}
	}
	ss, err := kp.Decapsulate(prefix[offCT:offRA])
	if err != nil {
		return nil, nil, err
	}
	dh1, err := keys.Signed.ECDH(peer.IDK.X())
	if err != nil {
		return nil, nil, err
	}
	dh2, err := self.IDK.ECDH(ek)
	if err != nil {
		return nil, nil, err
	}
	dh3, err := keys.Signed.ECDH(ek)
	if err != nil {
		return nil, nil, err
	}

	s := &Session{
		role: responder, generation: info.Generation, self: self.Ident,
		peerUser: peer.UserID, peerDevice: peer.DeviceID, peer: peer.Ident, peerIDK: peer.IDK.Bytes(),
		ad: associatedData(peer.Ident, self.Ident), replayID: info.ReplayID,
		prefixHash: sha256.Sum256(prefix), peerRatchet: ra.Bytes(),
	}
	s.th = transcript(s.ad, prefix, keys.Signed.Public().Bytes(), otpkPub)
	s.tag = sessionTag(s.th)
	if s.tag != e.Tag {
		return nil, nil, malformed("the session tag does not fit the first message")
	}
	rk, ck, err := handshakeKeys(s.th, ss, dh1, dh2, dh3, dh4)
	if err != nil {
		return nil, nil, err
	}
	s.rk = rk
	s.chains = []chain{{id: sha256.Sum256(prefix[offRA:]), key: ck[:]}}
	content, err := s.Open(self, e, nowMS)
	if err != nil {
		s.Wipe()
		return nil, nil, err
	}
	return s, content, nil
}

// checkSelf makes sure that a session is used with the identity it was made for.
func (s *Session) checkSelf(self *Self) error {
	if self.Ident != s.self {
		return malformed("this session belongs to another device identity")
	}
	return nil
}
