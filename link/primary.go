package link

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// Offer is an offer that fits the scanned code.
type Offer struct {
	Name string // chosen by the other side: show it quoted

	code       Code
	lk         *cryptocore.Hybrid768Public
	dsk        []byte
	idk        *cryptocore.Hybrid768Public
	commitment [32]byte
}

// ReadOffer checks the offer from the mailbox against the code.
func ReadOffer(code *Code, offer []byte) (*Offer, error) {
	// The hash first: what does not fit the code is not parsed.
	if h := offerHash(code.ID[:], offer); h != code.OfferHash {
		return nil, malformed("the offer does not fit the code")
	}
	if len(offer) >= 2 && binary.BigEndian.Uint16(offer) != quietly.SuiteV2 {
		return nil, account.ErrSuite
	}
	if len(offer) < offerFixed || len(offer) != offerFixed+int(offer[offerFixed-1]) {
		return nil, malformed("malformed offer")
	}
	o := &Offer{code: *code, Name: string(offer[offerFixed:])}
	if !ValidName(o.Name) {
		return nil, malformed("invalid device name")
	}
	rest := offer[2:]
	next := func(n int) []byte { f := rest[:n]; rest = rest[n:]; return f }
	var err error
	if o.lk, err = cryptocore.ParseHybrid768Public(next(cryptocore.Hybrid768PublicSize)); err != nil {
		return nil, err
	}
	o.dsk = bytes.Clone(next(account.PublicKeySize))
	if err = cryptocore.CheckCompositePublicKey(o.dsk); err != nil {
		return nil, err
	}
	if o.idk, err = cryptocore.ParseHybrid768Public(next(cryptocore.Hybrid768PublicSize)); err != nil {
		return nil, err
	}
	o.commitment = [32]byte(next(32))
	return o, nil
}

// Primary is the side of the primary device.
type Primary struct {
	shown      bool // the reveal was checked
	offerHash  [32]byte
	secret     [secretSize]byte
	helloHash  [32]byte
	commitment [32]byte
	k2         [32]byte
	userID     account.UserID
	dsk        []byte
	idk        *cryptocore.Hybrid768Public
}

// Hello answers the offer and says who this account is, and nothing else. Store
// the state together with the hello before the hello is sent.
func (o *Offer) Hello(acc *Account) (p *Primary, hello []byte, err error) {
	return o.hello(systemEntropy{}, acc)
}

func (o *Offer) hello(ent entropy, acc *Account) (p *Primary, hello []byte, err error) {
	if acc.Host != o.code.Host {
		return nil, nil, ErrOtherServer
	}
	plain, err := acc.bytes()
	if err != nil {
		return nil, nil, err
	}
	ePriv, err := ent.bytes(cryptocore.X25519PrivateKeySize)
	if err != nil {
		return nil, nil, err
	}
	defer cryptocore.Wipe(ePriv)
	ePub, err := cryptocore.X25519PublicKey(ePriv)
	if err != nil {
		return nil, nil, err
	}
	dh, err := cryptocore.X25519(ePriv, o.lk.X())
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ent.encaps768(o.lk.Encapsulator())
	k, err := keys(ss, dh, o.code.Secret[:], ePub, ct, o.lk.Bytes(), o.code.OfferHash)
	if err != nil {
		return nil, nil, err
	}
	defer cryptocore.Wipe(k)
	nonce, err := ent.bytes(cryptocore.AEADNonceSize)
	if err != nil {
		return nil, nil, err
	}
	sealed, err := cryptocore.Seal(k[:32], nonce, plain, o.code.OfferHash[:])
	if err != nil {
		return nil, nil, err
	}
	hello = append(append(append(append(make([]byte, 0, helloFixed+len(sealed)), ePub...), ct...), nonce...), sealed...)
	return &Primary{
		offerHash: o.code.OfferHash, secret: o.code.Secret, helloHash: sha256.Sum256(hello), commitment: o.commitment,
		k2: [32]byte(k[32:]), userID: acc.UserID, dsk: o.dsk, idk: o.idk,
	}, hello, nil
}

// Reveal checks the reveal against the offer and returns the digits. Go on only
// after the user has said that the other screen shows the same ones.
func (p *Primary) Reveal(reveal []byte) (string, error) {
	h := sha256.Sum256(reveal)
	if len(reveal) != RevealSize || !equal(h[:], p.commitment[:]) {
		return "", malformed("the reveal does not fit the offer")
	}
	p.shown = true
	return digits(p.offerHash, p.helloHash, reveal, p.secret[:]), nil
}

// Record returns the record of the new device, to be put into the next device
// list with next_device_id of the current one.
func (p *Primary) Record(deviceID uint16, createdAt uint64) ([]byte, error) {
	if !p.shown {
		return nil, ErrUsed
	}
	return (&account.Record{UserID: p.userID, DeviceID: deviceID, CreatedAt: createdAt, DSK: p.dsk, IDK: p.idk}).Encode()
}

// Grant seals the content of §12.2. Call it once, after the list with the new
// record was accepted by the server.
func (p *Primary) Grant(content []byte) ([]byte, error) { return p.grant(systemEntropy{}, content) }

func (p *Primary) grant(ent entropy, content []byte) ([]byte, error) {
	if !p.shown {
		return nil, ErrUsed
	}
	if len(content) > MaxContent {
		return nil, malformed("the grant is too long")
	}
	const overhead = cryptocore.AEADNonceSize + cryptocore.AEADTagSize
	size := (overhead + 4 + len(content) + grantStep - 1) / grantStep * grantStep
	plain := make([]byte, size-overhead)
	defer cryptocore.Wipe(plain)
	binary.BigEndian.PutUint32(plain, uint32(len(content)))
	copy(plain[4:], content)
	nonce, err := ent.bytes(cryptocore.AEADNonceSize)
	if err != nil {
		return nil, err
	}
	sealed, err := cryptocore.Seal(p.k2[:], nonce, plain, grantAAD(p.offerHash, p.helloHash))
	if err != nil {
		return nil, err
	}
	return append(nonce, sealed...), nil
}

const primarySize = stateCommon + 32 + 32 + 32 + 16 + account.PublicKeySize + cryptocore.Hybrid768PublicSize

// Wipe overwrites the secrets.
func (p *Primary) Wipe() {
	cryptocore.Wipe(p.secret[:])
	cryptocore.Wipe(p.k2[:])
}

// Export returns the state. It holds secrets.
func (p *Primary) Export() []byte {
	kind := byte(stateHello)
	if p.shown {
		kind = stateShown
	}
	b := append(make([]byte, 0, primarySize), kind)
	for _, f := range [][]byte{p.offerHash[:], p.secret[:], p.helloHash[:], p.commitment[:], p.k2[:], p.userID[:], p.dsk, p.idk.Bytes()} {
		b = append(b, f...)
	}
	return b
}

// ImportPrimary reads what Export returned.
func ImportPrimary(b []byte) (*Primary, error) {
	if len(b) != primarySize || b[0] != stateHello && b[0] != stateShown {
		return nil, ErrState
	}
	p := &Primary{shown: b[0] == stateShown}
	rest := b[1:]
	for _, f := range [][]byte{p.offerHash[:], p.secret[:], p.helloHash[:], p.commitment[:], p.k2[:], p.userID[:]} {
		rest = rest[copy(f, rest):]
	}
	p.dsk = bytes.Clone(rest[:account.PublicKeySize])
	var err error
	if p.idk, err = cryptocore.ParseHybrid768Public(rest[account.PublicKeySize:]); err != nil || cryptocore.CheckCompositePublicKey(p.dsk) != nil {
		return nil, ErrState
	}
	return p, nil
}
