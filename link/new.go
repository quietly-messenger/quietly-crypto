package link

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// New is the side of the new device.
type New struct {
	greeted   bool // a hello was accepted; lk is gone and the rest is set
	offerHash [32]byte
	secret    [secretSize]byte
	reveal    [RevealSize]byte
	host      string

	lk *cryptocore.Hybrid768Private

	helloHash [32]byte
	k2        [32]byte
	account   Account
}

// NewOffer starts linking. keys are the keys of this new device, name is what
// the other device shows, and host is the server of the account.
func NewOffer(keys *account.DeviceKeys, name, host string) (n *New, offer []byte, code *Code, err error) {
	return newOffer(systemEntropy{}, keys, name, host)
}

func newOffer(ent entropy, keys *account.DeviceKeys, name, host string) (n *New, offer []byte, code *Code, err error) {
	if !ValidName(name) {
		return nil, nil, nil, malformed("invalid device name")
	}
	if !account.ValidHost(host) {
		return nil, nil, nil, malformed("invalid host name")
	}
	r, err := ent.bytes(cryptocore.HybridPrivateSize + IDSize + secretSize + RevealSize)
	if err != nil {
		return nil, nil, nil, err
	}
	defer cryptocore.Wipe(r)
	n = &New{host: host}
	if n.lk, err = cryptocore.NewHybrid768Private(r[:96]); err != nil {
		return nil, nil, nil, err
	}
	code = &Code{ID: [IDSize]byte(r[96:112]), Secret: [secretSize]byte(r[112:144]), Host: host}
	n.secret = code.Secret
	n.reveal = [RevealSize]byte(r[144:])
	commitment := sha256.Sum256(n.reveal[:])

	offer = make([]byte, 0, offerFixed+len(name))
	offer = binary.BigEndian.AppendUint16(offer, quietly.SuiteV2)
	offer = append(offer, n.lk.Public().Bytes()...)
	offer = append(offer, keys.DSK.PublicKey()...)
	offer = append(offer, keys.IDK.Public().Bytes()...)
	offer = append(offer, commitment[:]...)
	offer = append(offer, byte(len(name)))
	offer = append(offer, name...)
	code.OfferHash = offerHash(code.ID[:], offer)
	n.offerHash = code.OfferHash
	return n, offer, code, nil
}

// Hello reads the hello from the mailbox. Store the state that Export returns
// afterwards, and only then put the reveal into the mailbox. Show the digits
// and the username; the account is real only after the user has compared the
// digits.
func (n *New) Hello(hello []byte) (acc *Account, sixDigits string, reveal []byte, err error) {
	if n.greeted {
		return nil, "", nil, ErrUsed
	}
	bad := malformed("malformed hello")
	if len(hello) < helloFixed {
		return nil, "", nil, bad
	}
	ePub, ct := hello[:32], hello[32:32+cryptocore.KEM768CiphertextSize]
	dh, err := n.lk.ECDH(ePub)
	if err != nil {
		return nil, "", nil, bad
	}
	ss, err := n.lk.Decapsulate(ct)
	if err != nil {
		return nil, "", nil, bad
	}
	k, err := keys(ss, dh, n.secret[:], ePub, ct, n.lk.Public().Bytes(), n.offerHash)
	if err != nil {
		return nil, "", nil, err
	}
	defer cryptocore.Wipe(k)
	plain, err := cryptocore.Decrypt(k[:32], hello[32+cryptocore.KEM768CiphertextSize:], n.offerHash[:])
	if err != nil {
		return nil, "", nil, bad
	}
	if acc, err = parseAccount(plain); err != nil {
		return nil, "", nil, err
	}
	if acc.Host != n.host {
		return nil, "", nil, ErrOtherServer
	}
	n.greeted = true
	n.helloHash = sha256.Sum256(hello)
	n.k2 = [32]byte(k[32:])
	n.account = *acc
	n.lk.Wipe()
	n.lk = nil
	return acc, digits(n.offerHash, n.helloHash, n.reveal[:], n.secret[:]), append([]byte(nil), n.reveal[:]...), nil
}

// Account layout: user_id (16) || AIK_pub || length || username || length || host.
func (a *Account) bytes() ([]byte, error) {
	if len(a.Key) != account.PublicKeySize || !account.ValidUsername(a.Username) || !account.ValidHost(a.Host) {
		return nil, malformed("malformed account")
	}
	b := append(append(make([]byte, 0, 2300), a.UserID[:]...), a.Key...)
	b = append(append(b, byte(len(a.Username))), a.Username...)
	return append(append(b, byte(len(a.Host))), a.Host...), nil
}

func parseAccount(b []byte) (*Account, error) {
	const names = 16 + account.PublicKeySize
	bad := malformed("malformed account")
	if len(b) < names+1 {
		return nil, bad
	}
	a := &Account{UserID: account.UserID(b[:16]), Key: bytes.Clone(b[16:names])}
	rest := b[names:]
	for _, s := range []*string{&a.Username, &a.Host} {
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return nil, bad
		}
		end := 1 + int(rest[0])
		*s, rest = string(rest[1:end]), rest[end:]
	}
	if len(rest) != 0 || !account.ValidUsername(a.Username) || !account.ValidHost(a.Host) {
		return nil, bad
	}
	return a, cryptocore.CheckCompositePublicKey(a.Key)
}

// Grant opens the grant. Its content counts only after Finish succeeded too.
func (n *New) Grant(grant []byte) ([]byte, error) {
	if !n.greeted {
		return nil, ErrUsed
	}
	plain, err := cryptocore.Decrypt(n.k2[:], grant, grantAAD(n.offerHash, n.helloHash))
	if err != nil || len(plain) < 4 {
		return nil, malformed("malformed grant")
	}
	size := binary.BigEndian.Uint32(plain)
	if uint64(size) > uint64(len(plain)-4) {
		return nil, malformed("malformed grant")
	}
	for _, c := range plain[4+size:] {
		if c != 0 {
			return nil, malformed("malformed grant")
		}
	}
	return plain[4 : 4+size : 4+size], nil
}

// Finish checks the account after linking (§12.1 step 7). answer is what the
// server returns for the own user id; its fields UserID, Host, Username and
// PinnedKey are set here. The list must be signed by the key from the hello,
// that key must belong to the user id, and the list must name this device with
// exactly the keys of the offer. own is this device, record its record.
func (n *New) Finish(keys *account.DeviceKeys, answer *account.IdentityQuery) (id *account.Identity, own *account.Device, record []byte, err error) {
	if !n.greeted {
		return nil, nil, nil, ErrUsed
	}
	q := *answer
	q.UserID, q.Host, q.Username, q.PinnedKey, q.PinnedList = n.account.UserID, n.host, n.account.Username, nil, nil
	if !bytes.Equal(q.Key, n.account.Key) {
		return nil, nil, nil, account.ErrKeyChain
	}
	if id, err = account.VerifyIdentity(&q); err != nil {
		return nil, nil, nil, err
	}
	for _, d := range id.Devices {
		if !bytes.Equal(d.DSK, keys.DSK.PublicKey()) && !bytes.Equal(d.IDK.Bytes(), keys.IDK.Public().Bytes()) {
			continue
		}
		if own != nil || d.Primary || !bytes.Equal(d.DSK, keys.DSK.PublicKey()) || !bytes.Equal(d.IDK.Bytes(), keys.IDK.Public().Bytes()) {
			return nil, nil, nil, malformed("the list names this device wrongly")
		}
		own = d
	}
	if own == nil {
		return nil, nil, nil, malformed("the list does not name this device")
	}
	for _, r := range q.Records {
		if account.RecordHash(r) == own.RecordHash {
			record = r
		}
	}
	return id, own, record, nil
}

// States begin with one byte that says which side and step they belong to.
const (
	stateOffered = 0x61 // New, before the hello
	stateGreeted = 0x62 // New, after the hello
	stateHello   = 0x63 // Primary, before the reveal
	stateShown   = 0x64 // Primary, after the reveal

	stateCommon  = 1 + 32 + secretSize
	offeredFixed = stateCommon + RevealSize + cryptocore.HybridPrivateSize
	greetedFixed = stateCommon + RevealSize + 32 + 32
)

// Wipe overwrites the secrets.
func (n *New) Wipe() {
	cryptocore.Wipe(n.secret[:])
	cryptocore.Wipe(n.reveal[:])
	cryptocore.Wipe(n.k2[:])
	if n.lk != nil {
		n.lk.Wipe()
	}
}

// Export returns the state. It holds secrets.
func (n *New) Export() []byte {
	kind := byte(stateOffered)
	if n.greeted {
		kind = stateGreeted
	}
	b := append(make([]byte, 0, 2600), kind)
	b = append(b, n.offerHash[:]...)
	b = append(b, n.secret[:]...)
	b = append(b, n.reveal[:]...)
	if !n.greeted {
		k := n.lk.Bytes()
		defer cryptocore.Wipe(k)
		return append(append(b, k...), n.host...)
	}
	b = append(b, n.helloHash[:]...)
	b = append(b, n.k2[:]...)
	acc, err := n.account.bytes()
	if err != nil {
		panic(err) // it was parsed by parseAccount
	}
	return append(b, acc...)
}

// ImportNew reads what Export returned.
func ImportNew(b []byte) (*New, error) {
	if len(b) < stateCommon+RevealSize {
		return nil, ErrState
	}
	n := &New{offerHash: [32]byte(b[1:33]), secret: [secretSize]byte(b[33:65]), reveal: [RevealSize]byte(b[65:97])}
	var err error
	switch {
	case b[0] == stateOffered && len(b) > offeredFixed:
		n.host = string(b[offeredFixed:])
		n.lk, err = cryptocore.NewHybrid768Private(b[97:offeredFixed])
	case b[0] == stateGreeted && len(b) > greetedFixed:
		n.greeted = true
		n.helloHash, n.k2 = [32]byte(b[97:129]), [32]byte(b[129:161])
		var acc *Account
		if acc, err = parseAccount(b[greetedFixed:]); err == nil {
			n.account, n.host = *acc, acc.Host
		}
	default:
		err = ErrState
	}
	if err != nil || !account.ValidHost(n.host) {
		return nil, ErrState
	}
	return n, nil
}
