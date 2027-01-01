package session

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"slices"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

type role byte

const (
	initiator role = 1
	responder role = 2
)

// Sizes of the message headers, everything before the ciphertext (§5.2, §5.4,
// §6.2), and of the ratchet part that a chain repeats in every message.
const (
	normalPart = cryptocore.Hybrid768PublicSize + cryptocore.KEM768CiphertextSize
	acceptPart = normalPart + cryptocore.KEM768CiphertextSize
)

func headerSize(msgType byte) int {
	switch msgType {
	case TypeInitial:
		return initialPrefix + 4
	case TypeNormal:
		return 4 + normalPart + 8
	case TypeAccept:
		return 4 + acceptPart + 8
	}
	return 0
}

// chain is one receiving chain. Only the last one in Session.chains can still
// advance; the others are kept for messages that arrive late.
type chain struct {
	id   [32]byte // H(part)
	key  []byte   // chain key, nil if the chain cannot advance
	next uint32   // number of the next message that was not reached yet
	// skipped holds the message keys of messages that were passed over.
	skipped map[uint32][32]byte
	// dropped: below this number, skipped keys may have been dropped.
	dropped uint32
}

// Session is one session with one peer device. See the package documentation
// for how it must be stored.
type Session struct {
	role       role
	generation uint32
	self       account.DeviceIdent
	peerUser   account.UserID
	peerDevice uint16
	peer       account.DeviceIdent
	peerIDK    []byte
	ad, th     [32]byte
	tag        Tag
	replayID   [32]byte
	prefixHash [32]byte // of the initial message up to RA_pub
	fetchedAt  uint64   // initiator only

	setAside, receiveOnly       bool
	lastDecrypted, waitingSince uint64 // Unix ms, see Info

	// confirmed is peer_confirmed of §5.4. An initiator's session is proven
	// with the same message; a responder's is proven from the start.
	confirmed bool

	rk [32]byte
	// Either we have a sending chain and wait for the peer to answer its
	// ratchet key (own, sendPart and sendKey are set), or the peer has answered
	// and the next message we send takes a step (peerRatchet is set).
	own         []byte // private ratchet key, 96 bytes
	sendType    byte
	sendPart    []byte // the part, or the whole prefix of an initial message
	sendKey     []byte
	sent        uint32 // messages in the current or, before a step, the last chain
	prev        uint32 // pn
	peerRatchet []byte

	accept [32]byte // initiator: id of the accept chain, once there is one
	chains []chain
}

func ratchetKeys(rk [32]byte, context [32]byte, secrets ...[]byte) (newRK, ck [32]byte, err error) {
	ikm := make([]byte, 0, 3*32)
	for _, s := range secrets {
		ikm = append(ikm, s...)
		cryptocore.Wipe(s)
	}
	defer cryptocore.Wipe(ikm)
	k, err := cryptocore.KDF(ikm, rk[:], quietly.DomainV2RatchetRoot, context[:], 64)
	if err != nil {
		return newRK, ck, err
	}
	copy(newRK[:], k[:32])
	copy(ck[:], k[32:])
	cryptocore.Wipe(k)
	return newRK, ck, nil
}

func messageKey(ck []byte) [32]byte  { return [32]byte(cryptocore.HMACSHA256(ck, []byte{0x01})) }
func nextChainKey(ck []byte) []byte  { return cryptocore.HMACSHA256(ck, []byte{0x02}) }
func hashParts(p ...[]byte) [32]byte { return sha256.Sum256(slices.Concat(p...)) }

// messageAEAD expands a message key into the AEAD key and nonce (§6.3).
func messageAEAD(mk [32]byte) (key, nonce []byte, err error) {
	k, err := cryptocore.KDF(mk[:], nil, quietly.DomainV2RatchetMessage, nil, 44)
	if err != nil {
		return nil, nil, err
	}
	return k[:32], k[32:], nil
}

// Seal encrypts content for the peer device and returns the sealed blob, ready
// for the server. The blob gets the smallest size that fits, or minBucket if
// that is larger: a client uses the same size for all devices that get one
// message (§8).
//
// In a session that nobody has answered, nowMS decides whether the peer can
// still have the prekeys; the result is ErrUnanswered if not.
func (s *Session) Seal(self *Self, content []byte, minBucket int, nowMS uint64) ([]byte, error) {
	return s.seal(systemEntropy{}, self, content, minBucket, nowMS)
}

func (s *Session) seal(ent entropy, self *Self, content []byte, minBucket int, nowMS uint64) ([]byte, error) {
	if err := s.checkSelf(self); err != nil {
		return nil, err
	}
	if s.receiveOnly {
		return nil, ErrReceiveOnly
	}
	if !s.Info().CanSend(nowMS) {
		return nil, ErrUnanswered
	}
	// Everything new is computed on a copy of the sending side, which replaces
	// the old one only after the blob is finished.
	n := *s
	if s.role == responder && !s.confirmed && s.waitingSince == 0 {
		n.waitingSince = max(nowMS, 1)
	}
	if s.peerRatchet != nil {
		if err := n.sendStep(ent, self); err != nil {
			return nil, err
		}
	}
	if n.sent == math.MaxUint32 {
		return nil, malformed("the chain is full")
	}

	size := BucketFor(n.sendType, len(content))
	if size == 0 {
		return nil, ErrTooLong
	}
	if minBucket != 0 {
		if !ValidBlobSize(minBucket) {
			return nil, malformed("%d is not a bucket size", minBucket)
		}
		size = max(size, minBucket)
	}

	inner := make([]byte, 0, size)
	if n.sendType == TypeInitial {
		inner = append(inner, n.sendPart...)
	} else {
		inner = append(inner, quietly.VersionByteV2, n.sendType)
		inner = binary.BigEndian.AppendUint16(inner, quietly.SuiteV2)
		inner = append(inner, n.sendPart...)
		inner = binary.BigEndian.AppendUint32(inner, n.prev)
	}
	inner = binary.BigEndian.AppendUint32(inner, n.sent)

	mk := messageKey(n.sendKey)
	key, nonce, err := messageAEAD(mk)
	cryptocore.Wipe(mk[:])
	if err != nil {
		return nil, err
	}
	defer cryptocore.Wipe(key)
	plain := pad(content, size-overhead(n.sendType)+lengthSize)
	defer cryptocore.Wipe(plain)
	ct, err := cryptocore.SealChaCha(key, nonce, plain, slices.Concat(n.ad[:], inner))
	if err != nil {
		return nil, err
	}
	inner = append(inner, ct...)

	idk, err := cryptocore.ParseHybrid768Public(n.peerIDK)
	if err != nil {
		return nil, err
	}
	blob, err := seal(ent, self, n.peerUser, n.peerDevice, idk, n.tag, inner)
	if err != nil {
		return nil, err
	}
	if len(blob) != size {
		return nil, malformed("blob of %d bytes instead of %d", len(blob), size)
	}

	old := s.sendKey
	n.sendKey = nextChainKey(n.sendKey)
	n.sent++
	*s = n
	cryptocore.Wipe(old)
	return blob, nil
}

// Bucket returns the size of the blob that Seal would make for content of n
// bytes, or 0 if it does not fit. A client that sends one message to several
// devices takes the largest of these sizes for all of them (§8).
func (s *Session) Bucket(n int) int {
	t := s.sendType
	if s.peerRatchet != nil {
		t = TypeNormal
		if s.role == responder && s.sendType == 0 {
			t = TypeAccept
		}
	}
	return BucketFor(t, n)
}

// sendStep starts a new sending chain against the peer's ratchet key (§5.4,
// §6.1). The responder's first chain also encapsulates to the initiator's
// long-term key, which is what proves the initiator.
func (s *Session) sendStep(ent entropy, self *Self) error {
	peer, err := cryptocore.ParseHybrid768Public(s.peerRatchet)
	if err != nil {
		return err
	}
	r, err := newHybrid768(ent)
	if err != nil {
		return err
	}
	defer r.Wipe()
	ssR, ctR := ent.encaps768(peer.Encapsulator())
	dh, err := r.ECDH(peer.X())
	if err != nil {
		return err
	}
	part := append(r.Public().Bytes(), ctR...)

	var rk, ck [32]byte
	// A responder that has never sent has no sending key from before.
	if s.role == responder && s.sendType == 0 {
		idk, err := cryptocore.ParseHybrid768Public(s.peerIDK)
		if err != nil {
			return err
		}
		ssID, ctID := ent.encaps768(idk.Encapsulator())
		part = append(part, ctID...)
		s.sendType = TypeAccept
		rk, ck, err = ratchetKeys(s.rk, hashParts(part, s.peerRatchet, s.peerIDK), ssR, ssID, dh)
		if err != nil {
			return err
		}
	} else {
		s.sendType = TypeNormal
		rk, ck, err = ratchetKeys(s.rk, hashParts(part, s.peerRatchet), ssR, dh)
		if err != nil {
			return err
		}
	}
	s.rk, s.sendKey, s.sendPart, s.own = rk, ck[:], part, r.Bytes()
	s.prev, s.sent = s.sent, 0
	s.peerRatchet = nil
	return nil
}

// advance derives a chain from position from to position to and returns the new
// chain key and the keys of the last MaxSkipPerChain messages it passed.
func advance(ck []byte, from, to uint32) ([]byte, map[uint32][32]byte) {
	ck = slices.Clone(ck)
	keys := make(map[uint32][32]byte)
	for n := from; n < to; n++ {
		if to-n <= MaxSkipPerChain {
			keys[n] = messageKey(ck)
		}
		next := nextChainKey(ck)
		cryptocore.Wipe(ck)
		ck = next
	}
	return ck, keys
}

// skipTo moves the chain to position to, keeping the keys it passes. At most
// MaxSkipPerChain keys stay; the oldest go first.
func (c *chain) skipTo(to uint32) {
	if c.key == nil || to <= c.next {
		return
	}
	key, keys := advance(c.key, c.next, to)
	c.addSkipped(keys, c.next, to)
	cryptocore.Wipe(c.key)
	c.key, c.next = key, to
}

func (c *chain) addSkipped(keys map[uint32][32]byte, from, to uint32) {
	if c.skipped == nil {
		c.skipped = make(map[uint32][32]byte, len(keys))
	}
	if to-from > MaxSkipPerChain {
		c.dropped = to - MaxSkipPerChain
	}
	for n, k := range keys {
		c.skipped[n] = k
	}
	if over := len(c.skipped) - MaxSkipPerChain; over > 0 {
		order := make([]uint32, 0, len(c.skipped))
		for n := range c.skipped {
			order = append(order, n)
		}
		slices.Sort(order)
		for _, n := range order[:over] {
			delete(c.skipped, n)
			c.dropped = max(c.dropped, n+1)
		}
	}
}

// Open decrypts a message in this session and returns its content. The caller
// has found the session by the names and the tag of the envelope, and the
// content belongs to the peer of the session (Info), not to those names.
//
// On any error the session is exactly as it was (§6.3).
func (s *Session) Open(self *Self, e *Envelope, nowMS uint64) ([]byte, error) {
	content, err := s.open(self, e)
	if err == ErrOutOfReach && !s.confirmed {
		// The position in a header is not proved. In a confirmed session only
		// the peer knows the tag; anyone can make a first message, and it must
		// not look like a reason to start over.
		return nil, ErrDecrypt
	}
	if err != nil {
		return nil, err
	}
	s.setAside = false
	if s.confirmed {
		s.waitingSince = 0
	}
	s.lastDecrypted = max(nowMS, 1)
	return content, nil
}

func (s *Session) open(self *Self, e *Envelope) ([]byte, error) {
	if err := s.checkSelf(self); err != nil {
		return nil, err
	}
	if e.UserID != s.peerUser || e.DeviceID != s.peerDevice || e.Tag != s.tag {
		return nil, ErrWrongSession
	}
	size := headerSize(e.Type)
	header, ct := e.inner[:size], e.inner[size:]
	n := binary.BigEndian.Uint32(header[size-4:])

	// Which types are valid depends on the role and on what was seen (§5.3).
	var id [32]byte
	var part []byte
	switch {
	case e.Type == TypeInitial && s.role == responder:
		if sha256.Sum256(header[:initialPrefix]) != s.prefixHash {
			return nil, ErrDecrypt
		}
		id = sha256.Sum256(header[offRA:initialPrefix])
	case e.Type == TypeAccept && s.role == initiator, e.Type == TypeNormal && (s.role == responder || s.confirmed):
		part = header[4 : size-8]
		id = sha256.Sum256(part)
		if e.Type == TypeAccept && s.confirmed && id != s.accept {
			return nil, ErrDecrypt
		}
	default:
		return nil, ErrDecrypt
	}

	for i := range s.chains {
		if s.chains[i].id == id {
			return s.openInChain(&s.chains[i], n, header, ct)
		}
	}
	if part == nil || s.own == nil {
		return nil, ErrDecrypt // an old chain that is not kept, or nobody's
	}
	return s.openInNewChain(self, e.Type, id, part, n, header, ct)
}

func (s *Session) openInChain(c *chain, n uint32, header, ct []byte) ([]byte, error) {
	if n < c.next {
		mk, ok := c.skipped[n]
		if !ok {
			if n < c.dropped {
				return nil, ErrKeyDropped
			}
			return nil, ErrDuplicate
		}
		content, err := s.decrypt(mk, header, ct)
		if err != nil {
			return nil, err
		}
		delete(c.skipped, n)
		return content, nil
	}
	if c.key == nil {
		return nil, ErrKeyDropped // the end of this chain was out of reach
	}
	if n-c.next > MaxAdvance {
		return nil, ErrOutOfReach
	}
	key, keys := advance(c.key, c.next, n)
	content, err := s.decrypt(messageKey(key), header, ct)
	if err != nil {
		cryptocore.Wipe(key)
		return nil, err
	}
	c.addSkipped(keys, c.next, n)
	cryptocore.Wipe(c.key)
	c.key, c.next = nextChainKey(key), n+1
	cryptocore.Wipe(key)
	return content, nil
}

// openInNewChain takes the receiving step for a chain that was not seen before.
// The message is decrypted first and the rest of the old chain is derived after,
// so a forged header costs as little as possible.
func (s *Session) openInNewChain(self *Self, msgType byte, id [32]byte, part []byte, n uint32, header, ct []byte) ([]byte, error) {
	if n > MaxAdvance {
		return nil, ErrOutOfReach
	}
	prev := binary.BigEndian.Uint32(header[len(header)-8:])
	if msgType == TypeAccept && prev != 0 {
		return nil, ErrDecrypt // it is the first chain the responder sends
	}
	peer, err := cryptocore.ParseHybrid768Public(part[:cryptocore.Hybrid768PublicSize])
	if err != nil {
		return nil, ErrDecrypt
	}
	own, err := cryptocore.NewHybrid768Private(s.own)
	if err != nil {
		return nil, err
	}
	defer own.Wipe()
	ss, err := own.Decapsulate(part[cryptocore.Hybrid768PublicSize:normalPart])
	if err != nil {
		return nil, ErrDecrypt
	}
	dh, err := own.ECDH(peer.X())
	if err != nil {
		return nil, ErrDecrypt
	}
	var rk, ck [32]byte
	if msgType == TypeAccept {
		ssID, err := self.IDK.Decapsulate(part[normalPart:])
		if err != nil {
			return nil, ErrDecrypt
		}
		rk, ck, err = ratchetKeys(s.rk, hashParts(part, own.Public().Bytes(), self.IDK.Public().Bytes()), ss, ssID, dh)
		if err != nil {
			return nil, err
		}
	} else {
		rk, ck, err = ratchetKeys(s.rk, hashParts(part, own.Public().Bytes()), ss, dh)
		if err != nil {
			return nil, err
		}
	}

	c := chain{id: id, key: ck[:]}
	key, keys := advance(c.key, 0, n)
	content, err := s.decrypt(messageKey(key), header, ct)
	if err != nil {
		cryptocore.Wipe(key)
		cryptocore.Wipe(ck[:])
		return nil, err
	}
	c.addSkipped(keys, 0, n)
	c.key, c.next = nextChainKey(key), n+1
	cryptocore.Wipe(key)
	cryptocore.Wipe(ck[:])

	// The message is authentic. Close the old chain: keep the keys of what is
	// still missing from it, as far as it can be reached (§6.4).
	if len(s.chains) > 0 {
		old := &s.chains[len(s.chains)-1]
		if prev > old.next {
			old.skipTo(old.next + min(prev-old.next, MaxAdvance))
		}
		cryptocore.Wipe(old.key)
		old.key = nil
	}
	s.chains = append(s.chains, c)
	if len(s.chains) > MaxSkippedChains {
		s.chains = slices.Clone(s.chains[1:])
	}
	if msgType == TypeAccept {
		s.accept = id
	}
	s.confirmed = true
	s.rk = rk
	s.peerRatchet = peer.Bytes()
	// Our chain has been answered, so its keys are not needed any more.
	cryptocore.Wipe(s.own)
	cryptocore.Wipe(s.sendKey)
	s.own, s.sendKey, s.sendPart = nil, nil, nil
	return content, nil
}

func (s *Session) decrypt(mk [32]byte, header, ct []byte) ([]byte, error) {
	key, nonce, err := messageAEAD(mk)
	cryptocore.Wipe(mk[:])
	if err != nil {
		return nil, err
	}
	defer cryptocore.Wipe(key)
	plain, err := cryptocore.OpenChaCha(key, nonce, ct, slices.Concat(s.ad[:], header))
	if err != nil {
		return nil, ErrDecrypt
	}
	content, err := unpad(plain)
	if err != nil {
		return nil, ErrDecrypt
	}
	return content, nil
}

// Wipe overwrites the secrets of a session that is no longer needed.
func (s *Session) Wipe() {
	cryptocore.Wipe(s.rk[:])
	cryptocore.Wipe(s.own)
	cryptocore.Wipe(s.sendKey)
	for i := range s.chains {
		cryptocore.Wipe(s.chains[i].key)
		clear(s.chains[i].skipped)
	}
	s.chains = nil
}
