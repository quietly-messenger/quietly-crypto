package session

import (
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

// Info describes a session for the client's own tables. It contains no secret.
type Info struct {
	UserID   account.UserID // the peer
	DeviceID uint16
	Ident    account.DeviceIdent
	Tag      Tag

	Initiator  bool
	Generation uint32
	Transcript [32]byte // TH
	ReplayID   [32]byte // H(EK_A_pub)
	// Proven: we have decrypted a message in this session (§5.5).
	Proven bool
	// Confirmed: the peer has shown that it holds the ML-KEM key of its device
	// identity (peer_confirmed, §5.4).
	Confirmed bool
	// SetAside: one of the two sides declared the session broken, and nothing
	// new has been decrypted in it since (§5.6). See Session.SetAside.
	SetAside bool
	// ReceiveOnly: the session comes from a restored old copy of the store. It
	// never sends again. See Session.SetReceiveOnly.
	ReceiveOnly bool
	// FetchedAtMS is when the initiator fetched the bundle, 0 for a responder.
	FetchedAtMS uint64
	// LastDecryptedMS is when a message was last decrypted, 0 if never.
	LastDecryptedMS uint64
	// WaitingSinceMS is when a responder first sent something in the session
	// while it was not confirmed, 0 otherwise.
	WaitingSinceMS uint64
}

// Info returns the description of the session.
func (s *Session) Info() Info {
	return Info{
		UserID: s.peerUser, DeviceID: s.peerDevice, Ident: s.peer, Tag: s.tag,
		Initiator: s.role == initiator, Generation: s.generation, Transcript: s.th, ReplayID: s.replayID,
		Proven: s.role == responder || s.confirmed, Confirmed: s.confirmed, SetAside: s.setAside, ReceiveOnly: s.receiveOnly,
		FetchedAtMS: s.fetchedAt, LastDecryptedMS: s.lastDecrypted, WaitingSinceMS: s.waitingSince,
	}
}

// SetAside marks the session as broken (§5.6). Starting over sets aside all
// sessions with the device, and so does the mark "rs" of the peer for those in
// which something was decrypted before. The mark goes by itself when another
// message decrypts.
func (s *Session) SetAside() { s.setAside = true }

// SetReceiveOnly makes the session useless for sending, for good. It is for all
// sessions in a store that turned out to be an old copy: another message in
// them would use a key and nonce a second time.
func (s *Session) SetReceiveOnly() { s.receiveOnly = true }

// elapsed reports whether more than limit has passed since a time that our own
// clock gave. A time in the future means that the clock was wrong, and then
// nobody knows how much has passed.
func elapsed(sinceMS, nowMS, limit uint64) bool {
	if sinceMS > nowMS {
		return sinceMS-nowMS > clockToleranceMS
	}
	return nowMS-sinceMS > limit
}

// CanSend reports whether the peer can still read a new message in the session,
// as far as we know: in one that it has not answered yet, it needs prekeys that
// it does not keep for long.
func (i Info) CanSend(nowMS uint64) bool {
	return !i.ReceiveOnly && (i.Proven || !elapsed(i.FetchedAtMS, nowMS, UnansweredMS))
}

// History is what the client keeps about one peer device beyond its sessions. It
// has to survive their deletion.
type History struct {
	// EverConfirmed: a confirmed session with this device exists or existed.
	EverConfirmed bool
	// WaitingSinceMS is when we first sent something in any unconfirmed session
	// that the peer started, 0 if we never did. Any confirmation clears it.
	WaitingSinceMS uint64
}

// distrustful reports whether sessions of the peer that it has not confirmed
// are out of the question for sending: because it has confirmed one before, or
// because we have been answering for a day without any confirmation. The time
// counts for the device and not for each session. Otherwise somebody who can
// forge first messages only has to send a new one each day to swallow every
// answer (§5.5).
func (h History) distrustful(infos []Info, nowMS uint64) bool {
	since := h.WaitingSinceMS
	for i := range infos {
		if infos[i].Confirmed {
			return true
		}
		if w := infos[i].WaitingSinceMS; w != 0 && (since == 0 || w < since) {
			since = w
		}
	}
	return h.EverConfirmed || since != 0 && elapsed(since, nowMS, UnansweredMS)
}

// better reports whether the proven session a goes before b for sending.
//
// A confirmed session goes before one that is not, whatever the generation.
// Otherwise someone who can forge first messages could take over a
// conversation with a session of the same or a higher generation (§5.5).
func better(a, b *Info) bool {
	if a.Confirmed != b.Confirmed {
		return a.Confirmed
	}
	if a.SetAside != b.SetAside {
		return b.SetAside
	}
	if a.Generation != b.Generation {
		return a.Generation > b.Generation
	}
	return slices.Compare(a.Transcript[:], b.Transcript[:]) < 0
}

// Choose returns the index of the session in which to send to one peer device,
// or -1 if a new one has to be started (§5.5). All infos must be of sessions
// with the same device identity.
//
// An answer that belongs to one certain session, such as the ack that confirms
// a new one, is sent there and not where Choose says.
func Choose(infos []Info, h History, nowMS uint64) int {
	distrust := h.distrustful(infos, nowMS)
	best, own := -1, -1
	for i := range infos {
		in := &infos[i]
		switch {
		case in.ReceiveOnly:
		case in.Proven:
			if best < 0 || better(in, &infos[best]) {
				best = i
			}
		case !in.SetAside && (own < 0 || in.Generation > infos[own].Generation):
			own = i
		}
	}
	// A session that works is never left because of a start of our own:
	// whoever starts over sets the others aside first (§5.6).
	if best >= 0 && !infos[best].SetAside && (infos[best].Confirmed || !distrust) {
		return best
	}
	if own < 0 {
		return -1
	}
	if infos[own].CanSend(nowMS) {
		return own
	}
	// Nobody answered our start in time. A confirmed session that was set aside
	// may still be good, because anyone can make us believe that it is broken.
	// One that is not confirmed may be forged, so the next start follows.
	if best >= 0 && infos[best].Confirmed {
		return best
	}
	return -1
}

// AnswerDue reports whether an answer is owed in session at, after a message of
// msgType was decrypted there. If there is nothing to say, the answer is an
// empty ack. It goes into this session, not into the one that Choose returns
// (§5.5). holding says whether content from this session waits for its
// confirmation.
//
//   - An initiator answers an accept message. That confirms the session for the
//     other side, and an earlier answer may have been lost.
//   - A responder answers a first message in an unconfirmed session if it has
//     another proven session, because it would otherwise go on sending there, or
//     if it holds content.
//
// To whom answers go, how many and how late is up to the client: only accepted
// contacts and own devices, with the limits and the random delay of §5.5.
func AnswerDue(infos []Info, at int, msgType byte, holding bool) bool {
	in := &infos[at]
	if in.ReceiveOnly {
		return false
	}
	if in.Initiator {
		return msgType == TypeAccept
	}
	if msgType != TypeInitial || in.Confirmed {
		return false
	}
	if holding {
		return true
	}
	for i := range infos {
		if i != at && infos[i].Proven {
			return true
		}
	}
	return false
}

// Evict returns the indexes of the sessions to delete, so that at most
// MaxSessionsPerDevice stay with one peer device of each kind: confirmed ones,
// those that the peer started and has not confirmed, and our own starts that
// nobody has answered (§5.5). They are counted apart, so that forged first
// messages push out nothing but each other. Of each kind, the session in which
// nothing was decrypted for the longest time goes first, but never the one that
// Choose returns and never at, the session whose message is being processed (-1
// if there is none).
func Evict(infos []Info, h History, nowMS uint64, at int) []int {
	chosen := Choose(infos, h, nowMS)
	var groups [3][]int
	var count [3]int
	for i := range infos {
		kind := 1
		switch {
		case infos[i].Confirmed:
			kind = 0
		case !infos[i].Proven:
			kind = 2
		}
		count[kind]++
		if i != chosen && i != at {
			groups[kind] = append(groups[kind], i)
		}
	}
	var out []int
	for kind, group := range groups {
		slices.SortStableFunc(group, func(a, b int) int {
			return cmp.Compare(infos[a].lastUsed(nowMS), infos[b].lastUsed(nowMS))
		})
		if over := count[kind] - MaxSessionsPerDevice; over > 0 {
			out = append(out, group[:min(over, len(group))]...)
		}
	}
	slices.Sort(out)
	return out
}

func (i *Info) lastUsed(nowMS uint64) uint64 {
	t := i.LastDecryptedMS
	if !i.Proven {
		t = i.FetchedAtMS
	}
	if t > nowMS && t-nowMS > clockToleranceMS {
		return 0 // the clock was wrong; otherwise this session would stay for good
	}
	return t
}

// NextGeneration returns the generation for a new session. highest is the
// highest one known for the device identity, 0 if there was none: of sessions
// that this device started and of confirmed ones only, or a forged first message
// could use up the numbers. The client keeps it when it deletes sessions. restored is true after the local
// store turned out to be an old copy (§14.2, start counter).
func NextGeneration(highest uint32, restored bool) (uint32, error) {
	step := uint32(1)
	if restored {
		step = 1000
	}
	if highest > maxGeneration || maxGeneration-highest < step {
		return 0, malformed("no generation left after %d", highest)
	}
	return highest + step, nil
}

// The stored form of a session:
//
//	0x02 || flags || fixed fields || sending side || receiving chains || SHA-256
//
// It is private to this package and holds secret keys: it belongs in the
// client's encrypted database. The checksum finds damage and is no protection
// against anyone who can write there.
const (
	stateVersion = 0x02

	flagResponder = 1 << 0
	flagConfirmed = 1 << 1
	flagAnswered  = 1 << 2 // peerRatchet is set, a step is due
	flagAside     = 1 << 3
	flagReceive   = 1 << 4
	allFlags      = 1<<5 - 1

	stateFixed = 1 + 1 + 8 + 8 + 4 + 32 + 16 + 2 + 32 + cryptocore.Hybrid768PublicSize + 32 + 32 + 8 + 32 + 32 + 8 + 32 + 32 + 1 + 4 + 4
	maxPart    = initialPrefix
	// MaxStateSize is the largest stored session.
	MaxStateSize = stateFixed + cryptocore.HybridPrivateSize + 32 + 2 + maxPart + cryptocore.Hybrid768PublicSize +
		1 + MaxSkippedChains*(32+1+32+4+4+2+MaxSkipPerChain*(4+32)) + sha256.Size
)

var errState = errors.New("session: stored session is damaged")

// Export returns the stored form.
func (s *Session) Export() []byte {
	b := make([]byte, 0, 8192)
	b = append(b, stateVersion)
	var flags byte
	if s.role == responder {
		flags |= flagResponder
	}
	if s.confirmed {
		flags |= flagConfirmed
	}
	if s.peerRatchet != nil {
		flags |= flagAnswered
	}
	if s.setAside {
		flags |= flagAside
	}
	if s.receiveOnly {
		flags |= flagReceive
	}
	b = append(b, flags)
	b = binary.BigEndian.AppendUint64(b, s.lastDecrypted)
	b = binary.BigEndian.AppendUint64(b, s.waitingSince)
	b = binary.BigEndian.AppendUint32(b, s.generation)
	b = append(b, s.self[:]...)
	b = append(b, s.peerUser[:]...)
	b = binary.BigEndian.AppendUint16(b, s.peerDevice)
	b = append(b, s.peer[:]...)
	b = append(b, s.peerIDK...)
	b = append(b, s.ad[:]...)
	b = append(b, s.th[:]...)
	b = append(b, s.tag[:]...)
	b = append(b, s.replayID[:]...)
	b = append(b, s.prefixHash[:]...)
	b = binary.BigEndian.AppendUint64(b, s.fetchedAt)
	b = append(b, s.accept[:]...)
	b = append(b, s.rk[:]...)
	b = append(b, s.sendType)
	b = binary.BigEndian.AppendUint32(b, s.sent)
	b = binary.BigEndian.AppendUint32(b, s.prev)
	if s.peerRatchet != nil {
		b = append(b, s.peerRatchet...)
	} else {
		b = append(b, s.own...)
		b = append(b, s.sendKey...)
		b = append(b, s.sendPart...)
	}
	b = append(b, byte(len(s.chains)))
	for i := range s.chains {
		c := &s.chains[i]
		b = append(b, c.id[:]...)
		if c.key != nil {
			b = append(b, 1)
			b = append(b, c.key...)
		} else {
			b = append(b, 0)
		}
		b = binary.BigEndian.AppendUint32(b, c.next)
		b = binary.BigEndian.AppendUint32(b, c.dropped)
		b = binary.BigEndian.AppendUint16(b, uint16(len(c.skipped)))
		order := make([]uint32, 0, len(c.skipped))
		for n := range c.skipped {
			order = append(order, n)
		}
		slices.Sort(order)
		for _, n := range order {
			k := c.skipped[n]
			b = binary.BigEndian.AppendUint32(b, n)
			b = append(b, k[:]...)
		}
	}
	sum := sha256.Sum256(b)
	return append(b, sum[:]...)
}

// reader takes fixed-size fields off a byte slice.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || len(r.b) < n {
		r.bad = true
		return make([]byte, n)
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) clone(n int) []byte { return slices.Clone(r.take(n)) }
func (r *reader) hash() [32]byte     { return [32]byte(r.take(32)) }
func (r *reader) u8() byte           { return r.take(1)[0] }
func (r *reader) u16() uint16        { return binary.BigEndian.Uint16(r.take(2)) }
func (r *reader) u32() uint32        { return binary.BigEndian.Uint32(r.take(4)) }
func (r *reader) u64() uint64        { return binary.BigEndian.Uint64(r.take(8)) }

// Import restores a session from its stored form. An error means that the
// session is lost and has to be replaced (§5.6).
func Import(b []byte) (*Session, error) {
	if len(b) < stateFixed+sha256.Size || len(b) > MaxStateSize || b[0] != stateVersion {
		return nil, errState
	}
	body := b[:len(b)-sha256.Size]
	sum := sha256.Sum256(body)
	if subtle.ConstantTimeCompare(sum[:], b[len(body):]) != 1 {
		return nil, errState
	}
	r := &reader{b: body[1:]}
	flags := r.u8()
	s := &Session{role: initiator, confirmed: flags&flagConfirmed != 0, setAside: flags&flagAside != 0, receiveOnly: flags&flagReceive != 0}
	if flags&flagResponder != 0 {
		s.role = responder
	}
	s.lastDecrypted, s.waitingSince = r.u64(), r.u64()
	s.generation = r.u32()
	s.self = account.DeviceIdent(r.hash())
	s.peerUser = account.UserID(r.take(16))
	s.peerDevice = r.u16()
	s.peer = account.DeviceIdent(r.hash())
	s.peerIDK = r.clone(cryptocore.Hybrid768PublicSize)
	s.ad, s.th = r.hash(), r.hash()
	s.tag = Tag(r.take(8))
	s.replayID, s.prefixHash = r.hash(), r.hash()
	s.fetchedAt = r.u64()
	s.accept, s.rk = r.hash(), r.hash()
	s.sendType = r.u8()
	s.sent, s.prev = r.u32(), r.u32()
	if flags&flagAnswered != 0 {
		s.peerRatchet = r.clone(cryptocore.Hybrid768PublicSize)
	} else {
		n := 0
		switch s.sendType {
		case TypeInitial:
			n = initialPrefix
		case TypeNormal:
			n = normalPart
		case TypeAccept:
			n = acceptPart
		default:
			return nil, errState
		}
		s.own = r.clone(cryptocore.HybridPrivateSize)
		s.sendKey = r.clone(32)
		s.sendPart = r.clone(n)
	}
	chains := int(r.u8())
	if chains > MaxSkippedChains {
		return nil, errState
	}
	for i := range chains {
		c := chain{id: r.hash()}
		switch r.u8() {
		case 0:
		case 1:
			c.key = r.clone(32)
		default:
			return nil, errState
		}
		c.next, c.dropped = r.u32(), r.u32()
		n := int(r.u16())
		if n > MaxSkipPerChain || (c.key != nil) != (i == chains-1) {
			return nil, errState
		}
		if n > 0 {
			c.skipped = make(map[uint32][32]byte, n)
		}
		for range n {
			at := r.u32()
			c.skipped[at] = r.hash()
			if at >= c.next {
				return nil, errState
			}
		}
		if len(c.skipped) != n {
			return nil, errState
		}
		s.chains = append(s.chains, c)
	}
	if r.bad || len(r.b) != 0 || !s.consistent(flags) {
		return nil, errState
	}
	return s, nil
}

// consistent checks what every session that Export can write has in common.
func (s *Session) consistent(flags byte) bool {
	if flags&^allFlags != 0 || s.generation == 0 || s.generation > maxGeneration || s.peerDevice == 0 {
		return false
	}
	if s.role == initiator && s.ad != associatedData(s.self, s.peer) || s.role == responder && s.ad != associatedData(s.peer, s.self) {
		return false
	}
	if s.tag != sessionTag(s.th) || s.waitingSince != 0 && (s.role == initiator || s.confirmed) {
		return false
	}
	if s.role == initiator && s.peerRatchet != nil && !s.confirmed {
		return false
	}
	// A responder has received from the start; an initiator once confirmed.
	if (len(s.chains) > 0) != (s.role == responder || s.confirmed) {
		return false
	}
	switch s.sendType {
	case 0:
		if s.role != responder || s.confirmed || s.peerRatchet == nil {
			return false
		}
	case TypeInitial:
		if s.role != initiator || s.peerRatchet == nil && s.confirmed {
			return false
		}
		if s.peerRatchet == nil && sha256.Sum256(s.sendPart) != s.prefixHash {
			return false
		}
	case TypeAccept:
		if s.role != responder {
			return false
		}
	case TypeNormal:
		if !s.confirmed {
			return false
		}
	default:
		return false
	}
	if _, err := cryptocore.ParseHybrid768Public(s.peerIDK); err != nil {
		return false
	}
	if s.peerRatchet != nil {
		_, err := cryptocore.ParseHybrid768Public(s.peerRatchet)
		return err == nil
	}
	// The stored private key belongs to the public key in the part we repeat.
	own, err := cryptocore.NewHybrid768Private(s.own)
	if err != nil {
		return false
	}
	defer own.Wipe()
	pub := s.sendPart[:cryptocore.Hybrid768PublicSize]
	if s.sendType == TypeInitial {
		pub = s.sendPart[offRA:]
	}
	return string(own.Public().Bytes()) == string(pub)
}
