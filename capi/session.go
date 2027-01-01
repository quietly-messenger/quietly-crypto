package capi

import (
	"slices"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/session"
)

// state reads a stored session. Damage is a case of its own: it means that the
// session is lost, not that the caller made a mistake.
func (a *Args) state() (*session.Session, error) {
	b := a.Bytes()
	if a.bad {
		return nil, errArgument
	}
	s, err := session.Import(b)
	if err != nil {
		return nil, errState
	}
	return s, nil
}

// infoFields is how many fields describe a session.
const infoFields = 11

func packInfo(i session.Info) []byte {
	return Pack(i.UserID[:], u16(i.DeviceID), i.Ident[:], i.Tag[:], flag(i.Initiator), u32(i.Generation),
		i.Transcript[:], i.ReplayID[:], flag(i.Proven), flag(i.Confirmed), u64(i.FetchedAtMS))
}

func (a *Args) infos() []session.Info {
	var out []session.Info
	a.records(infoFields, func(r *Args) {
		out = append(out, session.Info{
			UserID: r.id(), DeviceID: r.u16(), Ident: account.DeviceIdent(r.hash()), Tag: session.Tag(r.Fixed(8)),
			Initiator: r.bool(), Generation: r.u32(), Transcript: r.hash(), ReplayID: r.hash(),
			Proven: r.bool(), Confirmed: r.bool(), FetchedAtMS: r.u64(),
		})
	})
	return out
}

func sessionInitiate(a *Args) ([][]byte, error) {
	self, peer := a.self(), a.peer()
	q := &account.BundleQuery{Device: peer, Manifest: a.Bytes(), Signature: a.Bytes(), OneTimeID: a.u32(), OneTime: a.Bytes(), LastManifestID: a.u32(), NowMS: a.u64()}
	generation := a.u32()
	if err := a.done(); err != nil {
		return nil, err
	}
	defer self.keys.Wipe()
	b, err := account.VerifyBundle(q)
	if err != nil {
		return nil, err
	}
	s, err := session.Initiate(self.Self, b, generation)
	if err != nil {
		return nil, errArgument
	}
	defer s.Wipe()
	return [][]byte{s.Export(), packInfo(s.Info()), u32(b.ManifestID), flag(b.OneTimeWithheld)}, nil
}

func sessionSeal(a *Args) ([][]byte, error) {
	self := a.self()
	s, serr := a.state()
	content, bucket, now := a.Bytes(), a.u32(), a.u64()
	if err := a.done(); err != nil {
		return nil, err
	}
	defer self.keys.Wipe()
	if serr != nil {
		return nil, serr
	}
	defer s.Wipe()
	if bucket != 0 && (bucket > 1<<20 || !session.ValidBlobSize(int(bucket))) {
		return nil, errArgument
	}
	blob, err := s.Seal(self.Self, content, int(bucket), now)
	if err != nil {
		return nil, err
	}
	return [][]byte{blob, s.Export(), packInfo(s.Info())}, nil
}

func envelopeOpen(a *Args) ([][]byte, error) {
	self, blob := a.self(), a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	defer self.keys.Wipe()
	// Whatever is wrong with a blob, the client does the same: drop it and
	// acknowledge it (§7).
	e, err := session.Open(self.Self, blob)
	if err != nil {
		return nil, session.ErrNotForUs
	}
	var initial []byte
	if e.Type == session.TypeInitial {
		i, err := e.Initial()
		if err != nil {
			return nil, session.ErrNotForUs
		}
		initial = Pack(i.Ident[:], i.ReplayID[:], u32(i.Generation), u32(i.SignedID), u32(i.OneTimeID))
	}
	return [][]byte{e.Payload(), e.UserID[:], u16(e.DeviceID), u8(e.Type), e.Tag[:], initial}, nil
}

func (a *Args) envelope(self *self) *session.Envelope {
	b := a.Bytes()
	if a.bad {
		return nil
	}
	e, err := session.ParseEnvelope(self.Self, slices.Clone(b))
	if err != nil {
		a.bad = true
	}
	return e
}

func sessionOpen(a *Args) ([][]byte, error) {
	self := a.self()
	s, serr := a.state()
	e := a.envelope(self)
	if err := a.done(); err != nil {
		return nil, err
	}
	defer self.keys.Wipe()
	if serr != nil {
		return nil, serr
	}
	defer s.Wipe()
	content, err := s.Open(self.Self, e)
	if err != nil {
		return nil, err
	}
	return [][]byte{content, s.Export(), packInfo(s.Info())}, nil
}

func sessionRespond(a *Args) ([][]byte, error) {
	self, peer := a.self(), a.peer()
	e := a.envelope(self)
	spkID, spk, otpkID, otpk := a.u32(), a.Fixed(cryptocore.HybridPrivateSize), a.u32(), a.Optional()
	if err := a.done(); err != nil {
		return nil, err
	}
	defer self.keys.Wipe()
	k := &session.Prekeys{SignedID: spkID, OneTimeID: otpkID}
	var err error
	if k.Signed, err = cryptocore.NewHybrid1024Private(spk); err != nil {
		return nil, errArgument
	}
	defer k.Signed.Wipe()
	if otpk != nil {
		if k.OneTime, err = cryptocore.NewHybrid1024Private(otpk); err != nil {
			return nil, errArgument
		}
		defer k.OneTime.Wipe()
	}
	s, content, err := session.Respond(self.Self, e, peer, k)
	if err != nil {
		return nil, err
	}
	defer s.Wipe()
	return [][]byte{content, s.Export(), packInfo(s.Info())}, nil
}

func sessionBucket(a *Args) ([][]byte, error) {
	s, serr := a.state()
	n := a.u32()
	if err := a.done(); err != nil {
		return nil, err
	}
	if serr != nil {
		return nil, serr
	}
	defer s.Wipe()
	size := 0
	if n <= session.MaxContent {
		size = s.Bucket(int(n))
	}
	if size == 0 {
		return nil, session.ErrTooLong
	}
	return [][]byte{u32(uint32(size))}, nil
}

func sessionInfo(a *Args) ([][]byte, error) {
	s, serr := a.state()
	if err := a.done(); err != nil {
		return nil, err
	}
	if serr != nil {
		return nil, serr
	}
	defer s.Wipe()
	return [][]byte{packInfo(s.Info())}, nil
}

// none is the index that stands for "no session".
const none = 1<<32 - 1

func sessionChoose(a *Args) ([][]byte, error) {
	infos, now := a.infos(), a.u64()
	if err := a.done(); err != nil {
		return nil, err
	}
	at := uint32(none)
	if i := session.Choose(infos, now); i >= 0 {
		at = uint32(i)
	}
	var evict [][]byte
	for _, i := range session.Evict(infos, now) {
		evict = append(evict, u32(uint32(i)))
	}
	return [][]byte{u32(at), Pack(evict...)}, nil
}

func answerDue(a *Args) ([][]byte, error) {
	infos, at, msgType, was := a.infos(), a.u32(), a.u8(), a.bool()
	if err := a.done(); err != nil {
		return nil, err
	}
	if uint64(at) >= uint64(len(infos)) {
		return nil, errArgument
	}
	return [][]byte{flag(session.AnswerDue(infos, int(at), msgType, was))}, nil
}

func nextGeneration(a *Args) ([][]byte, error) {
	highest, restored := a.u32(), a.bool()
	if err := a.done(); err != nil {
		return nil, err
	}
	g, err := session.NextGeneration(highest, restored)
	return [][]byte{u32(g)}, err
}
