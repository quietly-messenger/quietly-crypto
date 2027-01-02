package session

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

const now = uint64(1798800000000)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// testEntropy gives the same bytes each time. log collects every draw.
type testEntropy struct {
	seed string
	n    uint32
	log  *[][]byte
}

func (e *testEntropy) bytes(n int) ([]byte, error) {
	var out []byte
	for i := uint32(0); len(out) < n; i++ {
		h := sha256.New()
		h.Write([]byte(e.seed))
		h.Write(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, e.n), i))
		out = h.Sum(out)
	}
	e.n++
	if e.log != nil {
		*e.log = append(*e.log, bytes.Clone(out[:n]))
	}
	return out[:n], nil
}

func (e *testEntropy) encaps768(ek *mlkem.EncapsulationKey768) (ss, ct []byte) {
	ss, ct, err := mlkemtest.Encapsulate768(ek, must(e.bytes(32)))
	if err != nil {
		panic(err)
	}
	return ss, ct
}

func (e *testEntropy) encaps1024(ek *mlkem.EncapsulationKey1024) (ss, ct []byte) {
	ss, ct, err := mlkemtest.Encapsulate1024(ek, must(e.bytes(32)))
	if err != nil {
		panic(err)
	}
	return ss, ct
}

// party is one device with an account of its own.
type party struct {
	aik    *cryptocore.CompositePrivateKey
	keys   *account.DeviceKeys
	dev    *account.Device
	self   *Self
	spk    *cryptocore.Hybrid1024Private
	otpk   *cryptocore.Hybrid1024Private
	man    []byte
	manSig []byte
}

func newParty(ent entropy) *party {
	p := &party{
		aik:  must(cryptocore.NewCompositePrivateKey(must(ent.bytes(cryptocore.CompositeSeedSize)))),
		keys: must(account.NewDeviceKeys(must(ent.bytes(account.DeviceKeysSize)))),
		spk:  must(cryptocore.NewHybrid1024Private(must(ent.bytes(cryptocore.HybridPrivateSize)))),
		otpk: must(cryptocore.NewHybrid1024Private(must(ent.bytes(cryptocore.HybridPrivateSize)))),
	}
	id := must(account.DeriveUserID(p.aik.PublicKey()))
	rec := must(p.keys.Record(id, 1, now))
	list := &account.List{UserID: id, Version: 1, IssuedAt: now, NextDeviceID: 2, Username: "someone", Host: "q.example.org",
		Entries: []account.ListEntry{{DeviceID: 1, Primary: true, Suite: quietly.SuiteV2, RecordHash: account.RecordHash(rec)}}}
	p.dev = must(list.Device(p.aik.PublicKey(), rec))
	p.self = must(NewSelf(p.dev, p.keys))
	var err error
	p.man, p.manSig, err = account.SignManifest(p.keys.DSK, &account.Manifest{
		UserID: id, DeviceID: 1, ManifestID: 1, CreatedAt: now,
		SignedPrekey: account.PrekeyPublic{ID: 11, Key: p.spk.Public()},
		OneTime:      []account.OneTimeEntry{{ID: 21, Hash: account.OneTimeHash(p.otpk.Public().Bytes())}},
	})
	if err != nil {
		panic(err)
	}
	return p
}

func (p *party) bundle(oneTime bool) *account.Bundle {
	q := &account.BundleQuery{Device: p.dev, Manifest: p.man, Signature: p.manSig, NowMS: now}
	if oneTime {
		q.OneTimeID, q.OneTime = 21, p.otpk.Public().Bytes()
	}
	return must(account.VerifyBundle(q))
}

func (p *party) prekeys(info *InitialInfo) *Prekeys {
	k := &Prekeys{SignedID: info.SignedID, Signed: p.spk, OneTimeID: info.OneTimeID}
	if info.OneTimeID != 0 {
		k.OneTime = p.otpk
	}
	return k
}

// respond opens a first message from peer.
func (p *party) respond(peer *party, blob []byte) (*Session, []byte, error) {
	e, err := Open(p.self, blob)
	if err != nil {
		return nil, nil, err
	}
	info, err := e.Initial()
	if err != nil {
		return nil, nil, err
	}
	return Respond(p.self, e, peer.dev, p.prekeys(info), now)
}

// pair is an established or half-established conversation.
type pair struct {
	t    testing.TB
	ent  entropy
	a, b *party
	sa   *Session // initiator
	sb   *Session // nil until b has read a first message
}

func newPair(t testing.TB, oneTime bool) *pair { return newPairWith(t, systemEntropy{}, oneTime) }

func newPairWith(t testing.TB, ent entropy, oneTime bool) *pair {
	t.Helper()
	p := &pair{t: t, ent: ent, a: newParty(ent), b: newParty(ent)}
	p.sa = must(initiate(ent, p.a.self, p.b.bundle(oneTime), 1))
	return p
}

// established returns a pair in which both sides have confirmed each other.
func established(t testing.TB) *pair { return establishedWith(t, systemEntropy{}) }

func establishedWith(t testing.TB, ent entropy) *pair {
	t.Helper()
	p := newPairWith(t, ent, true)
	p.start("hello")
	p.ba("hi")
	p.ab("how are you")
	return p
}

func (p *pair) sealA(text string) []byte {
	p.t.Helper()
	blob, err := p.sa.seal(p.ent, p.a.self, []byte(text), 0, now)
	if err != nil {
		p.t.Fatal(err)
	}
	return blob
}

func (p *pair) sealB(text string) []byte {
	p.t.Helper()
	blob, err := p.sb.seal(p.ent, p.b.self, []byte(text), 0, now)
	if err != nil {
		p.t.Fatal(err)
	}
	return blob
}

func (p *pair) start(text string) {
	p.t.Helper()
	s, got, err := p.b.respond(p.a, p.sealA(text))
	if err != nil || string(got) != text {
		p.t.Fatalf("first message: %q, %v", got, err)
	}
	p.sb = s
}

func (p *pair) readA(blob []byte) ([]byte, error) {
	e, err := Open(p.a.self, blob)
	if err != nil {
		return nil, err
	}
	return p.sa.Open(p.a.self, e, now)
}

func (p *pair) readB(blob []byte) ([]byte, error) {
	e, err := Open(p.b.self, blob)
	if err != nil {
		return nil, err
	}
	return p.sb.Open(p.b.self, e, now)
}

func (p *pair) expect(read func([]byte) ([]byte, error), blob []byte, text string) {
	p.t.Helper()
	got, err := read(blob)
	if err != nil || string(got) != text {
		p.t.Fatalf("got %q, %v, want %q", got, err, text)
	}
}

// ab and ba send one message and read it.
func (p *pair) ab(text string) { p.t.Helper(); p.expect(p.readB, p.sealA(text), text) }
func (p *pair) ba(text string) { p.t.Helper(); p.expect(p.readA, p.sealB(text), text) }

// unchanged runs f, which must fail with want (nil: any error), and checks that
// the session is the same afterwards.
func unchanged(t testing.TB, name string, s *Session, want error, f func() error) {
	t.Helper()
	before := s.Export()
	err := f()
	if err == nil || want != nil && err != want {
		t.Errorf("%s: %v, want %v", name, err, want)
	}
	if !bytes.Equal(before, s.Export()) {
		t.Errorf("%s: the session changed", name)
	}
}
