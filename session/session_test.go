package session

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

func TestSizesMatchSpecification(t *testing.T) {
	for name, v := range map[string][2]int{
		"initial header": {headerSize(TypeInitial), 2868}, "initial prefix": {initialPrefix, 2864},
		"normal header": {headerSize(TypeNormal), 2316}, "accept part": {acceptPart, 3392},
		"sealed AAD": {sealedHeader, 1123}, "payload": {payloadFixed, 49},
		"overhead normal": {overhead(TypeNormal), 3548}, "overhead accept": {overhead(TypeAccept), 4636}, "overhead initial": {overhead(TypeInitial), 4100},
		"offsets CT": {offCT, 80}, "offset RA": {offRA, 1648},
		"normal, 548 bytes": {BucketFor(TypeNormal, 548), 4096}, "normal, 549 bytes": {BucketFor(TypeNormal, 549), 8192},
		"accept, 3556 bytes": {BucketFor(TypeAccept, 3556), 8192}, "accept, 3557 bytes": {BucketFor(TypeAccept, 3557), 16384},
		"initial, 4092 bytes": {BucketFor(TypeInitial, 4092), 8192}, "initial, 0 bytes": {BucketFor(TypeInitial, 0), 8192},
		"largest": {BucketFor(TypeAccept, MaxContent), 65536}, "too large": {BucketFor(TypeNormal, MaxContent+1), 0},
	} {
		if v[0] != v[1] {
			t.Errorf("%s: %d, want %d", name, v[0], v[1])
		}
	}
}

func TestConversation(t *testing.T) {
	for _, oneTime := range []bool{true, false} {
		p := newPair(t, oneTime)
		if i := p.sa.Info(); i.Proven || i.Confirmed || !i.Initiator || i.Generation != 1 {
			t.Errorf("new session: %+v", i)
		}
		p.start("one")
		if i := p.sb.Info(); !i.Proven || i.Confirmed || i.Initiator || i.UserID != p.a.dev.UserID || i.Ident != p.a.dev.Ident {
			t.Errorf("responder: %+v", i)
		}
		p.ab("two, still an initial message")
		p.ba("three")
		if i := p.sa.Info(); !i.Proven || !i.Confirmed {
			t.Errorf("initiator after the first answer: %+v", i)
		}
		p.ba("four, still an accept message")
		if p.sb.Info().Confirmed {
			t.Error("the responder is confirmed before it has read a normal message")
		}
		p.ab("five")
		if !p.sb.Info().Confirmed {
			t.Error("the responder is not confirmed")
		}
		for i := range 10 {
			p.ba(fmt.Sprint("b", i))
			p.ab(fmt.Sprint("a", i))
			p.ab(fmt.Sprint("aa", i))
		}
		a, b := p.sa.Info(), p.sb.Info()
		if a.Transcript != b.Transcript || a.Tag != b.Tag || a.ReplayID != b.ReplayID {
			t.Error("the sides disagree about the session")
		}
	}
}

// TestMessageTypes follows the table in §5.3.
func TestMessageTypes(t *testing.T) {
	p := newPair(t, true)
	typeOf := func(who *party, blob []byte) byte { return must(Open(who.self, blob)).Type }
	m0, m1 := p.sealA("m0"), p.sealA("m1")
	if typeOf(p.b, m0) != TypeInitial || typeOf(p.b, m1) != TypeInitial {
		t.Error("initiator before a reply must send 0x01")
	}
	// The second message starts the session, the first one comes late.
	s, got, err := p.b.respond(p.a, m1)
	if err != nil || string(got) != "m1" {
		t.Fatal(err)
	}
	p.sb = s
	r0, r1 := p.sealB("r0"), p.sealB("r1")
	if typeOf(p.a, r0) != TypeAccept || typeOf(p.a, r1) != TypeAccept {
		t.Error("the responder's first chain must be 0x03")
	}
	p.expect(p.readA, r1, "r1")
	n0 := p.sealA("n0")
	if typeOf(p.b, n0) != TypeNormal {
		t.Error("initiator after a reply must send 0x02")
	}
	p.expect(p.readA, r0, "r0") // accept of the first chain, late
	p.expect(p.readB, n0, "n0")
	p.expect(p.readB, m0, "m0") // initial of this handshake, late
	if typeOf(p.a, p.sealB("x")) != TypeNormal {
		t.Error("the responder's second chain must be 0x02")
	}
}

func TestOutOfOrderAndLoss(t *testing.T) {
	p := established(t)
	var blobs [][]byte
	for i := range 10 {
		blobs = append(blobs, p.sealB(fmt.Sprint(i)))
	}
	for _, i := range []int{3, 9, 0, 5} {
		p.expect(p.readA, blobs[i], fmt.Sprint(i))
	}
	p.ab("step") // both sides move on, twice
	p.ba("step")
	p.ab("step")
	for _, i := range []int{1, 8, 2} {
		p.expect(p.readA, blobs[i], fmt.Sprint(i))
	}
	for _, i := range []int{3, 1} {
		unchanged(t, "replay", p.sa, ErrDuplicate, func() error { _, err := p.readA(blobs[i]); return err })
	}
	// 4, 6 and 7 wait until their chain is pushed out.
	for range MaxSkippedChains {
		p.ab("x")
		p.ba("y")
	}
	unchanged(t, "message of a forgotten chain", p.sa, ErrDecrypt, func() error { _, err := p.readA(blobs[4]); return err })
	p.ba("still fine")
}

func TestTampering(t *testing.T) {
	p := established(t)
	blob := p.sealA("secret")
	for i := 0; i < len(blob); i += 97 {
		bad := bytes.Clone(blob)
		bad[i] ^= 0x40
		if _, err := Open(p.b.self, bad); err == nil {
			t.Fatalf("sealed blob changed at %d was opened", i)
		}
	}
	// Inside the sealed layer, as a contact or a modified server could do it.
	e := must(Open(p.b.self, blob))
	for i := 0; i < len(e.inner); i += 61 {
		bad := *e
		bad.inner = bytes.Clone(e.inner)
		bad.inner[i] ^= 0x40
		unchanged(t, fmt.Sprintf("inner byte %d", i), p.sb, nil, func() error { _, err := p.sb.Open(p.b.self, &bad); return err })
	}
	p.expect(p.readB, blob, "secret")
}

// TestAttribution: a real contact cannot put someone else's name on a message in
// its own session (§7).
func TestAttribution(t *testing.T) {
	p := established(t)
	carol := newParty(systemEntropy{})
	e := must(Open(p.b.self, p.sealA("I am Carol")))
	for name, change := range map[string]func(*Envelope){
		"user":   func(e *Envelope) { e.UserID = carol.dev.UserID },
		"device": func(e *Envelope) { e.DeviceID = 2 },
		"tag":    func(e *Envelope) { e.Tag[0]++ },
	} {
		bad := *e
		change(&bad)
		unchanged(t, "other "+name, p.sb, ErrWrongSession, func() error { _, err := p.sb.Open(p.b.self, &bad); return err })
	}
	if got, err := p.sb.Open(p.b.self, e); err != nil || string(got) != "I am Carol" {
		t.Error(err)
	}
}

// TestForgedFirstMessage is the January audit's H1: Mallory writes to Bob and
// names Alice as the sender.
func TestForgedFirstMessage(t *testing.T) {
	alice, bob, mallory := newParty(systemEntropy{}), newParty(systemEntropy{}), newParty(systemEntropy{})
	claim := *mallory.self
	claim.UserID = alice.self.UserID
	s := must(Initiate(mallory.self, bob.bundle(true), 1))
	// With Mallory's own identity in the message and Alice's name outside.
	blob := must(seal(systemEntropy{}, &claim, bob.dev.UserID, 1, bob.dev.IDK, s.tag, must(Open(bob.self, must(s.Seal(mallory.self, []byte("hi"), 0, now)))).inner))
	if _, _, err := bob.respond(alice, blob); err != ErrWrongIdentity {
		t.Errorf("Mallory's identity under Alice's name: %v", err)
	}
	// With Alice's public identity copied into the message.
	claim.Ident = alice.self.Ident
	s = must(Initiate(&claim, bob.bundle(true), 1))
	blob = must(s.Seal(&claim, []byte("hi"), 0, now))
	if _, _, err := bob.respond(alice, blob); err != ErrDecrypt {
		t.Errorf("Alice's identity without her key: %v", err)
	}
}

// TestX25519BreakerCannotReadReply: someone who forged Alice's first message by
// breaking X25519 has her X25519 key and not her ML-KEM key.
func TestX25519BreakerCannotReadReply(t *testing.T) {
	alice, bob := newParty(systemEntropy{}), newParty(systemEntropy{})
	broken := *alice.self
	fake := must(cryptocore.GenerateHybrid768()).Bytes()
	copy(fake, alice.self.IDK.X())
	broken.IDK = must(cryptocore.NewHybrid768Private(fake))
	s := must(Initiate(&broken, bob.bundle(true), 1))
	sb, got, err := bob.respond(alice, must(s.Seal(&broken, []byte("it is me"), 0, now)))
	if err != nil || string(got) != "it is me" {
		t.Fatalf("this forgery is expected to work until the reply: %v", err)
	}
	reply := must(sb.Seal(bob.self, []byte("secret"), 0, now))
	// The reply is sealed to Alice's real key. Give the attacker even that layer.
	e := must(Open(alice.self, reply))
	if _, err := s.Open(&broken, e); err != ErrDecrypt {
		t.Errorf("the attacker read the reply: %v", err)
	}
	if sb.Info().Confirmed {
		t.Error("Bob treats the sender as confirmed")
	}
}

func TestRespondChecks(t *testing.T) {
	p := newPair(t, true)
	blob := p.sealA("x")
	e := must(Open(p.b.self, blob))
	info := must(e.Initial())
	if info.Generation != 1 || info.SignedID != 11 || info.OneTimeID != 21 || info.Ident != p.a.dev.Ident || info.ReplayID != p.sa.Info().ReplayID {
		t.Errorf("%+v", info)
	}
	other := must(cryptocore.GenerateHybrid1024())
	for name, tc := range map[string]struct {
		keys *Prekeys
		want error
	}{
		"no keys":             {&Prekeys{}, nil},
		"no one-time key":     {&Prekeys{SignedID: 11, Signed: p.b.spk}, nil},
		"other signed id":     {&Prekeys{SignedID: 12, Signed: p.b.spk, OneTimeID: 21, OneTime: p.b.otpk}, nil},
		"wrong signed key":    {&Prekeys{SignedID: 11, Signed: other, OneTimeID: 21, OneTime: p.b.otpk}, nil},
		"wrong one-time key":  {&Prekeys{SignedID: 11, Signed: p.b.spk, OneTimeID: 21, OneTime: other}, nil},
		"one-time id and nil": {&Prekeys{SignedID: 11, Signed: p.b.spk, OneTimeID: 21}, nil},
	} {
		if _, _, err := Respond(p.b.self, e, p.a.dev, tc.keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A low-order ratchet key or ephemeral key in the first message.
	for _, off := range []int{offEK, offRA} {
		bad := *e
		bad.inner = bytes.Clone(e.inner)
		clear(bad.inner[off : off+32])
		if _, _, err := Respond(p.b.self, &bad, p.a.dev, p.b.prekeys(info)); err == nil {
			t.Errorf("zero key at %d accepted", off)
		}
	}
	bad := *e
	bad.Tag[3]++
	if _, _, err := Respond(p.b.self, &bad, p.a.dev, p.b.prekeys(info)); err == nil {
		t.Error("wrong session tag accepted")
	}
	for _, g := range []uint32{0, 1 << 31, 1<<32 - 1} {
		bad.inner = bytes.Clone(e.inner)
		binary.BigEndian.PutUint32(bad.inner[offGeneration:], g)
		if _, err := bad.Initial(); err == nil {
			t.Errorf("generation %d accepted", g)
		}
		if _, err := Initiate(p.a.self, p.b.bundle(true), g); err == nil {
			t.Errorf("session with generation %d started", g)
		}
	}
	if _, err := Initiate(p.b.self, p.b.bundle(true), 1); err == nil {
		t.Error("session with ourselves started")
	}
	// A changed handshake under a known session: same EK_A, other prefix.
	p.start("y")
	bad = *must(Open(p.b.self, p.sealA("z")))
	bad.inner = bytes.Clone(bad.inner)
	bad.inner[offCT]++
	unchanged(t, "changed prefix", p.sb, ErrDecrypt, func() error { _, err := p.sb.Open(p.b.self, &bad); return err })
}

func TestSealedPayloadRules(t *testing.T) {
	p := established(t)
	inner := must(Open(p.b.self, p.sealA("x"))).inner
	good := func() []byte {
		return must(seal(systemEntropy{}, p.a.self, p.b.dev.UserID, 1, p.b.dev.IDK, p.sa.tag, inner))
	}
	if _, err := Open(p.b.self, good()); err != nil {
		t.Fatal(err)
	}
	// Nothing but the exact recipient device opens it.
	wrong := *p.b.self
	wrong.DeviceID = 2
	if _, err := Open(&wrong, good()); err == nil {
		t.Error("opened for another device id")
	}
	wrong = *p.b.self
	wrong.UserID[3]++
	if _, err := Open(&wrong, good()); err == nil {
		t.Error("opened for another user id")
	}
	if _, err := Open(p.a.self, good()); err == nil {
		t.Error("opened by the sender")
	}
	own := must(seal(systemEntropy{}, p.b.self, p.b.dev.UserID, 1, p.b.dev.IDK, p.sa.tag, inner))
	if _, err := Open(p.b.self, own); err == nil {
		t.Error("accepted a message from this very device")
	}
	zero := *p.a.self
	zero.DeviceID = 0
	if _, err := Open(p.b.self, must(seal(systemEntropy{}, &zero, p.b.dev.UserID, 1, p.b.dev.IDK, p.sa.tag, inner))); err == nil {
		t.Error("accepted sender device 0")
	}
	for name, in := range map[string][]byte{
		"wrong size":    inner[:len(inner)-1],
		"unknown type":  append([]byte{2, 9}, inner[2:]...),
		"other version": append([]byte{1}, inner[1:]...),
		"other suite":   append([]byte{2, 2, 9, 9}, inner[4:]...),
		"empty":         append([]byte{2, 2, 2, 1}, make([]byte, 100)...),
	} {
		if _, err := Open(p.b.self, must(seal(systemEntropy{}, p.a.self, p.b.dev.UserID, 1, p.b.dev.IDK, p.sa.tag, in))); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	a, b := good(), good()
	if bytes.Equal(a[3:35], b[3:35]) || bytes.Equal(a[sealedHeader:sealedPrefix], b[sealedHeader:sealedPrefix]) {
		t.Error("ephemeral key or nonce repeats")
	}
	// With a stuck random generator, two messages still get two keys and nonces.
	in2 := bytes.Clone(inner)
	in2[len(in2)-1]++
	a = must(seal(&testEntropy{seed: "stuck"}, p.a.self, p.b.dev.UserID, 1, p.b.dev.IDK, p.sa.tag, inner))
	b = must(seal(&testEntropy{seed: "stuck"}, p.a.self, p.b.dev.UserID, 1, p.b.dev.IDK, p.sa.tag, in2))
	if bytes.Equal(a[3:35], b[3:35]) || bytes.Equal(a[sealedHeader:sealedPrefix], b[sealedHeader:sealedPrefix]) {
		t.Error("ephemeral key or nonce repeats with a stuck generator")
	}
}

func TestPadding(t *testing.T) {
	p := established(t)
	for _, n := range []int{0, 1, 547, 548, 549, 4644, 12836, 12837, MaxContent} {
		text := strings.Repeat("x", n)
		blob := p.sealA(text)
		if len(blob) != BucketFor(TypeNormal, n) || !ValidBlobSize(len(blob)) {
			t.Errorf("%d bytes: blob of %d", n, len(blob))
		}
		p.expect(p.readB, blob, text)
	}
	big := must(p.sa.Seal(p.a.self, []byte("x"), 16384, now))
	if len(big) != 16384 {
		t.Errorf("asked for 16384, got %d", len(big))
	}
	p.expect(p.readB, big, "x")
	for name, tc := range map[string]struct{ size, bucket int }{"too long": {MaxContent + 1, 0}, "not a bucket": {1, 5000}} {
		unchanged(t, name, p.sa, nil, func() error {
			_, err := p.sa.Seal(p.a.self, make([]byte, tc.size), tc.bucket, now)
			return err
		})
	}
	// The sender's small bucket is no limit for a long message.
	if b := must(p.sa.Seal(p.a.self, make([]byte, 5000), 4096, now)); len(b) != 16384 {
		t.Errorf("got %d", len(b))
	}
	for name, b := range map[string][]byte{
		"short": {0, 0, 0}, "length too large": {0, 0, 0, 2, 1}, "length of 4 GB": {255, 255, 255, 255, 1}, "data in padding": {0, 0, 0, 1, 1, 1},
	} {
		if _, err := unpad(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUnansweredSession(t *testing.T) {
	p := newPair(t, true)
	if _, err := p.sa.Seal(p.a.self, nil, 0, now+UnansweredMS); err != nil {
		t.Error(err)
	}
	unchanged(t, "after 24 hours", p.sa, ErrUnanswered, func() error { _, err := p.sa.Seal(p.a.self, nil, 0, now+UnansweredMS+1); return err })
	// It still decrypts a late answer, and can then send again.
	p.start("x")
	p.ba("late answer")
	if _, err := p.sa.Seal(p.a.self, nil, 0, now+100*UnansweredMS); err != nil {
		t.Error(err)
	}
}

// TestSkipLimits follows §6.4.
func TestSkipLimits(t *testing.T) {
	// forward moves a sending chain without making every message.
	forward := func(s *Session, n uint32) {
		for range n {
			s.sendKey = nextChainKey(s.sendKey)
			s.sent++
		}
	}
	p := established(t)
	p.ba("x")
	first := p.sealB("first")
	forward(p.sb, MaxAdvance-1)
	p.expect(p.readA, p.sealB("far ahead"), "far ahead")
	c := &p.sa.chains[len(p.sa.chains)-1]
	if len(c.skipped) != MaxSkipPerChain {
		t.Errorf("%d keys kept", len(c.skipped))
	}
	unchanged(t, "dropped key", p.sa, ErrKeyDropped, func() error { _, err := p.readA(first); return err })

	forward(p.sb, MaxAdvance+1)
	blob := p.sealB("too far")
	unchanged(t, "out of reach", p.sa, ErrOutOfReach, func() error { _, err := p.readA(blob); return err })

	// The next chain heals it, although pn is beyond the limit.
	forward(p.sb, 30000)
	p.ab("step")
	p.ba("healed")

	// A new chain whose first readable message is too far ahead.
	p.ab("step")
	_ = p.sealB("lost")
	forward(p.sb, MaxAdvance)
	blob = p.sealB("too far in a new chain")
	unchanged(t, "new chain out of reach", p.sa, ErrOutOfReach, func() error { _, err := p.readA(blob); return err })
}

// TestSkipLimitAcrossGaps: many small gaps in one chain do not add up to more
// than the limit either.
func TestSkipLimitAcrossGaps(t *testing.T) {
	p := established(t)
	for range MaxSkipPerChain + 50 {
		p.sb.sendKey, p.sb.sent = sendKeyOrStep(p), p.sb.sent+1
		p.ba("x")
	}
	c := &p.sa.chains[len(p.sa.chains)-1]
	if len(c.skipped) != MaxSkipPerChain || c.dropped == 0 {
		t.Errorf("%d keys kept, dropped below %d", len(c.skipped), c.dropped)
	}
	if len(p.sa.Export()) > MaxStateSize {
		t.Error("the stored session is larger than its limit")
	}
}

// sendKeyOrStep skips one message of B's chain, which has to exist.
func sendKeyOrStep(p *pair) []byte {
	if p.sb.peerRatchet != nil {
		p.ba("step")
	}
	return nextChainKey(p.sb.sendKey)
}

// TestHealing: whoever copies a session can follow it until both sides have
// taken a step, and not after (§6).
func TestHealing(t *testing.T) {
	p := established(t)
	p.ba("x")
	thief := must(Import(p.sa.Export()))
	read := func(blob []byte) error {
		_, err := thief.Open(p.a.self, must(Open(p.a.self, blob)))
		return err
	}
	blob := p.sealB("1")
	if read(blob) != nil {
		t.Error("the copy should still read the current chain")
	}
	p.expect(p.readA, blob, "1")
	p.ab("2")
	blob = p.sealB("3")
	if read(blob) == nil {
		t.Error("the copy reads after a step")
	}
	p.expect(p.readA, blob, "3")
}

// TestForwardSecrecy: a session does not contain the keys of what it has read.
func TestForwardSecrecy(t *testing.T) {
	p := established(t)
	var old [][]byte
	for i := range 5 {
		old = append(old, p.sealA(fmt.Sprint(i)))
		p.expect(p.readB, old[i], fmt.Sprint(i))
	}
	for i := range old {
		unchanged(t, "old message", p.sb, ErrDuplicate, func() error { _, err := p.readB(old[i]); return err })
	}
	p.ba("x")
	p.ab("y")
	if p.sb.own != nil || p.sb.sendKey != nil || p.sb.sendPart != nil {
		t.Error("answered ratchet keys are still stored")
	}
}

func TestWrongSelf(t *testing.T) {
	p := established(t)
	blob := p.sealA("x")
	e := must(Open(p.b.self, blob))
	unchanged(t, "open as another device", p.sb, nil, func() error { _, err := p.sb.Open(p.a.self, e); return err })
	unchanged(t, "seal as another device", p.sb, nil, func() error { _, err := p.sb.Seal(p.a.self, nil, 0, now); return err })
	if _, err := NewSelf(p.a.dev, p.b.keys); err == nil {
		t.Error("foreign keys accepted")
	}
	var _ account.DeviceIdent = p.sa.peer
}

func TestChoose(t *testing.T) {
	th := func(b byte) [32]byte { return [32]byte{b} }
	fresh, old := now, now-UnansweredMS-1
	for name, tc := range map[string]struct {
		infos []Info
		want  int
	}{
		"none":                                  {nil, -1},
		"own new":                               {[]Info{{Initiator: true, Generation: 1, FetchedAtMS: fresh}}, 0},
		"own new, too old":                      {[]Info{{Initiator: true, Generation: 1, FetchedAtMS: old}}, -1},
		"proven before own of same generation":  {[]Info{{Initiator: true, Generation: 1, FetchedAtMS: fresh}, {Proven: true, Generation: 1}}, 1},
		"own with higher generation":            {[]Info{{Proven: true, Confirmed: true, Generation: 1}, {Initiator: true, Generation: 2, FetchedAtMS: fresh}}, 1},
		"own with higher generation, too old":   {[]Info{{Proven: true, Confirmed: true, Generation: 1}, {Initiator: true, Generation: 2, FetchedAtMS: old}}, 0},
		"highest generation":                    {[]Info{{Proven: true, Generation: 1}, {Proven: true, Generation: 3}, {Proven: true, Generation: 2}}, 1},
		"tie":                                   {[]Info{{Proven: true, Generation: 1, Transcript: th(2)}, {Proven: true, Generation: 1, Transcript: th(1)}}, 1},
		"new generation is not confirmed yet":   {[]Info{{Proven: true, Confirmed: true, Generation: 1}, {Proven: true, Generation: 2}}, 0},
		"same generation, smaller TH, forged":   {[]Info{{Proven: true, Confirmed: true, Generation: 1, Transcript: th(9)}, {Proven: true, Generation: 1, Transcript: th(0)}}, 0},
		"new generation confirmed":              {[]Info{{Proven: true, Confirmed: true, Generation: 1}, {Proven: true, Confirmed: true, Generation: 2}}, 1},
		"two own, newest":                       {[]Info{{Initiator: true, Generation: 1, FetchedAtMS: fresh}, {Initiator: true, Generation: 2, FetchedAtMS: fresh}}, 1},
		"clock behind the fetch is not too old": {[]Info{{Initiator: true, Generation: 1, FetchedAtMS: now + 5}}, 0},
	} {
		if got := Choose(tc.infos, now); got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}
}

func TestEvict(t *testing.T) {
	infos := []Info{
		{Proven: true, Confirmed: true, Generation: 1},
		{Proven: true, Confirmed: true, Generation: 2},
		{Proven: true, Generation: 7},
		{Proven: true, Generation: 6},
		{Initiator: true, Generation: 3, FetchedAtMS: now},
	}
	if got := Evict(infos, now); got != nil {
		t.Errorf("five sessions: %v", got)
	}
	for range 10 {
		infos = append(infos, Info{Proven: true, Generation: uint32(len(infos) + 10)})
	}
	got := Evict(infos, now)
	if len(got) != len(infos)-MaxSessionsPerDevice {
		t.Fatalf("%v", got)
	}
	for _, i := range got {
		if i == 1 || i == len(infos)-1 {
			t.Errorf("session %d must stay", i)
		}
	}
}

func TestNextGeneration(t *testing.T) {
	for _, tc := range []struct {
		highest  uint32
		restored bool
		want     uint32
	}{{0, false, 1}, {1, false, 2}, {5, true, 1005}, {1<<31 - 2, false, 1<<31 - 1}, {1<<31 - 1, false, 0}, {1<<31 - 1000, true, 0}, {1<<32 - 1, false, 0}} {
		got, err := NextGeneration(tc.highest, tc.restored)
		if got != tc.want || (err == nil) != (tc.want != 0) {
			t.Errorf("after %d: %d, %v", tc.highest, got, err)
		}
	}
}

func TestStoredSession(t *testing.T) {
	p := newPair(t, true)
	again := func(s **Session) {
		t.Helper()
		b := (*s).Export()
		n, err := Import(b)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(n.Export(), b) {
			t.Fatal("the stored form changed in a round trip")
		}
		*s = n
	}
	step := func(f func()) {
		t.Helper()
		again(&p.sa)
		if p.sb != nil {
			again(&p.sb)
		}
		f()
	}
	var lost [][]byte
	step(func() { p.start("1") })
	step(func() { p.ab("2") })
	step(func() { lost = append(lost, p.sealB("lost")) })
	step(func() { p.ba("3") })
	step(func() { p.ab("4") })
	step(func() { p.expect(p.readA, lost[0], "lost") })
	for range 4 {
		step(func() { p.sealB("gone"); p.ba("5") })
		step(func() { p.ab("6") })
	}

	b := p.sa.Export()
	for i := 0; i < len(b); i += 13 {
		bad := bytes.Clone(b)
		bad[i] ^= 1
		if _, err := Import(bad); err == nil {
			t.Fatalf("damage at byte %d was not noticed", i)
		}
	}
	for n := 0; n < len(b); n += 31 {
		if _, err := Import(b[:n]); err == nil {
			t.Fatalf("%d of %d bytes accepted", n, len(b))
		}
	}
}
