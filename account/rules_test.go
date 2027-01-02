package account

import (
	"bytes"
	"errors"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// The tests in this file came out of the independent audit of v2: each of them
// guards a check that could be removed without any other test failing.

// A genuine reset A to B, followed by a statement X to Y that the server made
// itself, must not lead from A to Y.
func TestChainWithoutGaps(t *testing.T) {
	a := newFixture(t)
	b, ab := a.reset()
	x, y := must(cryptocore.GenerateCompositeKey()), must(cryptocore.GenerateCompositeKey())
	xy := must(SignReset(x, a.id, y.PublicKey(), a.raw))
	for name, pinned := range map[string][]byte{"new contact": nil, "pinned": a.aik.PublicKey(), "pinned after": b.aik.PublicKey()} {
		if err := VerifyKeyChain(a.id, pinned, y.PublicKey(), []SignedReset{*ab, *xy}); err != ErrKeyChain {
			t.Errorf("%s: a chain with a gap: %v", name, err)
		}
	}
	// A statement by the right keys about another account.
	foreign := must(SignReset(a.aik, newFixture(t).id, b.aik.PublicKey(), b.raw))
	if err := VerifyKeyChain(a.id, a.aik.PublicKey(), b.aik.PublicKey(), []SignedReset{*foreign}); err != ErrKeyChain {
		t.Errorf("a statement about another account: %v", err)
	}
}

func TestMaxResets(t *testing.T) {
	a := newFixture(t)
	keys := []*cryptocore.CompositePrivateKey{a.aik}
	var chain []SignedReset
	for i := range MaxResets + 1 {
		k := must(cryptocore.GenerateCompositeKey())
		chain = append(chain, *must(SignReset(keys[i], a.id, k.PublicKey(), a.raw)))
		keys = append(keys, k)
	}
	if err := VerifyKeyChain(a.id, nil, keys[MaxResets].PublicKey(), chain[:MaxResets]); err != nil {
		t.Errorf("%d resets: %v", MaxResets, err)
	}
	if VerifyKeyChain(a.id, nil, keys[MaxResets+1].PublicKey(), chain) == nil {
		t.Errorf("%d resets accepted", MaxResets+1)
	}
	// The server does not store a reset that clients would refuse.
	last := &fixture{t: t, aik: keys[MaxResets], id: a.id, list: a.list}
	n, stmt := last.reset()
	if _, _, err := VerifyReset(chain[:MaxResets], last.aik.PublicKey(), n.aik.PublicKey(), a.list, stmt, n.raw, n.sig, n.record); err == nil {
		t.Error("the server accepts one reset too many")
	}
}

func TestResetRules(t *testing.T) {
	a := newFixture(t)
	b, ab := a.reset()
	c, bc := b.reset()
	pa, pb, pc := a.aik.PublicKey(), b.aik.PublicKey(), c.aik.PublicKey()
	if _, _, err := VerifyReset([]SignedReset{*ab}, pb, pc, b.list, bc, c.raw, c.sig, c.record); err != nil {
		t.Errorf("second reset: %v", err)
	}
	if _, _, err := VerifyReset(nil, pb, pc, b.list, bc, c.raw, c.sig, c.record); err != ErrKeyChain {
		t.Errorf("second reset without the first: %v", err)
	}

	// Back to the first key, with everything else in order.
	back := &fixture{t: t, aik: a.aik, id: a.id, record: c.record, list: c.list}
	back.raw, back.sig = a.signList(a.aik, c.list)
	ba := must(SignReset(b.aik, a.id, pa, back.raw))
	if _, _, err := VerifyReset([]SignedReset{*ab}, pb, pa, b.list, ba, back.raw, back.sig, back.record); err != ErrKeyChain {
		t.Errorf("reset to an earlier key: %v", err)
	}

	// The statement is bound to account, new key and list.
	m := newFixture(t)
	other := must(cryptocore.GenerateCompositeKey())
	for name, stmt := range map[string]*SignedReset{
		"another account": must(SignReset(a.aik, m.id, pb, b.raw)),
		"another new key": must(SignReset(a.aik, a.id, other.PublicKey(), b.raw)),
		"another list":    must(SignReset(a.aik, a.id, pb, a.raw)),
		"another old key": must(SignReset(other, a.id, pb, b.raw)),
	} {
		if _, _, err := VerifyReset(nil, pa, pb, a.list, stmt, b.raw, b.sig, b.record); err == nil {
			t.Errorf("statement about %s accepted", name)
		}
	}

	// An old device survives the reset.
	l := *b.list
	l.Entries = []ListEntry{a.list.Entries[0], b.list.Entries[0]}
	l.Entries[0].Primary = false
	raw, sig := b.signList(b.aik, &l)
	if _, _, err := VerifyReset(nil, pa, pb, a.list, must(SignReset(a.aik, a.id, pb, raw)), raw, sig, b.record); err == nil {
		t.Error("a reset that keeps an old device accepted")
	}
}

func TestRestoreRules(t *testing.T) {
	a := newFixture(t)
	two, _, rec := a.addDevice(a.list)
	two.Entries[0].Primary, two.Entries[1].Primary = false, true
	raw, sig := a.signList(a.aik, two)
	if _, _, err := VerifyRestore(a.aik.PublicKey(), a.list, raw, sig, [][]byte{rec}, 2); err == nil {
		t.Error("the old primary stays linked after a restore")
	}
	three, _, rec3 := a.addDevice(two)
	three.Version = 2
	three.Entries = three.Entries[1:]
	raw, sig = a.signList(a.aik, three)
	if _, devs, err := VerifyRestore(a.aik.PublicKey(), a.list, raw, sig, [][]byte{rec, rec3}, 2); err != nil || len(devs) != 2 {
		t.Errorf("a list with a device that was linked after the restore: %v", err)
	}
	// But only the primary of the new list can ask, and every new device needs
	// its record.
	if _, _, err := VerifyRestore(a.aik.PublicKey(), a.list, raw, sig, [][]byte{rec, rec3}, 3); err == nil {
		t.Error("a linked device restores")
	}
	if _, _, err := VerifyRestore(a.aik.PublicKey(), a.list, raw, sig, [][]byte{rec}, 2); err == nil {
		t.Error("a new device without its record")
	}
}

func TestRegistrationRules(t *testing.T) {
	a, m := newFixture(t), newFixture(t)
	// register signs list and builds everything else for device id.
	register := func(l *List, id uint16, user UserID) error {
		rec := must(a.dev.Record(user, id, testNow))
		for i := range l.Entries {
			if l.Entries[i].DeviceID == id {
				l.Entries[i].RecordHash = RecordHash(rec)
			}
		}
		raw, sig := a.signList(a.aik, l)
		man := *a.manData
		man.UserID, man.DeviceID = user, id
		mraw, msig, err := SignManifest(a.dev.DSK, &man)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, err = VerifyRegistration(&Registration{Username: l.Username, Host: l.Host, Key: a.aik.PublicKey(), Record: rec, List: raw, ListSig: sig, Manifest: mraw, ManifestSig: msig})
		return err
	}
	for name, tc := range map[string]struct {
		change func(*List)
		id     uint16
		user   UserID
		ok     bool
	}{
		"in order":                 {func(l *List) {}, 1, a.id, true},
		"someone else's user id":   {func(l *List) { l.UserID = m.id }, 1, m.id, false},
		"version 2":                {func(l *List) { l.Version = 2 }, 1, a.id, false},
		"next id 3":                {func(l *List) { l.NextDeviceID = 3 }, 1, a.id, false},
		"device 2 is the only one": {func(l *List) { l.NextDeviceID, l.Entries[0].DeviceID = 3, 2 }, 2, a.id, false},
		"two suites":               {func(l *List) { l.Entries = append(l.Entries, ListEntry{DeviceID: 1, Primary: true, Suite: 0x0301}) }, 1, a.id, false},
	} {
		l := *a.list
		l.Entries = bytesClone(l.Entries)
		tc.change(&l)
		if err := register(&l, tc.id, tc.user); (err == nil) != tc.ok {
			t.Errorf("registration, %s: %v", name, err)
		}
	}
}

func bytesClone(e []ListEntry) []ListEntry { return append([]ListEntry(nil), e...) }

func TestIdentityRules(t *testing.T) {
	a, m := newFixture(t), newFixture(t)
	// A list for another user id, signed by the right key.
	l := *a.list
	l.UserID = m.id
	q := a.query()
	q.List, q.ListSig = a.signList(a.aik, &l)
	q.Records = nil
	if _, err := VerifyIdentity(q); err == nil {
		t.Error("a list with another user id accepted")
	}
	// A record with a later suite is skipped, not fatal.
	later := bytes.Clone(a.record)
	later[1] = 9
	q = a.query()
	q.Records = [][]byte{later, a.record}
	if id, err := VerifyIdentity(q); err != nil || len(id.Devices) != 1 {
		t.Errorf("record with a later suite: %v", err)
	}
	// Damaged pins are our own problem.
	for name, change := range map[string]func(*IdentityQuery){
		"short key":               func(q *IdentityQuery) { q.PinnedKey = q.PinnedKey[1:] },
		"short list":              func(q *IdentityQuery) { q.PinnedList = q.PinnedList[1:] },
		"list without key":        func(q *IdentityQuery) { q.PinnedKey = nil },
		"list of another account": func(q *IdentityQuery) { q.PinnedList = m.raw },
	} {
		q := a.query()
		q.PinnedKey, q.PinnedList = a.aik.PublicKey(), a.raw
		change(q)
		if _, err := VerifyIdentity(q); err != ErrPinned {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A record of this user's id space, but for another account.
	foreign := must(a.dev.Record(m.id, 1, testNow))
	l = *a.list
	l.Entries = []ListEntry{{DeviceID: 1, Primary: true, Suite: quietly.SuiteV2, RecordHash: RecordHash(foreign)}}
	if _, err := l.Device(a.aik.PublicKey(), foreign); err == nil {
		t.Error("record of another account accepted")
	}
	l.Entries[0].RecordHash, l.Entries[0].Suite = RecordHash(a.record), 0x0301
	if _, err := l.Device(a.aik.PublicKey(), a.record); err == nil {
		t.Error("record listed under another suite accepted")
	}
	// A manifest signed by the device for another account.
	man := *a.manData
	man.UserID = m.id
	raw, sig, err := SignManifest(a.dev.DSK, &man)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifest(a.device(), raw, sig); err == nil {
		t.Error("manifest for another account accepted")
	}
}

func TestNoLowerSuite(t *testing.T) {
	a := newFixture(t)
	high := *a.list
	high.Entries = append(bytesClone(high.Entries), ListEntry{DeviceID: 1, Primary: true, Suite: 0x0301})
	next := *a.list
	next.Version = 2
	if high.CheckUpdate(&next) == nil {
		t.Error("a device went back to a lower suite")
	}
	high.Version = 2
	if err := a.list.CheckUpdate(&high); err != nil {
		t.Errorf("a device gained a suite: %v", err)
	}
	// The records of new devices must use the suite that we know.
	if _, _, err := VerifyNextList(a.aik.PublicKey(), a.list, must2(a.signList(a.aik, &high)), nil, nil); err == nil {
		t.Error("unsigned list accepted")
	}
	raw, sig := a.signList(a.aik, &high)
	if _, _, err := VerifyNextList(a.aik.PublicKey(), a.list, raw, sig, nil); !errors.Is(err, ErrSuite) {
		t.Errorf("list with an unknown suite on the server: %v", err)
	}
}

func must2(a, _ []byte) []byte { return a }

func TestParserConstants(t *testing.T) {
	a := newFixture(t)
	_, reset := a.reset()
	with := func(b []byte, at int, v byte) []byte { c := bytes.Clone(b); c[at] = v; return c }
	list := func(b []byte) error { _, err := ParseList(b); return err }
	record := func(b []byte) error { _, err := ParseRecord(b); return err }
	manifest := func(b []byte) error { _, err := ParseManifest(b); return err }
	statement := func(b []byte) error { _, err := ParseReset(b); return err }
	zeroID := bytes.Clone(a.record)
	zeroID[19], zeroID[20] = 0, 0
	badKey := bytes.Clone(a.record)
	copy(badKey[2013:], make([]byte, 32)) // low-order X25519
	same := bytes.Clone(reset.Statement)
	copy(same[18+1984:], same[18:18+1984])
	for name, err := range map[string]error{
		"list version":            list(with(a.raw, 0, 1)),
		"list aik_alg":            list(with(a.raw, 2, a.raw[2]+1)),
		"record version":          record(with(a.record, 0, 1)),
		"record device id 0":      record(zeroID),
		"record with a bad IDK":   record(badKey),
		"reset aik_alg":           statement(with(reset.Statement, 17, reset.Statement[17]+1)),
		"reset with the same key": statement(same),
		"manifest version":        manifest(with(a.man, 0, 1)),
	} {
		if err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	for name, err := range map[string]error{"record": record(with(a.record, 1, 9)), "manifest": manifest(with(a.man, 1, 9))} {
		if !errors.Is(err, ErrSuite) {
			t.Errorf("%s with another suite: %v", name, err)
		}
	}
	if _, err := DeriveUserID(make([]byte, 10)); err == nil {
		t.Error("user id of a short key")
	}
}

func TestHostSpelling(t *testing.T) {
	for host, ok := range map[string]bool{"q.example.org": true, "q.example.org:8443": true, "q.example.org:443": false, "[::1]:443": false, "192.168.1.5:8080": true} {
		if ValidHost(host) != ok {
			t.Errorf("%s: %v", host, !ok)
		}
	}
}

// resign makes the answer of a server after a reset to n, with another list.
func (n *fixture) afterReset(a *fixture, change func(*List)) *IdentityQuery {
	l := *n.list
	l.Entries = bytesClone(l.Entries)
	change(&l)
	raw, sig := n.signList(n.aik, &l)
	q := n.query()
	q.List, q.ListSig = raw, sig
	q.Resets = []SignedReset{*must(SignReset(a.aik, a.id, n.aik.PublicKey(), raw))}
	q.PinnedKey, q.PinnedList = a.aik.PublicKey(), a.raw
	return q
}

// Whoever has the old key and the server can make a reset, but not one that
// breaks the rules for lists (§3.3).
func TestListRulesAcrossReset(t *testing.T) {
	a := newFixture(t)
	n, _ := a.reset()
	if id, err := VerifyIdentity(n.afterReset(a, func(*List) {})); err != nil || !id.KeyChanged {
		t.Fatalf("plain reset: %v", err)
	}
	rec1 := must(n.dev.Record(a.id, 1, testNow))
	for name, tc := range map[string]struct {
		change func(*List)
		record []byte
	}{
		"another username": {func(l *List) { l.Username = "mallory" }, n.record},
		"another host":     {func(l *List) { l.Host = "other.example.org" }, n.record},
		"the same version": {func(l *List) { l.Version = 1 }, n.record},
		"reused device id": {func(l *List) { l.Entries[0].DeviceID, l.Entries[0].RecordHash = 1, RecordHash(rec1) }, rec1},
		"an old device":    {func(l *List) { l.Entries[0].DeviceID, l.Entries[0].RecordHash = 1, RecordHash(a.record) }, a.record},
		"lower next id":    {func(l *List) { l.NextDeviceID, l.Entries[0].DeviceID, l.Entries[0].RecordHash = 2, 1, RecordHash(rec1) }, rec1},
	} {
		q := n.afterReset(a, tc.change)
		q.Host, q.Records = "", [][]byte{tc.record}
		if q.Host = a.list.Host; name == "another host" {
			q.Host = "other.example.org"
		}
		if _, err := VerifyIdentity(q); err == nil {
			t.Errorf("reset with %s accepted", name)
		}
	}
}

// A linked device knows only fingerprint and version (§12.2).
func TestPinnedFingerprint(t *testing.T) {
	a := newFixture(t)
	b, ab := a.reset()
	fa, fb := must(AccountFingerprint(a.id, a.aik.PublicKey())), must(AccountFingerprint(a.id, b.aik.PublicKey()))
	other := Fingerprint{1}
	for name, tc := range map[string]struct {
		of      *fixture
		fp      *Fingerprint
		version uint32
		resets  []SignedReset
		err     error
		changed bool
		list    bool
	}{
		"same key, same list":              {a, &fa, 1, nil, nil, false, false},
		"same key, older list":             {a, &fa, 2, nil, ErrListOlder, false, false},
		"reset since":                      {b, &fa, 1, []SignedReset{*ab}, nil, true, true},
		"reset since, chain withheld":      {b, &fa, 1, nil, ErrKeyChain, false, false},
		"server shows the state before it": {a, &fb, 2, nil, ErrKeyChain, false, false},
		"another account":                  {a, &other, 1, nil, ErrKeyChain, false, false},
	} {
		q := tc.of.query()
		q.PinnedFingerprint, q.PinnedVersion, q.Resets = tc.fp, tc.version, tc.resets
		id, err := VerifyIdentity(q)
		if err != tc.err || err == nil && (id.KeyChanged != tc.changed || id.ListChanged != tc.list) {
			t.Errorf("%s: %+v, %v", name, id, err)
		}
	}
}

func TestPinnedVersionJump(t *testing.T) {
	a := newFixture(t)
	fp := must(AccountFingerprint(a.id, a.aik.PublicKey()))
	for version, want := range map[uint32]error{5 + MaxListJump: nil, 6 + MaxListJump: ErrListJump, 1<<32 - 1: ErrListJump} {
		l := *a.list
		l.Version = version
		q := a.query()
		q.List, q.ListSig = a.signList(a.aik, &l)
		q.PinnedFingerprint, q.PinnedVersion = &fp, 5
		if _, err := VerifyIdentity(q); err != want {
			t.Errorf("from version 5 to %d: %v", version, err)
		}
	}
}

func TestDeletionFromPin(t *testing.T) {
	a := newFixture(t)
	b, ab := a.reset()
	stranger := must(cryptocore.GenerateCompositeKey())
	sig := func(k *cryptocore.CompositePrivateKey) []byte { return must(SignDelete(k, a.id, testNow)) }
	pa := a.aik.PublicKey()
	for name, tc := range map[string]struct {
		pinned []byte
		resets []SignedReset
		sig    []byte
		err    error
	}{
		"by the pinned key":            {pa, nil, sig(a.aik), nil},
		"after a reset we missed":      {pa, []SignedReset{*ab}, sig(b.aik), nil},
		"after a reset, without chain": {pa, nil, sig(b.aik), ErrSignature},
		"old key after a reset":        {pa, []SignedReset{*ab}, sig(a.aik), ErrSignature},
		"by a stranger":                {pa, nil, sig(stranger), ErrSignature},
		// The old key signs a second reset, beside the one that we have pinned.
		"branch from a replaced key": {b.aik.PublicKey(), []SignedReset{*must(SignReset(a.aik, a.id, stranger.PublicKey(), a.raw))}, sig(stranger), ErrKeyChain},
		"stranger with a chain":      {pa, []SignedReset{*must(SignReset(stranger, a.id, b.aik.PublicKey(), a.raw))}, sig(b.aik), ErrKeyChain},
		"no pin":                     {nil, nil, sig(a.aik), ErrPinned},
	} {
		if err := VerifyDeletion(a.id, tc.pinned, tc.resets, testNow, tc.sig); err != tc.err {
			t.Errorf("%s: %v, want %v", name, err, tc.err)
		}
	}
	if err := VerifyDeletion(a.id, pa, nil, testNow+1, sig(a.aik)); err != ErrSignature {
		t.Errorf("another time: %v", err)
	}
}
