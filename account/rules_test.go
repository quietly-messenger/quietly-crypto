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
	// The server hides a repeated key before the pinned one.
	ba := must(SignReset(b.aik, a.id, a.aik.PublicKey(), a.raw))
	if err := VerifyKeyChain(a.id, b.aik.PublicKey(), a.aik.PublicKey(), []SignedReset{*ab, *ba}); err != ErrKeyChain {
		t.Errorf("a chain that returns to a key from before the pin: %v", err)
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
	l = *b.list
	l.Username = "mallory"
	raw, sig = b.signList(b.aik, &l)
	if _, _, err := VerifyReset(nil, pa, pb, a.list, must(SignReset(a.aik, a.id, pb, raw)), raw, sig, b.record); err == nil {
		t.Error("a reset that changes the username accepted")
	}
}

func TestRestoreRules(t *testing.T) {
	a := newFixture(t)
	check := func(list, sig []byte, records ...[]byte) (*Restored, error) {
		return VerifyRestore(&Restore{Key: a.aik.PublicKey(), Current: a.list, Stored: [][]byte{a.record}, List: list, ListSig: sig, Records: records})
	}
	two, _, rec := a.addDevice(a.list)
	two.Entries[0].Primary, two.Entries[1].Primary = false, true
	raw, sig := a.signList(a.aik, two)
	three, _, rec3 := a.addDevice(two)
	three.Version = 2
	three.Entries = three.Entries[1:]
	raw, sig = a.signList(a.aik, three)
	r, err := check(raw, sig, rec3, rec)
	if err != nil || len(r.Added) != 2 || r.Signer.DeviceID != 2 || r.Signer.RecordHash != RecordHash(rec) {
		t.Errorf("a list with a device that was linked after the restore: %v", err)
	}
	if _, err := check(raw, sig, rec); err == nil {
		t.Error("a new device without its record")
	}
	if _, err := check(raw, sig, rec, rec3, a.record); err == nil {
		t.Error("a record of a device that is not in the list")
	}
	// A linked computer restores, and another device stays. The signer is found
	// among the stored records.
	l3, _, r3 := a.addDevice(two)
	now3 := *l3
	now3.Entries = append([]ListEntry(nil), l3.Entries...)
	now3.Entries[0].Primary, now3.Entries[1].Primary = true, false
	after := now3
	after.Version, after.Entries = 90, append([]ListEntry(nil), now3.Entries[1:]...)
	after.Entries[1].Primary = true
	raw, sig = a.signList(a.aik, &after)
	r, err = VerifyRestore(&Restore{Key: a.aik.PublicKey(), Current: &now3, Stored: [][]byte{a.record, rec, r3}, List: raw, ListSig: sig})
	if err != nil || r.Signer.DeviceID != 3 || len(r.Added) != 0 {
		t.Errorf("restore on a linked computer: %v", err)
	}
	if _, err := VerifyRestore(&Restore{Key: a.aik.PublicKey(), Current: &now3, Stored: [][]byte{a.record, rec}, List: raw, ListSig: sig}); err == nil {
		t.Error("nobody to check the request with")
	}
	if _, err := check(a.raw, a.sig); err != ErrListOlder {
		t.Errorf("the stored list again: %v", err)
	}
}

// A server that was set back can hold a list that the owner's devices never saw.
// The repair goes through all the same, or it would be tried for ever.
func TestRepairOverAnUnknownList(t *testing.T) {
	a := newFixture(t)
	key := a.aik.PublicKey()
	two, _, rec2 := a.addDevice(a.list)
	// What the phone has: a restore made it 150, and 2 is still linked.
	phone := must(GenerateDeviceKeys())
	rec150 := must(phone.Record(a.id, 150, testNow))
	current := *a.list
	current.Version, current.NextDeviceID = 29_980_000, 151
	current.Entries = []ListEntry{{DeviceID: 2, Suite: quietly.SuiteV2, RecordHash: RecordHash(rec2)},
		{DeviceID: 150, Primary: true, Suite: quietly.SuiteV2, RecordHash: RecordHash(rec150)}}
	raw, sig := a.signList(a.aik, &current)
	higher, removed, promoted := *two, *a.list, *two
	higher.Version, higher.NextDeviceID = 9, 219
	removed.Version, removed.NextDeviceID = 9, 3
	promoted.Entries = []ListEntry{two.Entries[1]}
	promoted.Entries[0].Primary = true
	for name, tc := range map[string]struct {
		server  *List
		stored  [][]byte
		records [][]byte
	}{
		"another restore with higher ids": {&higher, [][]byte{a.record, rec2}, [][]byte{rec150}},
		"an old phone removed device 2":   {&removed, [][]byte{a.record}, [][]byte{rec2, rec150}},
		"device 2 was the primary":        {&promoted, [][]byte{rec2}, [][]byte{rec150}},
	} {
		r, err := VerifyRestore(&Restore{Key: key, Current: tc.server, Stored: tc.stored, List: raw, ListSig: sig, Records: tc.records})
		if err != nil || r.Signer.DeviceID != 150 || len(r.Added) != len(tc.records) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := must(a.dev.Record(a.id, 2, testNow))
	changed := *two
	changed.Entries = []ListEntry{two.Entries[0], entryOf(2, other)}
	if _, err := VerifyRestore(&Restore{Key: key, Current: &changed, Stored: [][]byte{a.record, other}, List: raw, ListSig: sig, Records: [][]byte{rec150}}); err == nil {
		t.Error("a device with another record under the same key")
	}
}

func entryOf(id uint16, record []byte) ListEntry {
	return ListEntry{DeviceID: id, Suite: quietly.SuiteV2, RecordHash: RecordHash(record)}
}

// The server has the account as a and was set back. Since then there were two
// resets, and a device was linked (§14.2).
func TestRepair(t *testing.T) {
	a := newFixture(t)
	b, ab := a.reset()
	c, bc := b.reset()
	cur, _, rec := c.addDevice(c.list)
	// The numbers start low again: nobody compares them across a reset.
	cur.Version = 1
	raw, sig := c.signList(c.aik, cur)
	base := Restore{Key: a.aik.PublicKey(), Current: a.list, Stored: [][]byte{a.record},
		Resets: []SignedReset{*ab, *bc}, List: raw, ListSig: sig, Records: [][]byte{rec, c.record}}
	r, err := VerifyRestore(&base)
	if err != nil || !r.KeyChanged || !bytes.Equal(r.Key, c.aik.PublicKey()) || len(r.Added) != 2 || r.Signer.RecordHash != RecordHash(c.record) {
		t.Fatalf("repair: %v", err)
	}
	// An id that the server knows from the old key belongs to a new device now.
	again := *c.list
	recAgain := must(c.dev.Record(a.id, 1, testNow))
	again.Entries = []ListEntry{{DeviceID: 1, Primary: true, Suite: quietly.SuiteV2, RecordHash: RecordHash(recAgain)}}
	sameID := base
	sameID.List, sameID.ListSig = c.signList(c.aik, &again)
	sameID.Records = [][]byte{recAgain}
	if r, err := VerifyRestore(&sameID); err != nil || r.Signer.RecordHash != RecordHash(recAgain) {
		t.Errorf("repair with an id from the old key: %v", err)
	}
	// Half way: the server knows the first reset.
	half := base
	half.Chain, half.Key, half.Current, half.Resets = base.Resets[:1], b.aik.PublicKey(), b.list, base.Resets[1:]
	if _, err := VerifyRestore(&half); err != nil {
		t.Errorf("repair after the first reset: %v", err)
	}

	// A server that forgets to pass the stored chain.
	forgot := half
	forgot.Chain = nil
	if _, err := VerifyRestore(&forgot); err != ErrKeyChain {
		t.Errorf("repair without the stored chain: %v", err)
	}

	other := newFixture(t)
	d, cd := c.reset()
	forged := *bc
	forged.Signature = flip(forged.Signature, 9)
	renamed := *cur
	renamed.Username = "mallory"
	rawRenamed, sigRenamed := c.signList(c.aik, &renamed)
	oldSigned, oldSig := a.signList(a.aik, cur)
	z := must(cryptocore.GenerateCompositeKey())
	before := must(SignReset(z, a.id, a.aik.PublicKey(), a.raw))
	loop := must(SignReset(c.aik, a.id, a.aik.PublicKey(), raw))
	for name, change := range map[string]func(*Restore){
		"no statements":                    func(r *Restore) { r.Resets = nil },
		"the last statement is missing":    func(r *Restore) { r.Resets = r.Resets[:1] },
		"the first statement is missing":   func(r *Restore) { r.Resets = r.Resets[1:] },
		"a made up statement in front":     func(r *Restore) { r.Resets = []SignedReset{*before, *ab, *bc} },
		"wrong order":                      func(r *Restore) { r.Resets = []SignedReset{*bc, *ab} },
		"one too many":                     func(r *Restore) { r.Resets = append(r.Resets[:2:2], *cd) },
		"a statement that the server has":  func(r *Restore) { *r = half; r.Resets = base.Resets },
		"forged statement":                 func(r *Restore) { r.Resets = []SignedReset{*ab, forged} },
		"list signed by the old key":       func(r *Restore) { r.List, r.ListSig = oldSigned, oldSig },
		"another username":                 func(r *Restore) { r.List, r.ListSig = rawRenamed, sigRenamed },
		"a record is missing":              func(r *Restore) { r.Records = r.Records[:1] },
		"record of the primary is missing": func(r *Restore) { r.Records, r.Stored = r.Records[:1], [][]byte{c.record} },
		"another account":                  func(r *Restore) { r.Current = other.list },
		"back to the first key": func(r *Restore) {
			r.List, r.ListSig = oldSigned, oldSig
			r.Resets = append(r.Resets[:2:2], *loop)
		},
	} {
		r := base
		change(&r)
		if _, err := VerifyRestore(&r); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	// The list of the last reset fits too: a device that missed the rest.
	r2 := base
	r2.Resets, r2.List, r2.ListSig, r2.Records = append(r2.Resets[:2:2], *cd), d.raw, d.sig, [][]byte{d.record}
	if _, err := VerifyRestore(&r2); err != nil {
		t.Errorf("three resets at once: %v", err)
	}

	// A chain that is too long in sum.
	long := base
	long.Chain = make([]SignedReset, 0, MaxResets)
	keys := []*cryptocore.CompositePrivateKey{a.aik}
	for i := range MaxResets - 1 {
		k := must(cryptocore.GenerateCompositeKey())
		long.Chain = append(long.Chain, *must(SignReset(keys[i], a.id, k.PublicKey(), a.raw)))
		keys = append(keys, k)
	}
	last := &fixture{t: t, aik: keys[MaxResets-1], id: a.id, list: a.list}
	x, sx := last.reset()
	y, xy := x.reset()
	long.Key, long.Resets, long.List, long.ListSig, long.Records = last.aik.PublicKey(), []SignedReset{*sx}, x.raw, x.sig, [][]byte{x.record}
	if _, err := VerifyRestore(&long); err != nil {
		t.Errorf("%d resets: %v", MaxResets, err)
	}
	long.Resets, long.List, long.ListSig, long.Records = []SignedReset{*sx, *xy}, y.raw, y.sig, [][]byte{y.record}
	if _, err := VerifyRestore(&long); err == nil {
		t.Errorf("%d resets accepted", MaxResets+1)
	}
}

// Somebody with a stolen recovery code drives the numbers up. The reset of the
// owner goes through at the server and at every contact.
func TestResetAfterUsedNumbers(t *testing.T) {
	a := newFixture(t)
	stolen := *a.list
	stolen.Version, stolen.NextDeviceID = 1<<32-1, 65535
	rawStolen, _ := a.signList(a.aik, &stolen)
	b, _ := a.reset()
	l := *b.list
	l.Version = 29_980_000
	var err error
	if l.Entries[0].DeviceID, err = stolen.NewDeviceID(ChangeReset, []uint16{2, 3, 5}); err != nil || l.Entries[0].DeviceID != 4 {
		t.Fatalf("new device %d: %v", l.Entries[0].DeviceID, err)
	}
	l.NextDeviceID = 5
	rec := must(b.dev.Record(a.id, 4, testNow))
	l.Entries[0].RecordHash = RecordHash(rec)
	raw, sig := b.signList(b.aik, &l)
	ab := must(SignReset(a.aik, a.id, b.aik.PublicKey(), raw))
	if _, d, err := VerifyReset(nil, a.aik.PublicKey(), b.aik.PublicKey(), &stolen, ab, raw, sig, rec); err != nil || d.DeviceID != 4 {
		t.Errorf("server: %v", err)
	}
	for name, pinned := range map[string][]byte{"from before": a.raw, "with the stolen numbers": rawStolen} {
		q := &IdentityQuery{UserID: a.id, Host: a.list.Host, PinnedKey: a.aik.PublicKey(), PinnedList: pinned, PinnedRemoved: []uint16{4},
			Key: b.aik.PublicKey(), Resets: []SignedReset{*ab}, List: raw, ListSig: sig, Records: [][]byte{rec}}
		if id, err := VerifyIdentity(q); err != nil || !id.KeyChanged || len(id.Removed) != 1 {
			t.Errorf("contact %s: %v", name, err)
		}
	}
	fp := must(AccountFingerprint(a.id, a.aik.PublicKey()))
	q := &IdentityQuery{UserID: a.id, Host: a.list.Host, PinnedFingerprint: &fp, PinnedVersion: 1<<32 - 1,
		Key: b.aik.PublicKey(), Resets: []SignedReset{*ab}, List: raw, ListSig: sig, Records: [][]byte{rec}}
	if _, err := VerifyIdentity(q); err != nil {
		t.Errorf("contact from a grant: %v", err)
	}
}

// What a contact compares between lists under one key, and what only the server
// does (§3.3).
func TestContactRules(t *testing.T) {
	a := newFixture(t)
	pinned := *a.list
	pinned.Version, pinned.NextDeviceID = 5, 10
	raw, _ := a.signList(a.aik, &pinned)
	dev := must(GenerateDeviceKeys())
	query := func(removed []uint16, version uint32, next, id uint16) error {
		rec := must(dev.Record(a.id, id, testNow))
		l := *a.list
		l.Version, l.NextDeviceID = version, next
		l.Entries = append(l.Entries[:1:1], ListEntry{DeviceID: id, Suite: quietly.SuiteV2, RecordHash: RecordHash(rec)})
		list, sig := a.signList(a.aik, &l)
		_, _, errServer := VerifyNextList(a.aik.PublicKey(), &pinned, list, sig, [][]byte{rec})
		_, err := VerifyIdentity(&IdentityQuery{UserID: a.id, Host: a.list.Host, PinnedKey: a.aik.PublicKey(), PinnedList: raw, PinnedRemoved: removed,
			Key: a.aik.PublicKey(), List: list, ListSig: sig, Records: [][]byte{a.record, rec}})
		if err == nil && errServer == nil && id < 10 {
			t.Errorf("the server gives out id %d again", id)
		}
		return err
	}
	if err := query(nil, 6, 10, 7); err != nil {
		t.Errorf("an unknown id below next_device_id: %v", err)
	}
	if err := query(nil, 1<<32-1, 5, 4); err != nil {
		t.Errorf("a lower next_device_id and a big jump: %v", err)
	}
	if err := query([]uint16{3, 7}, 6, 10, 7); err == nil {
		t.Error("a removed device came back")
	}
	if err := query([]uint16{3}, 5, 10, 7); err != ErrListFork {
		t.Errorf("the same version with another list: %v", err)
	}
	if err := query(nil, 4, 10, 7); err != ErrListOlder {
		t.Errorf("a lower version: %v", err)
	}
}

// The ids count with every kind of pin.
func TestRemovedWithOtherPins(t *testing.T) {
	a := newFixture(t)
	two, _, rec := a.addDevice(a.list)
	fp := must(AccountFingerprint(a.id, a.aik.PublicKey()))
	for name, pin := range map[string]func(*IdentityQuery){
		"only a key":  func(q *IdentityQuery) { q.PinnedKey = a.aik.PublicKey() },
		"fingerprint": func(q *IdentityQuery) { q.PinnedFingerprint, q.PinnedVersion = &fp, 1 },
	} {
		q := a.query()
		q.List, q.ListSig = a.signList(a.aik, two)
		q.Records = [][]byte{a.record, rec}
		pin(q)
		if _, err := VerifyIdentity(q); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		q.PinnedRemoved = []uint16{2}
		if _, err := VerifyIdentity(q); err == nil {
			t.Errorf("%s: a removed device came back", name)
		}
	}
}

// An older list has the devices that were removed later. It is reported as older
// and not as malformed.
func TestRollbackWithRemovedDevice(t *testing.T) {
	a := newFixture(t)
	two, _, rec := a.addDevice(a.list)
	three, fork := *a.list, *two
	three.Version, fork.Version = 3, 3
	raw3, _ := a.signList(a.aik, &three)
	fp := must(AccountFingerprint(a.id, a.aik.PublicKey()))
	for name, tc := range map[string]struct {
		list *List
		pin  func(*IdentityQuery)
		want error
	}{
		"older list": {two, func(q *IdentityQuery) { q.PinnedKey, q.PinnedList = a.aik.PublicKey(), raw3 }, ErrListOlder},
		"fork":       {&fork, func(q *IdentityQuery) { q.PinnedKey, q.PinnedList = a.aik.PublicKey(), raw3 }, ErrListFork},
		"from grant": {two, func(q *IdentityQuery) { q.PinnedFingerprint, q.PinnedVersion = &fp, 3 }, ErrListOlder},
		"no pin":     {two, func(q *IdentityQuery) {}, nil},
	} {
		q := a.query()
		q.List, q.ListSig = a.signList(a.aik, tc.list)
		q.Records, q.PinnedRemoved = [][]byte{a.record, rec}, []uint16{2}
		tc.pin(q)
		if _, err := VerifyIdentity(q); err != tc.want {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

func TestCompare(t *testing.T) {
	a := newFixture(t)
	b, ab := a.reset()
	c, bc := b.reset()
	x, ax := a.reset() // a second reset of the first key
	state := func(f *fixture, l *List, resets ...*SignedReset) *State {
		s := &State{UserID: a.id, Key: f.aik.PublicKey()}
		for _, r := range resets {
			s.Resets = append(s.Resets, *r)
		}
		s.List, s.ListSig = f.signList(f.aik, l)
		return s
	}
	later := *a.list
	later.Version = 9
	fork := *a.list
	fork.IssuedAt++
	s0, s0later, s1, s2 := state(a, a.list), state(a, &later), state(b, b.list, ab), state(c, c.list, ab, bc)
	parted := state(x, x.list, ax)
	for name, tc := range map[string]struct {
		own, server *State
		want        Standing
		missing     int
		err         error
	}{
		"same":                        {s1, s1, StandingSame, 0, nil},
		"later list on the server":    {s0, s0later, StandingNewer, 0, nil},
		"earlier list on the server":  {s0later, s0, StandingOlder, 0, nil},
		"reset on the server":         {s0later, s1, StandingNewer, 0, nil},
		"server without one reset":    {s2, s1, StandingOlder, 1, nil},
		"server without both":         {s2, s0later, StandingOlder, 2, nil},
		"two resets of one key":       {s1, parted, StandingParted, 0, nil},
		"parted, and we are further":  {s2, parted, StandingParted, 0, nil},
		"two lists with one version":  {s0, state(a, &fork), 0, 0, ErrListFork},
		"server shows a broken chain": {s2, state(c, c.list, bc), 0, 0, ErrKeyChain},
		"server withholds the chain":  {s2, state(c, c.list), 0, 0, ErrKeyChain},
		"own state is damaged":        {state(c, c.list, ab), s2, 0, 0, ErrPinned},
		"own list by another key":     {state(a, c.list, ab), s2, 0, 0, ErrPinned},
	} {
		got, missing, err := tc.own.Compare(tc.server)
		if got != tc.want || len(missing) != tc.missing || err != tc.err {
			t.Errorf("%s: %d, %d missing, %v", name, got, len(missing), err)
		}
	}
	if _, missing, _ := s2.Compare(s1); !bytes.Equal(missing[0].Statement, bc.Statement) {
		t.Error("the wrong statement is missing")
	}
	badSig := *s1
	badSig.ListSig = flip(badSig.ListSig, 7)
	if _, _, err := s0.Compare(&badSig); err != ErrSignature {
		t.Errorf("list of the server with a wrong signature: %v", err)
	}
	renamed, foreign := *a.list, *a.list
	renamed.Username, renamed.Version, foreign.UserID = "mallory", 5, UserID{1}
	if _, _, err := s0.Compare(state(a, &renamed)); err == nil {
		t.Error("a list with another username")
	}
	if _, _, err := state(a, &foreign).Compare(s0); err != ErrPinned {
		t.Errorf("own list of another account: %v", err)
	}
	m := newFixture(t)
	mallory := state(m, m.list)
	if _, _, err := s0.Compare(mallory); err == nil {
		t.Error("the state of another account")
	}
}

func TestNumbers(t *testing.T) {
	l := &List{Version: 7, NextDeviceID: 20, Entries: []ListEntry{{DeviceID: 1}, {DeviceID: 3}}}
	nowMin := uint32(testNow / 60000)
	if id, err := l.NewDeviceID(ChangeOrdinary, nil); id != 20 || err != nil {
		t.Errorf("linking: %d, %v", id, err)
	}
	if v, n, err := l.NextNumbers(ChangeOrdinary, testNow, 0); v != 8 || n != 20 || err != nil {
		t.Errorf("refresh: %d, %d, %v", v, n, err)
	}
	if v, n, err := l.NextNumbers(ChangeOrdinary, testNow, 20); v != 8 || n != 21 || err != nil {
		t.Errorf("linking: %d, %d, %v", v, n, err)
	}
	seen := map[uint16]bool{}
	for range 5000 {
		id, err := l.NewDeviceID(ChangeRestore, nil)
		if err != nil || id < 119 || id > 218 {
			t.Fatalf("restore: id %d, %v", id, err)
		}
		seen[id] = true
		if v, n, err := l.NextNumbers(ChangeRestore, testNow, id); v != nowMin || n != id+1 || err != nil {
			t.Fatalf("restore with device %d: %d, %d, %v", id, v, n, err)
		}
		if _, n, err := l.NextNumbers(ChangeRestore, testNow, 0); n < 120 || n > 219 || err != nil {
			t.Fatalf("restore on a linked computer: %d, %v", n, err)
		}
	}
	if len(seen) != 100 {
		t.Errorf("%d different steps", len(seen))
	}
	far := &List{Version: nowMin + 50, NextDeviceID: 20}
	if v, _, err := far.NextNumbers(ChangeRestore, testNow, 0); v != nowMin+51 || err != nil {
		t.Errorf("restore after one from the future: %d, %v", v, err)
	}
	if v, _, err := far.NextNumbers(ChangeReset, testNow, 119); v != nowMin || err != nil {
		t.Errorf("reset: version %d, %v", v, err)
	}
	for name, tc := range map[string]struct {
		l      List
		c      Change
		now    uint64
		device uint16
		want   error // nil: any error but ErrNumbers
	}{
		"link, id not the next":            {*l, ChangeOrdinary, testNow, 21, nil},
		"restore, id too near":             {*l, ChangeRestore, testNow, 118, nil},
		"restore, id too far":              {*l, ChangeRestore, testNow, 219, nil},
		"reset, id too near":               {*l, ChangeReset, testNow, 20, nil},
		"restore without a clock":          {*l, ChangeRestore, 0, 119, nil},
		"reset, known device, ids used up": {List{NextDeviceID: 60000, Entries: l.Entries}, ChangeReset, testNow, 3, nil},
		"reset, no device, ids used up":    {List{NextDeviceID: 60000, Entries: l.Entries}, ChangeReset, testNow, 0, nil},
		"versions used up":                 {List{Version: 1<<32 - 1, NextDeviceID: 20}, ChangeOrdinary, testNow, 0, ErrNumbers},
		"restore, versions used up":        {List{Version: 1 << 31, NextDeviceID: 20}, ChangeRestore, testNow, 0, ErrNumbers},
		"restore, ids used up":             {List{NextDeviceID: 59802}, ChangeRestore, testNow, 0, ErrNumbers},
		"link, ids used up":                {List{NextDeviceID: 65535}, ChangeOrdinary, testNow, 65535, ErrNumbers},
		"restore with a broken clock":      {*l, ChangeRestore, 1 << 62, 0, nil},
	} {
		_, _, err := tc.l.NextNumbers(tc.c, tc.now, tc.device)
		if err == nil || errors.Is(err, ErrNumbers) != (tc.want != nil) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The last list that can be restored, and the first that cannot.
	if _, n, err := (&List{Version: 1<<31 - 1, NextDeviceID: 59801}).NextNumbers(ChangeRestore, testNow, 0); err != nil || n > 60000 {
		t.Errorf("last restore: %d, %v", n, err)
	}
	if _, err := (&List{NextDeviceID: 59802}).NewDeviceID(ChangeRestore, nil); err != ErrNumbers {
		t.Errorf("restore, ids used up: %v", err)
	}
	if _, err := (&List{NextDeviceID: 65535}).NewDeviceID(ChangeOrdinary, nil); err != ErrNumbers {
		t.Errorf("link, ids used up: %v", err)
	}
	all := make([]uint16, 1<<16)
	for i := range all {
		all[i] = uint16(i)
	}
	if _, err := (&List{NextDeviceID: 65535}).NewDeviceID(ChangeReset, all); err != ErrNumbers {
		t.Errorf("reset, every id seen: %v", err)
	}
	used := &List{Version: 1<<32 - 1, NextDeviceID: 65535, Entries: l.Entries}
	id, err := used.NewDeviceID(ChangeReset, []uint16{2, 4, 60000})
	if id != 5 || err != nil {
		t.Errorf("reset, ids used up: %d, %v", id, err)
	}
	if v, n, err := used.NextNumbers(ChangeReset, testNow, id); v != nowMin || n != 6 || err != nil {
		t.Errorf("reset, all used up: %d, %d, %v", v, n, err)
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
// gives a contact another name. Numbers are not compared across a reset (§3.3).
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
	// The same version, a lower next id, the id of an old device.
	q := n.afterReset(a, func(l *List) {
		l.Version, l.NextDeviceID, l.Entries[0].DeviceID, l.Entries[0].RecordHash = 1, 2, 1, RecordHash(rec1)
	})
	q.Records, q.PinnedRemoved = [][]byte{rec1}, []uint16{1}
	if id, err := VerifyIdentity(q); err != nil || len(id.Removed) != 1 || id.Devices[0].Ident == a.device().Ident {
		t.Errorf("reset that starts to count again: %v", err)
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
		"reset since, higher version seen": {b, &fa, 900, []SignedReset{*ab}, nil, true, true},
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
