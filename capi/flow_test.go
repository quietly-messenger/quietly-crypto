package capi

import (
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/account"
)

var testHost = []byte("q.example.org")

// server keeps what the real one does for an account, and checks requests with
// the functions of package account that the real one uses.
type server struct {
	t             testing.TB
	id, aik       []byte
	list, sig     []byte
	resets        []account.SignedReset
	records       map[uint16][]byte
	contactKey    []byte // what a contact has pinned
	contactList   []byte
	contactGone   [][]byte // ids that the contact has seen removed under contactKey
	firstK, first []byte
}

func (s *server) current() *account.List {
	l, err := account.ParseList(s.list)
	if err != nil {
		s.t.Fatal(err)
	}
	return l
}

func (s *server) query(name string, key, list []byte, removed ...[]byte) [][]byte {
	var resets, records [][]byte
	for _, r := range s.resets {
		resets = append(resets, Pack(r.Statement, r.Signature))
	}
	for _, e := range s.current().Entries {
		records = append(records, s.records[e.DeviceID])
	}
	return [][]byte{s.id, testHost, []byte(name), key, list, Pack(removed...), s.aik, Pack(resets...), s.list, s.sig, Pack(records...)}
}

func (s *server) accept(err error, list, sig []byte, added []*account.Device, records [][]byte) {
	s.t.Helper()
	if err != nil {
		s.t.Fatalf("the server refuses: %v", err)
	}
	s.list, s.sig = list, sig
	for i, d := range added {
		s.records[d.DeviceID] = records[i]
	}
}

// seen checks what a contact learns that has pinned the state before, one that
// has pinned the very first state, and a new one.
func (s *server) seen(step string, keyChanged uint64, want string) {
	s.t.Helper()
	describe := func(r [][]byte) string {
		out := "devices"
		for _, d := range fields(r[3]) {
			out += fmt.Sprintf(" %d", num(fields(d)[0]))
			if num(fields(d)[1]) == 1 {
				out += "*"
			}
		}
		out += " removed"
		for _, d := range fields(r[4]) {
			out += fmt.Sprintf(" %d", num(d))
		}
		return out
	}
	r := do(s.t, "identity_verify", s.query("", s.contactKey, s.contactList, s.contactGone...)...)
	if got := describe(r); got != want || num(r[1]) != keyChanged || num(r[2]) != 1 {
		s.t.Errorf("%s: %s, key changed %d, list changed %d; want %s", step, got, num(r[1]), num(r[2]), want)
	}
	if keyChanged == 1 {
		s.contactGone = nil
	} else {
		s.contactGone = append(s.contactGone, fields(r[4])...)
	}
	s.contactKey, s.contactList = s.aik, s.list
	do(s.t, "identity_verify", s.query("", s.firstK, s.first)...)
	do(s.t, "identity_verify", s.query("alice", nil, nil)...)
}

func (s *server) recovery(code []byte) uint64 {
	s.t.Helper()
	return num(do(s.t, "recovery_check", append([][]byte{code}, s.query("alice", nil, nil)...)...)[0])
}

// copy returns the server as it is now, for a backup.
func (s *server) copy() *server {
	c := *s
	c.records, c.resets = maps.Clone(s.records), slices.Clone(s.resets)
	c.contactGone = slices.Clone(s.contactGone)
	return &c
}

// restore is POST /v2/account/restore.
func (s *server) restore(resets []account.SignedReset, list, sig []byte, records [][]byte) (*account.Restored, error) {
	r := &account.Restore{Chain: s.resets, Key: s.aik, Current: s.current(), Resets: resets, List: list, ListSig: sig, Records: records}
	for _, e := range r.Current.Entries {
		r.Stored = append(r.Stored, s.records[e.DeviceID])
	}
	out, err := account.VerifyRestore(r)
	if err != nil {
		return nil, err
	}
	s.aik, s.resets = out.Key, append(s.resets, resets...)
	s.accept(nil, list, sig, out.Added, records)
	return out, nil
}

// compare is what a device with the state of s sees when the server has the one
// of x.
func (s *server) compare(x *server) (account.Standing, []account.SignedReset) {
	s.t.Helper()
	own, theirs := s.query("", nil, nil), x.query("", nil, nil)
	r := do(s.t, "account_compare", s.id, own[6], own[7], own[8], own[9], theirs[6], theirs[7], theirs[8], theirs[9])
	var missing []account.SignedReset
	for _, m := range fields(r[1]) {
		missing = append(missing, account.SignedReset{Statement: fields(m)[0], Signature: fields(m)[1]})
	}
	return account.Standing(num(r[0])), missing
}

// TestAccountLife follows the order of calls in V2.md: registration, adding and
// removing devices, both kinds of restore, and two resets. The server's
// functions and three kinds of contacts have to agree with each step.
func TestAccountLife(t *testing.T) {
	a := newUser(t, "alice")
	s := &server{t: t, id: a.id, aik: a.aik, list: a.list, sig: a.listSig, records: map[uint16][]byte{1: a.record},
		contactKey: a.aik, contactList: a.list, firstK: a.aik, first: a.list}
	if _, _, _, err := account.VerifyRegistration(&account.Registration{
		Username: "alice", Host: string(testHost), Key: a.aik, Record: a.record, List: a.list, ListSig: a.listSig, Manifest: a.manifest, ManifestSig: a.manifestSig,
	}); err != nil {
		t.Fatal(err)
	}
	code := a.code
	device := func(key []byte, change byte) (record []byte, id uint16) {
		keys := do(t, "device_new")[0]
		raw := do(t, "device_id_new", s.list, Pack(s.contactGone...), u8(change))[0]
		record = do(t, "record_new", keys, s.id, raw, u64(now))[0]
		do(t, "self_new", keys, key, record)
		return record, uint16(num(raw))
	}
	next := func(code []byte, add, remove [][]byte, primary uint16, change byte) (list, sig []byte) {
		t.Helper()
		before := s.current()
		l := do(t, "list_next", code, s.aik, s.list, s.sig, u64(now), Pack(add...), Pack(remove...), u16(primary), u8(change))
		after, err := account.ParseList(l[0])
		if err != nil {
			t.Fatal(err)
		}
		version, step := before.Version+1, int(after.NextDeviceID)-int(before.NextDeviceID)
		if change != 0 {
			version = max(version, uint32(now/60000))
		}
		if change == 2 {
			version = uint32(now / 60000)
		}
		if after.Version != version || change == 0 && step != len(add) || change != 0 && (step < 100 || step > 199) {
			t.Errorf("change %d: version %d after %d, next device id %d after %d", change, after.Version, before.Version, after.NextDeviceID, before.NextDeviceID)
		}
		return l[0], l[1]
	}
	put := func(add, remove [][]byte, primary uint16) {
		t.Helper()
		list, sig := next(code, add, remove, primary, 0)
		_, added, err := account.VerifyNextList(s.aik, s.current(), list, sig, add)
		s.accept(err, list, sig, added, add)
	}
	restore := func(add, remove [][]byte, primary uint16) {
		t.Helper()
		list, sig := next(code, add, remove, primary, 1)
		r, err := s.restore(nil, list, sig, add)
		if err != nil {
			t.Fatal(err)
		}
		if r.Signer.DeviceID != primary || r.KeyChanged {
			t.Errorf("signed by %d, key changed %v", r.Signer.DeviceID, r.KeyChanged)
		}
	}

	rec2, _ := device(s.aik, 0)
	put([][]byte{rec2}, nil, 1)
	s.seen("added 2", 0, "devices 1* 2 removed")
	rec3, _ := device(s.aik, 0)
	put([][]byte{rec3}, nil, 1)
	s.seen("added 3", 0, "devices 1* 2 3 removed")
	put(nil, nil, 1)
	s.seen("refreshed", 0, "devices 1* 2 3 removed")
	before := s.copy()
	put(nil, [][]byte{u16(2)}, 1)
	s.seen("removed 2", 0, "devices 1* 3 removed 2")

	if s.recovery(code) != 2 {
		t.Error("the code is not current")
	}
	backup := s.copy()

	// A server that hides the removal of 2 and a user who confirms it: contacts
	// who saw the removal refuse the list until 2 is removed again (§3.5).
	stale := before.copy()
	id0 := do(t, "device_id_new", stale.list, nil, u8(1))[0]
	recStale := do(t, "record_new", do(t, "device_new")[0], s.id, id0, u64(now))[0]
	l := do(t, "list_next", code, stale.aik, stale.list, stale.sig, u64(now), Pack(recStale), Pack(u16(1)), id0, u8(1))
	if _, err := stale.restore(nil, l[0], l[1], [][]byte{recStale}); err != nil {
		t.Fatal(err)
	}
	if _, c := try("identity_verify", stale.query("", s.contactKey, s.contactList, s.contactGone...)...); c != CodeRefused {
		t.Errorf("a removed device comes back: %d", c)
	}
	l = do(t, "list_next", code, stale.aik, stale.list, stale.sig, u64(now), nil, Pack(u16(2)), id0, u8(0))
	stale.list, stale.sig = l[0], l[1]
	do(t, "identity_verify", stale.query("", s.contactKey, s.contactList, s.contactGone...)...)

	restore(nil, [][]byte{u16(1)}, 3)
	s.seen("restore on the linked computer", 0, "devices 3* removed 1")
	recB, idB := device(s.aik, 1)
	restore([][]byte{recB}, [][]byte{u16(3)}, idB)
	s.seen("restore on a fresh installation", 0, fmt.Sprintf("devices %d* removed 3", idB))
	recC, idC := device(s.aik, 0)
	put([][]byte{recC}, nil, idB)
	s.seen("one more", 0, fmt.Sprintf("devices %d* %d removed", idB, idC))

	// The server is set back to a backup from before both restores (§14.2). The
	// primary sends its current list again, and that names two devices which the
	// server does not know any more.
	if got, missing := s.compare(backup); got != account.StandingOlder || len(missing) != 0 {
		t.Errorf("server set back: %d, %d missing", got, len(missing))
	}
	if got, _ := backup.compare(s); got != account.StandingNewer {
		t.Errorf("server ahead: %d", got)
	}
	repaired := backup.copy()
	if r, err := repaired.restore(nil, s.list, s.sig, [][]byte{recB, recC}); err != nil || len(r.Added) != 2 || r.Signer.DeviceID != idB {
		t.Errorf("repair with the current list: %v", err)
	}
	if got, _ := s.compare(repaired); got != account.StandingSame {
		t.Errorf("after the repair: %d", got)
	}
	old := s.copy()
	put(nil, [][]byte{u16(idC)}, idB)
	s.seen("removed it again", 0, fmt.Sprintf("devices %d* removed %d", idB, idC))

	for i := range 2 {
		newCode := do(t, "code_new", u8(1))[0]
		newKey := do(t, "account_key", newCode)[0]
		rec, id := device(newKey, 2)
		primary := s.current().Primary()
		// Anything but one new device is no reset.
		for name, in := range map[string][]([][]byte){
			"keeps the old device": {{rec}, nil},
			"adds two devices":     {{rec, recC}, {u16(primary)}},
			"adds none":            {nil, nil},
		} {
			p := id
			if name == "adds none" {
				p = primary
			}
			if _, c := try("list_next", newCode, s.aik, s.list, s.sig, u64(now), Pack(in[0]...), Pack(in[1]...), u16(p), u8(2)); c != CodeArgument {
				t.Errorf("reset that %s: %d", name, c)
			}
		}
		list, sig := next(newCode, [][]byte{rec}, [][]byte{u16(primary)}, id, 2)
		st := do(t, "reset_sign", code, s.id, newKey, list)
		reset := &account.SignedReset{Statement: st[0], Signature: st[1]}
		_, d, err := account.VerifyReset(s.resets, s.aik, newKey, s.current(), reset, list, sig, rec)
		if err != nil {
			t.Fatal(err)
		}
		s.accept(nil, list, sig, []*account.Device{d}, [][]byte{rec})
		s.resets, s.aik = append(s.resets[:i:i], *reset), newKey
		s.seen(fmt.Sprintf("reset %d", i+1), 1, fmt.Sprintf("devices %d* removed %d", id, primary))
		if s.recovery(code) != 1 || s.recovery(newCode) != 2 {
			t.Errorf("recovery codes after reset %d", i+1)
		}
		// The old code signs nothing any more.
		if _, c := try("list_next", code, s.aik, s.list, s.sig, u64(now), nil, nil, u16(id), u8(0)); c != CodeArgument {
			t.Errorf("the old code signs a list: %d", c)
		}
		code = newCode
	}
	recE, idE := device(s.aik, 0)
	idD := s.current().Primary()
	put([][]byte{recE}, nil, idD)
	s.seen("one more after the resets", 0, fmt.Sprintf("devices %d* %d removed", idD, idE))

	// Set back once more: one call with both statements and the current list.
	// Nothing in it needs a private key of an earlier device.
	got, missing := s.compare(backup)
	if got != account.StandingOlder || len(missing) != 2 {
		t.Fatalf("server without two resets: %d, %d missing", got, len(missing))
	}
	all := [][]byte{s.records[idD], recE}
	repaired = backup.copy()
	r, err := repaired.restore(missing, s.list, s.sig, all)
	if err != nil || !r.KeyChanged || r.Signer.DeviceID != idD || len(r.Added) != 2 {
		t.Fatalf("repair after two resets: %v", err)
	}
	if got, _ := s.compare(repaired); got != account.StandingSame {
		t.Errorf("after the repair: %d", got)
	}
	// Without a repair, every other combination is refused.
	for name, try := range map[string]func(*server) error{
		"without statements": func(x *server) error { _, err := x.restore(nil, s.list, s.sig, all); return err },
		"with one statement": func(x *server) error { _, err := x.restore(missing[:1], s.list, s.sig, all); return err },
		"with the list from then": func(x *server) error {
			_, err := x.restore(missing, old.list, old.sig, [][]byte{recB, recC})
			return err
		},
		"with one record": func(x *server) error { _, err := x.restore(missing, s.list, s.sig, all[:1]); return err },
	} {
		if try(backup.copy()) == nil {
			t.Errorf("repair %s accepted", name)
		}
	}

	// The same, but the phone is lost too. The linked computer goes by its own
	// state: the code is checked against that, and the restore carries the
	// statements (§3.5).
	if s.recovery(code) != 2 {
		t.Error("the code against the own state")
	}
	l = do(t, "list_next", code, s.aik, s.list, s.sig, u64(now), nil, Pack(u16(idD)), u16(idE), u8(1))
	repaired = backup.copy()
	if r, err := repaired.restore(missing, l[0], l[1], [][]byte{recE}); err != nil || r.Signer.DeviceID != idE {
		t.Fatalf("restore with statements: %v", err)
	}
	repaired.contactKey, repaired.contactList = s.contactKey, s.contactList
	repaired.seen("contact after that", 0, fmt.Sprintf("devices %d* removed %d", idE, idD))

	// What was signed before never replaces what came later.
	if _, _, err := account.VerifyNextList(s.aik, s.current(), old.list, old.sig, nil); err == nil {
		t.Error("an old list is accepted")
	}

	// A device that has missed both resets can check the deletion.
	sig := do(t, "delete_sign", code, s.id, u64(now))[0]
	resets := s.query("", nil, nil)[7]
	do(t, "delete_verify", s.firstK, resets, s.id, u64(now), sig)
	if _, c := try("delete_verify", s.firstK, nil, s.id, u64(now), sig); c != CodeSignature {
		t.Errorf("deletion without the reset statements: %d", c)
	}
}
