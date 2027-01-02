package capi

import (
	"fmt"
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
	firstK, first []byte
}

func (s *server) current() *account.List {
	l, err := account.ParseList(s.list)
	if err != nil {
		s.t.Fatal(err)
	}
	return l
}

func (s *server) query(name string, key, list []byte) [][]byte {
	var resets, records [][]byte
	for _, r := range s.resets {
		resets = append(resets, Pack(r.Statement, r.Signature))
	}
	for _, e := range s.current().Entries {
		records = append(records, s.records[e.DeviceID])
	}
	return [][]byte{s.id, testHost, []byte(name), key, list, s.aik, Pack(resets...), s.list, s.sig, Pack(records...)}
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
	r := do(s.t, "identity_verify", s.query("", s.contactKey, s.contactList)...)
	if got := describe(r); got != want || num(r[1]) != keyChanged || num(r[2]) != 1 {
		s.t.Errorf("%s: %s, key changed %d, list changed %d; want %s", step, got, num(r[1]), num(r[2]), want)
	}
	s.contactKey, s.contactList = s.aik, s.list
	do(s.t, "identity_verify", s.query("", s.firstK, s.first)...)
	do(s.t, "identity_verify", s.query("alice", nil, nil)...)
}

func (s *server) recovery(code []byte) uint64 {
	s.t.Helper()
	return num(do(s.t, "recovery_check", append([][]byte{code}, s.query("alice", nil, nil)...)...)[0])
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
	device := func(key []byte, skip uint16) (record []byte, id uint16) {
		keys := do(t, "device_new")[0]
		id = uint16(num(do(t, "list_info", s.list)[4])) + 99*skip
		record = do(t, "record_new", keys, s.id, u16(id), u64(now))[0]
		do(t, "self_new", keys, key, record)
		return record, id
	}
	next := func(code []byte, add, remove [][]byte, primary, skip uint16) (list, sig []byte) {
		t.Helper()
		before := s.current()
		l := do(t, "list_next", code, s.aik, s.list, s.sig, u64(now), Pack(add...), Pack(remove...), u16(primary), u8(byte(skip)))
		after, err := account.ParseList(l[0])
		if err != nil || after.Version != before.Version+1+99*uint32(skip) || skip == 1 && after.NextDeviceID != before.NextDeviceID+100 {
			t.Errorf("version %d, next id %d after %d, %d: %v", after.Version, after.NextDeviceID, before.Version, before.NextDeviceID, err)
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
		_, added, err := account.VerifyRestore(s.aik, s.current(), list, sig, add, primary)
		s.accept(err, list, sig, added, add)
	}

	rec2, _ := device(s.aik, 0)
	put([][]byte{rec2}, nil, 1)
	s.seen("added 2", 0, "devices 1* 2 removed")
	rec3, _ := device(s.aik, 0)
	put([][]byte{rec3}, nil, 1)
	s.seen("added 3", 0, "devices 1* 2 3 removed")
	put(nil, nil, 1)
	s.seen("refreshed", 0, "devices 1* 2 3 removed")
	put(nil, [][]byte{u16(2)}, 1)
	s.seen("removed 2", 0, "devices 1* 3 removed 2")

	if s.recovery(code) != 2 {
		t.Error("the code is not current")
	}
	backup := *s
	restore(nil, [][]byte{u16(1)}, 3)
	s.seen("restore on the linked computer", 0, "devices 3* removed 1")
	rec203, id := device(s.aik, 1)
	restore([][]byte{rec203}, [][]byte{u16(3)}, id)
	s.seen("restore on a fresh installation", 0, "devices 203* removed 3")
	rec204, _ := device(s.aik, 0)
	put([][]byte{rec204}, nil, id)
	s.seen("added 204", 0, "devices 203* 204 removed")

	// The server is set back to a backup from before both restores (§14.2). The
	// primary sends its current list again, and that names two devices which the
	// server does not know any more.
	now204 := s.list
	if _, added, err := account.VerifyRestore(s.aik, backup.current(), s.list, s.sig, [][]byte{rec203, rec204}, 203); err != nil || len(added) != 2 {
		t.Errorf("repair with the current list: %v", err)
	}
	put(nil, [][]byte{u16(204)}, id)
	s.seen("removed 204", 0, "devices 203* removed 204")

	// The first reset comes from the primary, the second one from a new phone.
	type step struct {
		key, list, sig, record []byte
	}
	var steps []step
	newID := []uint16{205, 305}
	for i := range 2 {
		newCode := do(t, "code_new", u8(1))[0]
		newKey := do(t, "account_key", newCode)[0]
		skip := uint16(i)
		rec, id := device(newKey, skip)
		old := s.current().Primary()
		if id != newID[i] {
			t.Fatalf("new device %d", id)
		}
		// Anything but one new device is no reset.
		rec2, _ := device(newKey, skip)
		extra := do(t, "record_new", do(t, "device_new")[0], s.id, u16(id+1), u64(now))[0]
		for name, in := range map[string][]([][]byte){
			"keeps the old device": {{rec}, nil},
			"adds two devices":     {{rec2, extra}, {u16(old)}},
			"adds none":            {nil, nil},
		} {
			primary := id
			if name == "adds none" {
				primary = old
			}
			if _, c := try("list_next", newCode, s.aik, s.list, s.sig, u64(now), Pack(in[0]...), Pack(in[1]...), u16(primary), u8(byte(skip))); c != CodeArgument {
				t.Errorf("reset that %s: %d", name, c)
			}
		}
		list, sig := next(newCode, [][]byte{rec}, [][]byte{u16(old)}, id, skip)
		st := do(t, "reset_sign", code, s.id, newKey, list)
		reset := &account.SignedReset{Statement: st[0], Signature: st[1]}
		_, d, err := account.VerifyReset(s.resets, s.aik, newKey, s.current(), reset, list, sig, rec)
		if err != nil {
			t.Fatal(err)
		}
		s.accept(nil, list, sig, []*account.Device{d}, [][]byte{rec})
		s.resets, s.aik = append(s.resets, *reset), newKey
		steps = append(steps, step{newKey, list, sig, rec})
		s.seen(fmt.Sprintf("reset %d", i+1), 1, fmt.Sprintf("devices %d* removed %d", id, old))
		if s.recovery(code) != 1 || s.recovery(newCode) != 2 {
			t.Errorf("recovery codes after reset %d", i+1)
		}
		// The old code signs nothing any more.
		if _, c := try("list_next", code, s.aik, s.list, s.sig, u64(now), nil, nil, u16(id), u8(0)); c != CodeArgument {
			t.Errorf("the old code signs a list: %d", c)
		}
		code = newCode
	}
	rec306, _ := device(s.aik, 0)
	put([][]byte{rec306}, nil, 305)
	s.seen("added 306 after the resets", 0, "devices 305* 306 removed")

	// Set back once more: the resets in their order, then the current list.
	for i, st := range steps {
		_, d, err := account.VerifyReset(backup.resets, backup.aik, st.key, backup.current(), &s.resets[i], st.list, st.sig, st.record)
		if err != nil {
			t.Fatalf("repeated reset %d: %v", i+1, err)
		}
		backup.accept(nil, st.list, st.sig, []*account.Device{d}, [][]byte{st.record})
		backup.resets, backup.aik = s.resets[:i+1], st.key
	}
	if _, added, err := account.VerifyNextList(s.aik, backup.current(), s.list, s.sig, [][]byte{rec306}); err != nil || len(added) != 1 {
		t.Errorf("the current list after the repeated resets: %v", err)
	}
	// What was signed before never replaces what came later.
	if _, _, err := account.VerifyNextList(s.aik, s.current(), now204, nil, nil); err == nil {
		t.Error("an old list is accepted")
	}

	// A device that has missed both resets can check the deletion.
	sig := do(t, "delete_sign", code, s.id, u64(now))[0]
	resets := s.query("", nil, nil)[6]
	do(t, "delete_verify", s.firstK, resets, s.id, u64(now), sig)
	if _, c := try("delete_verify", s.firstK, nil, s.id, u64(now), sig); c != CodeSignature {
		t.Errorf("deletion without the reset statements: %d", c)
	}
}
