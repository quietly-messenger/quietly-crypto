package account

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

const testNow = uint64(1798800000000)

type fixture struct {
	t       testing.TB
	aik     *cryptocore.CompositePrivateKey
	id      UserID
	dev     *DeviceKeys
	record  []byte
	list    *List
	raw     []byte
	sig     []byte
	spk     *cryptocore.Hybrid1024Private
	otpk    []*cryptocore.Hybrid1024Private
	man     []byte
	manSig  []byte
	manData *Manifest
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{t: t, aik: must(cryptocore.GenerateCompositeKey()), dev: must(GenerateDeviceKeys())}
	f.id = must(DeriveUserID(f.aik.PublicKey()))
	f.record = must(f.dev.Record(f.id, 1, testNow))
	f.list = &List{
		UserID: f.id, Version: 1, IssuedAt: testNow, NextDeviceID: 2, Username: "denys_1", Host: "q.example.org",
		Entries: []ListEntry{{DeviceID: 1, Primary: true, Suite: quietly.SuiteV2, RecordHash: RecordHash(f.record)}},
	}
	f.raw, f.sig = f.signList(f.aik, f.list)
	f.spk = must(cryptocore.GenerateHybrid1024())
	m := &Manifest{UserID: f.id, DeviceID: 1, ManifestID: 7, CreatedAt: testNow, SignedPrekey: PrekeyPublic{ID: 11, Key: f.spk.Public()}}
	for i := range 3 {
		k := must(cryptocore.GenerateHybrid1024())
		f.otpk = append(f.otpk, k)
		m.OneTime = append(m.OneTime, OneTimeEntry{ID: uint32(100 + i), Hash: OneTimeHash(k.Public().Bytes())})
	}
	f.manData = m
	var err error
	if f.man, f.manSig, err = SignManifest(f.dev.DSK, m); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) signList(k *cryptocore.CompositePrivateKey, l *List) ([]byte, []byte) {
	f.t.Helper()
	raw, sig, err := SignList(k, l)
	if err != nil {
		f.t.Fatal(err)
	}
	return raw, sig
}

func (f *fixture) query() *IdentityQuery {
	return &IdentityQuery{UserID: f.id, Host: f.list.Host, Key: f.aik.PublicKey(), List: f.raw, ListSig: f.sig, Records: [][]byte{f.record}}
}

func (f *fixture) device() *Device {
	f.t.Helper()
	id, err := VerifyIdentity(f.query())
	if err != nil {
		f.t.Fatal(err)
	}
	return id.Devices[0]
}

// addDevice returns the next list with one more linked device.
func (f *fixture) addDevice(l *List) (*List, *DeviceKeys, []byte) {
	n := *l
	n.Version++
	k := must(GenerateDeviceKeys())
	rec := must(k.Record(f.id, l.NextDeviceID, testNow))
	n.Entries = append(append([]ListEntry(nil), l.Entries...), ListEntry{DeviceID: l.NextDeviceID, Suite: quietly.SuiteV2, RecordHash: RecordHash(rec)})
	n.NextDeviceID++
	return &n, k, rec
}

func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 1
	return c
}

func TestSizesMatchSpecification(t *testing.T) {
	f := newFixture(t)
	if RecordSize != 3229 || len(f.record) != 3229 {
		t.Errorf("record: %d", len(f.record))
	}
	if want := 1638 + 36*3; len(f.man) != want {
		t.Errorf("manifest: %d, want %d", len(f.man), want)
	}
	if want := 33 + 1 + 7 + 1 + 13 + 1 + 37; len(f.raw) != want {
		t.Errorf("list: %d, want %d", len(f.raw), want)
	}
	if ResetSize != 4018 {
		t.Errorf("reset: %d", ResetSize)
	}
}

func TestUserID(t *testing.T) {
	f := newFixture(t)
	s := f.id.String()
	if s[14] != '8' || !strings.ContainsRune("89ab", rune(s[19])) {
		t.Errorf("%s is not a version 8 UUID", s)
	}
	back, err := ParseUserID(s)
	if err != nil || back != f.id {
		t.Errorf("round trip: %v", err)
	}
	for _, bad := range []string{"", s[:35], s + "0", strings.ToUpper(s[:35]) + "G", strings.ReplaceAll(s, "-", ""), s[:14] + "4" + s[15:], "-" + s[:8] + s[9:]} {
		if _, err := ParseUserID(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	other := must(DeriveUserID(must(cryptocore.GenerateCompositeKey()).PublicKey()))
	if other == f.id {
		t.Error("two keys with one id")
	}
}

func TestCodes(t *testing.T) {
	for _, n := range []int{RecoveryCodeSize, InviteCodeSize} {
		for range 200 {
			code, text, err := NewCode(n)
			if err != nil {
				t.Fatal(err)
			}
			plain := strings.ReplaceAll(text, "-", "")
			if want := map[int]int{20: 34, 16: 28}[n]; len(plain) != want {
				t.Fatalf("%d bytes give %d characters", n, len(plain))
			}
			sloppy := " " + strings.ToLower(strings.NewReplacer("-", " ", "0", "o", "1", "l").Replace(text)) + "\n"
			for _, s := range []string{text, plain, sloppy, strings.ReplaceAll(text, "1", "I")} {
				back, err := ParseCode(s, n)
				if err != nil || !bytes.Equal(back, code) {
					t.Fatalf("%q: %v", s, err)
				}
			}
			for _, s := range []string{plain[1:], plain + "0", "", "U" + plain[1:], "é" + plain[1:]} {
				if _, err := ParseCode(s, n); err == nil {
					t.Fatalf("accepted %q", s)
				}
			}
		}
	}
	if _, err := ParseCode("x", 17); err == nil {
		t.Error("accepted a code size that does not exist")
	}
	// The two spare bits of an invite must be zero, even with right check
	// characters.
	code := make([]byte, InviteCodeSize)
	text := strings.ReplaceAll(must(FormatCode(code)), "-", "")
	if text[25] != '0' {
		t.Fatal("unexpected encoding")
	}
	if _, err := ParseCode(text[:25]+"1"+text[26:], InviteCodeSize); err == nil {
		t.Error("accepted spare bits")
	}
}

// TestCodeFindsTypingErrors: a wrong character slips through once in 1024.
func TestCodeFindsTypingErrors(t *testing.T) {
	missed, total := 0, 0
	for range 40 {
		_, text, err := NewCode(RecoveryCodeSize)
		if err != nil {
			t.Fatal(err)
		}
		s := []byte(strings.ReplaceAll(text, "-", ""))
		for i := range s {
			old := s[i]
			s[i] = crockford[(strings.IndexByte(crockford, old)+1)%32]
			if _, err := ParseCode(string(s), RecoveryCodeSize); err == nil {
				missed++
			}
			total++
			s[i] = old
		}
	}
	if missed > 12 {
		t.Errorf("%d of %d typing errors were not noticed", missed, total)
	}
}

func TestRecoveryKeyIsStable(t *testing.T) {
	code := bytes.Repeat([]byte{7}, RecoveryCodeSize)
	a, b := must(KeyFromRecoveryCode(code)), must(KeyFromRecoveryCode(code))
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Error("one code gives two keys")
	}
	if _, err := KeyFromRecoveryCode(code[1:]); err == nil {
		t.Error("accepted a short code")
	}
}

func TestStructuresRejectWrongLength(t *testing.T) {
	f := newFixture(t)
	reset := must(SignReset(f.aik, f.id, must(cryptocore.GenerateCompositeKey()).PublicKey(), f.raw))
	for name, c := range map[string]struct {
		b     []byte
		parse func([]byte) error
	}{
		"record":   {f.record, func(b []byte) error { _, err := ParseRecord(b); return err }},
		"list":     {f.raw, func(b []byte) error { _, err := ParseList(b); return err }},
		"manifest": {f.man, func(b []byte) error { _, err := ParseManifest(b); return err }},
		"reset":    {reset.Statement, func(b []byte) error { _, err := ParseReset(b); return err }},
	} {
		if err := c.parse(c.b); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.parse(append(bytes.Clone(c.b), 0)) == nil {
			t.Errorf("%s: accepted one byte more", name)
		}
		step := max(1, len(c.b)/200)
		for n := 0; n < len(c.b); n += step {
			if c.parse(c.b[:n]) == nil {
				t.Errorf("%s: accepted %d of %d bytes", name, n, len(c.b))
			}
		}
		if c.parse(c.b[:len(c.b)-1]) == nil {
			t.Errorf("%s: accepted one byte less", name)
		}
	}
	old := bytes.Clone(f.record)
	old[2]++
	if _, err := ParseRecord(old); err != ErrSuite {
		t.Errorf("record of another suite: %v", err)
	}
}

func TestListRules(t *testing.T) {
	f := newFixture(t)
	two, _, _ := f.addDevice(f.list)
	for name, change := range map[string]func(*List){
		"version 0":            func(l *List) { l.Version = 0 },
		"no devices":           func(l *List) { l.Entries = nil },
		"no primary":           func(l *List) { l.Entries[0].Primary = false },
		"two primaries":        func(l *List) { l.Entries[1].Primary = true },
		"wrong order":          func(l *List) { l.Entries[0], l.Entries[1] = l.Entries[1], l.Entries[0] },
		"same entry twice":     func(l *List) { l.Entries[1] = l.Entries[0] },
		"device 0":             func(l *List) { l.Entries[0].DeviceID = 0 },
		"id not handed out":    func(l *List) { l.NextDeviceID = 2 },
		"capital in username":  func(l *List) { l.Username = "Denys" },
		"short username":       func(l *List) { l.Username = "de" },
		"long username":        func(l *List) { l.Username = strings.Repeat("a", 33) },
		"capital in host":      func(l *List) { l.Host = "Q.example.org" },
		"no host":              func(l *List) { l.Host = "" },
		"line break in host":   func(l *List) { l.Host = "q.example\n" },
		"half primary":         func(l *List) { l.Entries[1].DeviceID, l.Entries[1].Suite = 1, 0x0301 },
		"more than 5 devices":  func(l *List) { l.Entries = manyEntries(6, 1); l.NextDeviceID = 9 },
		"more than 10 entries": func(l *List) { l.Entries = manyEntries(4, 3); l.NextDeviceID = 9 },
	} {
		l := *two
		l.Entries = append([]ListEntry(nil), two.Entries...)
		change(&l)
		if _, err := l.Encode(); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	// An entry for a later suite is fine: that is how devices will move (§15).
	l := *two
	l.Entries = manyEntries(5, 2)
	l.NextDeviceID = 9
	back, err := ParseList(must(l.Encode()))
	if err != nil || len(back.Entries) != 10 {
		t.Errorf("two suites per device: %v", err)
	}
	raw := bytes.Clone(f.raw)
	raw[len(raw)-35] = 2
	if _, err := ParseList(raw); err == nil {
		t.Error("accepted a primary flag of 2")
	}
}

func manyEntries(devices, suites int) []ListEntry {
	var out []ListEntry
	for d := range devices {
		for s := range suites {
			out = append(out, ListEntry{DeviceID: uint16(d + 1), Primary: d == 0, Suite: uint16(0x0201 + s)})
		}
	}
	return out
}

func TestListSuccession(t *testing.T) {
	f := newFixture(t)
	two, _, rec := f.addDevice(f.list)
	if err := f.list.CheckUpdate(two); err != nil {
		t.Fatal(err)
	}
	three := *two
	three.Version++
	three.Entries = two.Entries[:1]
	if err := two.CheckUpdate(&three); err != nil {
		t.Fatalf("removing a device: %v", err)
	}
	if got := two.Removed(&three); len(got) != 1 || got[0] != 2 {
		t.Errorf("removed: %v", got)
	}

	back := *two
	back.Version = 4
	if three.CheckUpdate(&back) == nil {
		t.Error("a removed device came back")
	}
	if err := f.list.CheckUpdate(f.list); err != ErrListOlder {
		t.Errorf("same version: %v", err)
	}
	if err := f.list.CheckUpdate(&three); err != nil {
		t.Errorf("version skipped: %v", err)
	}
	far := *two
	far.Version = 1 + MaxListJump
	if err := f.list.CheckUpdate(&far); err != nil {
		t.Errorf("jump of exactly the limit: %v", err)
	}
	far.Version++
	if err := f.list.CheckUpdate(&far); err != ErrListJump {
		t.Errorf("jump over the limit: %v", err)
	}
	for name, change := range map[string]func(*List){
		"next id decreased": func(l *List) { l.NextDeviceID = 1 },
		"other username":    func(l *List) { l.Username = "someone" },
		"other host":        func(l *List) { l.Host = "other.example.org" },
		"other account":     func(l *List) { l.UserID[0]++ },
		"record replaced": func(l *List) {
			l.Entries = append([]ListEntry(nil), l.Entries...)
			l.Entries[0].RecordHash[0]++
		},
	} {
		l := *two
		change(&l)
		if f.list.CheckUpdate(&l) == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	raw, sig := f.signList(f.aik, two)
	if _, devs, err := VerifyNextList(f.aik.PublicKey(), f.list, raw, sig, [][]byte{rec}); err != nil || len(devs) != 1 || devs[0].DeviceID != 2 {
		t.Errorf("server: %v", err)
	}
	for version, want := range map[uint32]error{1 + MaxListJump: nil, 2 + MaxListJump: ErrListJump, 1: ErrListOlder} {
		l := *two
		l.Version = version
		raw, sig := f.signList(f.aik, &l)
		if _, _, err := VerifyNextList(f.aik.PublicKey(), f.list, raw, sig, [][]byte{rec}); err != want {
			t.Errorf("version %d on the server: %v", version, err)
		}
	}
	for name, recs := range map[string][][]byte{"no record": nil, "known record": {rec, f.record}, "twice": {rec, rec}, "wrong record": {f.record}} {
		if _, _, err := VerifyNextList(f.aik.PublicKey(), f.list, raw, sig, recs); err == nil {
			t.Errorf("server: %s accepted", name)
		}
	}
}

func TestVerifyIdentity(t *testing.T) {
	f := newFixture(t)
	id, err := VerifyIdentity(f.query())
	if err != nil {
		t.Fatal(err)
	}
	if id.KeyChanged || !id.ListChanged || len(id.Devices) != 1 || !id.Devices[0].Primary {
		t.Errorf("unexpected result: %+v", id)
	}
	other := newFixture(t)
	for name, change := range map[string]func(*IdentityQuery){
		"id of someone else":     func(q *IdentityQuery) { q.UserID = other.id },
		"key of someone else":    func(q *IdentityQuery) { q.Key = other.aik.PublicKey() },
		"other server":           func(q *IdentityQuery) { q.Host = "other.example.org" },
		"other username":         func(q *IdentityQuery) { q.Username = "someone" },
		"changed list":           func(q *IdentityQuery) { q.List = flip(q.List, 30) },
		"changed signature":      func(q *IdentityQuery) { q.ListSig = flip(q.ListSig, 9) },
		"record of someone else": func(q *IdentityQuery) { q.Records = [][]byte{other.record} },
		"record changed":         func(q *IdentityQuery) { q.Records = [][]byte{flip(f.record, 25)} },
		"record twice":           func(q *IdentityQuery) { q.Records = [][]byte{f.record, f.record} },
		"another pinned key":     func(q *IdentityQuery) { q.PinnedKey = other.aik.PublicKey() },
	} {
		q := f.query()
		change(q)
		if _, err := VerifyIdentity(q); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	pinned := f.query()
	pinned.PinnedKey, pinned.PinnedList = f.aik.PublicKey(), f.raw
	if id, err := VerifyIdentity(pinned); err != nil || id.ListChanged {
		t.Errorf("unchanged list: %v", err)
	}

	two, _, rec := f.addDevice(f.list)
	raw2, sig2 := f.signList(f.aik, two)
	newer := *pinned
	newer.List, newer.ListSig, newer.Records = raw2, sig2, [][]byte{f.record, rec}
	if id, err := VerifyIdentity(&newer); err != nil || !id.ListChanged || len(id.Devices) != 2 || id.KeyChanged {
		t.Errorf("new device: %v", err)
	}
	older := *pinned
	older.PinnedList = raw2
	if _, err := VerifyIdentity(&older); err != ErrListOlder {
		t.Errorf("rolled back list: %v", err)
	}
	fork := *f.list
	fork.IssuedAt++
	rawFork, sigFork := f.signList(f.aik, &fork)
	forked := *pinned
	forked.List, forked.ListSig = rawFork, sigFork
	if _, err := VerifyIdentity(&forked); err != ErrListFork {
		t.Errorf("forked list: %v", err)
	}
}

func (f *fixture) reset() (*fixture, *SignedReset) {
	n := &fixture{t: f.t, aik: must(cryptocore.GenerateCompositeKey()), id: f.id, dev: must(GenerateDeviceKeys())}
	n.record = must(n.dev.Record(f.id, f.list.NextDeviceID, testNow))
	l := *f.list
	l.Version++
	l.NextDeviceID++
	l.Entries = []ListEntry{{DeviceID: f.list.NextDeviceID, Primary: true, Suite: quietly.SuiteV2, RecordHash: RecordHash(n.record)}}
	n.list = &l
	n.raw, n.sig = f.signList(n.aik, n.list)
	return n, must(SignReset(f.aik, f.id, n.aik.PublicKey(), n.raw))
}

func TestResetChain(t *testing.T) {
	a := newFixture(t)
	b, ab := a.reset()
	c, bc := b.reset()
	chain := []SignedReset{*ab, *bc}
	pa, pb, pc := a.aik.PublicKey(), b.aik.PublicKey(), c.aik.PublicKey()

	for name, tc := range map[string]struct {
		pinned, current []byte
		resets          []SignedReset
		ok              bool
	}{
		"new contact, no resets":              {nil, pa, nil, true},
		"new contact, two resets":             {nil, pc, chain, true},
		"new contact, chain cut at the start": {nil, pc, chain[1:], false},
		"new contact, chain cut at the end":   {nil, pc, chain[:1], false},
		"new contact, chain withheld":         {nil, pc, nil, false},
		"pinned first key":                    {pa, pc, chain, true},
		"pinned middle key":                   {pb, pc, chain, true},
		"pinned middle key, short chain":      {pb, pc, chain[1:], true},
		"pinned current key":                  {pc, pc, chain, true},
		"pinned current key, no statements":   {pc, pc, nil, true},
		"server went back to the old key":     {pc, pa, nil, false},
		"server went back, chain shown":       {pc, pb, chain[:1], false},
		"pinned first key, chain withheld":    {pa, pc, nil, false},
		"statements in the wrong order":       {pa, pc, []SignedReset{*bc, *ab}, false},
		"current key is not the last one":     {pa, pb, chain, false},
	} {
		err := VerifyKeyChain(a.id, tc.pinned, tc.current, tc.resets)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}

	forged := chain[0]
	forged.Signature = flip(forged.Signature, 50)
	if err := VerifyKeyChain(a.id, pa, pb, []SignedReset{forged}); !errors.Is(err, ErrSignature) {
		t.Errorf("forged statement: %v", err)
	}
	if _, err := SignReset(b.aik, a.id, pb, b.raw); err == nil {
		t.Error("a key was reset to itself")
	}
	loop := must(SignReset(b.aik, a.id, pa, a.raw))
	if VerifyKeyChain(a.id, nil, pa, []SignedReset{*ab, *loop}) == nil {
		t.Error("accepted a chain that returns to an old key")
	}

	q := c.query()
	q.PinnedKey, q.PinnedList, q.Resets = pa, a.raw, chain
	id, err := VerifyIdentity(q)
	if err != nil || !id.KeyChanged || len(id.Removed) != 1 || id.Removed[0] != 1 {
		t.Errorf("identity after resets: %+v, %v", id, err)
	}
}

func TestServerRules(t *testing.T) {
	f := newFixture(t)
	reg := func() *Registration {
		return &Registration{Username: f.list.Username, Host: f.list.Host, Key: f.aik.PublicKey(), Record: f.record, List: f.raw, ListSig: f.sig, Manifest: f.man, ManifestSig: f.manSig}
	}
	if _, d, m, err := VerifyRegistration(reg()); err != nil || d.DeviceID != 1 || m.ManifestID != 7 {
		t.Fatalf("registration: %v", err)
	}
	other := newFixture(t)
	two, _, rec2 := f.addDevice(f.list)
	raw2, sig2 := f.signList(f.aik, two)
	for name, change := range map[string]func(*Registration){
		"other username":      func(r *Registration) { r.Username = "someone" },
		"other host":          func(r *Registration) { r.Host = "other.example.org" },
		"other key":           func(r *Registration) { r.Key = other.aik.PublicKey() },
		"other record":        func(r *Registration) { r.Record = other.record },
		"second list":         func(r *Registration) { r.List, r.ListSig = raw2, sig2 },
		"other manifest":      func(r *Registration) { r.Manifest, r.ManifestSig = other.man, other.manSig },
		"manifest not signed": func(r *Registration) { r.ManifestSig = flip(r.ManifestSig, 3300) },
	} {
		r := reg()
		change(r)
		if _, _, _, err := VerifyRegistration(r); err == nil {
			t.Errorf("registration with %s accepted", name)
		}
	}

	// Restore by the linked device 2: it becomes primary, device 1 goes.
	rest := *two
	rest.Version++
	rest.Entries = []ListEntry{two.Entries[1]}
	rest.Entries[0].Primary = true
	raw3, sig3 := f.signList(f.aik, &rest)
	if _, _, err := VerifyRestore(f.aik.PublicKey(), two, raw3, sig3, nil, 2); err != nil {
		t.Errorf("restore on a linked device: %v", err)
	}
	if _, _, err := VerifyRestore(f.aik.PublicKey(), two, raw3, sig3, nil, 1); err == nil {
		t.Error("restore for another device accepted")
	}
	// Restore on a fresh installation: device 3 is new.
	fresh, _, rec3 := f.addDevice(two)
	fresh.Entries[0], fresh.Entries[2].Primary = fresh.Entries[1], true
	fresh.Entries = fresh.Entries[1:]
	raw4, sig4 := f.signList(f.aik, fresh)
	if _, devs, err := VerifyRestore(f.aik.PublicKey(), two, raw4, sig4, [][]byte{rec3}, 3); err != nil || len(devs) != 1 {
		t.Errorf("restore on a fresh installation: %v", err)
	}
	if _, _, err := VerifyRestore(f.aik.PublicKey(), f.list, raw2, sig2, [][]byte{rec2}, 2); err == nil {
		t.Error("restore that keeps the old primary accepted")
	}

	n, stmt := f.reset()
	pub, npub := f.aik.PublicKey(), n.aik.PublicKey()
	if _, d, err := VerifyReset(nil, pub, npub, f.list, stmt, n.raw, n.sig, n.record); err != nil || d.DeviceID != 2 {
		t.Errorf("reset: %v", err)
	}
	m, stmt2 := f.reset()
	for name, err := range map[string]error{
		"other old key": second(VerifyReset(nil, npub, npub, f.list, stmt, n.raw, n.sig, n.record)),
		"other new key": second(VerifyReset(nil, pub, m.aik.PublicKey(), f.list, stmt, n.raw, n.sig, n.record)),
		"other list":    second(VerifyReset(nil, pub, npub, f.list, stmt, m.raw, m.sig, m.record)),
		"other reset":   second(VerifyReset(nil, pub, npub, f.list, stmt2, n.raw, n.sig, n.record)),
		"list signed by the old key": func() error {
			raw, sig := f.signList(f.aik, n.list)
			return second(VerifyReset(nil, pub, npub, f.list, stmt, raw, sig, n.record))
		}(),
	} {
		if err == nil {
			t.Errorf("reset with %s accepted", name)
		}
	}
}

func second[A, B any](_ A, _ B, err error) error { return err }

func TestDeleteStatement(t *testing.T) {
	f := newFixture(t)
	sig := must(SignDelete(f.aik, f.id, testNow))
	if err := VerifyDelete(f.aik.PublicKey(), f.id, testNow, sig); err != nil {
		t.Error(err)
	}
	if VerifyDelete(f.aik.PublicKey(), f.id, testNow+1, sig) == nil || VerifyDelete(f.aik.PublicKey(), UserID{}, testNow, sig) == nil {
		t.Error("the statement does not cover id and time")
	}
}

func TestBundle(t *testing.T) {
	f := newFixture(t)
	dev := f.device()
	query := func() *BundleQuery {
		return &BundleQuery{Device: dev, Manifest: f.man, Signature: f.manSig, OneTimeID: 101, OneTime: f.otpk[1].Public().Bytes(), NowMS: testNow + 1000}
	}
	b, err := VerifyBundle(query())
	if err != nil || b.OneTime == nil || b.OneTime.ID != 101 || b.OneTimeWithheld || b.Signed.ID != 11 {
		t.Fatalf("bundle: %+v, %v", b, err)
	}
	other := newFixture(t)
	for name, tc := range map[string]struct {
		change func(*BundleQuery)
		want   error // nil means any
	}{
		"manifest of another device":  {func(q *BundleQuery) { q.Manifest, q.Signature = other.man, other.manSig }, ErrSignature},
		"changed manifest":            {func(q *BundleQuery) { q.Manifest = flip(q.Manifest, 40) }, ErrSignature},
		"key under another id":        {func(q *BundleQuery) { q.OneTimeID = 100 }, nil},
		"unknown one-time id":         {func(q *BundleQuery) { q.OneTimeID = 5 }, nil},
		"server's own one-time key":   {func(q *BundleQuery) { q.OneTime = other.otpk[1].Public().Bytes() }, nil},
		"key without id":              {func(q *BundleQuery) { q.OneTimeID = 0 }, nil},
		"older manifest than seen":    {func(q *BundleQuery) { q.LastManifestID = 8 }, ErrManifestOlder},
		"older than 45 days":          {func(q *BundleQuery) { q.NowMS = testNow + ManifestMaxAgeMS + 1 }, ErrManifestTime},
		"more than 5 minutes too new": {func(q *BundleQuery) { q.NowMS = testNow - ManifestFutureMS - 1 }, ErrManifestTime},
	} {
		q := query()
		tc.change(q)
		_, err := VerifyBundle(q)
		if err == nil || tc.want != nil && err != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*BundleQuery){
		"same manifest as seen": func(q *BundleQuery) { q.LastManifestID = 7 },
		"exactly 45 days":       func(q *BundleQuery) { q.NowMS = testNow + ManifestMaxAgeMS },
		"exactly 5 minutes":     func(q *BundleQuery) { q.NowMS = testNow - ManifestFutureMS },
		"the same millisecond":  func(q *BundleQuery) { q.NowMS = testNow },
	} {
		q := query()
		change(q)
		if _, err := VerifyBundle(q); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Three keys cover the day of the upload and two more.
	midnight := testNow - testNow%dayMS
	for days, withheld := range map[uint64]bool{0: true, 1: true, 2: true, 3: false} {
		q := query()
		q.OneTimeID, q.OneTime = 0, nil
		q.NowMS = midnight + days*dayMS + dayMS - 1
		b, err := VerifyBundle(q)
		if err != nil || b.OneTime != nil || b.OneTimeWithheld != withheld {
			t.Errorf("no one-time key after %d days: withheld = %v, %v", days, b.OneTimeWithheld, err)
		}
	}
}

func TestManifestRules(t *testing.T) {
	f := newFixture(t)
	for name, change := range map[string]func(*Manifest){
		"signed prekey id 0":   func(m *Manifest) { m.SignedPrekey.ID = 0 },
		"no signed prekey":     func(m *Manifest) { m.SignedPrekey.Key = nil },
		"one-time id 0":        func(m *Manifest) { m.OneTime[0].ID = 0 },
		"one-time id twice":    func(m *Manifest) { m.OneTime[0].ID = m.OneTime[1].ID },
		"device 0":             func(m *Manifest) { m.DeviceID = 0 },
		"33 one-time prekeys":  func(m *Manifest) { m.OneTime = make([]OneTimeEntry, 33) },
		"256 one-time prekeys": func(m *Manifest) { m.OneTime = make([]OneTimeEntry, 256) },
	} {
		m := *f.manData
		m.OneTime = append([]OneTimeEntry(nil), m.OneTime...)
		change(&m)
		if _, err := m.Encode(); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	m := *f.manData
	m.DeviceID = 2
	raw, sig, err := SignManifest(f.dev.DSK, &m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifest(f.device(), raw, sig); err == nil {
		t.Error("manifest for another device id accepted")
	}
}

func TestSafetyNumber(t *testing.T) {
	a, b := newFixture(t), newFixture(t)
	fa := must(AccountFingerprint(a.id, a.aik.PublicKey()))
	fb := must(AccountFingerprint(b.id, b.aik.PublicKey()))
	n := SafetyNumber(fa, fb)
	if len(n) != 60 || n != SafetyNumber(fb, fa) || n == SafetyNumber(fa, fa) {
		t.Errorf("safety number %q", n)
	}
	code := SafetyCode(fa, fb)
	if len(code) != SafetyCodeSize || !MatchSafetyCode(code, fb, fa) || MatchSafetyCode(code, fa, fa) || MatchSafetyCode(nil, fa, fb) {
		t.Error("safety code")
	}
}

func TestRequestSignature(t *testing.T) {
	f := newFixture(t)
	req := func() *Request {
		return &Request{Host: "q.example.org:8443", Method: "PUT", Path: "/v2/device-list?x=1", TimestampMS: int64(testNow), Nonce: "AAAAAAAAAAAAAAAAAAAAAA", Body: []byte("{}")}
	}
	pub := f.dev.DSK.PublicKey()
	sig := must(req().Sign(f.dev.DSK))
	if err := req().Verify(pub, sig); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"host":      func(r *Request) { r.Host = "q.example.org" },
		"method":    func(r *Request) { r.Method = "POST" },
		"path":      func(r *Request) { r.Path = "/v2/device-list" },
		"timestamp": func(r *Request) { r.TimestampMS++ },
		"nonce":     func(r *Request) { r.Nonce = "BAAAAAAAAAAAAAAAAAAAAA" },
		"body":      func(r *Request) { r.Body = nil },
	} {
		r := req()
		change(r)
		if err := r.Verify(pub, sig); err != ErrSignature {
			t.Errorf("another %s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*Request){
		"line break in path":   func(r *Request) { r.Path = "/v2/x\n1" },
		"space in path":        func(r *Request) { r.Path = "/v2/x y" },
		"relative path":        func(r *Request) { r.Path = "v2" },
		"lower-case method":    func(r *Request) { r.Method = "put" },
		"capital in host":      func(r *Request) { r.Host = "Q.example.org" },
		"line break in host":   func(r *Request) { r.Host = "q\nPUT" },
		"short nonce":          func(r *Request) { r.Nonce = "AAAA" },
		"nonce with a newline": func(r *Request) { r.Nonce = "AAAAAAAAAAAAAAAAAAAAA\nA" },
		"nonce with spare bits": func(r *Request) {
			r.Nonce = "AAAAAAAAAAAAAAAAAAAAAB"
		},
		"no time": func(r *Request) { r.TimestampMS = 0 },
	} {
		r := req()
		change(r)
		if _, err := r.Sign(f.dev.DSK); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if n := must(NewRequestNonce()); len(n) != 22 {
		t.Errorf("nonce %q", n)
	}
}

func TestDeviceKeysRoundTrip(t *testing.T) {
	k := must(GenerateDeviceKeys())
	b := k.Bytes()
	if len(b) != DeviceKeysSize || DeviceKeysSize != 160 {
		t.Fatalf("%d bytes", len(b))
	}
	back := must(NewDeviceKeys(b))
	if !bytes.Equal(back.DSK.PublicKey(), k.DSK.PublicKey()) || !bytes.Equal(back.IDK.Public().Bytes(), k.IDK.Public().Bytes()) {
		t.Error("keys changed")
	}
	if _, err := NewDeviceKeys(b[1:]); err == nil {
		t.Error("short keys accepted")
	}
}

// TestSignaturesDoNotCrossDomains: a signature made for one structure never
// verifies as another, even for the same bytes.
func TestSignaturesDoNotCrossDomains(t *testing.T) {
	k := must(cryptocore.GenerateCompositeKey())
	domains := []string{quietly.DomainV2DeviceList, quietly.DomainV2PrekeyManifest, quietly.DomainV2IdentityReset, quietly.DomainV2AccountDelete, quietly.DomainV2Request, quietly.DomainV2ServerToServer}
	for _, a := range domains {
		sig := must(k.Sign(a, []byte("x")))
		for _, b := range domains {
			if (cryptocore.VerifyComposite(k.PublicKey(), b, []byte("x"), sig) == nil) != (a == b) {
				t.Errorf("signature for %q checked as %q", a, b)
			}
		}
	}
}

func FuzzParsers(f *testing.F) {
	x := newFixture(f)
	r := must(SignReset(x.aik, x.id, must(cryptocore.GenerateCompositeKey()).PublicKey(), x.raw))
	for _, s := range [][]byte{x.record, x.raw, x.man, r.Statement, nil} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		same := func(name string, out []byte, err error) {
			if err != nil || !bytes.Equal(out, b) {
				t.Errorf("%s: not the same after a round trip: %v", name, err)
			}
		}
		if v, err := ParseRecord(b); err == nil {
			out, err := v.Encode()
			same("record", out, err)
		}
		if v, err := ParseList(b); err == nil {
			out, err := v.Encode()
			same("list", out, err)
		}
		if v, err := ParseManifest(b); err == nil {
			out, err := v.Encode()
			same("manifest", out, err)
		}
		if v, err := ParseReset(b); err == nil {
			out, err := v.Encode()
			same("reset", out, err)
		}
		for _, n := range []int{RecoveryCodeSize, InviteCodeSize} {
			if code, err := ParseCode(string(b), n); err == nil {
				if again, err := ParseCode(must(FormatCode(code)), n); err != nil || !bytes.Equal(again, code) {
					t.Errorf("code: %v", err)
				}
			}
		}
	})
}

func TestCheckRecoveryCode(t *testing.T) {
	code1, code2 := bytes.Repeat([]byte{1}, RecoveryCodeSize), bytes.Repeat([]byte{2}, RecoveryCodeSize)
	a := newFixture(t)
	// Rebuild the fixture's account on a key that comes from a code.
	a.aik = must(KeyFromRecoveryCode(code1))
	a.id = must(DeriveUserID(a.aik.PublicKey()))
	a.record = must(a.dev.Record(a.id, 1, testNow))
	a.list.UserID, a.list.Entries[0].RecordHash = a.id, RecordHash(a.record)
	a.raw, a.sig = a.signList(a.aik, a.list)

	check := func(name string, code []byte, q *IdentityQuery, want RecoveryStatus) {
		t.Helper()
		got, key, id, err := CheckRecoveryCode(code, q)
		if err != nil || got != want || id == nil {
			t.Errorf("%s: status %d, %v", name, got, err)
		}
		if (key != nil) != (want == RecoveryCurrent) {
			t.Errorf("%s: key returned: %v", name, key != nil)
		}
		if key != nil && !bytes.Equal(key.PublicKey(), q.Key) {
			t.Errorf("%s: wrong key", name)
		}
	}
	check("first code", code1, a.query(), RecoveryCurrent)
	check("someone else's code", code2, a.query(), RecoveryForeign)

	b, _ := a.reset()
	b.aik = must(KeyFromRecoveryCode(code2))
	b.raw, b.sig = a.signList(b.aik, b.list)
	q := b.query()
	q.Resets = []SignedReset{*must(SignReset(a.aik, a.id, b.aik.PublicKey(), b.raw))}
	check("code from before the reset", code1, q, RecoveryReplaced)
	check("new code", code2, q, RecoveryCurrent)
	check("foreign code after a reset", bytes.Repeat([]byte{3}, RecoveryCodeSize), q, RecoveryForeign)
	pinned := *q
	pinned.PinnedKey, pinned.PinnedList = b.aik.PublicKey(), b.raw
	check("old code on a linked device", code1, &pinned, RecoveryReplaced)

	wrong := *q
	wrong.Host = "other.example.org"
	if _, key, _, err := CheckRecoveryCode(code2, &wrong); err == nil || key != nil {
		t.Error("list of another server accepted")
	}
	if _, _, _, err := CheckRecoveryCode(code2[1:], q); err == nil {
		t.Error("short code accepted")
	}
}
