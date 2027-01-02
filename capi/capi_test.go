package capi

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/link"
	"github.com/quietly-messenger/quietly-crypto/session"
)

const (
	now  = uint64(1798800000000)
	hour = uint64(60 * 60 * 1000)
)

// counts remembers how many fields each function was called with and returned,
// for TestDocumentation.
var counts = map[string][2]int{}

func try(name string, in ...[]byte) ([][]byte, int) {
	out, _, code := Call(name, Pack(in...), 1<<24)
	if code != CodeOK {
		return nil, code
	}
	f, ok := Unpack(out)
	if !ok {
		panic("malformed output of " + name)
	}
	if len(f) == 0 {
		f = nil
	}
	counts[name] = [2]int{len(in), len(f)}
	return f, code
}

func do(t testing.TB, name string, in ...[]byte) [][]byte {
	t.Helper()
	f, code := try(name, in...)
	if code != CodeOK {
		t.Fatalf("%s: code %d", name, code)
	}
	return f
}

func fields(b []byte) [][]byte {
	f, ok := Unpack(b)
	if !ok {
		panic("malformed field")
	}
	return f
}

func num(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

// user is an account as the client would keep it.
type user struct {
	t                                 testing.TB
	code, aik, id, keys, record, self []byte
	list, listSig                     []byte
	manifest, manifestSig, spk, otpks []byte
	session, info                     []byte
}

func newUser(t testing.TB, name string) *user {
	t.Helper()
	u := &user{t: t}
	u.code = do(t, "code_new", u8(1))[0]
	k := do(t, "account_key", u.code)
	u.aik, u.id = k[0], k[1]
	u.keys = do(t, "device_new")[0]
	u.record = do(t, "record_new", u.keys, u.id, u16(1), u64(now))[0]
	u.self = do(t, "self_new", u.keys, u.aik, u.record)[0]
	l := do(t, "list_first", u.code, u.record, []byte(name), []byte("q.example.org"), u64(now))
	u.list, u.listSig = l[0], l[1]
	p := do(t, "prekeys_new", u.self, u32(1), u64(now), u32(11), u32(21), u8(3))
	u.manifest, u.manifestSig, u.spk, u.otpks = p[0], p[1], p[2], p[3]
	return u
}

// query is what another client passes to identity_verify.
func (u *user) query(pinnedKey, pinnedList []byte) [][]byte {
	return [][]byte{u.id, []byte("q.example.org"), nil, pinnedKey, pinnedList, nil, u.aik, nil, u.list, u.listSig, Pack(u.record)}
}

func (u *user) peer() []byte {
	u.t.Helper()
	id := do(u.t, "identity_verify", u.query(nil, nil)...)
	return fields(fields(id[3])[0])[4]
}

// initiate starts a session from u to o with o's second one-time prekey.
func (u *user) initiate(o *user) {
	u.t.Helper()
	k := fields(fields(o.otpks)[1])
	s := do(u.t, "session_initiate", u.self, o.peer(), o.manifest, o.manifestSig, k[0], k[1], u32(0), u64(now), u32(1))
	if num(s[2]) != 1 || num(s[3]) != 0 {
		u.t.Error("wrong manifest id or a one-time prekey reported as withheld")
	}
	u.session, u.info = s[0], s[1]
}

func (u *user) seal(text string) []byte {
	u.t.Helper()
	s := do(u.t, "session_seal", u.self, u.session, []byte(text), u32(0), u64(now))
	u.session, u.info = s[1], s[2]
	return s[0]
}

func (u *user) open(blob []byte) string {
	u.t.Helper()
	e := do(u.t, "envelope_open", u.self, blob)
	s := do(u.t, "session_open", u.self, u.session, e[0], u64(now))
	u.session, u.info = s[1], s[2]
	return string(s[0])
}

func (u *user) respond(o *user, blob []byte) string {
	u.t.Helper()
	e := do(u.t, "envelope_open", u.self, blob)
	in := fields(e[5])
	if num(e[3]) != session.TypeInitial || !bytes.Equal(e[1], o.id) || num(e[2]) != 1 || num(in[3]) != 11 || num(in[4]) != 22 {
		u.t.Error("unexpected first envelope")
	}
	s := do(u.t, "session_respond", u.self, o.peer(), e[0], in[3], u.spk, in[4], fields(fields(u.otpks)[1])[2], u64(now))
	u.session, u.info = s[1], s[2]
	return string(s[0])
}

func want(t testing.TB, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func conversation(t testing.TB) (a, b *user) {
	t.Helper()
	a, b = newUser(t, "alice"), newUser(t, "bob")
	a.initiate(b)
	want(t, b.respond(a, a.seal("hello")), "hello")
	want(t, a.open(b.seal("hi")), "hi")
	want(t, b.open(a.seal("how are you")), "how are you")
	return a, b
}

func testMessages(t *testing.T) {
	a, b := conversation(t)
	for i := range 5 {
		s := strings.Repeat("x", i*1500)
		want(t, a.open(b.seal(s)), s)
		want(t, b.open(a.seal(s)), s)
	}
	info := fields(a.info)
	if len(info) != infoFields || !bytes.Equal(info[0], b.id) || num(info[9]) != 1 || num(info[10]) != 0 || num(info[11]) != 0 || num(info[13]) != now {
		t.Error("unexpected info")
	}
	if got := do(t, "session_info", a.session)[0]; !bytes.Equal(got, a.info) {
		t.Error("session_info differs")
	}
	if n := num(do(t, "session_bucket", a.session, u32(100))[0]); n != 4096 {
		t.Errorf("bucket %d", n)
	}
	c := do(t, "session_choose", Pack(a.info), u8(1), u64(0), u32(0), u64(now))
	if num(c[0]) != 0 || len(c[1]) != 0 {
		t.Error("the only session is not chosen")
	}
	if c := do(t, "session_choose", nil, u8(0), u64(0), u32(none), u64(now)); num(c[0]) != none {
		t.Error("chose a session from none")
	}
	if num(do(t, "answer_due", Pack(a.info), u32(0), u8(session.TypeAccept), u8(0))[0]) != 1 {
		t.Error("an accept message needs an answer")
	}
	if num(do(t, "next_generation", u32(4), u8(1))[0]) != 1004 {
		t.Error("generation after a restored store")
	}

	blob := a.seal("once")
	want(t, b.open(blob), "once")
	e := do(t, "envelope_open", b.self, blob)[0]
	other := newUser(t, "carol")
	damaged := bytes.Clone(b.session)
	damaged[100]++
	nobody := bytes.Clone(blob)
	nobody[2000]++
	changed := do(t, "envelope_open", b.self, a.seal("y"))[0]
	changed[len(changed)-1]++
	first := newUser(t, "dave")
	first.initiate(b)
	e1 := do(t, "envelope_open", b.self, first.seal("x"))[0]
	otpk := fields(fields(b.otpks)[1])[2]
	for name, tc := range map[string]struct {
		code int
		op   string
		in   [][]byte
	}{
		"read twice":                {CodeDuplicate, "session_open", [][]byte{b.self, b.session, e, u64(now)}},
		"changed":                   {CodeDecrypt, "session_open", [][]byte{b.self, b.session, changed, u64(now)}},
		"damaged session":           {CodeState, "session_open", [][]byte{b.self, damaged, e, u64(now)}},
		"no session":                {CodeState, "session_open", [][]byte{b.self, nil, e, u64(now)}},
		"blob for someone else":     {CodeNotForUs, "envelope_open", [][]byte{other.self, blob}},
		"changed blob":              {CodeNotForUs, "envelope_open", [][]byte{b.self, nobody}},
		"short blob":                {CodeNotForUs, "envelope_open", [][]byte{b.self, blob[:100]}},
		"session of someone else":   {CodeWrongSession, "session_open", [][]byte{b.self, b.session, e1, u64(now)}},
		"first message, wrong peer": {CodeWrongIdentity, "session_respond", [][]byte{b.self, other.peer(), e1, u32(11), b.spk, u32(22), otpk, u64(now)}},
		"too long":                  {CodeTooLong, "session_seal", [][]byte{b.self, b.session, make([]byte, session.MaxContent+1), u32(0), u64(now)}},
		"too long for a bucket":     {CodeTooLong, "session_bucket", [][]byte{b.session, u32(1 << 31)}},
		"not a bucket":              {CodeArgument, "session_seal", [][]byte{b.self, b.session, nil, u32(5000), u64(now)}},
		"unanswered":                {CodeUnanswered, "session_seal", [][]byte{first.self, first.session, nil, u32(0), u64(now + session.UnansweredMS + 1)}},
		"old manifest":              {CodeManifestOlder, "session_initiate", [][]byte{a.self, b.peer(), b.manifest, b.manifestSig, u32(0), nil, u32(2), u64(now), u32(1)}},
		"manifest of 60 days":       {CodeManifestTime, "session_initiate", [][]byte{a.self, b.peer(), b.manifest, b.manifestSig, u32(0), nil, u32(0), u64(now + 60*86400000), u32(1)}},
		"manifest of someone else":  {CodeSignature, "session_initiate", [][]byte{a.self, b.peer(), other.manifest, other.manifestSig, u32(0), nil, u32(0), u64(now), u32(1)}},
		"generation 0":              {CodeArgument, "session_initiate", [][]byte{a.self, b.peer(), b.manifest, b.manifestSig, u32(0), nil, u32(0), u64(now), u32(0)}},
		"index out of range":        {CodeArgument, "answer_due", [][]byte{Pack(a.info), u32(1), u8(1), u8(0)}},
	} {
		if _, code := try(tc.op, tc.in...); code != tc.code {
			t.Errorf("%s: code %d, want %d", name, code, tc.code)
		}
	}
	// A session that waits for its confirmation since yesterday is not used.
	waiting := do(t, "session_info", first.session)[0]
	if c := do(t, "session_choose", Pack(waiting), u8(0), u64(0), u32(none), u64(now)); num(c[0]) != 0 {
		t.Error("own start not chosen")
	}
	dave := newUser(t, "dave")
	erin := newUser(t, "erin")
	dave.initiate(erin)
	erin.respond(dave, dave.seal("hi"))
	for name, tc := range map[string]struct {
		ever  byte
		since uint64
		want  uint64
	}{"new": {0, 0, 0}, "waiting": {0, now - hour, 0}, "waited": {0, now - 25*hour, none}, "ever confirmed": {1, 0, none}} {
		if c := do(t, "session_choose", Pack(erin.info), u8(tc.ever), u64(tc.since), u32(none), u64(now)); num(c[0]) != tc.want {
			t.Errorf("unconfirmed session, %s: %d", name, num(c[0]))
		}
	}

	// Marks.
	aside := do(t, "session_mark", b.session, u8(1))
	if c := do(t, "session_choose", Pack(aside[1]), u8(1), u64(0), u32(none), u64(now)); num(c[0]) != none || num(fields(aside[1])[10]) != 1 {
		t.Error("a session that is set aside was chosen")
	}
	old := do(t, "session_mark", b.session, u8(2))
	if _, code := try("session_seal", b.self, old[0], nil, u32(0), u64(now)); code != CodeReceiveOnly || num(fields(old[1])[11]) != 1 {
		t.Errorf("sent in a session from an old copy: %d", code)
	}
	if _, code := try("session_mark", b.session, u8(3)); code != CodeArgument {
		t.Errorf("unknown mark: %d", code)
	}
	if _, code := try("session_choose", Pack(a.info), u8(1), u64(0), u32(1), u64(now)); code != CodeArgument {
		t.Errorf("processing out of range: %d", code)
	}
	// A key the server kept to itself is reported.
	s := do(t, "session_initiate", a.self, b.peer(), b.manifest, b.manifestSig, u32(0), nil, u32(1), u64(now), u32(2))
	if num(s[3]) != 1 {
		t.Error("withheld one-time prekey not reported")
	}
}

func testAccount(t *testing.T) {
	a, b := newUser(t, "alice"), newUser(t, "bob")
	for kind, n := range map[byte]int{1: 20, 2: 16} {
		c := do(t, "code_new", u8(kind))
		if len(c[0]) != n || !bytes.Equal(do(t, "code_parse", u8(kind), bytes.ToLower(c[1]))[0], c[0]) || !bytes.Equal(do(t, "code_format", c[0])[0], c[1]) {
			t.Errorf("code of kind %d", kind)
		}
		if _, code := try("code_parse", u8(kind), c[1][1:]); code != CodeTyping {
			t.Errorf("typing error: code %d", code)
		}
	}

	// Link a second device, remove it, verify as a contact who has missed one.
	info := do(t, "list_info", a.list)
	if num(info[0]) != 1 || num(info[4]) != 2 || string(info[5]) != "alice" || string(info[6]) != "q.example.org" || !strings.HasPrefix(string(info[2]), "1:") {
		t.Error("list_info")
	}
	keys2 := do(t, "device_new")[0]
	rec2 := do(t, "record_new", keys2, a.id, u16(2), u64(now))[0]
	first := *a
	l := do(t, "list_next", a.code, a.aik, a.list, a.listSig, u64(now+1), Pack(rec2), nil, u16(1), u8(0))
	q := a.query(a.aik, a.list)
	q[8], q[9], q[10] = l[0], l[1], Pack(a.record, rec2)
	id := do(t, "identity_verify", q...)
	if num(id[1]) != 0 || num(id[2]) != 1 || len(fields(id[3])) != 2 || len(id[4]) != 0 || num(id[5]) != 2 {
		t.Error("list with a second device")
	}
	l3 := do(t, "list_next", a.code, a.aik, l[0], l[1], u64(now+2), nil, Pack(u16(2)), u16(1), u8(0))
	q = a.query(a.aik, l[0])
	q[8], q[9] = l3[0], l3[1]
	id = do(t, "identity_verify", q...)
	if r := fields(id[4]); len(r) != 1 || num(r[0]) != 2 {
		t.Error("removed device not reported")
	}

	// A server that adds its own device to the list does not get it signed.
	forgedList := bytes.Clone(a.list)
	forgedList[len(forgedList)-1]++
	for name, tc := range map[string]struct {
		code int
		in   [][]byte
	}{
		"changed list":           {CodeSignature, [][]byte{a.code, a.aik, forgedList, a.listSig}},
		"another account's key":  {CodeSignature, [][]byte{a.code, b.aik, a.list, a.listSig}},
		"another account's code": {CodeArgument, [][]byte{b.code, a.aik, a.list, a.listSig}},
	} {
		if _, code := try("list_next", append(tc.in, u64(now), nil, nil, u16(1), u8(0))...); code != tc.code {
			t.Errorf("list_next, %s: %d, want %d", name, code, tc.code)
		}
	}

	record := func(id uint16) []byte { return do(t, "record_new", keys2, a.id, u16(id), u64(now))[0] }

	// A list whose numbers somebody has used up.
	used := func(version uint32, next uint16) (list, sig []byte) {
		key, err := account.KeyFromRecoveryCode(a.code)
		if err != nil {
			t.Fatal(err)
		}
		e, err := account.ParseList(a.list)
		if err != nil {
			t.Fatal(err)
		}
		e.Version, e.NextDeviceID = version, next
		if list, sig, err = account.SignList(key, e); err != nil {
			t.Fatal(err)
		}
		return list, sig
	}
	raw, sigUsed := used(1<<32-1, 65535)
	if _, code := try("list_next", a.code, a.aik, raw, sigUsed, u64(now), nil, nil, u16(1), u8(0)); code != CodeNumbers {
		t.Errorf("list after the last version: %d", code)
	}
	if _, code := try("list_next", a.code, a.aik, raw, sigUsed, u64(now), Pack(record(101)), Pack(u16(1)), u16(101), u8(1)); code != CodeNumbers {
		t.Errorf("restore with used numbers: %d", code)
	}
	for change, want := range []int{CodeNumbers, CodeNumbers, CodeOK, CodeArgument} {
		if r, code := try("device_id_new", raw, Pack(u16(2), u16(3)), u8(byte(change))); code != want || code == CodeOK && num(r[0]) != 4 {
			t.Errorf("new device with used ids, change %d: %v, %d", change, r, code)
		}
	}
	if _, code := try("device_id_new", raw, Pack(u32(2)), u8(0)); code != CodeArgument {
		t.Errorf("a seen id of 4 bytes: %d", code)
	}
	if id := num(do(t, "device_id_new", a.list, nil, u8(0))[0]); id != 2 {
		t.Errorf("next device %d", id)
	}

	// Errors of identity_verify.
	old := a.query(a.aik, l[0])
	fork := do(t, "list_next", a.code, a.aik, first.list, first.listSig, u64(now+9), Pack(rec2), nil, u16(1), u8(0))
	forked := a.query(a.aik, l[0])
	forked[8], forked[9] = fork[0], fork[1]
	badSig := a.query(nil, nil)
	badSig[9] = bytes.Clone(badSig[9])
	badSig[9][5]++
	otherHost := a.query(nil, nil)
	otherHost[1] = []byte("other.example.org")
	for name, tc := range map[string]struct {
		code int
		in   [][]byte
	}{
		"older list": {CodeListOlder, old}, "forked list": {CodeListFork, forked}, "bad signature": {CodeSignature, badSig},
		"other key pinned": {CodeKeyChain, a.query(b.aik, nil)}, "damaged pin": {CodeState, a.query(a.aik[1:], nil)}, "pinned list alone": {CodeState, a.query(nil, a.list)}, "other host": {CodeRefused, otherHost},
	} {
		if _, code := try("identity_verify", tc.in...); code != tc.code {
			t.Errorf("%s: code %d, want %d", name, code, tc.code)
		}
	}
	for name, in := range map[string][][]byte{
		"unknown device removed": {a.code, a.aik, a.list, a.listSig, u64(now), nil, Pack(u16(7)), u16(1), u8(0)},
		"no primary":             {a.code, a.aik, a.list, a.listSig, u64(now), nil, nil, u16(9), u8(0)},
		"record of someone else": {a.code, a.aik, a.list, a.listSig, u64(now), Pack(b.record), nil, u16(1), u8(0)},
		"wrong new id":           {a.code, a.aik, a.list, a.listSig, u64(now), Pack(a.record), nil, u16(1), u8(0)},
		"restore as a change":    {a.code, a.aik, a.list, a.listSig, u64(now), Pack(rec2), Pack(u16(1)), u16(2), u8(0)},
		"restore by the primary": {a.code, a.aik, a.list, a.listSig, u64(now), nil, nil, u16(1), u8(1)},
		"old primary stays":      {a.code, a.aik, l[0], l[1], u64(now), nil, nil, u16(2), u8(1)},
		"next id in a restore":   {a.code, a.aik, a.list, a.listSig, u64(now), Pack(rec2), Pack(u16(1)), u16(2), u8(1)},
		"new device, not ours":   {a.code, a.aik, l[0], l[1], u64(now), Pack(record(110)), Pack(u16(1)), u16(2), u8(1)},
		"two new devices":        {a.code, a.aik, a.list, a.listSig, u64(now), Pack(record(110), record(111)), Pack(u16(1)), u16(111), u8(1)},
		"reset with the old key": {a.code, a.aik, a.list, a.listSig, u64(now), Pack(record(110)), Pack(u16(1)), u16(110), u8(2)},
		"new key, no reset":      {b.code, a.aik, a.list, a.listSig, u64(now), Pack(record(110)), Pack(u16(1)), u16(110), u8(1)},
		"reset without a device": {b.code, a.aik, a.list, a.listSig, u64(now), nil, nil, u16(1), u8(2)},
		"change of 3":            {a.code, a.aik, a.list, a.listSig, u64(now), nil, nil, u16(1), u8(3)},
	} {
		if _, code := try("list_next", in...); code != CodeArgument {
			t.Errorf("list_next, %s: code %d", name, code)
		}
	}
	if _, code := try("list_first", b.code, a.record, []byte("alice"), []byte("q.example.org"), u64(now)); code != CodeArgument {
		t.Errorf("list_first with another code: %d", code)
	}
	if _, code := try("self_new", b.keys, a.aik, a.record); code != CodeArgument {
		t.Errorf("self_new with other keys: %d", code)
	}

	// Recovery code before and after a reset.
	status := func(code []byte, q [][]byte) uint64 {
		t.Helper()
		return num(do(t, "recovery_check", append([][]byte{code}, q...)...)[0])
	}
	if status(a.code, a.query(nil, nil)) != 2 || status(b.code, a.query(nil, nil)) != 0 {
		t.Error("recovery code before a reset")
	}
	n := newUser(t, "ignored")
	n.id = a.id
	newID := do(t, "device_id_new", a.list, nil, u8(2))[0]
	n.record = do(t, "record_new", n.keys, a.id, newID, u64(now))[0]
	l = do(t, "list_next", n.code, a.aik, a.list, a.listSig, u64(now), Pack(n.record), Pack(u16(1)), newID, u8(2))
	n.list, n.listSig = l[0], l[1]
	r := do(t, "reset_sign", a.code, a.id, n.aik, n.list)
	q = n.query(nil, nil)
	q[7] = Pack(Pack(r...))
	if status(n.code, q) != 2 || status(a.code, q) != 1 || status(b.code, q) != 0 {
		t.Error("recovery code after a reset")
	}
	q[3], q[4] = a.aik, a.list
	if id := do(t, "identity_verify", q...); num(id[1]) != 1 || len(fields(id[4])) != 1 {
		t.Error("the reset is not reported")
	}

	// Before the reset and after it, and a wrong answer about each side.
	before, after := [][]byte{a.aik, nil, a.list, a.listSig}, [][]byte{n.aik, q[7], n.list, n.listSig}
	for name, tc := range map[string]struct {
		own, server [][]byte
		code        int
		want        uint64
	}{
		"server behind": {after, before, CodeOK, 2}, "server ahead": {before, after, CodeOK, 1}, "same": {after, after, CodeOK, 0},
		"own state damaged": {[][]byte{n.aik, nil, n.list, n.listSig}, before, CodeState, 0},
		"false answer":      {before, [][]byte{n.aik, nil, n.list, n.listSig}, CodeKeyChain, 0},
		"bad signature":     {before, [][]byte{a.aik, nil, a.list, n.listSig}, CodeSignature, 0},
	} {
		r, code := try("account_compare", slices.Concat([][]byte{a.id}, tc.own, tc.server)...)
		if code != tc.code || code == CodeOK && num(r[0]) != tc.want {
			t.Errorf("compare, %s: %v, %d", name, r, code)
		}
	}

	sig := do(t, "delete_sign", a.code, a.id, u64(now))[0]
	do(t, "delete_verify", a.aik, nil, a.id, u64(now), sig)
	if _, code := try("delete_verify", a.aik, nil, a.id, u64(now+1), sig); code != CodeSignature {
		t.Errorf("delete statement: %d", code)
	}

	fa, fb := do(t, "fingerprint", a.id, a.aik)[0], do(t, "fingerprint", b.id, b.aik)[0]
	s := do(t, "safety_number", fa, fb)
	if len(s[0]) != 60 || num(do(t, "safety_match", s[1], fb, fa)[0]) != 1 || num(do(t, "safety_match", s[1], fb, fb)[0]) != 0 {
		t.Error("safety number")
	}
	rs := do(t, "request_sign", a.self, []byte("q.example.org"), []byte("GET"), []byte("/v2/messages"), u64(now), nil)
	if len(rs[0]) != 22 || len(rs[1]) != 4498 {
		t.Errorf("request signature: %d, %d", len(rs[0]), len(rs[1]))
	}
	if _, code := try("request_sign", a.self, []byte("Q"), []byte("GET"), []byte("/"), u64(now), nil); code != CodeArgument {
		t.Errorf("request with a bad host: %d", code)
	}
	do(t, "pow_register", make([]byte, 56), []byte("alice"), u32(8))
	do(t, "pow_intro", u64(now), a.id, u16(1), []byte("blob"), u32(8))
	for _, bits := range []uint32{27, 1<<32 - 1} {
		if _, code := try("pow_register", make([]byte, 56), []byte("alice"), u32(bits)); code != CodeWork {
			t.Errorf("%d bits: code %d", bits, code)
		}
	}
}

func testAttachments(t *testing.T) {
	file := bytes.Repeat([]byte("0123456789"), 30000)
	size := u64(uint64(len(file)))
	e := do(t, "attachment_encrypt", size)
	var obj []byte
	for rest := file; len(rest) > 0; {
		n := min(70000, len(rest))
		in := Pack(e[0], rest[:n])
		// A buffer that is too small costs nothing.
		_, need, code := Call("attachment_update", bytes.Clone(in), 100)
		if code != CodeBuffer {
			t.Fatalf("code %d", code)
		}
		out, _, code := Call("attachment_update", in, need)
		if code != CodeOK {
			t.Fatalf("code %d with the size asked for", code)
		}
		obj = append(obj, fields(out)[0]...)
		rest = rest[n:]
	}
	in := Pack(e[0])
	_, need, code := Call("attachment_finish", bytes.Clone(in), 10)
	if code != CodeBuffer {
		t.Fatalf("code %d", code)
	}
	out, _, code := Call("attachment_finish", in, need)
	if code != CodeOK {
		t.Fatalf("code %d with the size asked for", code)
	}
	f := fields(out)
	obj = append(obj, f[0]...)
	if uint64(len(obj)) != num(do(t, "attachment_size", size)[0]) {
		t.Error("attachment_size differs")
	}

	d := do(t, "attachment_decrypt", e[1], f[1], size)
	got := do(t, "attachment_update", d[0], obj)[0]
	do(t, "attachment_finish", d[0])
	if !bytes.Equal(got, file) {
		t.Error("the file changed")
	}
	if _, code := try("attachment_finish", d[0]); code != CodeArgument {
		t.Errorf("finished twice: %d", code)
	}

	obj[5]++
	d = do(t, "attachment_decrypt", e[1], f[1], size)
	if _, code := try("attachment_update", d[0], obj); code != CodeCorrupt {
		t.Errorf("corrupt object: %d", code)
	}
	if _, code := try("attachment_finish", d[0]); code != CodeArgument {
		t.Errorf("finish after corruption: %d", code)
	}
	d = do(t, "attachment_decrypt", e[1], f[1], size)
	if _, code := try("attachment_finish", d[0]); code != CodeCorrupt {
		t.Errorf("finish without data: %d", code)
	}
	for _, op := range []string{"attachment_size", "attachment_encrypt"} {
		if _, code := try(op, u64(1<<40)); code != CodeTooLarge {
			t.Errorf("%s of 1 TB: %d", op, code)
		}
	}
	// Corrupt objects do not use up the handles.
	for range maxStreams + 1 {
		d = do(t, "attachment_decrypt", e[1], f[1], size)
		if _, code := try("attachment_update", d[0], obj); code != CodeCorrupt {
			t.Fatalf("corrupt object: %d", code)
		}
	}
	short := do(t, "attachment_encrypt", u64(5))[0]
	if _, code := try("attachment_finish", short); code != CodeLength {
		t.Errorf("file shorter than announced: %d", code)
	}
	long := do(t, "attachment_encrypt", u64(5))[0]
	if _, code := try("attachment_update", long, make([]byte, 6)); code != CodeLength {
		t.Errorf("file longer than announced: %d", code)
	}
	for range maxStreams {
		do(t, "attachment_encrypt", u64(1))
	}
	if _, code := try("attachment_encrypt", u64(1)); code != CodeBusy {
		t.Errorf("one stream too many: %d", code)
	}
	do(t, "attachment_free", u64(0))
	h := do(t, "attachment_encrypt", u64(1))[0]
	do(t, "attachment_free", h)
	if len(streams.m) != 0 {
		t.Error("streams are left")
	}
}

func testLink(t *testing.T) {
	a := newUser(t, "alice")
	host := []byte("q.example.org")
	keys := do(t, "device_new")[0]
	n := do(t, "link_offer_new", keys, []byte("Denys's laptop"), host)
	qr, offer := n[2], n[1]
	if !bytes.Equal(do(t, "link_code_read", qr, host)[0], n[3]) {
		t.Error("link id")
	}
	want(t, string(do(t, "link_offer_open", qr, host, offer)[0]), "Denys's laptop")
	p := do(t, "link_hello_new", qr, offer, a.id, a.aik, []byte("alice"), host)
	n2 := do(t, "link_hello_open", n[0], p[1])
	if !bytes.Equal(n2[2], a.id) || !bytes.Equal(n2[3], a.aik) || string(n2[4]) != "alice" {
		t.Error("account in the hello")
	}
	for name, tc := range map[string]struct {
		code int
		op   string
		in   [][]byte
	}{
		"record before the reveal": {CodeUsed, "link_record", [][]byte{p[0], u16(2), u64(now)}},
		"second hello":             {CodeUsed, "link_hello_open", [][]byte{n2[0], p[1]}},
		"other server":             {CodeOtherServer, "link_code_read", [][]byte{qr, []byte("other.example.org")}},
		"safety code scanned":      {CodeRefused, "link_code_read", [][]byte{append([]byte{2}, make([]byte, 64)...), host}},
		"state of the other side":  {CodeState, "link_reveal_open", [][]byte{n[0], n2[5]}},
		"wrong reveal":             {CodeRefused, "link_reveal_open", [][]byte{p[0], make([]byte, 32)}},
	} {
		if _, code := try(tc.op, tc.in...); code != tc.code {
			t.Errorf("%s: code %d, want %d", name, code, tc.code)
		}
	}
	p2 := do(t, "link_reveal_open", p[0], n2[5])
	for name, tc := range map[string]struct {
		code int
		op   string
		in   [][]byte
	}{
		"device id 0":      {CodeArgument, "link_record", [][]byte{p2[0], u16(0), u64(now)}},
		"grant too long":   {CodeTooLong, "link_grant_new", [][]byte{p2[0], make([]byte, link.MaxContent+1)}},
		"invalid username": {CodeArgument, "link_hello_new", [][]byte{qr, offer, a.id, a.aik, []byte("A"), host}},
		"invalid name":     {CodeArgument, "link_offer_new", [][]byte{keys, []byte("a\n"), host}},
		"invalid host":     {CodeArgument, "link_offer_new", [][]byte{keys, []byte("a"), []byte("Q")}},
		"damaged state":    {CodeState, "link_record", [][]byte{p2[0][1:], u16(2), u64(now)}},
	} {
		if _, code := try(tc.op, tc.in...); code != tc.code {
			t.Errorf("%s: code %d, want %d", name, code, tc.code)
		}
	}
	if !bytes.Equal(p2[1], n2[1]) || len(p2[1]) != 6 {
		t.Errorf("digits %s and %s", p2[1], n2[1])
	}
	rec := do(t, "link_record", p2[0], u16(2), u64(now))[0]
	l := do(t, "list_next", a.code, a.aik, a.list, a.listSig, u64(now+1), Pack(rec), nil, u16(1), u8(0))
	want(t, string(do(t, "link_grant_open", n2[0], do(t, "link_grant_new", p2[0], []byte("{}"))[0])[0]), "{}")
	f := do(t, "link_finish", keys, n2[0], a.aik, nil, l[0], l[1], Pack(a.record, rec))
	if num(f[2]) != 2 || !bytes.Equal(f[1], rec) || !bytes.Equal(f[0], do(t, "self_new", keys, a.aik, rec)[0]) {
		t.Error("link_finish")
	}
	if _, code := try("link_finish", keys, n2[0], a.aik, nil, a.list, a.listSig, Pack(a.record)); code != CodeRefused {
		t.Errorf("finish with a list without this device: %d", code)
	}
}

// TestInterface runs every function and then compares them with the tables in
// ffi/V2.md and with the exports in ffi/v2.go.
func TestInterface(t *testing.T) {
	t.Run("account", testAccount)
	t.Run("messages", testMessages)
	t.Run("attachments", testAttachments)
	t.Run("link", testLink)
	doc, err := os.ReadFile("../ffi/V2.md")
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("../ffi/v2.go")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string][2]int{}
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\|([^|]*)\\|([^|]*)\\|$").FindAllStringSubmatch(regexp.MustCompile(`(?m)\| [NP] \|`).ReplaceAllString(string(doc), "|"), -1) {
		n := func(s string) int {
			if strings.TrimSpace(s) == "" {
				return 0
			}
			return strings.Count(s, ",") + 1
		}
		documented[m[1]] = [2]int{n(m[2]), n(m[3])}
	}
	for name := range Ops {
		used, ok := counts[name]
		if !ok {
			t.Errorf("%s is never called in the tests", name)
		}
		if documented[name] != used {
			t.Errorf("%s: documented with %v fields, used with %v", name, documented[name], used)
		}
		decl := fmt.Sprintf("//export quietly_v2_%s\nfunc quietly_v2_%s(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {\n\treturn callV2(%q,", name, name, name)
		if !strings.Contains(string(src), decl) {
			t.Errorf("%s is not exported", name)
		}
	}
	if len(documented) != len(Ops) {
		t.Errorf("%d functions documented, %d exist", len(documented), len(Ops))
	}
	for _, c := range codes {
		if !strings.Contains(string(doc), fmt.Sprintf("| %d |", c.code)) {
			t.Errorf("code %d is not documented", c.code)
		}
	}
}

func TestMalformedInput(t *testing.T) {
	if _, _, code := Call("nothing", nil, 10); code != CodeArgument {
		t.Errorf("unknown function: %d", code)
	}
	for _, in := range [][]byte{{1}, {0, 0, 0, 5, 1}, {255, 255, 255, 255}, make([]byte, 3)} {
		if _, _, code := Call("code_format", bytes.Clone(in), 10); code != CodeArgument {
			t.Errorf("%v: %d", in, code)
		}
	}
	if _, _, code := Call("code_new", make([]byte, MaxInput+1), 10); code != CodeArgument {
		t.Errorf("too much input: %d", code)
	}
	if _, need, code := Call("code_new", Pack(u8(1)), 3); code != CodeBuffer || need != 4+20+4+42 {
		t.Errorf("small buffer: %d, %d", code, need)
	}
	in := Pack(u8(1))
	Call("code_new", in, 100)
	if !bytes.Equal(in, make([]byte, len(in))) {
		t.Error("the input was not wiped")
	}
}

// TestDamagedIdentity: a damaged self or peer is our own fault. If a message
// looked as if it were for somebody else, the client would throw it away.
func TestDamagedIdentity(t *testing.T) {
	a, b := conversation(t)
	blob := a.seal("x")
	e := do(t, "envelope_open", b.self, blob)[0]
	flip := func(v []byte, i int) []byte { v = bytes.Clone(v); v[i]++; return v }
	peer := b.peer()
	k := fields(fields(b.otpks)[1])
	for i := 1; i < len(b.self); i += 7 {
		if _, code := try("envelope_open", flip(b.self, i), blob); code != CodeState {
			t.Fatalf("self with byte %d changed: %d", i, code)
		}
	}
	for name, tc := range map[string]struct {
		op string
		in [][]byte
	}{
		"open":     {"session_open", [][]byte{flip(b.self, 100), b.session, e, u64(now)}},
		"respond":  {"session_respond", [][]byte{b.self, flip(peer, 100), e, u32(1), b.spk, u32(0), nil, u64(now)}},
		"initiate": {"session_initiate", [][]byte{a.self, flip(peer, 2000), b.manifest, b.manifestSig, k[0], k[1], u32(0), u64(now), u32(1)}},
		"request":  {"request_sign", [][]byte{flip(a.self, 60), []byte("q.example.org"), []byte("GET"), []byte("/"), u64(now), nil}},
	} {
		if _, code := try(tc.op, tc.in...); code != CodeState {
			t.Errorf("%s: %d", name, code)
		}
	}
}

// TestPinsFromGrant: fingerprint and version instead of key and list.
func TestPinsFromGrant(t *testing.T) {
	a, b := newUser(t, "alice"), newUser(t, "bob")
	l := do(t, "list_next", a.code, a.aik, a.list, a.listSig, u64(now+1), nil, nil, u16(1), u8(0))
	fp := do(t, "fingerprint", a.id, a.aik)[0]
	for name, tc := range map[string]struct {
		fp, version []byte
		code        int
	}{
		"same version":    {fp, u32(1), CodeOK},
		"older than pin":  {fp, u32(2), CodeListOlder},
		"no version":      {fp, nil, CodeOK},
		"another account": {do(t, "fingerprint", b.id, b.aik)[0], u32(1), CodeKeyChain},
		"whole list":      {fp, a.list, CodeState},
		"only a version":  {nil, u32(1), CodeState},
		"key and version": {a.aik, u32(1), CodeState},
	} {
		if _, code := try("identity_verify", a.query(tc.fp, tc.version)...); code != tc.code {
			t.Errorf("%s: %d, want %d", name, code, tc.code)
		}
	}
	q := a.query(fp, u32(1))
	q[8], q[9] = l[0], l[1]
	if id := do(t, "identity_verify", q...); num(id[1]) != 0 || num(id[2]) != 1 {
		t.Error("a newer list is not reported")
	}
}

// TestStreamsAreConcurrent is for the race detector: several threads use, end
// and free the same streams.
func TestStreamsAreConcurrent(t *testing.T) {
	obj := do(t, "attachment_encrypt", u64(300_000))
	first := do(t, "attachment_update", obj[0], make([]byte, 300_000))[0]
	end := do(t, "attachment_finish", obj[0])
	sealed := append(first, end[0]...)
	for round := range 60 {
		var h []byte
		if round%2 == 0 {
			h = do(t, "attachment_encrypt", u64(300_000))[0]
		} else {
			h = do(t, "attachment_decrypt", obj[1], end[1], u64(300_000))[0]
		}
		var wg sync.WaitGroup
		for worker := range 6 {
			wg.Go(func() {
				for step := range 4 {
					name, in := "attachment_update", Pack(h, sealed[:10_000*(step+1)])
					switch {
					case worker == 0 && step == 2:
						name, in = "attachment_finish", Pack(h)
					case worker == 1 && step == 3:
						name, in = "attachment_free", Pack(h)
					case worker == 2 && step == 3:
						name, in = "attachment_free", Pack(u64(0))
					}
					if _, _, code := Call(name, in, 1<<20); code == CodeInternal {
						t.Errorf("%s panicked", name)
					}
				}
			})
		}
		wg.Wait()
	}
	do(t, "attachment_free", u64(0))
	if len(streams.m) != 0 {
		t.Error("streams are left")
	}
}

// TestStreamsAreWiped: whatever ends a stream, the plaintext is gone.
func TestStreamsAreWiped(t *testing.T) {
	for name, end := range map[string]func(h []byte){
		"free":     func(h []byte) { do(t, "attachment_free", h) },
		"free all": func([]byte) { do(t, "attachment_free", u64(0)) },
		"finish":   func(h []byte) { do(t, "attachment_finish", h) },
		"too long": func(h []byte) { try("attachment_update", h, make([]byte, 1)) },
	} {
		h := do(t, "attachment_encrypt", u64(10))[0]
		do(t, "attachment_update", h, []byte("0123456789"))
		s := streams.m[num(h)]
		end(h)
		if !s.closed() {
			t.Errorf("%s: the stream was not closed", name)
		}
	}
}

func (s *stream) closed() bool { return reflect.ValueOf(s.enc).Elem().FieldByName("aead").IsNil() }

// TestKeysAreWiped: keys that were parsed from the input do not outlive a call.
func TestKeysAreWiped(t *testing.T) {
	a := newUser(t, "alice")
	args := &Args{fields: [][]byte{bytes.Clone(a.self)}}
	self := args.self()
	args.wipe()
	if !bytes.Equal(self.keys.IDK.Bytes(), make([]byte, len(self.keys.IDK.Bytes()))) {
		t.Error("the identity key is still there")
	}
}

// TestStrictInput: what a wrong caller gets, and that it is never anything but
// a clean error.
func TestStrictInput(t *testing.T) {
	a, b := newUser(t, "alice"), newUser(t, "bob")
	peer := b.peer()
	k := fields(fields(b.otpks)[1])
	wrongMagic := func(v []byte) []byte { v = bytes.Clone(v); v[0]++; return v }
	rec3 := do(t, "record_new", a.keys, a.id, u16(3), u64(now))[0]
	rec2 := do(t, "record_new", a.keys, a.id, u16(2), u64(now))[0]
	for name, tc := range map[string]struct {
		op string
		in [][]byte
	}{
		"one field too many":         {"code_new", [][]byte{u8(1), nil}},
		"no field":                   {"code_new", nil},
		"flag of 2":                  {"next_generation", [][]byte{u32(1), u8(2)}},
		"peer as self":               {"session_initiate", [][]byte{wrongMagic(a.self), peer, b.manifest, b.manifestSig, k[0], k[1], u32(0), u64(now), u32(1)}},
		"self as peer":               {"session_initiate", [][]byte{a.self, wrongMagic(peer), b.manifest, b.manifestSig, k[0], k[1], u32(0), u64(now), u32(1)}},
		"first record with id 2":     {"list_first", [][]byte{a.code, rec2, []byte("alice"), []byte("q.example.org"), u64(now)}},
		"record with a skipped id":   {"list_next", [][]byte{a.code, a.aik, a.list, a.listSig, u64(now), Pack(rec3), nil, u16(1), u8(0)}},
		"33 prekeys":                 {"prekeys_new", [][]byte{a.self, u32(1), u64(now), u32(1), u32(1), u8(33)}},
		"prekey ids that overflow":   {"prekeys_new", [][]byte{a.self, u32(1), u64(now), u32(1), u32(1<<32 - 2), u8(5)}},
		"attachment without handle":  {"attachment_update", [][]byte{nil, nil}},
		"attachment, unknown handle": {"attachment_update", [][]byte{u64(7), nil}},
	} {
		if _, code := try(tc.op, tc.in...); code != CodeArgument {
			t.Errorf("%s: %d", name, code)
		}
	}
	// A buffer one byte too small for a piece loses nothing.
	file := make([]byte, 200_000)
	e := do(t, "attachment_encrypt", u64(200_000))
	in := Pack(e[0], file)
	_, need, _ := Call("attachment_update", bytes.Clone(in), 0)
	if _, _, code := Call("attachment_update", bytes.Clone(in), need-1); code != CodeBuffer {
		t.Fatalf("code %d", code)
	}
	if _, _, code := Call("attachment_update", in, need); code != CodeOK {
		t.Errorf("the piece was lost: %d", code)
	}
	do(t, "attachment_finish", e[0])
}

// FuzzCall: no input makes any function panic. CodeInternal is a caught panic.
func FuzzCall(f *testing.F) {
	a, b := conversation(f)
	blob := a.seal("x")
	e := do(f, "envelope_open", b.self, blob)[0]
	var names []string
	for n := range Ops {
		if n != "pow_register" && n != "pow_intro" {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	index := func(name string) byte { return byte(slices.Index(names, name)) }
	f.Add(index("session_open"), Pack(b.self, b.session, e, u64(now)))
	f.Add(index("envelope_open"), Pack(b.self, blob))
	f.Add(index("session_seal"), Pack(a.self, a.session, []byte("y"), u32(0), u64(now)))
	f.Add(index("identity_verify"), Pack(a.query(a.aik, a.list)...))
	f.Add(index("session_choose"), Pack(Pack(a.info, b.info), u8(1), u64(0), u32(0), u64(now)))
	f.Add(index("list_next"), Pack(a.code, a.aik, a.list, a.listSig, u64(now), nil, nil, u16(1), u8(0)))
	f.Fuzz(func(t *testing.T, op byte, in []byte) {
		name := names[int(op)%len(names)]
		if _, _, code := Call(name, bytes.Clone(in), 1<<24); code == CodeInternal {
			t.Errorf("%s panicked", name)
		}
		if strings.HasPrefix(name, "attachment_") {
			Call("attachment_free", Pack(u64(0)), 0)
		}
	})
}
