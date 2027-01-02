package link

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

const (
	now  = uint64(1798800000000)
	host = "q.example.org"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// testEntropy gives the same bytes each time.
type testEntropy struct {
	seed string
	n    uint32
}

func (e *testEntropy) bytes(n int) ([]byte, error) {
	var out []byte
	for i := uint32(0); len(out) < n; i++ {
		h := sha256.Sum256(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte(e.seed), e.n), i))
		out = append(out, h[:]...)
	}
	e.n++
	return out[:n], nil
}

func (e *testEntropy) encaps768(ek *mlkem.EncapsulationKey768) (ss, ct []byte) {
	ss, ct, err := mlkemtest.Encapsulate768(ek, must(e.bytes(32)))
	if err != nil {
		panic(err)
	}
	return ss, ct
}

// alice is an account with one device.
type alice struct {
	aik    *cryptocore.CompositePrivateKey
	acc    Account
	record []byte
	list   *account.List
}

func newAlice(ent entropy) *alice {
	a := &alice{aik: must(cryptocore.NewCompositePrivateKey(must(ent.bytes(cryptocore.CompositeSeedSize))))}
	a.acc = Account{UserID: must(account.DeriveUserID(a.aik.PublicKey())), Key: a.aik.PublicKey(), Username: "alice", Host: host}
	keys := must(account.NewDeviceKeys(must(ent.bytes(account.DeviceKeysSize))))
	a.record = must(keys.Record(a.acc.UserID, 1, now))
	a.list = &account.List{UserID: a.acc.UserID, Version: 1, IssuedAt: now, NextDeviceID: 2, Username: "alice", Host: host, Entries: []account.ListEntry{entry(1, a.record)}}
	return a
}

func entry(id uint16, record []byte) account.ListEntry {
	return account.ListEntry{DeviceID: id, Primary: id == 1, Suite: quietly.SuiteV2, RecordHash: account.RecordHash(record)}
}

// answer is what the server returns after device 2 with record was added.
func (a *alice) answer(record []byte, primary bool) *account.IdentityQuery {
	l := *a.list
	l.Version, l.NextDeviceID = 2, 3
	l.Entries = []account.ListEntry{l.Entries[0], entry(2, record)}
	l.Entries[0].Primary, l.Entries[1].Primary = !primary, primary
	list, sig, err := account.SignList(a.aik, &l)
	if err != nil {
		panic(err)
	}
	return &account.IdentityQuery{Key: a.acc.Key, List: list, ListSig: sig, Records: [][]byte{a.record, record}}
}

// run goes through the exchange and stores every state on the way.
type exchange struct {
	a                            *alice
	keys                         *account.DeviceKeys
	n                            *New
	p                            *Primary
	code                         *Code
	offer, hello, reveal, before []byte
}

func start(t testing.TB, ent entropy, name string) *exchange {
	t.Helper()
	x := &exchange{a: newAlice(ent)}
	x.keys = must(account.NewDeviceKeys(must(ent.bytes(account.DeviceKeysSize))))
	var err error
	if x.n, x.offer, x.code, err = newOffer(ent, x.keys, name, host); err != nil {
		t.Fatal(err)
	}
	x.before = x.n.Export()
	x.n = must(ImportNew(x.before))
	code := must(ParseCode(x.code.Bytes(), host))
	if *code != *x.code || code.Name != name {
		t.Errorf("code %+v", code)
	}
	// The server sees the offer, the hello and the grant, but not the name.
	if len(x.offer) != offerSize || bytes.Contains(x.offer, []byte(name)) {
		t.Error("the offer contains the name")
	}
	o := must(ReadOffer(code, x.offer))
	if x.p, x.hello, err = o.hello(ent, &x.a.acc); err != nil {
		t.Fatal(err)
	}
	x.p = must(ImportPrimary(x.p.Export()))
	return x
}

func (x *exchange) digits(t testing.TB) string {
	t.Helper()
	acc, dn, reveal, err := x.n.Hello(x.hello)
	if err != nil {
		t.Fatal(err)
	}
	if acc.UserID != x.a.acc.UserID || !bytes.Equal(acc.Key, x.a.acc.Key) || acc.Username != "alice" || acc.Host != host {
		t.Error("wrong account in the hello")
	}
	x.reveal = reveal
	dp, err := x.p.Reveal(reveal)
	if err != nil {
		t.Fatal(err)
	}
	if dn != dp || len(dn) != 6 {
		t.Errorf("digits %q and %q", dn, dp)
	}
	x.n, x.p = must(ImportNew(x.n.Export())), must(ImportPrimary(x.p.Export()))
	return dn
}

func TestLink(t *testing.T) {
	x := start(t, systemEntropy{}, "Ноутбук 💻")
	x.digits(t)
	rec := must(x.p.Record(2, now))
	for _, size := range []int{0, 1, 2, grantStep - 44, grantStep - 43, MaxContent} {
		content := bytes.Repeat([]byte{'x'}, size)
		g := must(x.p.Grant(content))
		if len(g)%grantStep != 0 || len(g) > MaxField {
			t.Errorf("grant of %d bytes for %d", len(g), size)
		}
		if got, err := x.n.Grant(g); err != nil || !bytes.Equal(got, content) {
			t.Errorf("grant of %d: %v", size, err)
		}
		g[len(g)-1]++
		if _, err := x.n.Grant(g); err == nil {
			t.Error("a changed grant opens")
		}
	}
	if _, err := x.p.Grant(make([]byte, MaxContent+1)); err == nil {
		t.Error("too long a grant")
	}
	id, own, record, err := x.n.Finish(x.keys, x.a.answer(rec, false))
	if err != nil || own.DeviceID != 2 || !bytes.Equal(record, rec) || id.List.Version != 2 {
		t.Fatalf("finish: %v", err)
	}
}

func TestOrder(t *testing.T) {
	x := start(t, systemEntropy{}, "laptop")
	if _, err := x.p.Record(2, now); err != ErrUsed {
		t.Errorf("record before the reveal: %v", err)
	}
	if _, err := x.p.Grant(nil); err != ErrUsed {
		t.Errorf("grant before the reveal: %v", err)
	}
	if _, err := x.n.Grant(nil); err != ErrUsed {
		t.Errorf("grant before the hello: %v", err)
	}
	if _, _, _, err := x.n.Finish(x.keys, x.a.answer(x.a.record, false)); err != ErrUsed {
		t.Errorf("finish before the hello: %v", err)
	}
	x.digits(t)
	// Somebody replaces the hello after the reveal is known.
	if _, _, _, err := x.n.Hello(x.hello); err != ErrUsed {
		t.Errorf("second hello: %v", err)
	}
	if bytes.Contains(x.n.Export(), x.before[97:193]) {
		t.Error("the link key is still in the state")
	}
}

// TestPhotographedCode: an intruder knows the whole QR code and puts an own
// hello into the mailbox. The new device answers, but the digits of the two
// sides differ, and a grant of one side does not open on the other.
func TestPhotographedCode(t *testing.T) {
	x := start(t, &testEntropy{seed: "photo"}, "laptop")
	m := newAlice(&testEntropy{seed: "mallory"})
	_, hello, err := must(ReadOffer(x.code, x.offer)).Hello(&m.acc)
	if err != nil {
		t.Fatal(err)
	}
	acc, dn, reveal, err := x.n.Hello(hello)
	if err != nil || acc.UserID != m.acc.UserID {
		t.Fatal(err)
	}
	if dp := must(x.p.Reveal(reveal)); dp == dn {
		t.Error("the digits are the same")
	}
	if _, err := x.n.Grant(must(x.p.Grant([]byte("secret")))); err == nil {
		t.Error("the grant opens")
	}
}

func TestRefused(t *testing.T) {
	x := start(t, systemEntropy{}, "laptop")
	code := x.code.Bytes()
	for i, bad := range [][]byte{nil, code[:80], code[:len(code)-1], append(bytes.Clone(code), 0), append([]byte{1}, code[1:]...), []byte("https://q.example.org/")} {
		if _, err := ParseCode(bad, host); err == nil {
			t.Errorf("code %d is accepted", i)
		}
	}
	// The name comes from the other side.
	for _, name := range []string{"", "a\nb", "\xff", "  ", "a\u202eb", strings.Repeat("a", 65)} {
		c := *x.code
		c.Name = name
		if _, err := ParseCode(c.Bytes(), host); err == nil {
			t.Errorf("code with the name %q is accepted", name)
		}
	}
	bad := *x.code
	bad.Host = "Q.example.org"
	if _, err := ParseCode(bad.Bytes(), host); err == nil || err == ErrOtherServer {
		t.Errorf("code with an invalid host: %v", err)
	}
	for n := range len(code) {
		if _, err := ParseCode(code[:n], host); err == nil {
			t.Errorf("code of %d bytes is accepted", n)
		}
	}
	// Names as long as the format allows, and a code for another server.
	long := *x.code
	long.Host, long.Name = strings.Repeat("a", 59)+".example.org", strings.Repeat("й", 32)
	if c, err := ParseCode(long.Bytes(), long.Host); err != nil || *c != long {
		t.Errorf("long names: %v", err)
	}
	if _, err := ParseCode(code, "other.example.org"); err != ErrOtherServer {
		t.Errorf("other server: %v", err)
	}
	// Every byte of the offer is covered by the hash.
	for i := 0; i < len(x.offer); i += 61 {
		bad := bytes.Clone(x.offer)
		bad[i] ^= 1
		if _, err := ReadOffer(x.code, bad); err == nil {
			t.Errorf("offer with byte %d changed", i)
		}
	}
	// The new device itself may be hostile, so offers with a right hash are
	// checked too.
	for name, change := range map[string]func([]byte) []byte{
		"short":       func(b []byte) []byte { return b[:len(b)-1] },
		"long":        func(b []byte) []byte { return append(b, 'x') },
		"low order":   func(b []byte) []byte { clear(b[2:34]); return b },
		"bad ML-KEM":  func(b []byte) []byte { b[34], b[35] = 0xff, 0xff; return b },
		"other suite": func(b []byte) []byte { b[0] = 9; return b },
		"empty":       func(b []byte) []byte { return nil },
	} {
		offer := change(bytes.Clone(x.offer))
		c := *x.code
		c.OfferHash = offerHash(c.ID[:], offer)
		if _, err := ReadOffer(&c, offer); err == nil || (name == "other suite") != errors.Is(err, account.ErrSuite) {
			t.Errorf("offer %q: %v", name, err)
		}
	}
	for i := 0; i < len(x.hello); i += 41 {
		bad := bytes.Clone(x.hello)
		bad[i] ^= 1
		if _, _, _, err := x.n.Hello(bad); err == nil {
			t.Fatalf("hello with byte %d changed", i)
		}
	}
	for n := range len(x.hello) {
		if _, _, _, err := x.n.Hello(x.hello[:n]); err == nil {
			t.Fatalf("hello of %d bytes", n)
		}
	}
	x.digits(t) // failures have not used up the one hello
	for _, r := range [][]byte{nil, x.reveal[:31], make([]byte, 32)} {
		if _, err := x.p.Reveal(r); err == nil {
			t.Errorf("reveal %x is accepted", r)
		}
	}
}

func TestFinishRefuses(t *testing.T) {
	x := start(t, systemEntropy{}, "laptop")
	x.digits(t)
	rec := must(x.p.Record(2, now))
	other := must(account.GenerateDeviceKeys())
	half := must(account.ParseRecord(rec))
	half.IDK = other.IDK.Public()
	m := newAlice(&testEntropy{seed: "mallory"})
	noList := x.a.answer(rec, false)
	noList.Records = noList.Records[:1]
	for name, q := range map[string]*account.IdentityQuery{
		"account of somebody else": m.answer(rec, false),
		"other device keys":        x.a.answer(must(other.Record(x.a.acc.UserID, 2, now)), false),
		"half of the keys":         x.a.answer(must(half.Encode()), false),
		"this device is primary":   x.a.answer(rec, true),
		"no record of this device": noList,
	} {
		if _, _, _, err := x.n.Finish(x.keys, q); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

// TestKeyFromHello: the account key that the digits confirmed is the one that
// counts, even if the server shows a valid chain to another one.
func TestKeyFromHello(t *testing.T) {
	x := start(t, systemEntropy{}, "laptop")
	x.digits(t)
	rec := must(x.p.Record(2, now))
	q := x.a.answer(rec, false)
	n := must(cryptocore.GenerateCompositeKey())
	list := must(account.ParseList(q.List))
	raw, sig, err := account.SignList(n, list)
	if err != nil {
		t.Fatal(err)
	}
	r := must(account.SignReset(x.a.aik, x.a.acc.UserID, n.PublicKey(), raw))
	q.Key, q.Resets, q.List, q.ListSig = n.PublicKey(), []account.SignedReset{*r}, raw, sig
	if _, _, _, err := x.n.Finish(x.keys, q); err != account.ErrKeyChain {
		t.Errorf("another key than in the hello: %v", err)
	}

	// The same device under two ids, and another username.
	twice := *list
	rec3 := must(x.p.Record(3, now))
	twice.NextDeviceID = 4
	twice.Entries = append(twice.Entries[:2:2], entry(3, rec3))
	renamed := *list
	renamed.Username = "mallory"
	for name, tc := range map[string]struct {
		list    *account.List
		records [][]byte
	}{"twice": {&twice, [][]byte{x.a.record, rec, rec3}}, "renamed": {&renamed, [][]byte{x.a.record, rec}}} {
		q := &account.IdentityQuery{Key: x.a.acc.Key, Records: tc.records}
		if q.List, q.ListSig, err = account.SignList(x.a.aik, tc.list); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := x.n.Finish(x.keys, q); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

// TestHelloFromAnotherServer: the host in the hello must be the one the new
// device talks to.
func TestHelloFromAnotherServer(t *testing.T) {
	x := start(t, systemEntropy{}, "laptop")
	o := must(ReadOffer(x.code, x.offer))
	o.code.Host = "other.example.org"
	acc := x.a.acc
	acc.Host = o.code.Host
	_, hello, err := o.Hello(&acc)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := x.n.Hello(hello); err != ErrOtherServer {
		t.Errorf("hello from another server: %v", err)
	}
}

func TestWipe(t *testing.T) {
	x := start(t, systemEntropy{}, "laptop")
	x.digits(t)
	offered := must(ImportNew(x.before))
	lk := offered.lk
	offered.Wipe()
	if !bytes.Equal(lk.Bytes(), make([]byte, 96)) {
		t.Error("the link key is still there")
	}
	x.n.Wipe()
	x.p.Wipe()
	if x.n.k2 != [32]byte{} || x.p.k2 != [32]byte{} || x.n.secret != [32]byte{} {
		t.Error("keys are still there")
	}
}

func TestNames(t *testing.T) {
	for _, s := range []string{"a", strings.Repeat("й", 32), "Denys's Pixel 9", "👨‍👩‍👧", "\u2800", "!", "2027", "٣", "\u3164a"} {
		if !ValidName(s) {
			t.Errorf("%q is refused", s)
		}
	}
	for _, s := range []string{"", strings.Repeat("a", 65), "a\nb", "a\x00", "a\u202eb", "a\u2028b", "\xff", "a\u0085", "\u200b", "\u3164", "\u2060\u2060", "  ", "\u115f", "\u1160\uffa0", "a\u061c", "a\u200e", "a\u200f", "a\u2066", "a\u2069", "a\u2029"} {
		if ValidName(s) {
			t.Errorf("%q is accepted", s)
		}
	}
}

func FuzzImport(f *testing.F) {
	x := start(f, &testEntropy{seed: "fuzz"}, "laptop")
	f.Add(x.before)
	f.Add(x.p.Export())
	x.digits(f)
	f.Add(x.n.Export())
	f.Add(x.p.Export())
	f.Fuzz(func(t *testing.T, b []byte) {
		if n, err := ImportNew(b); err == nil && !bytes.Equal(n.Export(), b) {
			t.Error("state of the new device changed")
		}
		if p, err := ImportPrimary(b); err == nil && !bytes.Equal(p.Export(), b) {
			t.Error("state of the primary device changed")
		}
		parseAccount(b)
		ParseCode(b, host)
		c := &Code{OfferHash: offerHash(make([]byte, IDSize), b)}
		ReadOffer(c, b)
	})
}

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

const vectorFile = "testdata/vectors.json"

// vectors are read by scripts/check_vectors.py too.
type vectors struct {
	UserID     []byte `json:"user_id"`
	AIK        []byte `json:"aik_pub"`
	Username   string `json:"username"`
	Host       string `json:"host"`
	DeviceKeys []byte `json:"device_keys"`
	DeviceName string `json:"device_name"`
	LinkKey    []byte `json:"lk_priv"`
	LinkID     []byte `json:"link_id"`
	LinkSecret []byte `json:"link_secret"`
	Code       []byte `json:"code"`
	Offer      []byte `json:"offer"`
	Hello      []byte `json:"hello"`
	Reveal     []byte `json:"reveal"`
	Digits     string `json:"digits"`
	Content    string `json:"content"`
	GrantHash  []byte `json:"grant_sha256"`
	GrantNonce []byte `json:"grant_nonce"`
}

func TestVectors(t *testing.T) {
	ent := &testEntropy{seed: "quietly/2 link vectors"}
	x := start(t, ent, "Ноутбук")
	v := vectors{
		UserID: x.a.acc.UserID[:], AIK: x.a.acc.Key, Username: "alice", Host: host, DeviceKeys: x.keys.Bytes(), DeviceName: "Ноутбук",
		LinkKey: x.before[97:193], LinkID: x.code.ID[:], LinkSecret: x.code.Secret[:], Code: x.code.Bytes(),
		Offer: x.offer, Hello: x.hello, Digits: x.digits(t), Content: `{"device_id":2}`,
	}
	v.Reveal = x.reveal
	g := must(x.p.grant(ent, []byte(v.Content)))
	sum := sha256.Sum256(g)
	v.GrantHash, v.GrantNonce = sum[:], g[:24]
	got := append(must(json.MarshalIndent(v, "", " ")), '\n')
	if *update {
		if err := os.WriteFile(vectorFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, got) {
		t.Error("the code no longer gives the stored answers")
	}
}
