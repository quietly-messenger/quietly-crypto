package capi

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/pow"
	"github.com/quietly-messenger/quietly-crypto/quietly"
	"github.com/quietly-messenger/quietly-crypto/session"
)

// Two opaque values stand for a device, so that the client does not assemble an
// identity from parts:
//
//	self: this device with its private keys. Made by self_new.
//	peer: another device whose record was found in a verified list. Made by
//	      identity_verify.
//
// Both belong in the client's encrypted database.
const (
	selfSize = 1 + 16 + 2 + 32 + account.DeviceKeysSize + sumSize
	peerSize = 1 + 16 + 2 + 32 + cryptocore.Hybrid768PublicSize + account.PublicKeySize + sumSize

	// Both end with the first bytes of their SHA-256. Without it, a damaged
	// self would make every message look as if it were not for this device, and
	// the client would throw them away.
	sumSize = 8

	selfMagic = 0x51
	peerMagic = 0x52
)

type self struct {
	*session.Self
	keys *account.DeviceKeys
}

func withSum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return append(b, sum[:sumSize]...)
}

// stored reads a self or a peer without its checksum.
func (a *Args) stored(size int, magic byte) []byte {
	b := a.Fixed(size)
	if a.bad || b[0] != magic {
		a.bad = true
		return nil
	}
	body := b[:size-sumSize]
	if sum := sha256.Sum256(body); !bytes.Equal(sum[:sumSize], b[size-sumSize:]) {
		a.broken = true
		return nil
	}
	return body
}

func (a *Args) self() *self {
	b := a.stored(selfSize, selfMagic)
	if b == nil {
		return nil
	}
	keys, err := account.NewDeviceKeys(b[51:])
	if err != nil {
		a.bad = true
		return nil
	}
	a.keys = append(a.keys, keys)
	return &self{keys: keys, Self: &session.Self{
		UserID: account.UserID(b[1:17]), DeviceID: binary.BigEndian.Uint16(b[17:]), Ident: account.DeviceIdent(b[19:51]), IDK: keys.IDK,
	}}
}

func packPeer(d *account.Device) []byte {
	b := append(make([]byte, 0, peerSize), peerMagic)
	b = append(b, d.UserID[:]...)
	b = binary.BigEndian.AppendUint16(b, d.DeviceID)
	b = append(b, d.Ident[:]...)
	b = append(b, d.IDK.Bytes()...)
	return withSum(append(b, d.DSK...))
}

func (a *Args) peer() *account.Device {
	b := a.stored(peerSize, peerMagic)
	if b == nil {
		return nil
	}
	const dsk = 51 + cryptocore.Hybrid768PublicSize
	idk, err := cryptocore.ParseHybrid768Public(b[51:dsk])
	if err != nil {
		a.bad = true
		return nil
	}
	return &account.Device{
		UserID: account.UserID(b[1:17]), DeviceID: binary.BigEndian.Uint16(b[17:]), Ident: account.DeviceIdent(b[19:51]),
		IDK: idk, DSK: slices.Clone(b[dsk:]),
	}
}

// codeKind maps the kind of a code to its size: 1 is a recovery code, 2 an
// invite.
func (a *Args) codeKind() int {
	switch a.u8() {
	case 1:
		return account.RecoveryCodeSize
	case 2:
		return account.InviteCodeSize
	}
	a.bad = true
	return 0
}

func (a *Args) recoveryCode() []byte { return a.Fixed(account.RecoveryCodeSize) }

func codeNew(a *Args) ([][]byte, error) {
	n := a.codeKind()
	if err := a.done(); err != nil {
		return nil, err
	}
	code, text, err := account.NewCode(n)
	return [][]byte{code, []byte(text)}, err
}

func codeParse(a *Args) ([][]byte, error) {
	n, text := a.codeKind(), a.string()
	if err := a.done(); err != nil {
		return nil, err
	}
	code, err := account.ParseCode(text, n)
	if err != nil {
		return nil, errTyping
	}
	return [][]byte{code}, nil
}

func codeFormat(a *Args) ([][]byte, error) {
	code := a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	text, err := account.FormatCode(code)
	if err != nil {
		return nil, errArgument
	}
	return [][]byte{[]byte(text)}, nil
}

func accountKey(a *Args) ([][]byte, error) {
	code := a.recoveryCode()
	if err := a.done(); err != nil {
		return nil, err
	}
	key, err := account.KeyFromRecoveryCode(code)
	if err != nil {
		return nil, err
	}
	defer key.Wipe()
	id, err := account.DeriveUserID(key.PublicKey())
	return [][]byte{key.PublicKey(), id[:]}, err
}

func fingerprint(a *Args) ([][]byte, error) {
	id, aik := a.id(), a.Fixed(account.PublicKeySize)
	if err := a.done(); err != nil {
		return nil, err
	}
	fp, err := account.AccountFingerprint(id, aik)
	return [][]byte{fp[:]}, err
}

func deviceNew(a *Args) ([][]byte, error) {
	if err := a.done(); err != nil {
		return nil, err
	}
	keys, err := account.GenerateDeviceKeys()
	if err != nil {
		return nil, err
	}
	defer keys.Wipe()
	return [][]byte{keys.Bytes(), keys.DSK.PublicKey(), keys.IDK.Public().Bytes()}, nil
}

func recordNew(a *Args) ([][]byte, error) {
	kb, id, device, created := a.Fixed(account.DeviceKeysSize), a.id(), a.u16(), a.u64()
	if err := a.done(); err != nil {
		return nil, err
	}
	keys, err := account.NewDeviceKeys(kb)
	if err != nil {
		return nil, err
	}
	defer keys.Wipe()
	rec, err := keys.Record(id, device, created)
	if err != nil {
		return nil, errArgument
	}
	return [][]byte{rec}, nil
}

func selfNew(a *Args) ([][]byte, error) {
	kb, aik, record := a.Fixed(account.DeviceKeysSize), a.Fixed(account.PublicKeySize), a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	keys, err := account.NewDeviceKeys(kb)
	if err != nil {
		return nil, err
	}
	defer keys.Wipe()
	r, err := account.ParseRecord(record)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(r.DSK, keys.DSK.PublicKey()) || !bytes.Equal(r.IDK.Bytes(), keys.IDK.Public().Bytes()) {
		return nil, errArgument
	}
	fp, err := account.AccountFingerprint(r.UserID, aik)
	if err != nil {
		return nil, err
	}
	return [][]byte{packSelf(r.UserID, r.DeviceID, account.NewDeviceIdent(fp, r.DeviceID, account.RecordHash(record)), kb)}, nil
}

func packSelf(id account.UserID, deviceID uint16, ident account.DeviceIdent, keys []byte) []byte {
	b := append(make([]byte, 0, selfSize), selfMagic)
	b = append(b, id[:]...)
	b = binary.BigEndian.AppendUint16(b, deviceID)
	b = append(b, ident[:]...)
	return withSum(append(b, keys...))
}

func signList(key *cryptocore.CompositePrivateKey, l *account.List) ([][]byte, error) {
	raw, sig, err := account.SignList(key, l)
	if err != nil {
		return nil, errArgument
	}
	return [][]byte{raw, sig}, nil
}

func listFirst(a *Args) ([][]byte, error) {
	code, record, username, host, issued := a.recoveryCode(), a.Bytes(), a.string(), a.string(), a.u64()
	if err := a.done(); err != nil {
		return nil, err
	}
	r, err := account.ParseRecord(record)
	if err != nil {
		return nil, errArgument
	}
	key, err := account.KeyFromRecoveryCode(code)
	if err != nil {
		return nil, err
	}
	defer key.Wipe()
	if id, err := account.DeriveUserID(key.PublicKey()); err != nil || id != r.UserID || r.DeviceID != 1 {
		return nil, errArgument
	}
	return signList(key, &account.List{
		UserID: r.UserID, Version: 1, IssuedAt: issued, NextDeviceID: 2, Username: username, Host: host,
		Entries: []account.ListEntry{{DeviceID: 1, Primary: true, Suite: quietly.SuiteV2, RecordHash: account.RecordHash(record)}},
	})
}

// change reads why a new list is made.
func (a *Args) change() account.Change {
	c := account.Change(a.u8())
	if c > account.ChangeReset {
		a.bad = true
	}
	return c
}

func (a *Args) deviceIDs() (out []uint16) {
	for _, r := range a.List() {
		if len(r) != 2 {
			a.bad = true
			return nil
		}
		out = append(out, binary.BigEndian.Uint16(r))
	}
	return out
}

func deviceIDNew(a *Args) ([][]byte, error) {
	raw, seen, change := a.Bytes(), a.deviceIDs(), a.change()
	if err := a.done(); err != nil {
		return nil, err
	}
	cur, err := account.ParseList(raw)
	if err != nil {
		return nil, err
	}
	id, err := cur.NewDeviceID(change, seen)
	if err != nil {
		return nil, err
	}
	return [][]byte{u16(id)}, nil
}

// listNext makes the list after current: some devices go, some come, and one is
// the primary. change says why: the primary links, removes or refreshes; another
// device restores; or the account gets a new key. The numbers of the list follow
// from it (§3.5, §3.6).
func listNext(a *Args) ([][]byte, error) {
	code, curKey, raw, sig := a.recoveryCode(), a.Fixed(account.PublicKeySize), a.Bytes(), a.Bytes()
	issued, add, gone, primary, change := a.u64(), a.List(), a.deviceIDs(), a.u16(), a.change()
	if err := a.done(); err != nil {
		return nil, err
	}
	// The new signature vouches for every device that stays. So the list that
	// we build on is verified here, and not only by a caller who may forget it:
	// a server could otherwise add a device and have us sign it.
	cur, err := account.VerifyList(curKey, raw, sig)
	if err != nil {
		return nil, err
	}
	key, err := account.KeyFromRecoveryCode(code)
	if err != nil {
		return nil, err
	}
	defer key.Wipe()
	if bytes.Equal(key.PublicKey(), curKey) == (change == account.ChangeReset) || len(add) > 1 {
		return nil, errArgument
	}
	next := *cur
	next.IssuedAt = issued
	next.Entries = nil
	for _, e := range cur.Entries {
		if !slices.Contains(gone, e.DeviceID) {
			next.Entries = append(next.Entries, e)
		}
	}
	for _, id := range gone {
		if !cur.Has(id) {
			return nil, errArgument
		}
	}
	var device uint16
	if len(add) == 1 {
		r, err := account.ParseRecord(add[0])
		if err != nil || r.UserID != cur.UserID {
			return nil, errArgument
		}
		device = r.DeviceID
		next.Entries = append(next.Entries, account.ListEntry{DeviceID: device, Suite: quietly.SuiteV2, RecordHash: account.RecordHash(add[0])})
		slices.SortStableFunc(next.Entries, func(a, b account.ListEntry) int { return cmp.Compare(a.DeviceID, b.DeviceID) })
	}
	for i := range next.Entries {
		next.Entries[i].Primary = next.Entries[i].DeviceID == primary
	}
	ok := false
	switch change {
	case account.ChangeOrdinary:
		ok = primary == cur.Primary()
	case account.ChangeRestore:
		// Another device becomes the primary, and the old one goes. Only the
		// device that restores can be new.
		ok = primary != cur.Primary() && !next.Has(cur.Primary()) && (device == 0 || device == primary)
	case account.ChangeReset:
		ok = device != 0 && len(next.Entries) == 1
	}
	if !ok {
		return nil, errArgument
	}
	next.Version, next.NextDeviceID, err = cur.NextNumbers(change, issued, device)
	if errors.Is(err, account.ErrNumbers) {
		return nil, err
	}
	if err != nil {
		return nil, errArgument
	}
	return signList(key, &next)
}

func listInfo(a *Args) ([][]byte, error) {
	raw := a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	l, err := account.ParseList(raw)
	if err != nil {
		return nil, err
	}
	return listFields(l, raw), nil
}

func listFields(l *account.List, raw []byte) [][]byte {
	hash := account.ListHash(raw)
	var devices [][]byte
	for i, e := range l.Entries {
		if i == 0 || l.Entries[i-1].DeviceID != e.DeviceID {
			devices = append(devices, Pack(u16(e.DeviceID), flag(e.Primary)))
		}
	}
	return [][]byte{u32(l.Version), hash[:], []byte(account.ListRef(l.Version, hash)), u64(l.IssuedAt), u16(l.NextDeviceID),
		[]byte(l.Username), []byte(l.Host), Pack(devices...)}
}

func resetSign(a *Args) ([][]byte, error) {
	code, id, newKey, newList := a.recoveryCode(), a.id(), a.Fixed(account.PublicKeySize), a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	key, err := account.KeyFromRecoveryCode(code)
	if err != nil {
		return nil, err
	}
	defer key.Wipe()
	r, err := account.SignReset(key, id, newKey, newList)
	if err != nil {
		return nil, errArgument
	}
	return [][]byte{r.Statement, r.Signature}, nil
}

func deleteSign(a *Args) ([][]byte, error) {
	code, id, at := a.recoveryCode(), a.id(), a.u64()
	if err := a.done(); err != nil {
		return nil, err
	}
	key, err := account.KeyFromRecoveryCode(code)
	if err != nil {
		return nil, err
	}
	defer key.Wipe()
	sig, err := account.SignDelete(key, id, at)
	return [][]byte{sig}, err
}

func deleteVerify(a *Args) ([][]byte, error) {
	pinned, resets := a.Fixed(account.PublicKeySize), a.resets()
	id, at, sig := a.id(), a.u64(), a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	return nil, account.VerifyDeletion(id, pinned, resets, at, sig)
}

// identityQuery reads the question, the pins and the answer. A pin is either the
// key and the list themselves, or what another own device passed on about them:
// the fingerprint (32 bytes) and the version (4 bytes).
func (a *Args) identityQuery() *account.IdentityQuery {
	q := &account.IdentityQuery{UserID: a.id(), Host: a.string(), Username: a.string()}
	key, list := a.Optional(), a.Optional()
	q.PinnedRemoved = a.deviceIDs()
	if len(key) == len(account.Fingerprint{}) && (list == nil || len(list) == 4) {
		q.PinnedFingerprint = (*account.Fingerprint)(key)
		if list != nil {
			q.PinnedVersion = binary.BigEndian.Uint32(list)
		}
	} else {
		q.PinnedKey, q.PinnedList = key, list
	}
	a.answer(q)
	return q
}

// answer reads what the server says about an account.
func (a *Args) answer(q *account.IdentityQuery) {
	q.Key, q.Resets = a.Bytes(), a.resets()
	q.List, q.ListSig, q.Records = a.Bytes(), a.Bytes(), a.List()
}

func (a *Args) resets() (out []account.SignedReset) {
	a.records(2, func(r *Args) {
		out = append(out, account.SignedReset{Statement: r.Bytes(), Signature: r.Bytes()})
	})
	return out
}

func identityFields(id *account.Identity, raw []byte) [][]byte {
	var devices [][]byte
	for _, d := range id.Devices {
		devices = append(devices, Pack(u16(d.DeviceID), flag(d.Primary), u64(d.CreatedAt), slices.Clone(d.Ident[:]), packPeer(d)))
	}
	out := [][]byte{slices.Clone(id.Fingerprint[:]), flag(id.KeyChanged), flag(id.ListChanged), Pack(devices...), ids(id.Removed)}
	return append(out, listFields(id.List, raw)...)
}

func identityVerify(a *Args) ([][]byte, error) {
	q := a.identityQuery()
	if err := a.done(); err != nil {
		return nil, err
	}
	id, err := account.VerifyIdentity(q)
	if err != nil {
		return nil, err
	}
	return identityFields(id, q.List), nil
}

func recoveryCheck(a *Args) ([][]byte, error) {
	code, q := a.recoveryCode(), a.identityQuery()
	if err := a.done(); err != nil {
		return nil, err
	}
	status, key, id, err := account.CheckRecoveryCode(code, q)
	if err != nil {
		return nil, err
	}
	if key != nil {
		key.Wipe()
	}
	return append([][]byte{u8(byte(status))}, identityFields(id, q.List)...), nil
}

func accountCompare(a *Args) ([][]byte, error) {
	id := a.id()
	state := func() *account.State {
		return &account.State{UserID: id, Key: a.Bytes(), Resets: a.resets(), List: a.Bytes(), ListSig: a.Bytes()}
	}
	own, server := state(), state()
	if err := a.done(); err != nil {
		return nil, err
	}
	standing, missing, err := own.Compare(server)
	if err != nil {
		return nil, err
	}
	var resets [][]byte
	for _, r := range missing {
		resets = append(resets, Pack(r.Statement, r.Signature))
	}
	return [][]byte{u8(byte(standing)), Pack(resets...)}, nil
}

func prekeysNew(a *Args) ([][]byte, error) {
	self, manifestID, created, spkID, otpkID, count := a.self(), a.u32(), a.u64(), a.u32(), a.u32(), a.u8()
	if err := a.done(); err != nil {
		return nil, err
	}
	if count > account.MaxOneTimePrekeys || spkID == 0 || otpkID == 0 || otpkID+uint32(count) < otpkID {
		return nil, errArgument
	}
	spk, err := cryptocore.GenerateHybrid1024()
	if err != nil {
		return nil, err
	}
	defer spk.Wipe()
	m := &account.Manifest{UserID: self.UserID, DeviceID: self.DeviceID, ManifestID: manifestID, CreatedAt: created,
		SignedPrekey: account.PrekeyPublic{ID: spkID, Key: spk.Public()}}
	var oneTime [][]byte
	for i := range uint32(count) {
		k, err := cryptocore.GenerateHybrid1024()
		if err != nil {
			return nil, err
		}
		pub := k.Public().Bytes()
		m.OneTime = append(m.OneTime, account.OneTimeEntry{ID: otpkID + i, Hash: account.OneTimeHash(pub)})
		oneTime = append(oneTime, Pack(u32(otpkID+i), pub, k.Bytes()))
		k.Wipe()
	}
	raw, sig, err := account.SignManifest(self.keys.DSK, m)
	return [][]byte{raw, sig, spk.Bytes(), Pack(oneTime...)}, err
}

func safetyNumber(a *Args) ([][]byte, error) {
	x, y := account.Fingerprint(a.hash()), account.Fingerprint(a.hash())
	if err := a.done(); err != nil {
		return nil, err
	}
	return [][]byte{[]byte(account.SafetyNumber(x, y)), account.SafetyCode(x, y)}, nil
}

func safetyMatch(a *Args) ([][]byte, error) {
	scanned, x, y := a.Bytes(), account.Fingerprint(a.hash()), account.Fingerprint(a.hash())
	if err := a.done(); err != nil {
		return nil, err
	}
	return [][]byte{flag(account.MatchSafetyCode(scanned, x, y))}, nil
}

func requestSign(a *Args) ([][]byte, error) {
	self, host, method, path, at, body := a.self(), a.string(), a.string(), a.string(), a.u64(), a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	nonce, err := account.NewRequestNonce()
	if err != nil {
		return nil, err
	}
	if at > 1<<63-1 {
		return nil, errArgument
	}
	r := account.Request{Host: host, Method: method, Path: path, TimestampMS: int64(at), Nonce: nonce, Body: body}
	sig, err := r.Sign(self.keys.DSK)
	if err != nil {
		return nil, errArgument
	}
	return [][]byte{[]byte(nonce), []byte(base64.RawURLEncoding.EncodeToString(sig))}, nil
}

func powRegister(a *Args) ([][]byte, error) {
	challenge, username, bits := a.Fixed(pow.ChallengeSize), a.string(), a.u32()
	if err := a.done(); err != nil {
		return nil, err
	}
	n, err := pow.SolveRegistration(challenge, username, int(min(bits, 1000)))
	return [][]byte{u64(n)}, err
}

func powIntro(a *Args) ([][]byte, error) {
	in := pow.Intro{TimestampMS: a.u64(), UserID: a.id(), DeviceID: a.u16(), Sealed: a.Bytes()}
	bits := a.u32()
	if err := a.done(); err != nil {
		return nil, err
	}
	n, err := in.Solve(int(min(bits, 1000)))
	return [][]byte{u64(n)}, err
}
