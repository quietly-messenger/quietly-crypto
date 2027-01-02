package account

import (
	"bytes"
	"encoding/binary"
	"slices"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// Device is a device whose record was found in a verified list.
type Device struct {
	UserID     UserID
	DeviceID   uint16
	Primary    bool
	CreatedAt  uint64
	DSK        []byte
	IDK        *cryptocore.Hybrid768Public
	RecordHash [32]byte
	Ident      DeviceIdent
}

// Device checks a record against the list and returns the device. aikPub is the
// key under which the list was verified.
func (l *List) Device(aikPub, record []byte) (*Device, error) {
	r, err := ParseRecord(record)
	if err != nil {
		return nil, err
	}
	hash := RecordHash(record)
	for _, e := range l.Entries {
		if e.DeviceID != r.DeviceID || e.Suite != quietly.SuiteV2 {
			continue
		}
		if r.UserID != l.UserID || e.RecordHash != hash {
			break
		}
		fp, err := AccountFingerprint(l.UserID, aikPub)
		if err != nil {
			return nil, err
		}
		return &Device{
			UserID: r.UserID, DeviceID: r.DeviceID, Primary: e.Primary, CreatedAt: r.CreatedAt,
			DSK: r.DSK, IDK: r.IDK, RecordHash: hash, Ident: NewDeviceIdent(fp, r.DeviceID, hash),
		}, nil
	}
	return nil, malformed("device record is not in the signed list")
}

// IdentityQuery is what a client asked for, what it has pinned and what the
// server answered (§14.2, GET /v2/users and /v2/identity).
type IdentityQuery struct {
	UserID   UserID
	Host     string // server the question went to
	Username string // empty if the account was looked up by id

	PinnedKey  []byte // nil for an account never seen before
	PinnedList []byte // the stored list under PinnedKey, nil if there is none
	// PinnedRemoved are the ids of all devices that this client has seen removed
	// under the pinned key, whatever the kind of pin. None of them may come back
	// under that key.
	PinnedRemoved []uint16

	// A device that was linked later knows its contacts only by what the grant
	// says (§12.2): the fingerprint of the account key and the version of the
	// list. Both are used only if PinnedKey is nil.
	PinnedFingerprint *Fingerprint
	PinnedVersion     uint32

	Key     []byte
	Resets  []SignedReset
	List    []byte
	ListSig []byte
	Records [][]byte
}

// Identity is a verified answer.
type Identity struct {
	Fingerprint Fingerprint
	// KeyChanged is true if the account was reset since the key was pinned.
	// §3.8 says what follows; every session and token kept under the old key
	// has to go, whatever the device id.
	KeyChanged bool
	List       *List
	ListHash   [32]byte
	// ListChanged is true if the list is newer than the pinned one.
	ListChanged bool
	// Devices are the listed devices that the server still serves, with this
	// suite. Only these may be written to.
	Devices []*Device
	// Removed are the devices of the pinned list that are gone. After a reset
	// these are all of them, and a new device may have the same id: what is kept
	// per device belongs to its DeviceIdent, never to the id alone.
	Removed []uint16
}

// pinnedKey returns the key that the client trusts, nil if there is none. A
// pinned fingerprint is looked up among the keys that the server shows; if none
// of them fits, the account is not the one that was pinned.
func (q *IdentityQuery) pinnedKey() ([]byte, error) {
	if q.PinnedKey != nil || q.PinnedFingerprint == nil {
		return q.PinnedKey, nil
	}
	keys := [][]byte{q.Key}
	for i := range q.Resets {
		r, err := ParseReset(q.Resets[i].Statement)
		if err != nil {
			return nil, err
		}
		keys = append(keys, r.OldKey)
	}
	for _, k := range keys {
		if fp, err := AccountFingerprint(q.UserID, k); err == nil && fp == *q.PinnedFingerprint {
			return k, nil
		}
	}
	return nil, ErrKeyChain
}

// VerifyIdentity checks the server's whole answer for one account: the chain of
// account keys, the signature of the list, its place after the pinned one, and
// every device record.
func VerifyIdentity(q *IdentityQuery) (*Identity, error) {
	// What we stored ourselves comes first, so that damage to it does not look
	// like a false answer of the server.
	var old *List
	if q.PinnedKey != nil && cryptocore.CheckCompositePublicKey(q.PinnedKey) != nil {
		return nil, ErrPinned
	}
	if q.PinnedList != nil {
		var err error
		if old, err = ParseList(q.PinnedList); err != nil || q.PinnedKey == nil || old.UserID != q.UserID {
			return nil, ErrPinned
		}
	}
	pinned, err := q.pinnedKey()
	if err != nil {
		return nil, err
	}
	if err := VerifyKeyChain(q.UserID, pinned, q.Key, q.Resets); err != nil {
		return nil, err
	}
	list, err := VerifyList(q.Key, q.List, q.ListSig)
	if err != nil {
		return nil, err
	}
	if list.UserID != q.UserID || list.Host != q.Host || q.Username != "" && list.Username != q.Username {
		return nil, malformed("device list belongs to another account")
	}
	id := &Identity{List: list, ListHash: ListHash(q.List)}
	if id.Fingerprint, err = AccountFingerprint(q.UserID, q.Key); err != nil {
		return nil, err
	}
	id.KeyChanged = pinned != nil && !bytes.Equal(pinned, q.Key)
	id.ListChanged = q.PinnedVersion == 0 || q.PinnedKey != nil || list.Version != q.PinnedVersion
	// Numbers and ids are compared only between lists under one account key
	// (§3.3).
	if q.PinnedKey == nil && !id.KeyChanged && list.Version < q.PinnedVersion {
		return nil, ErrListOlder
	}
	if old != nil {
		switch {
		case id.KeyChanged:
			// Whoever had the old key may have used up its numbers, so a reset
			// is not bound by them (§3.6). Only the names stay.
			if err := old.checkNames(list); err != nil {
				return nil, err
			}
			id.Removed = old.Removed(&List{})
		case bytes.Equal(q.PinnedList, q.List):
			id.ListChanged = false
		case old.Version == list.Version:
			return nil, ErrListFork
		default:
			if err := old.CheckUpdate(list); err != nil {
				return nil, err
			}
			id.Removed = old.Removed(list)
		}
	}
	// After the versions: an older list naturally has devices that were removed
	// later, and the user is to hear that it is older.
	if pinned != nil && !id.KeyChanged {
		for _, e := range list.Entries {
			if slices.Contains(q.PinnedRemoved, e.DeviceID) {
				return nil, malformed("device %d was removed before", e.DeviceID)
			}
		}
	}
	for _, rec := range q.Records {
		d, err := list.Device(q.Key, rec)
		if err == ErrSuite {
			continue // a second record of a device that already knows a later suite
		}
		if err != nil {
			return nil, err
		}
		for _, other := range id.Devices {
			if other.DeviceID == d.DeviceID {
				return nil, malformed("device %d appears twice", d.DeviceID)
			}
		}
		id.Devices = append(id.Devices, d)
	}
	return id, nil
}

// PrekeyPublic is a prekey as it is published.
type PrekeyPublic struct {
	ID  uint32
	Key *cryptocore.Hybrid1024Public
}

// Limits of a prekey manifest (§4.1, §4.3).
const (
	MaxOneTimePrekeys = 32
	// ManifestMaxAgeMS is manifest_max_age_days.
	ManifestMaxAgeMS = 45 * dayMS
	// ManifestFutureMS is how far created_at may lie in the future.
	ManifestFutureMS = 5 * 60 * 1000

	dayMS             = 24 * 60 * 60 * 1000
	manifestFixedSize = 1 + 2 + 16 + 2 + 4 + 8 + 4 + cryptocore.Hybrid1024PublicSize + 1
	manifestEntrySize = 4 + 32
)

// OneTimeEntry is a one-time prekey in a manifest: its id and hash.
type OneTimeEntry struct {
	ID   uint32
	Hash [32]byte
}

// Manifest covers all prekeys that a device publishes with one signature.
type Manifest struct {
	UserID       UserID
	DeviceID     uint16
	ManifestID   uint32 // grows
	CreatedAt    uint64 // Unix ms
	SignedPrekey PrekeyPublic
	OneTime      []OneTimeEntry
}

// OneTimeHash is the hash by which a manifest names a one-time prekey.
func OneTimeHash(pub []byte) [32]byte {
	return cryptocore.LabelHash(quietly.DomainV2OneTimePrekey, pub)
}

func (m *Manifest) validate() error {
	if m.DeviceID == 0 || m.SignedPrekey.ID == 0 || m.SignedPrekey.Key == nil {
		return malformed("prekey manifest without device or signed prekey")
	}
	if len(m.OneTime) > MaxOneTimePrekeys {
		return malformed("prekey manifest with %d one-time prekeys", len(m.OneTime))
	}
	seen := make(map[uint32]bool, len(m.OneTime))
	for _, o := range m.OneTime {
		if o.ID == 0 || seen[o.ID] {
			return malformed("one-time prekey id %d is zero or used twice", o.ID)
		}
		seen[o.ID] = true
	}
	return nil
}

// Encode returns the layout of §4.1.
func (m *Manifest) Encode() ([]byte, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	b := make([]byte, 0, manifestFixedSize+len(m.OneTime)*manifestEntrySize)
	b = append(b, quietly.VersionByteV2)
	b = binary.BigEndian.AppendUint16(b, quietly.SuiteV2)
	b = append(b, m.UserID[:]...)
	b = binary.BigEndian.AppendUint16(b, m.DeviceID)
	b = binary.BigEndian.AppendUint32(b, m.ManifestID)
	b = binary.BigEndian.AppendUint64(b, m.CreatedAt)
	b = binary.BigEndian.AppendUint32(b, m.SignedPrekey.ID)
	b = append(b, m.SignedPrekey.Key.Bytes()...)
	b = append(b, byte(len(m.OneTime)))
	for _, o := range m.OneTime {
		b = binary.BigEndian.AppendUint32(b, o.ID)
		b = append(b, o.Hash[:]...)
	}
	return b, nil
}

// ParseManifest parses a manifest without checking its signature. Use
// VerifyManifest for anything that came from outside.
func ParseManifest(b []byte) (*Manifest, error) {
	if len(b) >= 3 && b[0] == quietly.VersionByteV2 && binary.BigEndian.Uint16(b[1:]) != quietly.SuiteV2 {
		return nil, ErrSuite
	}
	if len(b) < manifestFixedSize || b[0] != quietly.VersionByteV2 {
		return nil, malformed("malformed prekey manifest")
	}
	n := int(b[manifestFixedSize-1])
	if n > MaxOneTimePrekeys || len(b) != manifestFixedSize+n*manifestEntrySize {
		return nil, malformed("malformed prekey manifest")
	}
	m := &Manifest{
		DeviceID:   binary.BigEndian.Uint16(b[19:]),
		ManifestID: binary.BigEndian.Uint32(b[21:]),
		CreatedAt:  binary.BigEndian.Uint64(b[25:]),
		OneTime:    make([]OneTimeEntry, n),
	}
	copy(m.UserID[:], b[3:])
	m.SignedPrekey.ID = binary.BigEndian.Uint32(b[33:])
	var err error
	if m.SignedPrekey.Key, err = cryptocore.ParseHybrid1024Public(b[37 : manifestFixedSize-1]); err != nil {
		return nil, err
	}
	for i := range m.OneTime {
		raw := b[manifestFixedSize+i*manifestEntrySize:]
		m.OneTime[i].ID = binary.BigEndian.Uint32(raw)
		copy(m.OneTime[i].Hash[:], raw[4:])
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	return m, nil
}

// SignManifest encodes a manifest and signs it with the device key.
func SignManifest(dsk *cryptocore.CompositePrivateKey, m *Manifest) (manifest, sig []byte, err error) {
	if manifest, err = m.Encode(); err != nil {
		return nil, nil, err
	}
	if sig, err = dsk.Sign(quietly.DomainV2PrekeyManifest, manifest); err != nil {
		return nil, nil, err
	}
	return manifest, sig, nil
}

// VerifyManifest checks that a manifest was signed by the device and is about
// it. Both the server, on upload, and an initiator call it.
func VerifyManifest(d *Device, manifest, sig []byte) (*Manifest, error) {
	if err := verify(d.DSK, quietly.DomainV2PrekeyManifest, manifest, sig); err != nil {
		return nil, err
	}
	m, err := ParseManifest(manifest)
	if err != nil {
		return nil, err
	}
	if m.UserID != d.UserID || m.DeviceID != d.DeviceID {
		return nil, malformed("prekey manifest belongs to another device")
	}
	return m, nil
}

// OneTimeKey checks a one-time prekey against the manifest and parses it.
func (m *Manifest) OneTimeKey(id uint32, pub []byte) (*cryptocore.Hybrid1024Public, error) {
	for _, o := range m.OneTime {
		if o.ID != id {
			continue
		}
		if o.Hash != OneTimeHash(pub) {
			break
		}
		return cryptocore.ParseHybrid1024Public(pub)
	}
	return nil, malformed("one-time prekey %d is not in the manifest", id)
}

// BundleQuery is the server's answer to a bundle request, with what the client
// already knows.
type BundleQuery struct {
	Device *Device // from VerifyIdentity

	Manifest  []byte
	Signature []byte
	OneTimeID uint32 // 0 if the server sent no one-time prekey
	OneTime   []byte

	// LastManifestID is the highest manifest id seen for this device identity,
	// 0 if none was.
	LastManifestID uint32
	NowMS          uint64
}

// Bundle is a verified prekey bundle: what an initiator needs for a handshake.
type Bundle struct {
	Device     *Device
	ManifestID uint32
	Signed     PrekeyPublic
	OneTime    *PrekeyPublic // nil if the server sent none
	// OneTimeWithheld is true if the server sent no one-time prekey although
	// the manifest cannot have run out yet. The session is still allowed; the
	// client logs it and shows it (§4.3).
	OneTimeWithheld bool
	// FetchedAtMS is NowMS of the query. First messages that nobody answered
	// are valid for a limited time counted from here (§5.2).
	FetchedAtMS uint64
}

// VerifyBundle makes every check of §4.3 that comes after the device itself was
// verified.
func VerifyBundle(q *BundleQuery) (*Bundle, error) {
	m, err := VerifyManifest(q.Device, q.Manifest, q.Signature)
	if err != nil {
		return nil, err
	}
	if m.ManifestID < q.LastManifestID {
		return nil, ErrManifestOlder
	}
	if m.CreatedAt > q.NowMS && m.CreatedAt-q.NowMS > ManifestFutureMS ||
		q.NowMS > m.CreatedAt && q.NowMS-m.CreatedAt > ManifestMaxAgeMS {
		return nil, ErrManifestTime
	}
	b := &Bundle{Device: q.Device, ManifestID: m.ManifestID, Signed: m.SignedPrekey, FetchedAtMS: q.NowMS}
	if q.OneTimeID == 0 {
		if len(q.OneTime) != 0 {
			return nil, malformed("one-time prekey without an id")
		}
		// One key per UTC day, and the day of the upload counts.
		days := uint64(1)
		if q.NowMS > m.CreatedAt {
			days += q.NowMS/dayMS - m.CreatedAt/dayMS
		}
		b.OneTimeWithheld = days <= uint64(len(m.OneTime))
		return b, nil
	}
	key, err := m.OneTimeKey(q.OneTimeID, q.OneTime)
	if err != nil {
		return nil, err
	}
	b.OneTime = &PrekeyPublic{ID: q.OneTimeID, Key: key}
	return b, nil
}
