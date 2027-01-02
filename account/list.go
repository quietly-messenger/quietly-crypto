package account

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// Limits of a device list (§3.3).
const (
	MaxDevices     = 5
	MaxListEntries = 10

	listFixedSize = 1 + 2 + 16 + 4 + 8 + 2 // everything before the username
	listEntrySize = 2 + 1 + 2 + 32
)

// ListEntry names one device record in a list.
type ListEntry struct {
	DeviceID   uint16
	Primary    bool
	Suite      uint16
	RecordHash [32]byte
}

// List is the device list of an account. It says which devices exist; a device
// that is not in it does not.
type List struct {
	UserID       UserID
	Version      uint32 // grows, normally by 1
	IssuedAt     uint64 // Unix ms
	NextDeviceID uint16 // never decreases
	Username     string
	Host         string
	Entries      []ListEntry // ascending by (DeviceID, Suite)
}

func (l *List) validate() error {
	if l.Version == 0 {
		return malformed("device list version 0")
	}
	if !ValidUsername(l.Username) {
		return malformed("invalid username in device list")
	}
	if !ValidHost(l.Host) {
		return malformed("invalid host name in device list")
	}
	if len(l.Entries) < 1 || len(l.Entries) > MaxListEntries {
		return malformed("device list with %d entries", len(l.Entries))
	}
	devices, primaries := 0, 0
	for i, e := range l.Entries {
		if e.DeviceID == 0 || e.DeviceID >= l.NextDeviceID {
			return malformed("device id %d out of range", e.DeviceID)
		}
		if i > 0 && e.DeviceID == l.Entries[i-1].DeviceID {
			if e.Suite <= l.Entries[i-1].Suite {
				return malformed("device list is not in order")
			}
			if e.Primary != l.Entries[i-1].Primary {
				return malformed("device %d is both primary and not", e.DeviceID)
			}
			continue
		}
		if i > 0 && e.DeviceID < l.Entries[i-1].DeviceID {
			return malformed("device list is not in order")
		}
		devices++
		if e.Primary {
			primaries++
		}
	}
	if devices > MaxDevices {
		return malformed("device list with %d devices", devices)
	}
	if primaries != 1 {
		return malformed("device list with %d primary devices", primaries)
	}
	return nil
}

// Encode returns the layout of §3.3.
func (l *List) Encode() ([]byte, error) {
	if err := l.validate(); err != nil {
		return nil, err
	}
	b := make([]byte, 0, listFixedSize+1+len(l.Username)+1+len(l.Host)+1+len(l.Entries)*listEntrySize)
	b = append(b, quietly.VersionByteV2)
	b = append(b, aikAlg...)
	b = append(b, l.UserID[:]...)
	b = binary.BigEndian.AppendUint32(b, l.Version)
	b = binary.BigEndian.AppendUint64(b, l.IssuedAt)
	b = binary.BigEndian.AppendUint16(b, l.NextDeviceID)
	b = append(b, byte(len(l.Username)))
	b = append(b, l.Username...)
	b = append(b, byte(len(l.Host)))
	b = append(b, l.Host...)
	b = append(b, byte(len(l.Entries)))
	for _, e := range l.Entries {
		b = binary.BigEndian.AppendUint16(b, e.DeviceID)
		if e.Primary {
			b = append(b, 0x01)
		} else {
			b = append(b, 0x00)
		}
		b = binary.BigEndian.AppendUint16(b, e.Suite)
		b = append(b, e.RecordHash[:]...)
	}
	return b, nil
}

// ParseList parses a list without checking its signature. Use VerifyList for
// anything that came from outside.
func ParseList(b []byte) (*List, error) {
	bad := malformed("malformed device list")
	if len(b) < listFixedSize+1 || b[0] != quietly.VersionByteV2 || b[1] != aikAlg[0] || b[2] != aikAlg[1] {
		return nil, bad
	}
	l := &List{
		Version:      binary.BigEndian.Uint32(b[19:]),
		IssuedAt:     binary.BigEndian.Uint64(b[23:]),
		NextDeviceID: binary.BigEndian.Uint16(b[31:]),
	}
	copy(l.UserID[:], b[3:])
	rest := b[listFixedSize:]
	var ok bool
	if l.Username, rest, ok = cutString(rest); !ok {
		return nil, bad
	}
	if l.Host, rest, ok = cutString(rest); !ok || len(rest) < 1 {
		return nil, bad
	}
	n := int(rest[0])
	rest = rest[1:]
	if n > MaxListEntries || len(rest) != n*listEntrySize {
		return nil, bad
	}
	l.Entries = make([]ListEntry, n)
	for i := range l.Entries {
		e, raw := &l.Entries[i], rest[i*listEntrySize:]
		e.DeviceID = binary.BigEndian.Uint16(raw)
		switch raw[2] {
		case 0x00:
		case 0x01:
			e.Primary = true
		default:
			return nil, bad
		}
		e.Suite = binary.BigEndian.Uint16(raw[3:])
		copy(e.RecordHash[:], raw[5:])
	}
	if err := l.validate(); err != nil {
		return nil, err
	}
	return l, nil
}

// cutString splits a length byte and that many bytes off b.
func cutString(b []byte) (s string, rest []byte, ok bool) {
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return "", nil, false
	}
	return string(b[1 : 1+int(b[0])]), b[1+int(b[0]):], true
}

// SignList encodes a list and signs it with the account key.
func SignList(aik *cryptocore.CompositePrivateKey, l *List) (list, sig []byte, err error) {
	if list, err = l.Encode(); err != nil {
		return nil, nil, err
	}
	if sig, err = aik.Sign(quietly.DomainV2DeviceList, list); err != nil {
		return nil, nil, err
	}
	return list, sig, nil
}

// VerifyList checks the signature of a list under aikPub and parses it. The
// caller still has to know that aikPub is the right key (VerifyKeyChain).
func VerifyList(aikPub, list, sig []byte) (*List, error) {
	if err := verify(aikPub, quietly.DomainV2DeviceList, list, sig); err != nil {
		return nil, err
	}
	return ParseList(list)
}

// Primary returns the id of the primary device.
func (l *List) Primary() uint16 {
	for _, e := range l.Entries {
		if e.Primary {
			return e.DeviceID
		}
	}
	return 0
}

// Has reports whether the device is in the list.
func (l *List) Has(deviceID uint16) bool {
	for _, e := range l.Entries {
		if e.DeviceID == deviceID {
			return true
		}
	}
	return false
}

// CheckNext checks that next may replace l on the server (§3.3). Both are lists
// under one account key; after a reset nothing but the names is compared. The
// version may jump by any amount: whoever restores does not know the newest one,
// and a server that was set back has lost some. It does not check any signature.
func (l *List) CheckNext(next *List) error {
	if err := l.CheckUpdate(next, nil); err != nil {
		return err
	}
	if next.NextDeviceID < l.NextDeviceID {
		return malformed("next_device_id decreased")
	}
	for _, e := range next.Entries {
		if e.DeviceID < l.NextDeviceID && !l.Has(e.DeviceID) {
			return malformed("device id %d was used before", e.DeviceID)
		}
	}
	return nil
}

// CheckUpdate checks that next is a newer list than l as a contact's client sees
// it (§3.3): the names do not change, a device keeps its record and does not go
// back to a lower suite (§15), and no device comes back that this client has
// seen removed under the same account key. Unlike the server, a contact does
// not refuse other numbers: after the server was set back, an honest restore
// can look odd.
func (l *List) CheckUpdate(next *List, removed []uint16) error {
	if err := l.checkNames(next); err != nil {
		return err
	}
	if next.Version <= l.Version {
		return ErrListOlder
	}
	for _, e := range next.Entries {
		if slices.Contains(removed, e.DeviceID) {
			return malformed("device %d was removed before", e.DeviceID)
		}
		for _, old := range l.Entries {
			if old.DeviceID == e.DeviceID && old.Suite == e.Suite && old.RecordHash != e.RecordHash {
				return malformed("the record of device %d changed", e.DeviceID)
			}
		}
		if next.suite(e.DeviceID) < l.suite(e.DeviceID) {
			return malformed("device %d went back to a lower suite", e.DeviceID)
		}
	}
	return nil
}

// checkNames holds between any two lists of one account, across a reset too.
func (l *List) checkNames(next *List) error {
	if next.UserID != l.UserID || next.Username != l.Username || next.Host != l.Host {
		return malformed("device list belongs to another account")
	}
	return nil
}

// suite is the highest suite of a device, 0 if it is not in the list.
func (l *List) suite(deviceID uint16) uint16 {
	var s uint16
	for _, e := range l.Entries {
		if e.DeviceID == deviceID {
			s = max(s, e.Suite)
		}
	}
	return s
}

// Removed returns the devices of l that are no longer in next. A client deletes
// everything it keeps for them and refuses what they send later (§3.3).
func (l *List) Removed(next *List) []uint16 {
	var out []uint16
	for i, e := range l.Entries {
		if (i == 0 || l.Entries[i-1].DeviceID != e.DeviceID) && !next.Has(e.DeviceID) {
			out = append(out, e.DeviceID)
		}
	}
	return out
}

// ListHash is the SHA-256 of an encoded list: what a contact pins next to the
// version, and H(new list) in a reset.
func ListHash(list []byte) [32]byte { return sha256.Sum256(list) }

// ListRef is the value of dl and pl in a message (§9.1): the version and the
// first 8 bytes of the list's hash, such as "3:Ab12Cd34Ef0".
func ListRef(version uint32, hash [32]byte) string {
	return strconv.FormatUint(uint64(version), 10) + ":" + base64.RawURLEncoding.EncodeToString(hash[:8])
}

// ValidUsername reports whether s is a username: 3 to 32 of a-z, 0-9 and _.
func ValidUsername(s string) bool {
	if len(s) < 3 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// ValidHost reports whether s can be a server name in a list or a request
// signature: a lower-case DNS name or address, with a port if it is not 443.
func ValidHost(s string) bool {
	if len(s) < 1 || len(s) > 255 || strings.HasSuffix(s, ":443") {
		return false // one server has one spelling
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != ':' && c != '[' && c != ']' {
			return false
		}
	}
	return true
}
