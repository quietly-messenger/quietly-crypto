package account

import (
	"encoding/binary"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// RecordSize is the size of a device record (§3.2).
const RecordSize = 1 + 2 + 16 + 2 + 8 + PublicKeySize + cryptocore.Hybrid768PublicSize

// Record is a device record: the public keys of one device.
type Record struct {
	UserID    UserID
	DeviceID  uint16 // 1 for the first device, never reused
	CreatedAt uint64 // Unix ms
	DSK       []byte // device signing key
	IDK       *cryptocore.Hybrid768Public
}

// Encode returns the 3229-byte layout of §3.2.
func (r *Record) Encode() ([]byte, error) {
	if r.DeviceID == 0 {
		return nil, malformed("device id 0")
	}
	if len(r.DSK) != PublicKeySize || r.IDK == nil {
		return nil, malformed("device record without keys")
	}
	b := make([]byte, 0, RecordSize)
	b = append(b, quietly.VersionByteV2)
	b = binary.BigEndian.AppendUint16(b, quietly.SuiteV2)
	b = append(b, r.UserID[:]...)
	b = binary.BigEndian.AppendUint16(b, r.DeviceID)
	b = binary.BigEndian.AppendUint64(b, r.CreatedAt)
	b = append(b, r.DSK...)
	return append(b, r.IDK.Bytes()...), nil
}

// ParseRecord parses a device record and checks its keys. A record says nothing
// about whom it belongs to until its hash is found in a verified device list.
func ParseRecord(b []byte) (*Record, error) {
	if len(b) >= 3 && b[0] == quietly.VersionByteV2 && binary.BigEndian.Uint16(b[1:]) != quietly.SuiteV2 {
		return nil, ErrSuite
	}
	if len(b) != RecordSize || b[0] != quietly.VersionByteV2 {
		return nil, malformed("malformed device record")
	}
	r := &Record{
		DeviceID:  binary.BigEndian.Uint16(b[19:]),
		CreatedAt: binary.BigEndian.Uint64(b[21:]),
		DSK:       append([]byte(nil), b[29:2013]...),
	}
	copy(r.UserID[:], b[3:])
	if r.DeviceID == 0 {
		return nil, malformed("device id 0")
	}
	if err := cryptocore.CheckCompositePublicKey(r.DSK); err != nil {
		return nil, err
	}
	var err error
	if r.IDK, err = cryptocore.ParseHybrid768Public(b[2013:]); err != nil {
		return nil, err
	}
	return r, nil
}

// RecordHash is record_hash of §3.2.
func RecordHash(record []byte) [32]byte {
	return cryptocore.LabelHash(quietly.DomainV2DeviceRecord, record)
}

// DeviceKeysSize is the size of the private keys of a device.
const DeviceKeysSize = cryptocore.CompositeSeedSize + cryptocore.HybridPrivateSize

// DeviceKeys are the long-term private keys of one device: the signing key DSK
// and the identity KEM key IDK (§3).
type DeviceKeys struct {
	DSK *cryptocore.CompositePrivateKey
	IDK *cryptocore.Hybrid768Private
}

// GenerateDeviceKeys creates the keys of a new device.
func GenerateDeviceKeys() (*DeviceKeys, error) {
	dsk, err := cryptocore.GenerateCompositeKey()
	if err != nil {
		return nil, err
	}
	idk, err := cryptocore.GenerateHybrid768()
	if err != nil {
		return nil, err
	}
	return &DeviceKeys{DSK: dsk, IDK: idk}, nil
}

// NewDeviceKeys restores keys written by Bytes.
func NewDeviceKeys(b []byte) (*DeviceKeys, error) {
	if len(b) != DeviceKeysSize {
		return nil, malformed("device keys must be %d bytes, got %d", DeviceKeysSize, len(b))
	}
	dsk, err := cryptocore.NewCompositePrivateKey(b[:cryptocore.CompositeSeedSize])
	if err != nil {
		return nil, err
	}
	idk, err := cryptocore.NewHybrid768Private(b[cryptocore.CompositeSeedSize:])
	if err != nil {
		return nil, err
	}
	return &DeviceKeys{DSK: dsk, IDK: idk}, nil
}

// Bytes returns the private keys: the seed of DSK (64) || IDK (96). They belong
// in the client's encrypted database and nowhere else.
func (k *DeviceKeys) Bytes() []byte { return append(k.DSK.Seed(), k.IDK.Bytes()...) }

// Record builds and encodes the record of this device.
func (k *DeviceKeys) Record(id UserID, deviceID uint16, createdAt uint64) ([]byte, error) {
	r := Record{UserID: id, DeviceID: deviceID, CreatedAt: createdAt, DSK: k.DSK.PublicKey(), IDK: k.IDK.Public()}
	return r.Encode()
}

// Wipe overwrites the private keys as far as that is possible.
func (k *DeviceKeys) Wipe() {
	k.DSK.Wipe()
	k.IDK.Wipe()
}
