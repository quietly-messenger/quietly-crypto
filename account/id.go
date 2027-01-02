package account

import (
	"encoding/binary"
	"encoding/hex"
	"strings"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// UserID identifies an account. It is derived from the first account key, so a
// server cannot put another key behind a known id.
type UserID [16]byte

// DeriveUserID computes the user id of the account whose first key is aikPub
// (§3.1).
func DeriveUserID(aikPub []byte) (UserID, error) {
	if err := cryptocore.CheckCompositePublicKey(aikPub); err != nil {
		return UserID{}, err
	}
	h := cryptocore.LabelHash(quietly.DomainV2UserID, aikAlg, aikPub)
	var id UserID
	copy(id[:], h[:])
	id[6] = id[6]&0x0f | 0x80 // version 8
	id[8] = id[8]&0x3f | 0x80 // RFC 9562 variant
	return id, nil
}

// String returns the canonical hyphenated form.
func (id UserID) String() string {
	h := hex.EncodeToString(id[:])
	return strings.Join([]string{h[:8], h[8:12], h[12:16], h[16:20], h[20:]}, "-")
}

// ParseUserID parses the canonical form: lower-case, hyphenated, version 8.
func ParseUserID(s string) (UserID, error) {
	var id UserID
	if len(s) != 36 {
		return id, malformed("user id must be 36 characters")
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != len(id) {
		return id, malformed("invalid user id")
	}
	copy(id[:], b)
	if id.String() != s || !id.valid() {
		return UserID{}, malformed("invalid user id")
	}
	return id, nil
}

func (id UserID) valid() bool { return id[6]>>4 == 8 && id[8]>>6 == 2 }

// Fingerprint is aik_fp of §3.4. It stands for an account and its current key
// in the safety number and in every device identity.
type Fingerprint [32]byte

// AccountFingerprint computes aik_fp.
func AccountFingerprint(id UserID, aikPub []byte) (Fingerprint, error) {
	if len(aikPub) != PublicKeySize {
		return Fingerprint{}, malformed("account key must be %d bytes", PublicKeySize)
	}
	return cryptocore.LabelHash(quietly.DomainV2AccountKey, aikAlg, id[:], aikPub), nil
}

// DeviceIdent is device_ident of §3.4: the account, its key, the device id and
// everything in the device record, in 32 bytes.
type DeviceIdent [32]byte

// NewDeviceIdent computes device_ident.
func NewDeviceIdent(fp Fingerprint, deviceID uint16, recordHash [32]byte) DeviceIdent {
	return cryptocore.LabelHash(quietly.DomainV2DeviceIdentity, fp[:], binary.BigEndian.AppendUint16(nil, deviceID), recordHash[:])
}
