package account

import (
	"bytes"
	"slices"

	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// The functions in this file are the consistency rules that the server applies
// to requests that create or change an account (§3.3, §3.5, §3.6, §13.3). They
// check what the request says about itself. Whether the request's own signature
// verifies, whether the stored version is still the current one, and everything
// about names and invites is up to the server, in its transaction.

// Registration is the identity part of a request that creates an account.
type Registration struct {
	Username string
	Host     string
	Key      []byte
	Record   []byte
	List     []byte
	ListSig  []byte
	Manifest []byte
	// ManifestSig and the HTTP request are signed by the DSK in Record.
	ManifestSig []byte
}

// VerifyRegistration checks a registration and returns its parts. The HTTP
// request still has to verify under the returned device's DSK.
func VerifyRegistration(r *Registration) (*List, *Device, *Manifest, error) {
	id, err := DeriveUserID(r.Key)
	if err != nil {
		return nil, nil, nil, err
	}
	list, err := VerifyList(r.Key, r.List, r.ListSig)
	if err != nil {
		return nil, nil, nil, err
	}
	if list.UserID != id || list.Username != r.Username || list.Host != r.Host {
		return nil, nil, nil, malformed("device list belongs to another account")
	}
	if list.Version != 1 || list.NextDeviceID != 2 || len(list.Entries) != 1 || list.Entries[0].DeviceID != 1 {
		return nil, nil, nil, malformed("the first device list must have version 1 and only device 1")
	}
	dev, err := list.Device(r.Key, r.Record)
	if err != nil {
		return nil, nil, nil, err
	}
	m, err := VerifyManifest(dev, r.Manifest, r.ManifestSig)
	if err != nil {
		return nil, nil, nil, err
	}
	return list, dev, m, nil
}

// VerifyNextList checks a list that replaces current, signed by the same
// account key, together with the records of the devices it adds: one record for
// each new device, and no others. Its version may be up to MaxListJump higher.
// It serves PUT /v2/device-list, where the request must come from the primary
// device of current; VerifyRestore is for POST /v2/account/restore.
func VerifyNextList(aikPub []byte, current *List, list, sig []byte, newRecords [][]byte) (*List, []*Device, error) {
	next, err := VerifyList(aikPub, list, sig)
	if err != nil {
		return nil, nil, err
	}
	if err := current.CheckUpdate(next); err != nil {
		return nil, nil, err
	}
	added, err := addedDevices(aikPub, current, next, newRecords)
	if err != nil {
		return nil, nil, err
	}
	return next, added, nil
}

func addedDevices(aikPub []byte, current, next *List, records [][]byte) ([]*Device, error) {
	var out []*Device
	for _, rec := range records {
		d, err := next.Device(aikPub, rec)
		if err != nil {
			return nil, err
		}
		if current.Has(d.DeviceID) {
			return nil, malformed("device %d is not new", d.DeviceID)
		}
		for _, o := range out {
			if o.DeviceID == d.DeviceID {
				return nil, malformed("device %d appears twice", d.DeviceID)
			}
		}
		out = append(out, d)
	}
	n := 0
	for _, e := range next.Entries {
		if e.Suite != quietly.SuiteV2 {
			return nil, ErrSuite
		}
		if !current.Has(e.DeviceID) {
			n++
		}
	}
	if n != len(out) {
		return nil, malformed("%d new devices but %d records", n, len(out))
	}
	return out, nil
}

// VerifyRestore is VerifyNextList for a restore with the recovery code (§3.5):
// in addition, device becomes the primary and the old primary is gone.
//
// The list may add more devices than the one that asks. After a server was set
// back to a backup, the primary sends its current list again in this way, and
// that list can name devices that were linked since then (§14.2). So look for
// the one that asks by its id: the new devices come in the order of their
// records, and a linked computer that restores is among them only if the server
// has lost it.
func VerifyRestore(aikPub []byte, current *List, list, sig []byte, newRecords [][]byte, device uint16) (*List, []*Device, error) {
	next, added, err := VerifyNextList(aikPub, current, list, sig, newRecords)
	if err != nil {
		return nil, nil, err
	}
	if next.Primary() != device || next.Has(current.Primary()) {
		return nil, nil, malformed("a restore must replace the primary device with the one that asks")
	}
	return next, added, nil
}

// VerifyReset checks an identity reset (§3.6): the old key signed the change to
// newKey and to exactly this list, the new key signed the list, and the list
// contains only one device, which is new.
//
// chain are all earlier resets of the account. Clients refuse a chain with a
// repeated key or with more than MaxResets statements, and statements are kept
// for good, so storing such a reset would make the account unusable.
func VerifyReset(chain []SignedReset, oldKey, newKey []byte, current *List, reset *SignedReset, list, listSig, record []byte) (*List, *Device, error) {
	r, err := reset.Verify()
	if err != nil {
		return nil, nil, err
	}
	if r.UserID != current.UserID || !bytes.Equal(r.OldKey, oldKey) || !bytes.Equal(r.NewKey, newKey) || r.ListHash != ListHash(list) {
		return nil, nil, malformed("the reset statement is about something else")
	}
	if err := VerifyKeyChain(current.UserID, nil, newKey, append(slices.Clone(chain), *reset)); err != nil {
		return nil, nil, err
	}
	next, added, err := VerifyNextList(newKey, current, list, listSig, [][]byte{record})
	if err != nil {
		return nil, nil, err
	}
	if len(next.Entries) != 1 {
		return nil, nil, malformed("a reset leaves only the new device")
	}
	return next, added[0], nil
}
