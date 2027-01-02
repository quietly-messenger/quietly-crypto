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
// each new device, and no others. It serves PUT /v2/device-list, where the
// request must come from the primary device of current.
func VerifyNextList(aikPub []byte, current *List, list, sig []byte, newRecords [][]byte) (*List, []*Device, error) {
	next, err := VerifyList(aikPub, list, sig)
	if err != nil {
		return nil, nil, err
	}
	if err := current.CheckNext(next); err != nil {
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

// Restore is POST /v2/account/restore: what the server has stored, and what the
// request brings (§3.5, §14.2).
type Restore struct {
	Chain   []SignedReset // all stored reset statements
	Key     []byte        // the stored account key
	Current *List         // the stored list
	Stored  [][]byte      // the stored records of the devices in Current

	// Resets are the statements that the server lacks, in order, the first one
	// signed by Key. Normally there are none. They are there when the server was
	// set back to a backup and the account was reset after it.
	Resets  []SignedReset
	List    []byte
	ListSig []byte
	// Records has the record of each device that the server does not know and no
	// others, and with Resets the records of all devices in List.
	Records [][]byte
}

// Restored is what the server stores after a restore.
type Restored struct {
	Key  []byte
	List *List
	// Signer is the primary device of List. The HTTP request must verify under
	// its DSK. Statements, lists and records are public, so without this check a
	// removed device could send an old list in which it still exists.
	Signer *Device
	// Added are the devices whose records came with the request.
	Added []*Device
	// KeyChanged is true if there were Resets. Then all devices of the old key go
	// with their queues, records and wake tokens, also those whose id is in List
	// again, and both tokens are taken as sent.
	KeyChanged bool
}

// VerifyRestore checks a restore. A repetition of a request whose key and list
// are the stored ones is a success that changes nothing; decide that first, but
// not before the request's signature verified under the stored primary device.
// The manifest in the request is not checked here: VerifyManifest.
func VerifyRestore(r *Restore) (*Restored, error) {
	out := &Restored{Key: r.Key, KeyChanged: len(r.Resets) > 0}
	if out.KeyChanged {
		// The chain is checked from the stored key on. That it is whole is
		// checked here, or keys from before could come back unnoticed.
		first, err := ParseReset(slices.Concat(r.Chain, r.Resets)[0].Statement)
		if err != nil {
			return nil, err
		}
		if id, err := DeriveUserID(first.OldKey); err != nil || id != r.Current.UserID {
			return nil, ErrKeyChain
		}
		var last *Reset
		for i := range r.Resets {
			s, err := ParseReset(r.Resets[i].Statement)
			if err != nil {
				return nil, err
			}
			if i == 0 && !bytes.Equal(s.OldKey, r.Key) {
				return nil, ErrKeyChain
			}
			last = s
		}
		out.Key = last.NewKey
		if err := VerifyKeyChain(r.Current.UserID, r.Key, out.Key, slices.Concat(r.Chain, r.Resets)); err != nil {
			return nil, err
		}
	}
	var err error
	if out.List, err = VerifyList(out.Key, r.List, r.ListSig); err != nil {
		return nil, err
	}
	// Under another key nothing is compared but the names, and every device
	// counts as new.
	known := r.Current
	if out.KeyChanged {
		if err := r.Current.checkNames(out.List); err != nil {
			return nil, err
		}
		known = &List{}
	} else {
		// Not CheckNext: after the server was set back, its list can be one that
		// the owner's devices never saw, with other ids and another primary. An
		// honest repair would then be refused for good.
		if err := r.Current.CheckUpdate(out.List); err != nil {
			return nil, err
		}
	}
	if out.Added, err = addedDevices(out.Key, known, out.List, r.Records); err != nil {
		return nil, err
	}
	for _, d := range out.Added {
		if d.Primary {
			out.Signer = d
		}
	}
	if out.Signer == nil {
		for _, rec := range r.Stored {
			if d, err := out.List.Device(out.Key, rec); err == nil && d.Primary {
				out.Signer = d
			}
		}
	}
	if out.Signer == nil {
		return nil, malformed("no record of the device that restores")
	}
	return out, nil
}

// VerifyReset checks an identity reset (§3.6): the old key signed the change to
// newKey and to exactly this list, the new key signed the list, and the list
// contains only one device. The HTTP request must verify under the DSK of the
// returned device. All devices of the old key go, also one with the same id.
//
// Version and device ids are not compared with the current list: somebody who
// had the old key may have used them up, and the reset is the way out. A
// repetition of the stored reset is a success that changes nothing; decide that
// first, but not before the request's signature verified. The manifest in the
// request is not checked here: VerifyManifest.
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
	next, err := VerifyList(newKey, list, listSig)
	if err != nil {
		return nil, nil, err
	}
	if err := current.checkNames(next); err != nil {
		return nil, nil, err
	}
	if len(next.Entries) != 1 {
		return nil, nil, malformed("a reset leaves only the new device")
	}
	added, err := addedDevices(newKey, &List{}, next, [][]byte{record})
	if err != nil {
		return nil, nil, err
	}
	return next, added[0], nil
}
