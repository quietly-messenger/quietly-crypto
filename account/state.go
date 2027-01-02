package account

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"slices"
)

// State is the account as one side knows it: the current key, all reset
// statements from the first key on, and the current list. Everything in it is
// public. Every own device keeps one (§14.2).
type State struct {
	UserID  UserID
	Key     []byte
	Resets  []SignedReset
	List    []byte
	ListSig []byte
}

// Standing says how the server's state of the own account relates to the one
// that this device keeps.
type Standing int

const (
	StandingSame Standing = iota
	// StandingNewer: the server knows a later list or reset.
	StandingNewer
	// StandingOlder: the server was set back. Erase nothing, ask nothing, and
	// let the primary repair it.
	StandingOlder
	// StandingParted: two resets of one key. Somebody else has used an earlier
	// account key. Keep the own key and warn.
	StandingParted
)

func (s *State) verify() (*List, error) {
	if err := VerifyKeyChain(s.UserID, nil, s.Key, s.Resets); err != nil {
		return nil, err
	}
	l, err := VerifyList(s.Key, s.List, s.ListSig)
	if err != nil {
		return nil, err
	}
	if l.UserID != s.UserID {
		return nil, malformed("device list belongs to another account")
	}
	return l, nil
}

// Compare compares the own state with the server's (§3.3): the one with more
// resets is newer, and under the same key the one with the higher list version.
// missing are the reset statements that the server lacks, which a repair sends
// along. Both states are verified. ErrPinned means that the own one is damaged,
// every other error that the server's answer is false.
func (s *State) Compare(server *State) (standing Standing, missing []SignedReset, err error) {
	own, err := s.verify()
	if err != nil {
		return 0, nil, ErrPinned
	}
	theirs, err := (&State{s.UserID, server.Key, server.Resets, server.List, server.ListSig}).verify()
	if err != nil {
		return 0, nil, err
	}
	if err := own.checkNames(theirs); err != nil {
		return 0, nil, err
	}
	// Both chains begin with the first key, which gives the user id. So they
	// are the same as far as the keys are, whatever the signatures look like.
	for i := range min(len(s.Resets), len(server.Resets)) {
		a, err := ParseReset(s.Resets[i].Statement)
		if err != nil {
			return 0, nil, err
		}
		b, err := ParseReset(server.Resets[i].Statement)
		if err != nil {
			return 0, nil, err
		}
		if !bytes.Equal(a.NewKey, b.NewKey) {
			return StandingParted, nil, nil
		}
	}
	switch {
	case len(s.Resets) > len(server.Resets):
		return StandingOlder, s.Resets[len(server.Resets):], nil
	case len(s.Resets) < len(server.Resets):
		return StandingNewer, nil, nil
	case own.Version > theirs.Version:
		return StandingOlder, nil, nil
	case own.Version < theirs.Version:
		return StandingNewer, nil, nil
	case !bytes.Equal(s.List, server.List):
		return 0, nil, ErrListFork
	}
	return StandingSame, nil, nil
}

// Change says why a new list is made.
type Change int

const (
	// ChangeOrdinary: the primary adds, removes or refreshes.
	ChangeOrdinary Change = iota
	// ChangeRestore: another device becomes the primary (§3.5).
	ChangeRestore
	// ChangeReset: a new account key (§3.6).
	ChangeReset
)

// Limits of §3.5. Honest accounts never come near them.
const (
	maxListVersion  = 1 << 31
	maxNextDeviceID = 60000
	stepMin         = 100
	stepMax         = 199
)

// usedUp reports whether the next step could pass the limit for device ids.
func (l *List) usedUp() bool { return int(l.NextDeviceID)+stepMax > maxNextDeviceID }

func randomStep() (uint16, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(stepMax-stepMin+1))
	if err != nil {
		return 0, err
	}
	return stepMin + uint16(n.Int64()), nil
}

// NewDeviceID returns the id for a new device in the list after l. Whoever
// restores or resets cannot know whether l is the newest list, so the id is some
// way ahead. seen are ids that this client has seen in any other list; only a
// reset uses them, when the numbers are used up.
func (l *List) NewDeviceID(c Change, seen []uint16) (uint16, error) {
	switch {
	case c == ChangeOrdinary:
		if l.NextDeviceID == 0xffff {
			return 0, ErrNumbers
		}
		return l.NextDeviceID, nil
	case !l.usedUp():
		step, err := randomStep()
		return l.NextDeviceID + step - 1, err
	case c == ChangeReset:
		id := uint16(1)
		for l.Has(id) || slices.Contains(seen, id) {
			if id++; id == 0xffff {
				return 0, ErrNumbers
			}
		}
		return id, nil
	}
	return 0, ErrNumbers
}

// NextNumbers returns version and next_device_id of the list after l. device is
// the new device, 0 if there is none, and its id must come from NewDeviceID.
func (l *List) NextNumbers(c Change, nowMS uint64, device uint16) (version uint32, next uint16, err error) {
	v := uint64(l.Version) + 1
	if c == ChangeOrdinary {
		if v > 1<<32-1 || device == 0xffff {
			return 0, 0, ErrNumbers
		}
		if device == 0 {
			return uint32(v), l.NextDeviceID, nil
		}
		if device != l.NextDeviceID {
			return 0, 0, malformed("device %d is not the next one", device)
		}
		return uint32(v), device + 1, nil
	}
	minutes := nowMS / 60000
	if c == ChangeReset {
		v = minutes // nobody compares it with the old key's list
	}
	if minutes == 0 || minutes > maxListVersion {
		return 0, 0, malformed("the clock is wrong")
	}
	if v = max(v, minutes); v > maxListVersion {
		return 0, 0, ErrNumbers
	}
	if l.usedUp() {
		if c != ChangeReset {
			return 0, 0, ErrNumbers
		}
		if device == 0 || device == 0xffff || l.Has(device) {
			return 0, 0, malformed("device %d is not new", device)
		}
		return uint32(v), device + 1, nil
	}
	if device == 0 {
		step, err := randomStep()
		return uint32(v), l.NextDeviceID + step, err
	}
	if step := int(device) + 1 - int(l.NextDeviceID); step < stepMin || step > stepMax {
		return 0, 0, malformed("device %d is not %d to %d ahead", device, stepMin, stepMax)
	}
	return uint32(v), device + 1, nil
}
