// Package capi is the C interface of protocol v2 without the C: every function
// that the shared library exports as quietly_v2_<name> is an entry of Ops, with
// bytes in and bytes out. Package ffi adds only the pointers.
//
// # Messages
//
// The input and the output of every function are a sequence of fields, each a
// u32 length followed by that many bytes. Numbers are big-endian in fields of
// exactly their size (u8 1, u16 2, u32 4, u64 8 bytes). A list is one field that
// contains fields. An optional value that is missing is an empty field. The
// number of fields is fixed for every function, and a field too many or too few
// is CodeArgument.
//
// # State
//
// Except for attachments, nothing is kept between two calls. A session goes in
// as the stored blob and comes out as a new one, so the client can write it in
// the same database transaction as the message. If a call fails, for whatever
// reason, the old blob is still the right one.
package capi

import (
	"encoding/binary"
	"errors"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/attachment"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/link"
	"github.com/quietly-messenger/quietly-crypto/pow"
	"github.com/quietly-messenger/quietly-crypto/session"
)

// Return codes.
const (
	CodeOK       = 0
	CodeArgument = -1 // the caller passed something malformed; a bug
	CodeBuffer   = -2 // the output buffer is too small; *outLen is the size needed, nothing happened
	CodeInternal = -3 // must not happen

	// Answers of a server, or structures signed by another device.
	CodeRefused       = -10 // malformed or inconsistent
	CodeSignature     = -11 // a signature does not verify
	CodeKeyChain      = -12 // the account key does not belong to the user id or the pinned key
	CodeListOlder     = -13 // device list older than the pinned one
	CodeListFork      = -14 // two different device lists with one version
	CodeNumbers       = -19 // list version or device ids are used up: a reset is needed
	CodeManifestOlder = -16 // prekey manifest older than one seen before
	CodeManifestTime  = -17 // prekey manifest too old or from the future
	CodeSuite         = -18 // unknown suite, a newer version is needed

	// Messages.
	CodeNotForUs      = -20 // sealed blob does not open: drop and acknowledge
	CodeDecrypt       = -21 // does not decrypt in this session: counts as broken (§5.6)
	CodeDuplicate     = -22 // already decrypted: acknowledge, do not count
	CodeKeyDropped    = -23 // too late, key no longer stored: counts
	CodeOutOfReach    = -24 // too far ahead: start a new session
	CodeWrongSession  = -25 // envelope and session do not belong together
	CodeWrongIdentity = -26 // first message from another device identity (§5.3)
	CodeUnanswered    = -27 // nobody answered in 24 hours: start a new session
	CodeTooLong       = -28 // content does not fit into a message
	CodeReceiveOnly   = -34 // this session must not send: start a new session
	CodeState         = -29 // something the client stored is damaged

	// Attachments.
	CodeCorrupt  = -30 // the object is not the one the pointer describes
	CodeTooLarge = -31 // the file is too large
	CodeLength   = -32 // the file has another length than announced
	CodeBusy     = -33 // maxStreams attachments are open

	// Codes and proof of work.
	CodeTyping = -40 // a typed code has an error
	CodeWork   = -41 // the difficulty is out of range or no solution was found

	// Linking.
	CodeOtherServer = -50 // the link code is for another server
	CodeUsed        = -51 // a step taken twice or too early: cancel the linking
)

var codes = []struct {
	err  error
	code int
}{
	{errArgument, CodeArgument},
	{errTyping, CodeTyping},
	{errState, CodeState},
	{link.ErrState, CodeState},
	{link.ErrUsed, CodeUsed},
	{link.ErrOtherServer, CodeOtherServer},
	{errBusy, CodeBusy},
	{account.ErrPinned, CodeState},
	{session.ErrReceiveOnly, CodeReceiveOnly},
	{attachment.ErrLength, CodeLength},
	{account.ErrSignature, CodeSignature},
	{account.ErrSuite, CodeSuite},
	{account.ErrKeyChain, CodeKeyChain},
	{account.ErrListOlder, CodeListOlder},
	{account.ErrListFork, CodeListFork},
	{account.ErrNumbers, CodeNumbers},
	{account.ErrManifestOlder, CodeManifestOlder},
	{account.ErrManifestTime, CodeManifestTime},
	{session.ErrNotForUs, CodeNotForUs},
	{session.ErrDecrypt, CodeDecrypt},
	{session.ErrDuplicate, CodeDuplicate},
	{session.ErrKeyDropped, CodeKeyDropped},
	{session.ErrOutOfReach, CodeOutOfReach},
	{session.ErrWrongSession, CodeWrongSession},
	{session.ErrWrongIdentity, CodeWrongIdentity},
	{session.ErrUnanswered, CodeUnanswered},
	{session.ErrTooLong, CodeTooLong},
	{attachment.ErrCorrupt, CodeCorrupt},
	{attachment.ErrTooLarge, CodeTooLarge},
	{pow.ErrDifficulty, CodeWork},
	{pow.ErrNotFound, CodeWork},
}

var (
	errArgument = errors.New("capi: malformed argument")
	errTyping   = errors.New("capi: typing error in a code")
	errState    = errors.New("capi: damaged state")
	errBusy     = errors.New("capi: too many open attachments")
)

func codeOf(err error) int {
	if err == nil {
		return CodeOK
	}
	for _, c := range codes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	return CodeRefused
}

// MaxInput bounds the input of one call.
const MaxInput = 8 << 20

// Op is one function: it reads its fields from a and returns the fields of the
// result.
type Op func(a *Args) ([][]byte, error)

// Call runs one function of Ops and returns at most outCap bytes. It wipes in,
// which the caller must own. With CodeBuffer, need is the capacity that is
// enough and nothing has happened: functions that change something outside their
// result check the capacity before they start.
func Call(name string, in []byte, outCap int) (out []byte, need, code int) {
	out, code = call(name, in, outCap)
	if code == CodeBuffer {
		return nil, int(binary.BigEndian.Uint32(out)), code
	}
	if len(out) > outCap {
		cryptocore.Wipe(out)
		return nil, len(out), CodeBuffer
	}
	return out, len(out), code
}

func call(name string, in []byte, outCap int) (out []byte, code int) {
	defer cryptocore.Wipe(in)
	defer func() {
		if recover() != nil {
			out, code = nil, CodeInternal
		}
	}()
	op, ok := Ops[name]
	if !ok || len(in) > MaxInput {
		return nil, CodeArgument
	}
	a := &Args{}
	defer a.wipe()
	if a.fields, ok = Unpack(in); !ok {
		return nil, CodeArgument
	}
	if room, ok := rooms[name]; ok {
		if n := room(a.fields); n > outCap {
			return u32(uint32(n)), CodeBuffer
		}
	}
	fields, err := op(a)
	// An op that stopped early on a bad field reports that field and not what
	// followed from it.
	if a.bad {
		return nil, CodeArgument
	}
	if err != nil {
		return nil, codeOf(err)
	}
	defer func() {
		for _, f := range fields {
			cryptocore.Wipe(f)
		}
	}()
	return Pack(fields...), CodeOK
}

// Pack joins fields.
func Pack(fields ...[]byte) []byte {
	n := 0
	for _, f := range fields {
		n += 4 + len(f)
	}
	b := make([]byte, 0, n)
	for _, f := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

// Unpack splits fields. They are slices of b.
func Unpack(b []byte) ([][]byte, bool) {
	var out [][]byte
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, false
		}
		n := uint64(binary.BigEndian.Uint32(b))
		if n > uint64(len(b)-4) {
			return nil, false
		}
		out = append(out, b[4:4+n:4+n])
		b = b[4+n:]
	}
	return out, true
}

// Args hands out the input fields in order. After the first bad field, every
// further read gives a zero value, and the call ends with CodeArgument.
type Args struct {
	fields [][]byte
	bad    bool
	broken bool                  // a stored value is damaged
	keys   []interface{ Wipe() } // parsed from the input, wiped after the call
}

func (a *Args) wipe() {
	for _, k := range a.keys {
		k.Wipe()
	}
}

// Bytes returns the next field as it is.
func (a *Args) Bytes() []byte {
	if a.bad || len(a.fields) == 0 {
		a.bad = true
		return nil
	}
	f := a.fields[0]
	a.fields = a.fields[1:]
	return f
}

// Optional returns nil for an empty field.
func (a *Args) Optional() []byte {
	if f := a.Bytes(); len(f) > 0 {
		return f
	}
	return nil
}

// Fixed returns the next field, which must have exactly n bytes.
func (a *Args) Fixed(n int) []byte {
	if f := a.Bytes(); len(f) == n {
		return f
	}
	a.bad = true
	return make([]byte, n)
}

func (a *Args) u8() byte           { return a.Fixed(1)[0] }
func (a *Args) u16() uint16        { return binary.BigEndian.Uint16(a.Fixed(2)) }
func (a *Args) u32() uint32        { return binary.BigEndian.Uint32(a.Fixed(4)) }
func (a *Args) u64() uint64        { return binary.BigEndian.Uint64(a.Fixed(8)) }
func (a *Args) string() string     { return string(a.Bytes()) }
func (a *Args) hash() [32]byte     { return [32]byte(a.Fixed(32)) }
func (a *Args) bool() bool         { return a.flag(a.u8()) }
func (a *Args) id() account.UserID { return account.UserID(a.Fixed(16)) }

func (a *Args) flag(b byte) bool {
	if b > 1 {
		a.bad = true
	}
	return b == 1
}

// List returns the fields inside the next field.
func (a *Args) List() [][]byte {
	out, ok := Unpack(a.Bytes())
	if !ok {
		a.bad = true
	}
	return out
}

// records reads a list whose items have n fields each.
func (a *Args) records(n int, read func(*Args)) {
	for _, item := range a.List() {
		fields, ok := Unpack(item)
		if !ok || len(fields) != n {
			a.bad = true
			return
		}
		sub := &Args{fields: fields}
		read(sub)
		a.bad = a.bad || sub.bad
	}
}

// done ends reading: it reports an error if a field was bad or is left over.
// Every op calls it before it does anything.
func (a *Args) done() error {
	if len(a.fields) != 0 {
		a.bad = true
	}
	if a.bad {
		return errArgument
	}
	if a.broken {
		return errState
	}
	return nil
}

func u8(v byte) []byte    { return []byte{v} }
func u16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func u64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
func flag(v bool) []byte {
	if v {
		return []byte{1}
	}
	return []byte{0}
}

func ids(v []uint16) []byte {
	var out [][]byte
	for _, id := range v {
		out = append(out, u16(id))
	}
	return Pack(out...)
}
