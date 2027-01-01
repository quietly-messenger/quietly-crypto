package capi

import (
	"encoding/binary"
	"sync"

	"github.com/quietly-messenger/quietly-crypto/attachment"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

// Attachments are the one thing that lives across calls, because a file is fed
// in pieces. A handle is a random number; 0 is never one.
//
// At most maxStreams are open. Opening more fails instead of closing an old one
// behind the client's back.
const maxStreams = 32

type stream struct {
	mu  sync.Mutex
	enc *attachment.Encryptor
	dec *attachment.Decryptor
}

var streams = struct {
	sync.Mutex
	m map[uint64]*stream
}{m: map[uint64]*stream{}}

// rooms gives the largest output of the functions that change a stream. Without
// it, a small buffer would lose a piece of a file.
var rooms = map[string]func(fields [][]byte) int{
	"attachment_encrypt": func([][]byte) int { return 4 + 8 + 4 + attachment.KeySize },
	"attachment_decrypt": func([][]byte) int { return 4 + 8 },
	"attachment_update": func(f [][]byte) int {
		if len(f) != 2 {
			return 0
		}
		// What was held back before, and a tag for each chunk.
		n := len(f[1]) + 2*(64<<10)
		return 4 + n + n/(64<<10)*16
	},
	"attachment_finish": func(f [][]byte) int {
		if len(f) != 1 || len(f[0]) != 8 {
			return 0
		}
		streams.Lock()
		s := streams.m[binary.BigEndian.Uint64(f[0])]
		streams.Unlock()
		if s == nil {
			return 0
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.enc == nil {
			return 4 + 4
		}
		return 4 + s.enc.Rest() + 4 + attachment.DigestSize
	},
}

func addStream(s *stream) (uint64, error) {
	streams.Lock()
	defer streams.Unlock()
	if len(streams.m) >= maxStreams {
		return 0, errArgument
	}
	for {
		var b [8]byte
		if err := cryptocore.RandomBytes(b[:]); err != nil {
			return 0, err
		}
		h := binary.BigEndian.Uint64(b[:])
		if h != 0 && streams.m[h] == nil {
			streams.m[h] = s
			return h, nil
		}
	}
}

func (a *Args) stream(remove bool) *stream {
	h := a.u64()
	streams.Lock()
	defer streams.Unlock()
	s := streams.m[h]
	if s == nil {
		a.bad = true
	}
	if remove {
		delete(streams.m, h)
	}
	return s
}

func attachmentEncrypt(a *Args) ([][]byte, error) {
	size := a.u64()
	if err := a.done(); err != nil {
		return nil, err
	}
	if size > attachment.MaxObjectSize {
		return nil, attachment.ErrTooLarge
	}
	e, key, err := attachment.NewEncryptor(int64(size))
	if err != nil {
		return nil, err
	}
	h, err := addStream(&stream{enc: e})
	return [][]byte{u64(h), key}, err
}

func attachmentDecrypt(a *Args) ([][]byte, error) {
	key, digest, size := a.Fixed(attachment.KeySize), a.Fixed(attachment.DigestSize), a.u64()
	if err := a.done(); err != nil {
		return nil, err
	}
	if size > attachment.MaxObjectSize {
		return nil, attachment.ErrTooLarge
	}
	d, err := attachment.NewDecryptor(key, digest, int64(size))
	if err != nil {
		return nil, err
	}
	h, err := addStream(&stream{dec: d})
	return [][]byte{u64(h)}, err
}

func attachmentUpdate(a *Args) ([][]byte, error) {
	s, data := a.stream(false), a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enc != nil {
		out, err := s.enc.Update(data)
		if err != nil {
			return nil, errArgument // more bytes than announced
		}
		return [][]byte{out}, nil
	}
	out, err := s.dec.Update(data)
	return [][]byte{out}, err
}

// attachmentFinish ends a stream and frees its handle, whatever the result.
func attachmentFinish(a *Args) ([][]byte, error) {
	s := a.stream(true)
	if err := a.done(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enc != nil {
		rest, digest, err := s.enc.Finish()
		if err != nil {
			return nil, errArgument // fewer bytes than announced
		}
		return [][]byte{rest, digest}, nil
	}
	if s.dec.Finish() != nil {
		return nil, attachment.ErrCorrupt
	}
	return [][]byte{nil, nil}, nil
}

func attachmentFree(a *Args) ([][]byte, error) {
	h := a.u64()
	if err := a.done(); err != nil {
		return nil, err
	}
	streams.Lock()
	defer streams.Unlock()
	if h == 0 {
		clear(streams.m) // the app locks
	} else {
		delete(streams.m, h)
	}
	return nil, nil
}

func attachmentSize(a *Args) ([][]byte, error) {
	size := a.u64()
	if err := a.done(); err != nil {
		return nil, err
	}
	if size > attachment.MaxObjectSize {
		return nil, attachment.ErrTooLarge
	}
	n, err := attachment.ObjectSize(int64(size))
	return [][]byte{u64(uint64(n))}, err
}
