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
		return 0, errBusy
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

// close wipes what a stream holds. It waits for a call that is still running.
func (s *stream) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enc != nil {
		s.enc.Close()
	} else {
		s.dec.Close()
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

// attachmentUpdate frees the handle when it fails, because the stream is of no
// use then. Otherwise a few corrupt objects would use up all handles.
func attachmentUpdate(a *Args) ([][]byte, error) {
	if len(a.fields) != 2 || len(a.fields[0]) != 8 {
		return nil, errArgument
	}
	h := binary.BigEndian.Uint64(a.fields[0])
	s, data := a.stream(false), a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	out, err := s.update(data)
	if err != nil {
		streams.Lock()
		delete(streams.m, h)
		streams.Unlock()
		s.close()
		return nil, err
	}
	return [][]byte{out}, nil
}

func (s *stream) update(data []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enc != nil {
		return s.enc.Update(data)
	}
	return s.dec.Update(data)
}

// attachmentFinish ends a stream and frees its handle, whatever the result.
func attachmentFinish(a *Args) ([][]byte, error) {
	s := a.stream(true)
	if err := a.done(); err != nil {
		return nil, err
	}
	defer s.close()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enc != nil {
		rest, digest, err := s.enc.Finish()
		if err != nil {
			return nil, err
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
	var gone []*stream
	streams.Lock()
	for at, s := range streams.m {
		if at == h || h == 0 { // 0: the app locks
			gone = append(gone, s)
			delete(streams.m, at)
		}
	}
	streams.Unlock()
	for _, s := range gone {
		s.close()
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
