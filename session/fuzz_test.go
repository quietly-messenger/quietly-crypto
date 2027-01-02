package session

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

// The fuzz targets use fixed keys: each worker process runs the setup again, and
// its inputs have to fit the same conversation.

// FuzzPayload feeds opened sealed payloads, which an authenticated contact could
// write freely, to everything that reads them.
func FuzzPayload(f *testing.F) {
	p := newPairWith(f, &testEntropy{seed: "fuzz"}, true)
	first := p.sealA("first")
	s, _, err := p.b.respond(p.a, first)
	if err != nil {
		f.Fatal(err)
	}
	p.sb = s
	payload := func(who *party, from *party, tag Tag, blob []byte) []byte {
		e := must(Open(who.self, blob))
		b := append([]byte{2}, from.self.UserID[:]...)
		b = append(b, 0, 1, 0)
		b = append(b, make([]byte, 16)...)
		b = append(b, e.Type)
		b = append(b, tag[:]...)
		b = append(b, u32(uint32(len(e.inner)))...)
		return append(b, e.inner...)
	}
	f.Add(payload(p.b, p.a, p.sa.tag, first))
	accept := p.sealB("accept")
	f.Add(payload(p.a, p.b, p.sa.tag, accept))
	p.expect(p.readA, accept, "accept")
	f.Add(payload(p.b, p.a, p.sa.tag, p.sealA("normal")))
	stored := p.sb.Export()

	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := parsePayload(p.b.self, b)
		if err != nil {
			return
		}
		s := must(Import(stored))
		if _, err := s.Open(p.b.self, e, now); err != nil && !bytes.Equal(s.Export(), stored) {
			t.Error("a failed message changed the session")
		}
		if info, err := e.Initial(); err == nil {
			_, _, _ = Respond(p.b.self, e, p.a.dev, p.b.prekeys(info), now)
		}
	})
}

// FuzzImport repairs the checksum, so that the fuzzer gets past it.
func FuzzImport(f *testing.F) {
	p := establishedWith(f, &testEntropy{seed: "fuzz"})
	p.sealB("lost")
	p.ba("x")
	blob := p.sealB("y")
	e := must(Open(p.a.self, blob))
	for _, s := range []*Session{p.sa, p.sb, must(initiate(p.ent, p.a.self, p.b.bundle(false), 1))} {
		b := s.Export()
		f.Add(b[:len(b)-sha256.Size])
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		sum := sha256.Sum256(b)
		b = append(bytes.Clone(b), sum[:]...)
		s, err := Import(b)
		if err != nil {
			return
		}
		if !bytes.Equal(s.Export(), b) {
			t.Fatal("not the same after a round trip")
		}
		for _, who := range []*party{p.a, p.b} {
			_, _ = s.Open(who.self, e, now)
			if _, err := s.seal(&testEntropy{seed: "z"}, who.self, []byte("z"), 0, now); err == nil {
				must(Import(s.Export()))
			}
		}
	})
}
