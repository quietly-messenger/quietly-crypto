package protocol

import (
	"testing"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

// Fuzz the wire decoders: the invariant is that no input panics or reads out
// of bounds. These are the hand-rolled byte parsers, so they are the highest-
// value fuzz targets in the library.
func FuzzDecodeHeader(f *testing.F) {
	f.Add(make([]byte, HeaderSize))
	f.Add(make([]byte, 0))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = DecodeHeader(b)
	})
}

func FuzzDecodeNormalMessage(f *testing.F) {
	f.Add(make([]byte, NormalMessageHeaderSize+TagSize))
	f.Add([]byte{0x01, 0x02})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = DecodeNormalMessage(b)
	})
}

func FuzzDecodeInitialMessage(f *testing.F) {
	f.Add(make([]byte, InitialMessageHeaderSize+TagSize))
	f.Add([]byte{0x01, 0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = DecodeInitialMessage(b)
	})
}

func FuzzDecodeSealedPayload(f *testing.F) {
	f.Add(make([]byte, SealedPayloadPrefixSize))
	f.Add([]byte{0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = DecodeSealedPayload(b)
	})
}

func FuzzDecodeSealedBlob(f *testing.F) {
	f.Add(make([]byte, SealedBlobPrefixSize+TagSize))
	f.Add([]byte{0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = DecodeSealedBlob(b)
	})
}

// FuzzUnpad targets the padding framing decoder (TASK-001): no input may panic
// or read out of bounds, and hostile frames must fail closed.
func FuzzUnpad(f *testing.F) {
	f.Add([]byte{0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x00, 0x00, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o'})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00})
	f.Add(make([]byte, 0))
	f.Add(make([]byte, 340))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = Unpad(b)
	})
}

// FuzzSessionImport targets the session export parser (TASK-003 A3/A4): no
// input may panic, and any blob the importer accepts must be re-exportable —
// import may only accept states the exporter can produce.
func FuzzSessionImport(f *testing.F) {
	// A valid blob as a seed: a minimal session with no chains or skipped keys.
	seed := &Session{
		ad:      make([]byte, 128),
		rk:      make([]byte, X25519KeySize),
		dhs:     &cryptocore.PreKey{PublicKey: make([]byte, X25519KeySize), PrivateKey: make([]byte, X25519KeySize)},
		cks:     make([]byte, X25519KeySize),
		skipped: make(map[skippedKey][]byte),
	}
	valid, err := seed.Export()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte{sessionExportVersion})
	f.Add(make([]byte, 64))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ImportSession(b)
		if err != nil {
			return
		}
		if _, err := s.Export(); err != nil {
			t.Fatalf("imported session failed to re-export: %v", err)
		}
	})
}
