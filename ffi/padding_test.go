package main

import (
	"testing"

	"github.com/quietly-messenger/quietly-crypto/protocol"
)

// TestPadPayload covers the FFI glue: kind-dependent overheads, bucket landing,
// round-trip through Unpad, and the error paths (TASK-001). The C-facing
// wrappers are a thin copyIn/writeOut shell around padPayload and
// protocol.Unpad, both of which are exercised here.
func TestPadPayload(t *testing.T) {
	for kind, overhead := range map[int]int{0: protocol.NormalSealedOverhead, 1: protocol.InitialSealedOverhead} {
		payload := []byte("first contact is not metadata")

		padded, err := padPayload(payload, kind)
		if err != nil {
			t.Fatalf("kind=%d: %v", kind, err)
		}
		if got := overhead + len(padded); !inBuckets(got) {
			t.Fatalf("kind=%d: sealed length %d not in buckets", kind, got)
		}

		got, err := protocol.Unpad(padded)
		if err != nil {
			t.Fatalf("kind=%d unpad: %v", kind, err)
		}
		if string(got) != string(payload) {
			t.Fatalf("kind=%d: unpad mismatch %q", kind, got)
		}
	}
}

func TestPadPayloadErrors(t *testing.T) {
	if _, err := padPayload([]byte("x"), 2); err == nil {
		t.Fatal("unknown kind accepted")
	}
	// Declares 5 bytes with none present: hostile input must fail, not panic.
	if _, err := protocol.Unpad([]byte{0x00, 0x00, 0x00, 0x05}); err == nil {
		t.Fatal("hostile unpad input accepted")
	}
}

func inBuckets(n int) bool {
	for _, b := range protocol.PaddingBuckets {
		if n == b {
			return true
		}
	}
	return false
}
