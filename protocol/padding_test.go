package protocol

import (
	"slices"
	"testing"
)

// TestSealedOverheadsMatchSpec locks the padding overhead constants to the
// sizes PROTOCOL.md documents (§16/§10): 172 B normal, 276 B initial. If a
// wire layout changes, this test must be updated deliberately.
func TestSealedOverheadsMatchSpec(t *testing.T) {
	if NormalSealedOverhead != 172 {
		t.Fatalf("NormalSealedOverhead = %d, want 172", NormalSealedOverhead)
	}
	if InitialSealedOverhead != 276 {
		t.Fatalf("InitialSealedOverhead = %d, want 276", InitialSealedOverhead)
	}
}

func TestPadToBucketTargetsExactBucket(t *testing.T) {
	overhead := NormalSealedOverhead
	for _, tc := range []struct {
		size      int
		paddedLen int // bucket - overhead
	}{
		{0, 340},    // 512 bucket
		{336, 340},  // 512 exact fit (336+172+4 = 512)
		{337, 852},  // 1024 bucket
		{848, 852},  // 1024 exact fit
		{849, 3924}, // 4096 bucket
		{3920, 3924},
		{16208, 16212},
		{65360, 65364}, // 65536 exact fit
	} {
		p, err := PadToBucket(make([]byte, tc.size), overhead, PaddingBuckets)
		if err != nil {
			t.Fatalf("PadToBucket(%d): %v", tc.size, err)
		}
		if len(p) != tc.paddedLen {
			t.Fatalf("PadToBucket(%d) length = %d, want %d", tc.size, len(p), tc.paddedLen)
		}
		if got := overhead + len(p); !slices.Contains(PaddingBuckets, got) {
			t.Fatalf("sealed length %d not in buckets %v", got, PaddingBuckets)
		}
	}
}

// TestPadToBucketSizesAndRoundtrip sweeps payload sizes at bucket boundaries
// and midpoints for both message kinds, asserting the sealed size lands in a
// bucket and unpad round-trips.
func TestPadToBucketSizesAndRoundtrip(t *testing.T) {
	sizes := []int{
		0, 1, 2, 335, 336, 337, 338, 847, 848, 849, 850,
		3919, 3920, 3921, 5000, 16207, 16208, 16209, 30000,
		65255, 65256, // 65256 is the largest app payload that fits the 64 KiB bucket for an initial message
	}
	for _, overhead := range []int{NormalSealedOverhead, InitialSealedOverhead} {
		for _, size := range sizes {
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i * 7)
			}
			padded, err := PadToBucket(payload, overhead, PaddingBuckets)
			if err != nil {
				t.Fatalf("overhead=%d size=%d: %v", overhead, size, err)
			}
			if sealed := overhead + len(padded); !slices.Contains(PaddingBuckets, sealed) {
				t.Fatalf("overhead=%d size=%d: sealed length %d not in buckets", overhead, size, sealed)
			}
			got, err := Unpad(padded)
			if err != nil {
				t.Fatalf("overhead=%d size=%d unpad: %v", overhead, size, err)
			}
			if string(got) != string(payload) {
				t.Fatalf("overhead=%d size=%d: unpad mismatch", overhead, size)
			}
		}
	}
}

func TestPadToBucketDoesNotFit(t *testing.T) {
	if _, err := PadToBucket(make([]byte, 70<<10), NormalSealedOverhead, PaddingBuckets); err == nil {
		t.Fatal("expected error for payload larger than every bucket")
	}
	// The 64 KiB bucket holds at most 65360 app bytes for a normal message and
	// 65256 for an initial one (276 B overhead).
	if _, err := PadToBucket(make([]byte, 65361), NormalSealedOverhead, PaddingBuckets); err == nil {
		t.Fatal("expected error for 65361-byte normal payload")
	}
	if _, err := PadToBucket(make([]byte, 65257), InitialSealedOverhead, PaddingBuckets); err == nil {
		t.Fatal("expected error for 65257-byte initial payload")
	}
	if _, err := PadToBucket(make([]byte, 10), -1, PaddingBuckets); err == nil {
		t.Fatal("expected error for negative overhead")
	}
	if _, err := PadToBucket(make([]byte, 10), 172, nil); err == nil {
		t.Fatal("expected error for empty bucket set")
	}
}

func TestUnpadHostile(t *testing.T) {
	bad := [][]byte{
		nil,
		{},
		{0x00},
		{0x00, 0x00, 0x00},
		{0x00, 0x00, 0x00, 0x01},       // declares 1 byte, none present
		{0x00, 0x00, 0x00, 0x05, 0x61}, // declares 5, has 1
		{0xff, 0xff, 0xff, 0xff, 0x61, 0x00, 0x00, 0x00}, // huge declared length
		// 2^31 declares a length whose int conversion is negative on 32-bit
		// platforms; must fail closed there instead of panicking (audit F-29).
		{0x80, 0x00, 0x00, 0x00, 0x61, 0x62},
	}
	for _, b := range bad {
		if _, err := Unpad(b); err == nil {
			t.Fatalf("Unpad(%x) = nil error, want failure", b)
		}
	}

	// Non-zero tail must fail closed.
	withTail := append([]byte{0x00, 0x00, 0x00, 0x01, 0x61, 0x01, 0x00}, 0x00)
	if _, err := Unpad(withTail); err == nil {
		t.Fatal("Unpad accepted a non-zero padding tail")
	}

	// A well-formed frame with extra zero padding is fine.
	ok := []byte{0x00, 0x00, 0x00, 0x01, 0x61, 0x00, 0x00, 0x00}
	got, err := Unpad(ok)
	if err != nil || string(got) != "a" {
		t.Fatalf("Unpad(valid) = %q, %v", got, err)
	}
}

// TestPaddedSealedBlobLandsInBuckets is the integration test for audit F-21 /
// TASK-001: a padded app payload, actually sealed with SealSealedSender, yields
// a sealed-blob length that lands only in the bucket set for both message
// kinds. This also re-proves the overhead constants against the real sealer.
func TestPaddedSealedBlobLandsInBuckets(t *testing.T) {
	ikA, err := GenerateIdentityKeys()
	if err != nil {
		t.Fatal(err)
	}
	ikB, err := GenerateIdentityKeys()
	if err != nil {
		t.Fatal(err)
	}
	bob := UserDevice{UserID: [UUIDSize]byte{2}, DeviceID: 1}
	alice := [UUIDSize]byte{1}

	for _, kind := range []byte{MsgTypeInitial, MsgTypeNormal} {
		overhead := NormalSealedOverhead
		if kind == MsgTypeInitial {
			overhead = InitialSealedOverhead
		}
		for _, size := range []int{1, 100, 336, 337, 1000, 5000, 60000} {
			app := make([]byte, size)
			padded, err := PadToBucket(app, overhead, PaddingBuckets)
			if err != nil {
				t.Fatal(err)
			}

			// The ratchet ciphertext is the padded app content plus a 16-byte tag.
			ciphertext := append(append([]byte{}, padded...), make([]byte, TagSize)...)
			var inner []byte
			if kind == MsgTypeInitial {
				inner = EncodeInitialMessage(InitialMessage{Ciphertext: ciphertext})
			} else {
				inner = EncodeNormalMessage(Header{}, ciphertext)
			}

			blob, err := SealSealedSender(ikA.DHPriv, bob, ikB.DHPub, SealedPayload{
				SenderUserID:   alice,
				SenderDeviceID: 1,
				SessionType:    SessionTypePairwise,
				MsgType:        kind,
				Inner:          inner,
			})
			if err != nil {
				t.Fatal(err)
			}
			sealed := EncodeSealedBlob(blob)
			if !slices.Contains(PaddingBuckets, len(sealed)) {
				t.Fatalf("kind=0x%02x size=%d: sealed length %d not in buckets %v", kind, size, len(sealed), PaddingBuckets)
			}
			if len(sealed) != overhead+len(padded) {
				t.Fatalf("kind=0x%02x size=%d: sealed %d != overhead(%d)+padded(%d)", kind, size, len(sealed), overhead, len(padded))
			}
		}
	}
}
