package protocol

import (
	"encoding/binary"
	"fmt"
)

// Padding (§16, "traffic shaping") removes the message-length signal a server
// can otherwise observe from the sealed blob it stores and relays.
//
// Padding is applied at the application layer, *inside* the ratchet
// ciphertext, to the app content before it is encrypted. It therefore never
// touches the frozen §9/§10 binary layouts and does not require regenerating
// any known-answer test.
//
// Framing: `u32 BE original_len || payload || 0x00 padding`. The padding bytes
// MUST be zero; Unpad rejects a non-zero tail (fail closed) so padding carries
// no covert data and a misbehaving peer is caught rather than tolerated.

// paddingFrameLen is the 4-byte big-endian length prefix.
const paddingFrameLen = 4

// SealedBlobOverhead returns the fixed number of bytes a sealed blob adds to
// the app payload for the given message kind. The two values are the constant
// sums of the §9/§10 wire layouts:
//
//	normal : 57 (blob prefix) + 41 (sealed prefix) + 42 (message header) + 2×16 (tags) = 172
//	initial: 57 + 41 + 146 (message header) + 2×16                          = 276
const (
	NormalSealedOverhead  = SealedBlobPrefixSize + SealedPayloadPrefixSize + NormalMessageHeaderSize + 2*TagSize
	InitialSealedOverhead = SealedBlobPrefixSize + SealedPayloadPrefixSize + InitialMessageHeaderSize + 2*TagSize
)

// PaddingBuckets are the sealed-blob sizes the client pads to (§16), chosen so
// the 64 KiB bucket respects sealed_blob_max for both message kinds. They are
// ordered ascending.
var PaddingBuckets = []int{512, 1 << 10, 4 << 10, 16 << 10, 64 << 10}

// PadToBucket frames and zero-pads payload so that a sealed blob carrying it
// (of the given kindOverhead, NormalSealedOverhead or InitialSealedOverhead)
// lands exactly on the smallest bucket that fits. The returned slice is
// `bucket - kindOverhead` bytes long: 4 bytes of length prefix, then the
// payload, then zero padding.
//
// It errors if no bucket can hold the payload.
func PadToBucket(payload []byte, kindOverhead int, buckets []int) ([]byte, error) {
	if kindOverhead < 0 {
		return nil, fmt.Errorf("padding: negative overhead %d", kindOverhead)
	}
	if len(buckets) == 0 {
		return nil, fmt.Errorf("padding: no buckets configured")
	}
	target := -1
	for _, b := range buckets {
		if b >= kindOverhead+paddingFrameLen+len(payload) {
			target = b
			break
		}
	}
	if target < 0 {
		return nil, fmt.Errorf("padding: %d payload bytes do not fit any bucket (largest %d)", len(payload), buckets[len(buckets)-1])
	}

	padded := make([]byte, target-kindOverhead)
	binary.BigEndian.PutUint32(padded[0:4], uint32(len(payload)))
	copy(padded[4:], payload)
	// The remainder is already zero.
	return padded, nil
}

// Unpad reverses PadToBucket, returning the original payload. It fails closed
// — never panics, on any word size — on a truncated frame, an impossible
// declared length, or a non-zero padding tail.
func Unpad(padded []byte) ([]byte, error) {
	if len(padded) < paddingFrameLen {
		return nil, fmt.Errorf("padding: frame of %d bytes is too short", len(padded))
	}
	// Compare in unsigned space: on 32-bit platforms int(raw) for raw >= 2^31
	// is negative, which would slip past a signed guard and panic on the
	// slice below (audit F-29).
	raw := binary.BigEndian.Uint32(padded[0:4])
	avail := len(padded) - paddingFrameLen
	if uint64(raw) > uint64(avail) {
		return nil, fmt.Errorf("padding: declared length %d exceeds the %d available bytes", raw, avail)
	}
	n := int(raw) // safe: raw <= avail, and avail fits in int on every target
	for _, b := range padded[4+n:] {
		if b != 0 {
			return nil, fmt.Errorf("padding: non-zero padding byte 0x%02x", b)
		}
	}
	return padded[4 : 4+n], nil
}
