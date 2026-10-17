package main

/*
#include <stdint.h>
*/
import "C"

import (
	"errors"

	"github.com/quietly-messenger/quietly-crypto/protocol"
)

// errPadKind is returned when the padding kind is neither normal nor initial.
var errPadKind = errors.New("padding: unknown message kind")

// padPayload frames and zero-pads plaintext so a sealed blob carrying it lands
// on a padding bucket (§16, TASK-001). kind selects the message family: 0 =
// normal (172 B overhead), 1 = initial (276 B overhead).
func padPayload(pt []byte, kind int) ([]byte, error) {
	overhead := 0
	switch kind {
	case 0:
		overhead = protocol.NormalSealedOverhead
	case 1:
		overhead = protocol.InitialSealedOverhead
	default:
		return nil, errPadKind
	}
	return protocol.PadToBucket(pt, overhead, protocol.PaddingBuckets)
}

// quietly_pad_payload is the C-facing wrapper around padPayload. The padded
// bytes are written to out[0:outCap] and their length to *outLen. Returns 0 on
// success and -1 on any error (unknown kind, payload too large for any bucket,
// or out too small).
//
//export quietly_pad_payload
func quietly_pad_payload(plaintext *C.uchar, plaintextLen C.int, kind C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	pt, ok := copyIn(plaintext, int(plaintextLen))
	if !ok {
		return -1
	}
	padded, err := padPayload(pt, int(kind))
	if err != nil {
		return -1
	}
	return writeOut(out, outCap, outLen, padded)
}

// quietly_unpad_payload reverses quietly_pad_payload, returning the original
// plaintext. Returns 0 on success and -1 on any error (truncated frame,
// impossible declared length, non-zero padding, or out too small).
//
//export quietly_unpad_payload
func quietly_unpad_payload(padded *C.uchar, paddedLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	frame, ok := copyIn(padded, int(paddedLen))
	if !ok {
		return -1
	}
	payload, err := protocol.Unpad(frame)
	if err != nil {
		return -1
	}
	return writeOut(out, outCap, outLen, payload)
}
