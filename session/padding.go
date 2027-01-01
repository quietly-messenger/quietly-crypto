package session

import "encoding/binary"

// Buckets are the sizes a sealed blob can have (§8). The server refuses others.
var Buckets = [...]int{4 << 10, 8 << 10, 16 << 10, 64 << 10}

// ValidBlobSize reports whether n is one of Buckets.
func ValidBlobSize(n int) bool {
	for _, b := range Buckets {
		if n == b {
			return true
		}
	}
	return false
}

const lengthSize = 4

// overhead is what a blob adds to the content, with the length field (§8).
func overhead(msgType byte) int {
	return sealedOverhead + headerSize(msgType) + tagSize + lengthSize
}

// BucketFor returns the size of the blob that carries content of n bytes in a
// message of this type, or 0 if none is large enough.
func BucketFor(msgType byte, n int) int {
	for _, b := range Buckets {
		if n >= 0 && n <= MaxContent && b >= overhead(msgType)+n {
			return b
		}
	}
	return 0
}

// pad frames content as u32 length || content || zeros, size bytes in all.
func pad(content []byte, size int) []byte {
	b := make([]byte, size)
	binary.BigEndian.PutUint32(b, uint32(len(content)))
	copy(b[lengthSize:], content)
	return b
}

func unpad(b []byte) ([]byte, error) {
	if len(b) < lengthSize {
		return nil, malformed("padding is too short")
	}
	n := uint64(binary.BigEndian.Uint32(b))
	if n > uint64(len(b)-lengthSize) {
		return nil, malformed("padding has a wrong length")
	}
	end := lengthSize + int(n)
	for _, c := range b[end:] {
		if c != 0 {
			return nil, malformed("padding is not zero")
		}
	}
	return b[lengthSize:end:end], nil
}
