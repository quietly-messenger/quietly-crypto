package account

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// Request is what a request signature covers (§14.1).
type Request struct {
	// Host is the address the client was set up with: lower case, with the port
	// if it is not 443. The server compares it with the names it accepts.
	Host        string
	Method      string // upper case
	Path        string // with the query string, exactly as sent
	TimestampMS int64
	Nonce       string // base64url of 16 bytes, as in the header
	Body        []byte
}

// NewRequestNonce returns a fresh nonce for X-Quietly-Nonce.
func NewRequestNonce() (string, error) {
	b := make([]byte, 16)
	if err := cryptocore.RandomBytes(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// canonical builds the signed string. No field may contain a line break, so two
// different requests never have the same string.
func (r *Request) canonical() ([]byte, error) {
	if !ValidHost(r.Host) {
		return nil, malformed("request signature: invalid host")
	}
	if r.Method == "" {
		return nil, malformed("request signature: no method")
	}
	for i := 0; i < len(r.Method); i++ {
		if r.Method[i] < 'A' || r.Method[i] > 'Z' {
			return nil, malformed("request signature: invalid method")
		}
	}
	if r.Path == "" || r.Path[0] != '/' {
		return nil, malformed("request signature: invalid path")
	}
	for i := 0; i < len(r.Path); i++ {
		if r.Path[i] <= ' ' || r.Path[i] >= 0x7f {
			return nil, malformed("request signature: invalid path")
		}
	}
	if r.TimestampMS <= 0 {
		return nil, malformed("request signature: invalid timestamp")
	}
	// Strict decoding refuses spare bits that are not zero, so that one nonce
	// has one spelling in the replay cache.
	if n, err := base64.RawURLEncoding.Strict().DecodeString(r.Nonce); err != nil || len(n) != 16 || len(r.Nonce) != 22 {
		return nil, malformed("request signature: invalid nonce")
	}
	body := sha256.Sum256(r.Body)
	return []byte(fmt.Sprintf("%04x", quietly.SuiteV2) + "\n" + r.Host + "\n" + r.Method + "\n" + r.Path + "\n" +
		strconv.FormatInt(r.TimestampMS, 10) + "\n" + r.Nonce + "\n" + hex.EncodeToString(body[:])), nil
}

// Sign signs the request with the device key.
func (r *Request) Sign(dsk *cryptocore.CompositePrivateKey) ([]byte, error) {
	m, err := r.canonical()
	if err != nil {
		return nil, err
	}
	return dsk.Sign(quietly.DomainV2Request, m)
}

// Verify checks a request signature under the device's public key. The server
// checks the timestamp and the device before, and records the nonce after.
func (r *Request) Verify(dskPub, sig []byte) error {
	m, err := r.canonical()
	if err != nil {
		return err
	}
	return verify(dskPub, quietly.DomainV2Request, m, sig)
}
