package cryptocore

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
)

// Composite signatures, protocol v2 §2.1: id-MLDSA65-Ed25519-SHA512
// (OID 1.3.6.1.5.5.7.6.48) of the IETF LAMPS composite ML-DSA specification,
// checked against draft-ietf-lamps-pq-composite-sigs-19, which is in the RFC
// Editor queue, and its published test vectors.
const (
	// CompositePublicKeySize is ML-DSA-65 (1952) || Ed25519 (32).
	CompositePublicKeySize = mldsa.MLDSA65PublicKeySize + ed25519.PublicKeySize
	// CompositeSignatureSize is ML-DSA-65 (3309) || Ed25519 (64).
	CompositeSignatureSize = mldsa.MLDSA65SignatureSize + ed25519.SignatureSize
	// CompositeSeedSize is the ML-DSA seed (32) || the Ed25519 seed (32).
	CompositeSeedSize = mldsa.PrivateKeySize + ed25519.SeedSize

	compositePrefix = "CompositeAlgorithmSignatures2025"
	compositeLabel  = "COMPSIG-MLDSA65-Ed25519-SHA512"
)

// ErrCompositeSignature is returned when a composite signature does not verify.
// It does not say which half failed.
var ErrCompositeSignature = errors.New("composite signature does not verify")

// CompositePrivateKey is an ML-DSA-65 + Ed25519 signing key. Its components
// must not be used on their own or for anything else, which is why there is no
// way to get them out.
type CompositePrivateKey struct {
	seed [CompositeSeedSize]byte
	ml   *mldsa.PrivateKey
	ed   ed25519.PrivateKey
	pub  []byte
}

// GenerateCompositeKey creates a new random signing key.
func GenerateCompositeKey() (*CompositePrivateKey, error) {
	seed, err := randomBytes(CompositeSeedSize)
	if err != nil {
		return nil, err
	}
	defer Wipe(seed)
	return NewCompositePrivateKey(seed)
}

// NewCompositePrivateKey builds a signing key from its 64-byte seed,
// mldsa_seed || ed25519_seed.
func NewCompositePrivateKey(seed []byte) (*CompositePrivateKey, error) {
	if len(seed) != CompositeSeedSize {
		return nil, fmt.Errorf("composite private key must be %d bytes, got %d", CompositeSeedSize, len(seed))
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-65 private key: %w", err)
	}
	k := &CompositePrivateKey{ml: ml, ed: ed25519.NewKeyFromSeed(seed[mldsa.PrivateKeySize:])}
	copy(k.seed[:], seed)
	k.pub = append(ml.PublicKey().Bytes(), k.ed[ed25519.SeedSize:]...)
	return k, nil
}

// Seed returns a copy of the 64-byte private key, mldsa_seed || ed25519_seed.
func (k *CompositePrivateKey) Seed() []byte {
	return append([]byte(nil), k.seed[:]...)
}

// PublicKey returns a copy of the 1984-byte public key.
func (k *CompositePrivateKey) PublicKey() []byte {
	return append([]byte(nil), k.pub...)
}

// Sign signs message. ctx is the domain string of the structure being signed;
// it must be 1 to 255 bytes, because protocol v2 never signs without a domain.
func (k *CompositePrivateKey) Sign(ctx string, message []byte) ([]byte, error) {
	if ctx == "" {
		return nil, errors.New("composite signature: empty context")
	}
	return k.sign(ctx, message)
}

func (k *CompositePrivateKey) sign(ctx string, message []byte) ([]byte, error) {
	m, err := compositeMessage(ctx, message)
	if err != nil {
		return nil, err
	}
	sig, err := k.ml.Sign(nil, m, &mldsa.Options{Context: compositeLabel})
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-65: %w", err)
	}
	return append(sig, ed25519.Sign(k.ed, m)...), nil
}

// Wipe overwrites the seed and the Ed25519 key. The expanded ML-DSA key is
// held by the standard library and cannot be cleared.
func (k *CompositePrivateKey) Wipe() {
	Wipe(k.seed[:])
	Wipe(k.ed)
}

// CheckCompositePublicKey reports whether pub is a well-formed public key.
func CheckCompositePublicKey(pub []byte) error {
	_, err := parseCompositeMLDSA(pub)
	return err
}

func parseCompositeMLDSA(pub []byte) (*mldsa.PublicKey, error) {
	if len(pub) != CompositePublicKeySize {
		return nil, fmt.Errorf("composite public key must be %d bytes, got %d", CompositePublicKeySize, len(pub))
	}
	return mldsa.NewPublicKey(mldsa.MLDSA65(), pub[:mldsa.MLDSA65PublicKeySize])
}

// VerifyComposite checks a composite signature. Both halves must verify. The
// cheap Ed25519 half is checked first, so that a server spends little on
// requests that are simply wrong (§14.1).
func VerifyComposite(pub []byte, ctx string, message, sig []byte) error {
	if ctx == "" {
		return errors.New("composite signature: empty context")
	}
	return verifyComposite(pub, ctx, message, sig)
}

func verifyComposite(pub []byte, ctx string, message, sig []byte) error {
	if len(pub) != CompositePublicKeySize {
		return fmt.Errorf("composite public key must be %d bytes, got %d", CompositePublicKeySize, len(pub))
	}
	if len(sig) != CompositeSignatureSize {
		return ErrCompositeSignature
	}
	m, err := compositeMessage(ctx, message)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub[mldsa.MLDSA65PublicKeySize:]), m, sig[mldsa.MLDSA65SignatureSize:]) {
		return ErrCompositeSignature
	}
	ml, err := parseCompositeMLDSA(pub)
	if err != nil {
		return err
	}
	if mldsa.Verify(ml, m, sig[:mldsa.MLDSA65SignatureSize], &mldsa.Options{Context: compositeLabel}) != nil {
		return ErrCompositeSignature
	}
	return nil
}

// compositeMessage builds
//
//	M' = prefix || label || len(ctx) || ctx || SHA-512(message)
func compositeMessage(ctx string, message []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, fmt.Errorf("composite signature: context of %d bytes is longer than 255", len(ctx))
	}
	digest := sha512.Sum512(message)
	m := make([]byte, 0, len(compositePrefix)+len(compositeLabel)+1+len(ctx)+len(digest))
	m = append(m, compositePrefix...)
	m = append(m, compositeLabel...)
	m = append(m, byte(len(ctx)))
	m = append(m, ctx...)
	return append(m, digest[:]...), nil
}
