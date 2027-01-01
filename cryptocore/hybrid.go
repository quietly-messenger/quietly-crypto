package cryptocore

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"fmt"
)

// Hybrid key pairs of protocol v2 (§2, §3, §4): X25519 next to ML-KEM. Public
// keys are x25519 (32) || mlkem_ek, private keys x25519 (32) || mlkem_seed (64).
//
// These types only hold and check the two halves. Every place in the protocol
// that uses them combines both secrets in one KDF with a hash of the keys and
// ciphertexts in its context (§2.2).
const (
	// Hybrid768PublicSize is the size of an X25519 + ML-KEM-768 public key:
	// device identity (IDK), ratchet and link keys.
	Hybrid768PublicSize = X25519PublicKeySize + mlkem.EncapsulationKeySize768
	// Hybrid1024PublicSize is the size of an X25519 + ML-KEM-1024 public key:
	// signed and one-time prekeys.
	Hybrid1024PublicSize = X25519PublicKeySize + mlkem.EncapsulationKeySize1024
	// HybridPrivateSize is the size of either private key.
	HybridPrivateSize = X25519PrivateKeySize + mlkem.SeedSize

	// KEM768CiphertextSize and KEM1024CiphertextSize are the sizes of the
	// ML-KEM ciphertexts, KEMSecretSize that of the shared secret.
	KEM768CiphertextSize  = mlkem.CiphertextSize768
	KEM1024CiphertextSize = mlkem.CiphertextSize1024
	KEMSecretSize         = mlkem.SharedKeySize
)

// Hybrid768Public is a checked X25519 + ML-KEM-768 public key.
type Hybrid768Public struct {
	raw [Hybrid768PublicSize]byte
	ek  *mlkem.EncapsulationKey768
}

// ParseHybrid768Public checks and parses a public key. It rejects ML-KEM keys
// that fail the FIPS 203 input check and low-order X25519 points, so that a
// bad key is refused when it arrives and not when it is first used.
func ParseHybrid768Public(b []byte) (*Hybrid768Public, error) {
	if len(b) != Hybrid768PublicSize {
		return nil, fmt.Errorf("hybrid public key must be %d bytes, got %d", Hybrid768PublicSize, len(b))
	}
	if err := checkX25519Public(b[:X25519PublicKeySize]); err != nil {
		return nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(b[X25519PublicKeySize:])
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 encapsulation key: %w", err)
	}
	p := &Hybrid768Public{ek: ek}
	copy(p.raw[:], b)
	return p, nil
}

// Bytes returns a copy of the 1216-byte encoding.
func (p *Hybrid768Public) Bytes() []byte { return append([]byte(nil), p.raw[:]...) }

// X returns a copy of the X25519 half.
func (p *Hybrid768Public) X() []byte { return append([]byte(nil), p.raw[:X25519PublicKeySize]...) }

// Encapsulator returns the ML-KEM half.
func (p *Hybrid768Public) Encapsulator() *mlkem.EncapsulationKey768 { return p.ek }

// Hybrid1024Public is a checked X25519 + ML-KEM-1024 public key.
type Hybrid1024Public struct {
	raw [Hybrid1024PublicSize]byte
	ek  *mlkem.EncapsulationKey1024
}

// ParseHybrid1024Public checks and parses a public key, like
// ParseHybrid768Public.
func ParseHybrid1024Public(b []byte) (*Hybrid1024Public, error) {
	if len(b) != Hybrid1024PublicSize {
		return nil, fmt.Errorf("hybrid public key must be %d bytes, got %d", Hybrid1024PublicSize, len(b))
	}
	if err := checkX25519Public(b[:X25519PublicKeySize]); err != nil {
		return nil, err
	}
	ek, err := mlkem.NewEncapsulationKey1024(b[X25519PublicKeySize:])
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-1024 encapsulation key: %w", err)
	}
	p := &Hybrid1024Public{ek: ek}
	copy(p.raw[:], b)
	return p, nil
}

// Bytes returns a copy of the 1600-byte encoding.
func (p *Hybrid1024Public) Bytes() []byte { return append([]byte(nil), p.raw[:]...) }

// X returns a copy of the X25519 half.
func (p *Hybrid1024Public) X() []byte { return append([]byte(nil), p.raw[:X25519PublicKeySize]...) }

// Encapsulator returns the ML-KEM half.
func (p *Hybrid1024Public) Encapsulator() *mlkem.EncapsulationKey1024 { return p.ek }

// Hybrid768Private is an X25519 + ML-KEM-768 key pair.
type Hybrid768Private struct {
	raw [HybridPrivateSize]byte
	dk  *mlkem.DecapsulationKey768
	pub *Hybrid768Public
}

// GenerateHybrid768 creates a new random key pair.
func GenerateHybrid768() (*Hybrid768Private, error) {
	b, err := randomBytes(HybridPrivateSize)
	if err != nil {
		return nil, err
	}
	defer Wipe(b)
	return NewHybrid768Private(b)
}

// NewHybrid768Private builds a key pair from its 96-byte private encoding.
func NewHybrid768Private(b []byte) (*Hybrid768Private, error) {
	if len(b) != HybridPrivateSize {
		return nil, fmt.Errorf("hybrid private key must be %d bytes, got %d", HybridPrivateSize, len(b))
	}
	x, err := X25519PublicKey(b[:X25519PrivateKeySize])
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey768(b[X25519PrivateKeySize:])
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 seed: %w", err)
	}
	k := &Hybrid768Private{dk: dk, pub: &Hybrid768Public{ek: dk.EncapsulationKey()}}
	copy(k.raw[:], b)
	copy(k.pub.raw[:], x)
	copy(k.pub.raw[X25519PublicKeySize:], k.pub.ek.Bytes())
	return k, nil
}

// Bytes returns a copy of the 96-byte private encoding.
func (k *Hybrid768Private) Bytes() []byte { return append([]byte(nil), k.raw[:]...) }

// X returns a copy of the X25519 private key.
func (k *Hybrid768Private) X() []byte { return append([]byte(nil), k.raw[:X25519PrivateKeySize]...) }

// Public returns the public key.
func (k *Hybrid768Private) Public() *Hybrid768Public { return k.pub }

// ECDH computes X25519 with a peer's public key. A result of all zeros is an
// error.
func (k *Hybrid768Private) ECDH(peer []byte) ([]byte, error) {
	return X25519(k.raw[:X25519PrivateKeySize], peer)
}

// Decapsulate returns the ML-KEM shared secret. A wrong ciphertext of the right
// length is not an error: ML-KEM then returns an unrelated secret (§6.3).
func (k *Hybrid768Private) Decapsulate(ct []byte) ([]byte, error) { return k.dk.Decapsulate(ct) }

// Wipe overwrites the private encoding. The expanded ML-KEM key is held by the
// standard library and cannot be cleared.
func (k *Hybrid768Private) Wipe() { Wipe(k.raw[:]) }

// Hybrid1024Private is an X25519 + ML-KEM-1024 key pair.
type Hybrid1024Private struct {
	raw [HybridPrivateSize]byte
	dk  *mlkem.DecapsulationKey1024
	pub *Hybrid1024Public
}

// GenerateHybrid1024 creates a new random key pair.
func GenerateHybrid1024() (*Hybrid1024Private, error) {
	b, err := randomBytes(HybridPrivateSize)
	if err != nil {
		return nil, err
	}
	defer Wipe(b)
	return NewHybrid1024Private(b)
}

// NewHybrid1024Private builds a key pair from its 96-byte private encoding.
func NewHybrid1024Private(b []byte) (*Hybrid1024Private, error) {
	if len(b) != HybridPrivateSize {
		return nil, fmt.Errorf("hybrid private key must be %d bytes, got %d", HybridPrivateSize, len(b))
	}
	x, err := X25519PublicKey(b[:X25519PrivateKeySize])
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey1024(b[X25519PrivateKeySize:])
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-1024 seed: %w", err)
	}
	k := &Hybrid1024Private{dk: dk, pub: &Hybrid1024Public{ek: dk.EncapsulationKey()}}
	copy(k.raw[:], b)
	copy(k.pub.raw[:], x)
	copy(k.pub.raw[X25519PublicKeySize:], k.pub.ek.Bytes())
	return k, nil
}

// Bytes returns a copy of the 96-byte private encoding.
func (k *Hybrid1024Private) Bytes() []byte { return append([]byte(nil), k.raw[:]...) }

// Public returns the public key.
func (k *Hybrid1024Private) Public() *Hybrid1024Public { return k.pub }

// ECDH computes X25519 with a peer's public key. A result of all zeros is an
// error.
func (k *Hybrid1024Private) ECDH(peer []byte) ([]byte, error) {
	return X25519(k.raw[:X25519PrivateKeySize], peer)
}

// Decapsulate returns the ML-KEM shared secret. A wrong ciphertext of the right
// length is not an error: ML-KEM then returns an unrelated secret (§6.3).
func (k *Hybrid1024Private) Decapsulate(ct []byte) ([]byte, error) { return k.dk.Decapsulate(ct) }

// Wipe overwrites the private encoding. The expanded ML-KEM key is held by the
// standard library and cannot be cleared.
func (k *Hybrid1024Private) Wipe() { Wipe(k.raw[:]) }

// probe is the private key of checkX25519Public. Its value is irrelevant:
// clamping makes every X25519 scalar a multiple of the cofactor, so the product
// is zero for exactly the low-order points.
var probe = func() *ecdh.PrivateKey {
	k, err := ecdh.X25519().NewPrivateKey([]byte("quietly/2 low-order point check!"))
	if err != nil {
		panic(err)
	}
	return k
}()

func checkX25519Public(b []byte) error {
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return fmt.Errorf("X25519 public key: %w", err)
	}
	if _, err := probe.ECDH(pub); err != nil {
		return fmt.Errorf("X25519 public key: %w", err)
	}
	return nil
}
