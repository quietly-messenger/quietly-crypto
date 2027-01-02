package session

import (
	"crypto/mlkem"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

// entropy is every random choice that a session makes. There is one
// implementation outside the tests; the known-answer tests replace it to get
// the same bytes each time. ML-KEM draws its own randomness, so encapsulation
// is part of the interface.
type entropy interface {
	bytes(n int) ([]byte, error)
	encaps768(ek *mlkem.EncapsulationKey768) (ss, ct []byte)
	encaps1024(ek *mlkem.EncapsulationKey1024) (ss, ct []byte)
}

type systemEntropy struct{}

func (systemEntropy) bytes(n int) ([]byte, error) {
	b := make([]byte, n)
	return b, cryptocore.RandomBytes(b)
}

func (systemEntropy) encaps768(ek *mlkem.EncapsulationKey768) (ss, ct []byte) {
	return ek.Encapsulate()
}

func (systemEntropy) encaps1024(ek *mlkem.EncapsulationKey1024) (ss, ct []byte) {
	return ek.Encapsulate()
}

func newHybrid768(ent entropy) (*cryptocore.Hybrid768Private, error) {
	b, err := ent.bytes(cryptocore.HybridPrivateSize)
	if err != nil {
		return nil, err
	}
	defer cryptocore.Wipe(b)
	return cryptocore.NewHybrid768Private(b)
}
