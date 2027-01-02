package pow

import (
	"bytes"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

func TestChallenge(t *testing.T) {
	secret := bytes.Repeat([]byte{1}, 32)
	c, err := NewChallenge(secret, 1798800000000)
	if err != nil || len(c) != ChallengeSize || ChallengeSize != 56 {
		t.Fatalf("%d bytes, %v", len(c), err)
	}
	if at, ok := CheckChallenge(secret, c); !ok || at != 1798800000000 {
		t.Errorf("issued at %d, %v", at, ok)
	}
	for i := range c {
		c[i] ^= 1
		if _, ok := CheckChallenge(secret, c); ok {
			t.Errorf("byte %d is not covered", i)
		}
		c[i] ^= 1
	}
	if _, ok := CheckChallenge(bytes.Repeat([]byte{2}, 32), c); ok {
		t.Error("another server's challenge accepted")
	}
	if _, ok := CheckChallenge(secret, c[:55]); ok {
		t.Error("short challenge accepted")
	}
	if _, err := NewChallenge(secret[:31], 1); err == nil {
		t.Error("short secret accepted")
	}
	// A server that was started without a secret must not accept what anyone
	// can make.
	forged := append(bytes.Clone(c[:24]), cryptocore.HMACSHA256(nil, c[:24])...)
	if _, ok := CheckChallenge(nil, forged); ok {
		t.Error("empty secret accepted")
	}
}

func TestRegistrationWork(t *testing.T) {
	c := bytes.Repeat([]byte{9}, ChallengeSize)
	n, err := SolveRegistration(c, "denys", 12)
	if err != nil || !VerifyRegistration(c, "denys", n, 12) {
		t.Fatalf("nonce %d, %v", n, err)
	}
	if VerifyRegistration(c, "denys", n, 27) || VerifyRegistration(c, "denys", n, -1) || VerifyRegistration(c[1:], "denys", n, 0) {
		t.Error("verified with bad parameters")
	}
	if VerifyRegistration(c, "denyt", n, 12) && VerifyRegistration(c, "denyu", n, 12) {
		t.Error("the work does not depend on the username")
	}
	if _, err := SolveRegistration(c, "denys", 27); err != ErrDifficulty {
		t.Errorf("difficulty 27: %v", err)
	}
	if _, err := SolveRegistration(nil, "denys", 1); err == nil {
		t.Error("solved without a challenge")
	}
}

// luckyNonce gives the blob "x" in TestIntroWork 23 zero bits.
const luckyNonce = 7014900

func TestIntroWork(t *testing.T) {
	in := Intro{TimestampMS: 1798800000000, UserID: [16]byte{1}, DeviceID: 2, Sealed: []byte("blob")}
	n, err := in.Solve(14)
	if err != nil || !in.Verify(n, 14) {
		t.Fatalf("nonce %d, %v", n, err)
	}
	for name, change := range map[string]func(*Intro){
		"time": func(i *Intro) { i.TimestampMS++ }, "user": func(i *Intro) { i.UserID[0]++ },
		"device": func(i *Intro) { i.DeviceID++ }, "blob": func(i *Intro) { i.Sealed = []byte("blub") },
	} {
		other := in
		change(&other)
		if other.Verify(n, 14) {
			t.Errorf("the work does not depend on the %s", name)
		}
	}
	// Bits above the limit are refused even if the work were there.
	lucky := Intro{Sealed: []byte("x")}
	if lucky.Verify(luckyNonce, MaxIntroDifficulty+1) || !lucky.Verify(luckyNonce, MaxIntroDifficulty) {
		t.Error("the limit for verifying is not MaxIntroDifficulty")
	}
	if in.Verify(n, MaxIntroDifficulty+1) || in.Verify(n, -1) {
		t.Error("verified with bad parameters")
	}
	// Found only by luck, but refused before the search.
	if _, err := in.Solve(MaxIntroDifficulty + 1); err != ErrDifficulty {
		t.Errorf("difficulty %d: %v", MaxIntroDifficulty+1, err)
	}
}
