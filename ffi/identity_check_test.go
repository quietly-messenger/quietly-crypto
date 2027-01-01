package main

import (
	"errors"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/protocol"
)

// TestResponderRejectsImpersonatedInitiator is the regression test for audit
// H1: Mallory seals an initial message that claims to come from Alice, using
// her own IK_dh and Alice's real IK_sig. X3DH would succeed; the responder
// must refuse because the keys are not the ones registered for Alice.
func TestResponderRejectsImpersonatedInitiator(t *testing.T) {
	alice, _ := protocol.GenerateIdentityKeys()
	mallory, _ := protocol.GenerateIdentityKeys()
	ikB, spkB, otpkB, bundleB, err := protocol.GeneratePreKeyBundle(true)
	if err != nil {
		t.Fatal(err)
	}
	forged := &protocol.IdentityKeys{DHPriv: mallory.DHPriv, DHPub: mallory.DHPub, SigPub: alice.SigPub, SigPriv: mallory.SigPriv}
	_, initial, err := initiatorSession(forged, bundleB, []byte("it's Alice, new phone"))
	if err != nil {
		t.Fatal(err)
	}
	// Bob looks up Alice's registered keys for the claimed sender.
	_, _, err = responderSession(ikB, spkB, otpkB, initial, alice.DHPub, alice.SigPub)
	if !errors.Is(err, errInitiatorIdentity) {
		t.Fatalf("forged initiator accepted, err=%v", err)
	}
	// Missing expected keys must never mean "skip the check".
	if _, _, err := responderSession(ikB, spkB, otpkB, initial, nil, nil); !errors.Is(err, errInitiatorIdentity) {
		t.Fatalf("nil expected keys accepted, err=%v", err)
	}
	// The genuine keys of the actual initiator still work (sanity).
	if _, _, err := responderSession(ikB, spkB, otpkB, initial, forged.DHPub, forged.SigPub); err != nil {
		t.Fatalf("matching keys rejected: %v", err)
	}
}

func TestResponderPreKeysRejectMismatchedPairs(t *testing.T) {
	a, _ := cryptocore.GeneratePreKey()
	b, _ := cryptocore.GeneratePreKey()
	if _, _, err := responderPreKeys(a.PrivateKey, b.PublicKey, nil, nil); err == nil {
		t.Fatal("mismatched signed prekey accepted")
	}
	if _, _, err := responderPreKeys(a.PrivateKey, a.PublicKey, b.PrivateKey, a.PublicKey); err == nil {
		t.Fatal("mismatched one-time prekey accepted")
	}
	if _, _, err := responderPreKeys(a.PrivateKey, a.PublicKey, b.PrivateKey, nil); err == nil {
		t.Fatal("one-time prekey without public half accepted")
	}
	spk, otpk, err := responderPreKeys(a.PrivateKey, a.PublicKey, nil, nil)
	if err != nil || spk == nil || otpk != nil {
		t.Fatalf("valid signed-prekey-only input rejected: %v", err)
	}
}
