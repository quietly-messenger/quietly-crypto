package main

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/protocol"
)

// The ffi package is package main, so Go forbids cgo in its test files: the
// raw C-ABI wrappers cannot be called with real handles from here. These tests
// therefore drive the same code paths the wrappers drive — initiatorSession /
// responderSession, the registry, protocol.Export/ImportSession — and the
// untyped-constant guard test below covers the wrappers' failure returns.

// TestSessionPersistenceEndToEnd covers A4 through the FFI's own paths:
// initiate/respond record peer identity, export -> free -> import resumes both
// directions, and skipped keys survive.
func TestSessionPersistenceEndToEnd(t *testing.T) {
	ikA, err := protocol.GenerateIdentityKeys()
	if err != nil {
		t.Fatal(err)
	}
	ikB, spkB, otpkB, bundleB, err := protocol.GeneratePreKeyBundle(true)
	if err != nil {
		t.Fatal(err)
	}
	alice, initial, err := initiatorSession(ikA, bundleB, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	bob, firstPT, err := responderSession(ikB, spkB, otpkB, initial, ikA.DHPub, ikA.SigPub)
	if err != nil {
		t.Fatal(err)
	}
	if string(firstPT) != "hello" {
		t.Fatalf("first plaintext = %q", firstPT)
	}
	hA := sessions.add(alice)
	defer sessions.remove(hA)
	hB := sessions.add(bob)
	defer sessions.remove(hB)

	// A1: the initiator path retains the bundle's identity keys, the responder
	// path the initial message's keys.
	if dh, sig := alice.PeerIdentity(); !bytes.Equal(dh[:], bundleB.IdentityKeyDH) || !bytes.Equal(sig[:], bundleB.IdentityKeySig) {
		t.Fatalf("initiator peer identity = %x/%x, want bundle %x/%x", dh, sig, bundleB.IdentityKeyDH, bundleB.IdentityKeySig)
	}
	if dh, sig := bob.PeerIdentity(); !bytes.Equal(dh[:], ikA.DHPub) || !bytes.Equal(sig[:], ikA.SigPub) {
		t.Fatalf("responder peer identity = %x/%x, want initial-message %x/%x", dh, sig, ikA.DHPub, ikA.SigPub)
	}

	// Alice sends three frames (normal messages, exactly as
	// quietly_session_encrypt produces them); bob receives only the last.
	frames := make([][]byte, 3)
	for i := range frames {
		h, ct, err := alice.Encrypt([]byte(fmt.Sprintf("m%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		frames[i] = protocol.EncodeNormalMessage(h, ct)
	}
	norm, err := protocol.DecodeNormalMessage(frames[2])
	if err != nil {
		t.Fatal(err)
	}
	if got, err := bob.Decrypt(norm.Header, norm.Ciphertext); err != nil || string(got) != "m2" {
		t.Fatalf("bob decrypt #3: %q %v", got, err)
	}

	// Export bob, free his handle (which wipes the session), re-import: the
	// restart path the client contract prescribes.
	dhB, sigB := bob.PeerIdentity()
	blobB, err := bob.Export()
	if err != nil {
		t.Fatal(err)
	}
	if len(blobB) > protocol.SessionExportMaxBytes() {
		t.Fatalf("blob %d bytes exceeds the advertised max %d", len(blobB), protocol.SessionExportMaxBytes())
	}
	sessions.remove(hB)
	bob2, err := protocol.ImportSession(blobB)
	if err != nil {
		t.Fatalf("import after free: %v", err)
	}
	hB2 := sessions.add(bob2)
	defer sessions.remove(hB2)

	// Skipped keys and peer identity survived.
	for i, want := range []string{"m0", "m1"} {
		norm, err := protocol.DecodeNormalMessage(frames[i])
		if err != nil {
			t.Fatal(err)
		}
		got, err := bob2.Decrypt(norm.Header, norm.Ciphertext)
		if err != nil || string(got) != want {
			t.Fatalf("bob2 decrypt #%d: %q %v", i+1, got, err)
		}
	}
	if dh, sig := bob2.PeerIdentity(); dh != dhB || sig != sigB {
		t.Fatal("responder peer identity changed across export/import")
	}

	// Bob replies from imported state; alice decrypts.
	h, ct, err := bob2.Encrypt([]byte("reply"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := alice.Decrypt(h, ct); err != nil || string(got) != "reply" {
		t.Fatalf("alice decrypt of reply: %q %v", got, err)
	}

	// Alice round-trips as well; the conversation continues on both imported
	// sides.
	blobA, err := alice.Export()
	if err != nil {
		t.Fatal(err)
	}
	alice2, err := protocol.ImportSession(blobA)
	if err != nil {
		t.Fatal(err)
	}
	hA2 := sessions.add(alice2)
	defer sessions.remove(hA2)
	h, ct, err = alice2.Encrypt([]byte("after import"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := bob2.Decrypt(h, ct); err != nil || string(got) != "after import" {
		t.Fatalf("bob2 decrypt after both imports: %q %v", got, err)
	}
}

// TestSessionImportFailureAddsNoHandle covers A2: a rejected import leaves the
// registry untouched (the wrapper returns 0 without a handle).
func TestSessionImportFailureAddsNoHandle(t *testing.T) {
	before := func() int {
		sessions.mu.Lock()
		defer sessions.mu.Unlock()
		return len(sessions.sessions)
	}()

	garbage := [][]byte{
		nil,
		{0x01},
		{0x02, 0x03},
		bytes.Repeat([]byte{0xff}, 64),
		make([]byte, protocol.SessionExportMaxBytes()+1),
	}
	for i, b := range garbage {
		if s, err := protocol.ImportSession(b); err == nil {
			t.Fatalf("garbage #%d imported (session %p)", i, s)
		}
	}
	if after := func() int {
		sessions.mu.Lock()
		defer sessions.mu.Unlock()
		return len(sessions.sessions)
	}(); after != before {
		t.Fatalf("registry size changed from %d to %d", before, after)
	}
}

// TestSessionExportABIGuards exercises the raw wrappers' failure returns. Only
// untyped constants and nil can be passed from a cgo-free test file, so this
// covers exactly the guard paths that do not need a live handle; the live
// paths are covered above at the Go level.
func TestSessionExportABIGuards(t *testing.T) {
	if int(quietly_session_export_max_bytes()) != protocol.SessionExportMaxBytes() {
		t.Fatalf("quietly_session_export_max_bytes() = %d, protocol says %d",
			int(quietly_session_export_max_bytes()), protocol.SessionExportMaxBytes())
	}
	if quietly_session_export(0xdeadbeef, nil, 0, nil) != -1 {
		t.Fatal("export(unknown handle) did not return -1")
	}
	if quietly_session_peer_identity(0xdeadbeef, nil, nil) != -1 {
		t.Fatal("peer_identity(unknown handle) did not return -1")
	}
	if quietly_session_import(nil, 0) != 0 {
		t.Fatal("import(nil, 0) did not return 0")
	}
	if quietly_session_import(nil, 1) != 0 {
		t.Fatal("import(nil, 1) did not return 0")
	}
	if quietly_session_import(nil, 1<<20) != 0 {
		t.Fatal("import(nil, oversized) did not return 0")
	}
}
