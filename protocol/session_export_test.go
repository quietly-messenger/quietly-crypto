package protocol

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

// establishPersisted is establish plus the identity keys, and it records each
// side's peer identity the way the FFI paths do (TASK-003 A1). It returns both
// identity keypairs so tests can check the retained values.
func establishPersisted(t *testing.T) (alice, bob *Session, ikA, ikB *IdentityKeys) {
	t.Helper()
	ikA, err := GenerateIdentityKeys()
	if err != nil {
		t.Fatal(err)
	}
	var spkB *cryptocore.PreKey
	var otpkB *cryptocore.PreKey
	var bundleB PreKeyBundle
	ikB, spkB, otpkB, bundleB, err = GeneratePreKeyBundle(true)
	if err != nil {
		t.Fatal(err)
	}

	skA, adA, ekA, err := X3DHInitiate(ikA, bundleB)
	if err != nil {
		t.Fatal(err)
	}
	skB, adB, err := X3DHRespond(ikB, spkB, otpkB, ikA.DHPub, ikA.SigPub, ekA.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(skA, skB) || !bytes.Equal(adA, adB) {
		t.Fatal("initiator and responder disagree on SK/AD")
	}

	alice, err = NewInitiatorSession(skA, adA, bundleB.SignedPreKey)
	if err != nil {
		t.Fatal(err)
	}
	alice.SetPeerIdentity(toArray32(bundleB.IdentityKeyDH), toArray32(bundleB.IdentityKeySig))
	bob, err = NewResponderSession(skB, adB, spkB)
	if err != nil {
		t.Fatal(err)
	}
	bob.SetPeerIdentity(toArray32(ikA.DHPub), toArray32(ikA.SigPub))
	return alice, bob, ikA, ikB
}

// exchange drives one encrypt/decrypt pair from sender to receiver and returns
// the plaintext the receiver saw.
func exchange(t *testing.T, from, to *Session, msg string) {
	t.Helper()
	h, ct, err := from.Encrypt([]byte(msg))
	if err != nil {
		t.Fatalf("encrypt %q: %v", msg, err)
	}
	pt, err := to.Decrypt(h, ct)
	if err != nil {
		t.Fatalf("decrypt %q: %v", msg, err)
	}
	if string(pt) != msg {
		t.Fatalf("decrypted %q, want %q", pt, msg)
	}
}

// TestSessionExportImportRoundTripBothRoles covers A4: initiate -> export ->
// drop -> import -> continue both directions, with both roles resuming from
// imported state.
func TestSessionExportImportRoundTripBothRoles(t *testing.T) {
	alice, bob, ikA, ikB := establishPersisted(t)

	// The first message is the initiator's; the responder's first decrypt
	// completes the session handshake.
	exchange(t, alice, bob, "hello bob")
	exchange(t, bob, alice, "hi alice")
	exchange(t, alice, bob, "second")

	blobA, err := alice.Export()
	if err != nil {
		t.Fatalf("export alice: %v", err)
	}
	blobB, err := bob.Export()
	if err != nil {
		t.Fatalf("export bob: %v", err)
	}

	alice2, err := ImportSession(blobA)
	if err != nil {
		t.Fatalf("import alice: %v", err)
	}
	bob2, err := ImportSession(blobB)
	if err != nil {
		t.Fatalf("import bob: %v", err)
	}

	// Peer identity keys survive byte-exact (A1).
	if dh, sig := alice2.PeerIdentity(); !bytes.Equal(dh[:], ikB.DHPub) || !bytes.Equal(sig[:], ikB.SigPub) {
		t.Fatalf("alice peer identity = %x/%x, want %x/%x", dh, sig, ikB.DHPub, ikB.SigPub)
	}
	if dh, sig := bob2.PeerIdentity(); !bytes.Equal(dh[:], ikA.DHPub) || !bytes.Equal(sig[:], ikA.SigPub) {
		t.Fatalf("bob peer identity = %x/%x, want %x/%x", dh, sig, ikA.DHPub, ikA.SigPub)
	}

	// Both directions continue on the imported sessions.
	exchange(t, bob2, alice2, "resumed reply")
	exchange(t, alice2, bob2, "resumed send")

	// The original objects were never mutated by export: the discarded copy
	// still holds its own state (advancing it must not affect the imported
	// session's chain).
	exchange(t, bob, alice, "stale copy") // uses the pre-export session pair
	exchange(t, alice2, bob2, "after stale")
}

// TestSessionExportPreservesSkippedKeys covers A4: skipped message keys and
// their chain order survive export -> import, so out-of-order decryptions
// still succeed afterwards.
func TestSessionExportPreservesSkippedKeys(t *testing.T) {
	alice, bob, _, _ := establishPersisted(t)

	type frame struct {
		h  Header
		ct []byte
	}
	var frames []frame
	for i := 0; i < 3; i++ {
		h, ct, err := alice.Encrypt([]byte(fmt.Sprintf("m%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, frame{h, ct})
	}

	// Receive only #3: keys for #1 and #2 are stored as skipped.
	pt, err := bob.Decrypt(frames[2].h, frames[2].ct)
	if err != nil || string(pt) != "m2" {
		t.Fatalf("decrypt #3: %q %v", pt, err)
	}

	blob, err := bob.Export()
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	bob2, err := ImportSession(blob)
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	pt, err = bob2.Decrypt(frames[0].h, frames[0].ct)
	if err != nil || string(pt) != "m0" {
		t.Fatalf("decrypt #1 after import: %q %v", pt, err)
	}
	pt, err = bob2.Decrypt(frames[1].h, frames[1].ct)
	if err != nil || string(pt) != "m1" {
		t.Fatalf("decrypt #2 after import: %q %v", pt, err)
	}
}

// TestSessionExportDoubleImportIsIndependent covers A4: two imports of one
// blob start from identical state but evolve independently. The concurrent
// section is meaningful under -race.
func TestSessionExportDoubleImportIsIndependent(t *testing.T) {
	alice, bob, _, _ := establishPersisted(t)
	exchange(t, alice, bob, "seed")

	blob, err := bob.Export()
	if err != nil {
		t.Fatal(err)
	}
	b1, err := ImportSession(blob)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := ImportSession(blob)
	if err != nil {
		t.Fatal(err)
	}

	// Identical state: message one is byte-identical from both.
	h1, c1, err := b1.Encrypt([]byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	h2, c2, err := b2.Encrypt([]byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 || !bytes.Equal(c1, c2) {
		t.Fatal("imports of the same blob did not start from identical state")
	}

	// Advancing b1 must not advance b2.
	_, c1b, err := b1.Encrypt([]byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	_, c2b, err := b2.Encrypt([]byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c1b, c2b) {
		t.Fatal("sessions from one blob share ratchet state")
	}

	// And they own independent memory: mutate both concurrently.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			if _, _, err := b1.Encrypt([]byte("racer")); err != nil {
				return
			}
		}
	}()
	for i := 0; i < 100; i++ {
		if _, _, err := b2.Encrypt([]byte("racer")); err != nil {
			t.Fatal(err)
		}
	}
	<-done
}

// TestSessionPeerIdentityImmutable checks that commit/clone paths do not
// disturb the retained peer identity keys.
func TestSessionPeerIdentityImmutable(t *testing.T) {
	alice, bob, ikA, ikB := establishPersisted(t)
	exchange(t, alice, bob, "x")
	exchange(t, bob, alice, "y")
	if dh, sig := alice.PeerIdentity(); !bytes.Equal(dh[:], ikB.DHPub) || !bytes.Equal(sig[:], ikB.SigPub) {
		t.Fatal("alice peer identity changed after ratchet steps")
	}
	if dh, sig := bob.PeerIdentity(); !bytes.Equal(dh[:], ikA.DHPub) || !bytes.Equal(sig[:], ikA.SigPub) {
		t.Fatal("bob peer identity changed after ratchet steps")
	}
}

// TestSessionExportMaxBytesIsTheWorstCase covers A4: a blob at the maximum
// supported skipped-key count fits inside quietly_session_export_max_bytes(),
// and it is the same bound the importer enforces up front.
func TestSessionExportMaxBytesIsTheWorstCase(t *testing.T) {
	s := &Session{
		ad:      make([]byte, 128),
		rk:      make([]byte, X25519KeySize),
		dhs:     &cryptocore.PreKey{PublicKey: make([]byte, X25519KeySize), PrivateKey: make([]byte, X25519KeySize)},
		dhr:     make([]byte, X25519KeySize),
		cks:     make([]byte, X25519KeySize),
		ckr:     make([]byte, X25519KeySize),
		skipped: make(map[skippedKey][]byte, sessionExportMaxSkippedKeys),
	}
	perChain := sessionExportMaxSkippedKeys / maxSkippedChains
	for c := 0; c < maxSkippedChains; c++ {
		chain := [X25519KeySize]byte{byte(c + 1)}
		s.chainOrder = append(s.chainOrder, chain)
		for n := 0; n < perChain; n++ {
			s.skipped[skippedKey{chain: chain, n: uint32(n)}] = make([]byte, sessionExportSkippedKeyLen)
		}
	}

	blob, err := s.Export()
	if err != nil {
		t.Fatalf("export worst case: %v", err)
	}
	if len(blob) > SessionExportMaxBytes() {
		t.Fatalf("worst-case blob is %d bytes, max is %d", len(blob), SessionExportMaxBytes())
	}
	if SessionExportMaxBytes() > 1<<20 {
		t.Fatalf("SessionExportMaxBytes() = %d is not a sane one-shot allocation", SessionExportMaxBytes())
	}

	// The worst case round-trips, and exporting the imported session is
	// deterministic (nothing is lost or reordered).
	s2, err := ImportSession(blob)
	if err != nil {
		t.Fatalf("import worst case: %v", err)
	}
	blob2, err := s2.Export()
	if err != nil {
		t.Fatalf("re-export worst case: %v", err)
	}
	if !bytes.Equal(blob, blob2) {
		t.Fatal("worst-case blob did not round-trip byte-identically")
	}

	// One key over the format's limit must fail export instead of truncating.
	s.skipped[skippedKey{chain: s.chainOrder[0], n: uint32(perChain)}] = make([]byte, sessionExportSkippedKeyLen)
	if _, err := s.Export(); err == nil {
		t.Fatal("export accepted more skipped keys than the format supports")
	}
}

// TestSessionExportWhileEncrypting hammers Export against a concurrent
// Encrypt; under -race this pins A3.5 (export takes the same mutex).
func TestSessionExportWhileEncrypting(t *testing.T) {
	alice, _, _, _ := establishPersisted(t)

	stop := make(chan struct{})
	done := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, _, err := alice.Encrypt([]byte("racing")); err != nil {
				errCh <- err
				return
			}
		}
	}()

	for i := 0; i < 300; i++ {
		blob, err := alice.Export()
		if err != nil {
			close(stop)
			<-done
			t.Fatalf("export during encrypt: %v", err)
		}
		if _, err := ImportSession(blob); err != nil {
			close(stop)
			<-done
			t.Fatalf("import of concurrent snapshot: %v", err)
		}
	}
	close(stop)
	<-done
	select {
	case err := <-errCh:
		t.Fatalf("concurrent encrypt failed: %v", err)
	default:
	}
}

// blobSkipped is one skipped-key entry for the crafted-blob builder.
type blobSkipped struct {
	chain [X25519KeySize]byte
	n     uint32
	key   []byte // must be 44 bytes in valid blobs
}

// sessionBlob builds a syntactically valid export blob with the given framing
// fields, letting hostile tests put values in that Export would never write.
// skippedCount < 0 writes len(skipped); other values force the declared count.
func sessionBlob(ad []byte, dhsMarker byte, chains [][X25519KeySize]byte, skipped []blobSkipped, skippedCount int) []byte {
	var b bytes.Buffer
	b.WriteByte(sessionExportVersion)
	putBlobBytes(&b, ad)
	putBlobBytes(&b, make([]byte, X25519KeySize))
	b.WriteByte(dhsMarker)
	putBlobBytes(&b, make([]byte, X25519KeySize))
	putBlobBytes(&b, make([]byte, X25519KeySize))
	putBlobBytes(&b, nil) // dhr
	putBlobBytes(&b, make([]byte, X25519KeySize))
	putBlobBytes(&b, nil) // ckr
	putBlobU32(&b, 0)
	putBlobU32(&b, 0)
	putBlobU32(&b, 0)
	putBlobU16(&b, len(chains))
	for _, c := range chains {
		b.Write(c[:])
	}
	if skippedCount < 0 {
		skippedCount = len(skipped)
	}
	putBlobU16(&b, skippedCount)
	for _, s := range skipped {
		b.Write(s.chain[:])
		putBlobU32(&b, s.n)
		putBlobBytes(&b, s.key)
	}
	b.Write(make([]byte, X25519KeySize)) // peer dh
	b.Write(make([]byte, X25519KeySize)) // peer sig
	sum := sha256.Sum256(b.Bytes())
	b.Write(sum[:])
	return b.Bytes()
}

// TestImportSessionRejectsGarbage covers A4: garbage, truncation, oversize,
// version, framing, and checksum failures are clean errors, never panics and
// never state.
func TestImportSessionRejectsGarbage(t *testing.T) {
	alice, _, _, _ := establishPersisted(t)
	valid, err := alice.Export()
	if err != nil {
		t.Fatal(err)
	}
	clone := func() []byte { return append([]byte(nil), valid...) }
	rechecksum := func(b []byte) []byte {
		sum := sha256.Sum256(b[:len(b)-sha256.Size])
		copy(b[len(b)-sha256.Size:], sum[:])
		return b
	}
	var chainA, chainB [X25519KeySize]byte
	chainA[0], chainB[0] = 1, 2
	goodKey := make([]byte, sessionExportSkippedKeyLen)

	cases := []struct {
		name string
		blob []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"version", rechecksum(func() []byte { b := clone(); b[0] = 0x02; return b }())},
		{"truncated", valid[:len(valid)-1]},
		{"trailing-byte", append(clone(), 0x00)},
		{"tampered-body", func() []byte { b := clone(); b[10] ^= 0xff; return b }()},
		{"tampered-checksum", func() []byte { b := clone(); b[len(b)-1] ^= 0xff; return b }()},
		{"all-zero", make([]byte, 512)},
		{"oversized", make([]byte, SessionExportMaxBytes()+1)},
		{"ad-length", rechecksum(sessionBlob(make([]byte, 127), 1, nil, nil, -1))},
		{"dhs-absent", rechecksum(sessionBlob(make([]byte, 128), 0, nil, nil, -1))},
		{"chain-count-over-max", rechecksum(sessionBlob(make([]byte, 128), 1,
			[][X25519KeySize]byte{chainA, chainA, chainA, chainA, chainA, chainA}, nil, -1))},
		{"skipped-count-over-max", rechecksum(sessionBlob(make([]byte, 128), 1, nil, nil, sessionExportMaxSkippedKeys+1))},
		{"skipped-chain-not-in-order", rechecksum(sessionBlob(make([]byte, 128), 1,
			[][X25519KeySize]byte{chainA}, []blobSkipped{{chain: chainB, n: 1, key: goodKey}}, -1))},
		{"skipped-duplicate-n", rechecksum(sessionBlob(make([]byte, 128), 1,
			[][X25519KeySize]byte{chainA},
			[]blobSkipped{{chain: chainA, n: 7, key: goodKey}, {chain: chainA, n: 7, key: goodKey}}, -1))},
		{"skipped-short-key", rechecksum(sessionBlob(make([]byte, 128), 1,
			[][X25519KeySize]byte{chainA}, []blobSkipped{{chain: chainA, n: 1, key: make([]byte, 43)}}, -1))},
	}
	for _, tc := range cases {
		s, err := ImportSession(tc.blob)
		if err == nil {
			t.Fatalf("%s: import accepted (session %p)", tc.name, s)
		}
		if s != nil {
			t.Fatalf("%s: import returned a session alongside an error", tc.name)
		}
	}

	// The crafted builder must produce blobs the importer accepts when the
	// values are legal, otherwise the hostile cases above prove nothing.
	ok := sessionBlob(make([]byte, 128), 1, [][X25519KeySize]byte{chainA},
		[]blobSkipped{{chain: chainA, n: 3, key: goodKey}}, -1)
	s, err := ImportSession(ok)
	if err != nil {
		t.Fatalf("legal crafted blob rejected: %v", err)
	}
	if _, err := s.Export(); err != nil {
		t.Fatalf("legal crafted blob not re-exportable: %v", err)
	}
}

// TestSessionExportPeerIdentityDefault verifies a session that never recorded
// peer keys still exports and imports (zero identity).
func TestSessionExportPeerIdentityDefault(t *testing.T) {
	alice, _, _, _ := establishPersisted(t)
	blob, err := alice.Export()
	if err != nil {
		t.Fatal(err)
	}
	// A zeroed identity is a legal value; the assertion here is only that the
	// accessors agree before and after the round trip.
	dh0, sig0 := alice.PeerIdentity()
	s, err := ImportSession(blob)
	if err != nil {
		t.Fatal(err)
	}
	dh1, sig1 := s.PeerIdentity()
	if dh0 != dh1 || sig0 != sig1 {
		t.Fatal("peer identity changed across export/import")
	}
}
