package cryptocore

import (
	"bytes"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type nistVectors struct {
	KeyGen768  []keyGenVector   `json:"mlkem768_keygen"`
	KeyGen1024 []keyGenVector   `json:"mlkem1024_keygen"`
	Encap768   []encapVector    `json:"mlkem768_encap"`
	Encap1024  []encapVector    `json:"mlkem1024_encap"`
	EK768      []ekCheckVector  `json:"mlkem768_ekcheck"`
	EK1024     []ekCheckVector  `json:"mlkem1024_ekcheck"`
	Decap768   []decapVector    `json:"mlkem768_decap"`
	Decap1024  []decapVector    `json:"mlkem1024_decap"`
	MLDSAGen   []mldsaGenVector `json:"mldsa65_keygen"`
	MLDSAVer   []mldsaVerVector `json:"mldsa65_sigver"`
}

type keyGenVector struct {
	ID   int
	Seed []byte
	EK   string `json:"ek_sha256"`
}

type encapVector struct {
	ID       int
	EK, M, K []byte
	C        string `json:"c_sha256"`
}

type ekCheckVector struct {
	ID     int
	EK     []byte
	Valid  bool
	Reason string
}

type decapVector struct {
	ID         int
	Seed, C, K []byte
	Valid      bool
	Comment    string
}

type mldsaGenVector struct {
	ID   int
	Seed []byte
	PK   string `json:"pk_sha256"`
}

type mldsaVerVector struct {
	ID                int
	PK, Ctx, Msg, Sig []byte
	Valid             bool
	Reason            string
}

func loadJSON(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func testX(t *testing.T) []byte {
	t.Helper()
	k, err := GeneratePreKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey
}

// TestMLKEMVectors runs the NIST ACVP and Wycheproof vectors through the hybrid
// key types, so that a mistake in how the halves are cut apart shows as well.
func TestMLKEMVectors(t *testing.T) {
	var v nistVectors
	loadJSON(t, "nist.json", &v)
	if len(v.KeyGen768) == 0 || len(v.KeyGen1024) == 0 || len(v.Encap768) == 0 || len(v.Encap1024) == 0 ||
		len(v.EK768) == 0 || len(v.EK1024) == 0 || len(v.Decap768) == 0 || len(v.Decap1024) == 0 {
		t.Fatal("vector file is incomplete")
	}
	x := testX(t)

	for _, tc := range v.KeyGen768 {
		k, err := NewHybrid768Private(append(make([]byte, 32), tc.Seed...))
		if err != nil {
			t.Fatalf("keygen 768 #%d: %v", tc.ID, err)
		}
		if sum(k.Public().Bytes()[32:]) != tc.EK {
			t.Errorf("keygen 768 #%d: wrong encapsulation key", tc.ID)
		}
	}
	for _, tc := range v.KeyGen1024 {
		k, err := NewHybrid1024Private(append(make([]byte, 32), tc.Seed...))
		if err != nil {
			t.Fatalf("keygen 1024 #%d: %v", tc.ID, err)
		}
		if sum(k.Public().Bytes()[32:]) != tc.EK {
			t.Errorf("keygen 1024 #%d: wrong encapsulation key", tc.ID)
		}
	}
	for _, tc := range v.Encap768 {
		p, err := ParseHybrid768Public(append(x[:32:32], tc.EK...))
		if err != nil {
			t.Fatalf("encap 768 #%d: %v", tc.ID, err)
		}
		k, c, err := mlkemtest.Encapsulate768(p.Encapsulator(), tc.M)
		if err != nil || !bytes.Equal(k, tc.K) || sum(c) != tc.C {
			t.Errorf("encap 768 #%d: mismatch (%v)", tc.ID, err)
		}
	}
	for _, tc := range v.Encap1024 {
		p, err := ParseHybrid1024Public(append(x[:32:32], tc.EK...))
		if err != nil {
			t.Fatalf("encap 1024 #%d: %v", tc.ID, err)
		}
		k, c, err := mlkemtest.Encapsulate1024(p.Encapsulator(), tc.M)
		if err != nil || !bytes.Equal(k, tc.K) || sum(c) != tc.C {
			t.Errorf("encap 1024 #%d: mismatch (%v)", tc.ID, err)
		}
	}
	for _, tc := range v.EK768 {
		if _, err := ParseHybrid768Public(append(x[:32:32], tc.EK...)); (err == nil) != tc.Valid {
			t.Errorf("key check 768 #%d (%s): err = %v, want valid = %v", tc.ID, tc.Reason, err, tc.Valid)
		}
	}
	for _, tc := range v.EK1024 {
		if _, err := ParseHybrid1024Public(append(x[:32:32], tc.EK...)); (err == nil) != tc.Valid {
			t.Errorf("key check 1024 #%d (%s): err = %v, want valid = %v", tc.ID, tc.Reason, err, tc.Valid)
		}
	}
	for _, tc := range v.Decap768 {
		k, err := NewHybrid768Private(append(make([]byte, 32), tc.Seed...))
		if err == nil {
			var ss []byte
			ss, err = k.Decapsulate(tc.C)
			if tc.Valid && !bytes.Equal(ss, tc.K) {
				t.Errorf("decap 768 #%d (%s): wrong secret", tc.ID, tc.Comment)
			}
		}
		if (err == nil) != tc.Valid {
			t.Errorf("decap 768 #%d (%s): err = %v, want valid = %v", tc.ID, tc.Comment, err, tc.Valid)
		}
	}
	for _, tc := range v.Decap1024 {
		k, err := NewHybrid1024Private(append(make([]byte, 32), tc.Seed...))
		if err == nil {
			var ss []byte
			ss, err = k.Decapsulate(tc.C)
			if tc.Valid && !bytes.Equal(ss, tc.K) {
				t.Errorf("decap 1024 #%d (%s): wrong secret", tc.ID, tc.Comment)
			}
		}
		if (err == nil) != tc.Valid {
			t.Errorf("decap 1024 #%d (%s): err = %v, want valid = %v", tc.ID, tc.Comment, err, tc.Valid)
		}
	}
}

// TestMLDSAVectors checks the standard library against NIST ACVP.
func TestMLDSAVectors(t *testing.T) {
	var v nistVectors
	loadJSON(t, "nist.json", &v)
	if len(v.MLDSAGen) == 0 || len(v.MLDSAVer) == 0 {
		t.Fatal("vector file is incomplete")
	}
	for _, tc := range v.MLDSAGen {
		k, err := NewCompositePrivateKey(append(tc.Seed, make([]byte, 32)...))
		if err != nil {
			t.Fatalf("keygen #%d: %v", tc.ID, err)
		}
		if sum(k.PublicKey()[:mldsa.MLDSA65PublicKeySize]) != tc.PK {
			t.Errorf("keygen #%d: wrong public key", tc.ID)
		}
	}
	for _, tc := range v.MLDSAVer {
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), tc.PK)
		if err != nil {
			t.Fatalf("sigver #%d: %v", tc.ID, err)
		}
		err = mldsa.Verify(pk, tc.Msg, tc.Sig, &mldsa.Options{Context: string(tc.Ctx)})
		if (err == nil) != tc.Valid {
			t.Errorf("sigver #%d (%s): err = %v, want valid = %v", tc.ID, tc.Reason, err, tc.Valid)
		}
	}
}

// TestCompositeVectors checks prefix, label, order and key format against the
// test vectors of the IETF draft.
func TestCompositeVectors(t *testing.T) {
	var v struct{ M, Ctx, PK, SK, S, SWithContext []byte }
	loadJSON(t, "composite.json", &v)
	k, err := NewCompositePrivateKey(v.SK)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.PublicKey(), v.PK) {
		t.Fatal("public key does not match the vector")
	}
	if err := verifyComposite(v.PK, "", v.M, v.S); err != nil {
		t.Errorf("empty context: %v", err)
	}
	if err := VerifyComposite(v.PK, string(v.Ctx), v.M, v.SWithContext); err != nil {
		t.Errorf("with context: %v", err)
	}
	if VerifyComposite(v.PK, string(v.Ctx), v.M, v.S) == nil {
		t.Error("a signature without context verified with one")
	}
}

func TestCompositeBothHalvesCount(t *testing.T) {
	k, err := GenerateCompositeKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("message")
	sig, err := k.Sign("quietly/2 test", msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != CompositeSignatureSize || CompositeSignatureSize != 3373 || CompositePublicKeySize != 1984 {
		t.Fatalf("sizes: sig %d, constants %d and %d", len(sig), CompositeSignatureSize, CompositePublicKeySize)
	}
	if err := VerifyComposite(k.PublicKey(), "quietly/2 test", msg, sig); err != nil {
		t.Fatal(err)
	}
	bad := func(name string, pub []byte, ctx string, m, s []byte) {
		t.Helper()
		if VerifyComposite(pub, ctx, m, s) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	flip := func(b []byte, i int) []byte {
		c := bytes.Clone(b)
		c[i] ^= 1
		return c
	}
	bad("ML-DSA half changed", k.PublicKey(), "quietly/2 test", msg, flip(sig, 100))
	bad("Ed25519 half changed", k.PublicKey(), "quietly/2 test", msg, flip(sig, len(sig)-40))
	bad("other context", k.PublicKey(), "quietly/2 tesu", msg, sig)
	bad("empty context", k.PublicKey(), "", msg, sig)
	bad("other message", k.PublicKey(), "quietly/2 test", []byte("messagf"), sig)
	bad("short signature", k.PublicKey(), "quietly/2 test", msg, sig[:len(sig)-1])
	bad("long signature", k.PublicKey(), "quietly/2 test", msg, append(bytes.Clone(sig), 0))
	bad("no signature", k.PublicKey(), "quietly/2 test", msg, nil)
	bad("no key", nil, "quietly/2 test", msg, sig)

	// A key that shares only one half with the signer must not verify.
	other, err := GenerateCompositeKey()
	if err != nil {
		t.Fatal(err)
	}
	cut := mldsa.MLDSA65PublicKeySize
	bad("foreign ML-DSA key", append(other.PublicKey()[:cut:cut], k.PublicKey()[cut:]...), "quietly/2 test", msg, sig)
	bad("foreign Ed25519 key", append(k.PublicKey()[:cut:cut], other.PublicKey()[cut:]...), "quietly/2 test", msg, sig)

	if _, err := k.Sign("", msg); err == nil {
		t.Error("signed without a context")
	}
	if _, err := k.Sign(string(make([]byte, 256)), msg); err == nil {
		t.Error("signed with a context of 256 bytes")
	}
}

func TestHybridRoundTrip(t *testing.T) {
	a, err := GenerateHybrid768()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewHybrid768Private(a.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Public().Bytes(), b.Public().Bytes()) {
		t.Fatal("768: public key changed in a round trip")
	}
	p, err := ParseHybrid768Public(a.Public().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	ss, ct := p.Encapsulator().Encapsulate()
	got, err := b.Decapsulate(ct)
	if err != nil || !bytes.Equal(ss, got) {
		t.Fatalf("768: decapsulation failed: %v", err)
	}

	c, err := GenerateHybrid1024()
	if err != nil {
		t.Fatal(err)
	}
	q, err := ParseHybrid1024Public(c.Public().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	ss, ct = q.Encapsulator().Encapsulate()
	got, err = c.Decapsulate(ct)
	if err != nil || !bytes.Equal(ss, got) {
		t.Fatalf("1024: decapsulation failed: %v", err)
	}
	if Hybrid768PublicSize != 1216 || Hybrid1024PublicSize != 1600 || HybridPrivateSize != 96 {
		t.Fatal("key sizes differ from the specification")
	}
	d1, err1 := a.ECDH(c.Public().X())
	d2, err2 := c.ECDH(a.Public().X())
	if err1 != nil || err2 != nil || !bytes.Equal(d1, d2) {
		t.Fatal("X25519 halves do not agree")
	}
}

// TestHybridRejectsLowOrder feeds the well-known low-order points, including
// non-canonical encodings and ones with the top bit set.
func TestHybridRejectsLowOrder(t *testing.T) {
	good, err := GenerateHybrid768()
	if err != nil {
		t.Fatal(err)
	}
	good1024, err := GenerateHybrid1024()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	} {
		pt, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseHybrid768Public(append(bytes.Clone(pt), good.Public().Bytes()[32:]...)); err == nil {
			t.Errorf("768 accepted low-order point %s", h)
		}
		if _, err := ParseHybrid1024Public(append(bytes.Clone(pt), good1024.Public().Bytes()[32:]...)); err == nil {
			t.Errorf("1024 accepted low-order point %s", h)
		}
	}
}

func TestHybridRejectsWrongLengths(t *testing.T) {
	for _, n := range []int{0, 31, 32, 96, 1215, 1217, 1599, 1601} {
		if _, err := ParseHybrid768Public(make([]byte, n)); err == nil {
			t.Errorf("768 public key of %d bytes accepted", n)
		}
		if _, err := ParseHybrid1024Public(make([]byte, n)); err == nil {
			t.Errorf("1024 public key of %d bytes accepted", n)
		}
		if n == HybridPrivateSize {
			continue
		}
		if _, err := NewHybrid768Private(make([]byte, n)); err == nil {
			t.Errorf("768 private key of %d bytes accepted", n)
		}
		if _, err := NewHybrid1024Private(make([]byte, n)); err == nil {
			t.Errorf("1024 private key of %d bytes accepted", n)
		}
	}
	k, err := GenerateHybrid768()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, KEM768CiphertextSize - 1, KEM768CiphertextSize + 1, KEM1024CiphertextSize} {
		if _, err := k.Decapsulate(make([]byte, n)); err == nil {
			t.Errorf("ciphertext of %d bytes accepted", n)
		}
	}
}

// TestKDFLayout pins the info string and the default salt.
func TestKDFLayout(t *testing.T) {
	got, err := KDF([]byte("ikm"), nil, "quietly/2 x", []byte("ctx"), 42)
	if err != nil {
		t.Fatal(err)
	}
	want, err := HKDFSHA256([]byte("ikm"), make([]byte, 32), []byte("quietly/2 x\x00\x02\x01ctx"), 42)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("KDF info or salt differs from §1")
	}
	h := LabelHash("quietly/2 x", []byte("a"), []byte("b"))
	w := sha256.Sum256([]byte("quietly/2 x\x00ab"))
	if h != w {
		t.Error("LabelHash differs from §1")
	}
}

// The standard library's sizes are part of the wire format: these do not compile
// if one of them differs.
var (
	_ = [1]struct{}{}[mlkem.SeedSize-64]
	_ = [1]struct{}{}[mlkem.CiphertextSize768-1088]
	_ = [1]struct{}{}[mlkem.CiphertextSize1024-1568]
)
