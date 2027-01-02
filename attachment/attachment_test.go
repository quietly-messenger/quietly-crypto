package attachment

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"testing"
)

func data(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i>>8)
	}
	return b
}

func encrypt(t testing.TB, plain []byte) (obj, key, digest []byte) {
	t.Helper()
	var out bytes.Buffer
	key, digest, err := Encrypt(&out, bytes.NewReader(plain), int64(len(plain)))
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), key, digest
}

// interesting sizes: around the floor, chunk borders and Padmé steps.
var sizes = []int{0, 1, 7, 100, minPadded - 9, minPadded - 8, minPadded - 7, chunkSize - 9, chunkSize - 8, chunkSize - 7, chunkSize,
	2*chunkSize - 9, 2*chunkSize - 8, 2*chunkSize - 7, 100_000, 284_113, 1 << 20, 3_333_333}

func TestRoundTrip(t *testing.T) {
	for _, n := range sizes {
		plain := data(n)
		obj, key, digest := encrypt(t, plain)
		want, err := ObjectSize(int64(n))
		if err != nil || int64(len(obj)) != want || !ValidObjectSize(want) {
			t.Errorf("%d: object of %d bytes, want %d, valid %v, %v", n, len(obj), want, ValidObjectSize(want), err)
		}
		if sum := sha256.Sum256(obj); !bytes.Equal(sum[:], digest) {
			t.Errorf("%d: digest is not that of the object", n)
		}
		var back bytes.Buffer
		if err := Decrypt(&back, bytes.NewReader(obj), key, digest, int64(n)); err != nil || !bytes.Equal(back.Bytes(), plain) {
			t.Errorf("%d: %v", n, err)
		}
	}
}

// TestStreamingIsIndependentOfPieces feeds the same data in random pieces.
func TestStreamingIsIndependentOfPieces(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	plain := data(300_000)
	key := data(32)
	whole := encryptWith(t, key, plain, func() int { return len(plain) })
	for range 20 {
		got := encryptWith(t, key, plain, func() int { return rng.IntN(100_000) })
		if !bytes.Equal(got, whole) {
			t.Fatal("the object depends on how the file was fed")
		}
		d, err := NewDecryptor(key, digestOf(whole), int64(len(plain)))
		if err != nil {
			t.Fatal(err)
		}
		var back []byte
		for rest := whole; len(rest) > 0; {
			n := min(rng.IntN(100_000), len(rest))
			out, err := d.Update(rest[:n])
			if err != nil {
				t.Fatal(err)
			}
			back, rest = append(back, out...), rest[n:]
		}
		if err := d.Finish(); err != nil || !bytes.Equal(back, plain) {
			t.Fatalf("decryption in pieces: %v", err)
		}
	}
}

func digestOf(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func encryptWith(t testing.TB, key, plain []byte, step func() int) []byte {
	t.Helper()
	e, err := newEncryptor(key, int64(len(plain)))
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	for rest := plain; len(rest) > 0; {
		n := min(step(), len(rest))
		ct, err := e.Update(rest[:n])
		if err != nil {
			t.Fatal(err)
		}
		out, rest = append(out, ct...), rest[n:]
	}
	ct, digest, err := e.Finish()
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, ct...)
	if !bytes.Equal(digest, digestOf(out)) {
		t.Fatal("wrong digest")
	}
	return out
}

func TestTamperedObjects(t *testing.T) {
	plain := data(150_000)
	obj, key, digest := encrypt(t, plain)
	try := func(obj, key, digest []byte, size int) error {
		return Decrypt(&bytes.Buffer{}, bytes.NewReader(obj), key, digest, int64(size))
	}
	if err := try(obj, key, digest, len(plain)); err != nil {
		t.Fatal(err)
	}
	flip := func(i int) []byte { c := bytes.Clone(obj); c[i] ^= 1; return c }
	swap := append(append(bytes.Clone(obj[sealedSize:2*sealedSize]), obj[:sealedSize]...), obj[2*sealedSize:]...)
	for name, o := range map[string][]byte{
		"first byte changed": flip(0), "last byte changed": flip(len(obj) - 1), "middle changed": flip(sealedSize + 5),
		"cut by one": obj[:len(obj)-1], "cut at a chunk": obj[:2*sealedSize], "empty": nil,
		"one byte more": append(bytes.Clone(obj), 0), "chunks swapped": swap,
	} {
		// Also with a digest that fits the changed object: the tags alone have
		// to notice.
		if try(o, key, digest, len(plain)) == nil || try(o, key, digestOf(o), len(plain)) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if try(obj, key, data(32), len(plain)) != ErrCorrupt {
		t.Error("wrong digest accepted")
	}
	if try(obj, data(32), digest, len(plain)) == nil {
		t.Error("wrong key accepted")
	}
	// Another size with the same padded length is caught by the length field.
	a, _ := ObjectSize(int64(len(plain)))
	if b, _ := ObjectSize(int64(len(plain) - 1)); a != b {
		t.Fatal("test needs two sizes with one object size")
	}
	if try(obj, key, digest, len(plain)-1) != ErrCorrupt || try(obj, key, digest, len(plain)+1) != ErrCorrupt {
		t.Error("wrong size accepted")
	}
}

// TestPaddingMustBeZero builds an object whose padding carries data, as a
// modified sender could.
func TestPaddingMustBeZero(t *testing.T) {
	key := data(32)
	aead, err := newAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, minPadded)
	binary.BigEndian.PutUint64(buf, 10)
	for _, tc := range []struct {
		pos int
		ok  bool
	}{{17, true}, {18, false}, {minPadded - 1, false}} {
		b := bytes.Clone(buf)
		b[tc.pos] = 1
		obj := aead.Seal(nil, nonce(0, true), b, nil)
		err := Decrypt(&bytes.Buffer{}, bytes.NewReader(obj), key, digestOf(obj), 10)
		if (err == nil) != tc.ok {
			t.Errorf("byte %d: %v", tc.pos, err)
		}
	}
	// The last chunk without its flag: a file that seems to go on.
	obj := aead.Seal(nil, nonce(0, false), buf, nil)
	if Decrypt(&bytes.Buffer{}, bytes.NewReader(obj), key, digestOf(obj), 10) == nil {
		t.Error("missing last flag accepted")
	}
}

func TestSizes(t *testing.T) {
	// Every size the sender can produce is valid, and nothing in between is.
	produced := map[int64]bool{}
	for n := int64(0); n <= 300_000; n++ {
		s, err := ObjectSize(n)
		if err != nil {
			t.Fatal(err)
		}
		produced[s] = true
	}
	limit, _ := ObjectSize(300_000)
	for n := int64(0); n < limit; n++ {
		if ValidObjectSize(n) != produced[n] {
			t.Fatalf("object size %d: valid = %v, produced = %v", n, ValidObjectSize(n), produced[n])
		}
	}
	if ValidObjectSize(-1) || ValidObjectSize(MaxObjectSize+1) || ValidObjectSize(1<<62) {
		t.Error("impossible size accepted")
	}
	if _, err := ObjectSize(-1); err == nil {
		t.Error("negative size accepted")
	}
	for _, n := range []int64{MaxObjectSize, MaxObjectSize + 1, 1 << 62} {
		if _, err := ObjectSize(n); err != ErrTooLarge {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
	// The largest file, and its overhead.
	lo, hi := int64(0), int64(MaxObjectSize)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if _, err := ObjectSize(mid); err == nil {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if lo < 95<<20 {
		t.Errorf("largest file is only %d bytes", lo)
	}
	for n := int64(1 << 20); n < 90<<20; n = n*11/10 + 1 {
		s, err := ObjectSize(n)
		if err != nil || float64(s) > float64(n)*1.07 {
			t.Errorf("%d bytes become %d", n, s)
		}
	}
}

func TestMisuse(t *testing.T) {
	e, _, err := NewEncryptor(10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Update(data(11)); err != ErrLength {
		t.Error("more bytes than announced accepted")
	}
	if _, _, err := e.Finish(); err == nil {
		t.Error("finished after a failure")
	}
	e, _, _ = NewEncryptor(10)
	if _, err := e.Update(data(9)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Finish(); err != ErrLength {
		t.Error("fewer bytes than announced accepted")
	}
	if _, err := NewDecryptor(data(31), data(32), 1); err == nil {
		t.Error("short key accepted")
	}
	obj, key, digest := encrypt(t, data(10))
	d, _ := NewDecryptor(key, digest, 10)
	if _, err := d.Update(obj); err != nil {
		t.Fatal(err)
	}
	if d.Finish() != nil || d.Finish() == nil {
		t.Error("a decryptor can be finished once")
	}
	if _, err := d.Update(nil); err == nil {
		t.Error("update after the end")
	}

	// After a bad chunk, the right one does not help any more.
	bad := bytes.Clone(obj)
	bad[0]++
	d, _ = NewDecryptor(key, digest, 10)
	if _, err := d.Update(bad); err != ErrCorrupt {
		t.Errorf("bad chunk: %v", err)
	}
	if _, err := d.Update(obj); err == nil {
		t.Error("a decryptor goes on after a bad chunk")
	}
}

func TestClose(t *testing.T) {
	e, _, _ := NewEncryptor(1000)
	if _, err := e.Update(data(1000)); err != nil {
		t.Fatal(err)
	}
	buf := e.buf
	e.Close()
	e.Close()
	if !bytes.Equal(buf, make([]byte, len(buf))) {
		t.Error("the plaintext was not wiped")
	}
	if _, err := e.Update(nil); err == nil {
		t.Error("encryptor used after Close")
	}
	obj, key, digest := encrypt(t, data(1000))
	d, _ := NewDecryptor(key, digest, 1000)
	out, err := d.Update(obj)
	if err != nil {
		t.Fatal(err)
	}
	plain := d.plain[:1000]
	d.Close()
	d.Close()
	if !bytes.Equal(plain, make([]byte, 1000)) {
		t.Error("the decrypted chunk was not wiped")
	}
	if !bytes.Equal(out, data(1000)) {
		t.Error("what was returned belongs to the caller")
	}
	if _, err := d.Update(nil); err == nil {
		t.Error("decryptor used after Close")
	}
}

func FuzzDecrypt(f *testing.F) {
	obj, _, _ := encrypt(f, data(100))
	f.Add(obj, int64(100))
	f.Add([]byte{}, int64(0))
	f.Fuzz(func(t *testing.T, b []byte, size int64) {
		if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(b), data(32), digestOf(b), size); err == nil {
			t.Error("accepted an object nobody made")
		}
		if size >= 0 && size < 1<<20 {
			if n, err := ObjectSize(size); err != nil || !ValidObjectSize(n) {
				t.Errorf("size %d gives invalid object size %d", size, n)
			}
		}
	})
}

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

type vector struct {
	Size   int    `json:"size"` // plaintext byte i is (i*7 + (i>>8)) & 0xff
	Key    string `json:"key"`
	Object int    `json:"object_size"`
	Digest string `json:"digest"`
}

func TestVectors(t *testing.T) {
	var got []vector
	for _, n := range sizes {
		key := digestOf([]byte(fmt.Sprintf("attachment key %d", n)))
		obj := encryptWith(t, key, data(n), func() int { return n })
		got = append(got, vector{n, hex.EncodeToString(key), len(obj), hex.EncodeToString(digestOf(obj))})
	}
	b, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile("testdata/vectors.json", append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), b) {
		t.Errorf("the code no longer gives the stored answers:\n%s", b)
	}
}
