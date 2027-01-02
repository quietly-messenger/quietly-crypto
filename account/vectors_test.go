package account

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/pow"
	"github.com/quietly-messenger/quietly-crypto/quietly"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

const vectorFile = "testdata/vectors.json"

// vectors are known answers for everything deterministic in this package.
// scripts/check_vectors.py reads the same file with an independent
// implementation. Signatures are randomised, so the file holds one of each, and
// both sides verify it.
type vectors struct {
	RecoveryCode     []byte `json:"recovery_code"`
	RecoveryText     string `json:"recovery_text"`
	InviteCode       []byte `json:"invite_code"`
	InviteText       string `json:"invite_text"`
	AIK              []byte `json:"aik_pub"`
	UserID           string `json:"user_id"`
	Fingerprint      []byte `json:"aik_fp"`
	DeviceKeys       []byte `json:"device_keys"`
	CreatedAt        uint64 `json:"created_at"`
	Record           []byte `json:"record"`
	RecordHash       []byte `json:"record_hash"`
	DeviceIdent      []byte `json:"device_ident"`
	Username         string `json:"username"`
	Host             string `json:"host"`
	List             []byte `json:"list"`
	ListSig          []byte `json:"list_sig"`
	ListRef          string `json:"list_ref"`
	SignedPrekey     []byte `json:"signed_prekey_priv"`
	OneTimePrekey    []byte `json:"one_time_prekey_priv"`
	Manifest         []byte `json:"manifest"`
	ManifestSig      []byte `json:"manifest_sig"`
	NewRecoveryCode  []byte `json:"new_recovery_code"`
	ResetStatement   []byte `json:"reset_statement"`
	ResetSig         []byte `json:"reset_sig"`
	DeleteSig        []byte `json:"delete_sig"`
	NewFingerprint   []byte `json:"new_aik_fp"`
	SafetyNumber     string `json:"safety_number"`
	SafetyCode       []byte `json:"safety_code"`
	RequestCanonical string `json:"request_canonical"`
	RequestBody      []byte `json:"request_body"`
	RequestSig       []byte `json:"request_sig"`
	PoWChallenge     []byte `json:"pow_challenge"`
	PoWNonce         uint64 `json:"pow_nonce"`
	IntroSealed      []byte `json:"intro_sealed"`
	IntroNonce       uint64 `json:"intro_nonce"`
	PoWBits          int    `json:"pow_bits"`
}

func pattern(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// makeVectors computes everything from fixed inputs. Signatures are taken from
// old if it has them.
func makeVectors(t *testing.T, old *vectors) *vectors {
	t.Helper()
	sign := func(have []byte, k *cryptocore.CompositePrivateKey, ctx string, msg []byte) []byte {
		if have != nil {
			if err := cryptocore.VerifyComposite(k.PublicKey(), ctx, msg, have); err != nil {
				t.Errorf("stored signature for %q: %v", ctx, err)
			}
			return have
		}
		return must(k.Sign(ctx, msg))
	}
	v := &vectors{
		RecoveryCode: pattern(0x10, RecoveryCodeSize), InviteCode: pattern(0xe0, InviteCodeSize), NewRecoveryCode: pattern(0x80, RecoveryCodeSize),
		DeviceKeys: pattern(0x20, DeviceKeysSize), SignedPrekey: pattern(0x40, cryptocore.HybridPrivateSize), OneTimePrekey: pattern(0x60, cryptocore.HybridPrivateSize),
		CreatedAt: testNow, Username: "denys_1", Host: "q.example.org:8443", PoWBits: 12,
		PoWChallenge: pattern(0x33, pow.ChallengeSize), IntroSealed: pattern(0, 300), RequestBody: []byte(`{"a":1}`),
	}
	v.RecoveryText, v.InviteText = must(FormatCode(v.RecoveryCode)), must(FormatCode(v.InviteCode))
	aik, newAIK := must(KeyFromRecoveryCode(v.RecoveryCode)), must(KeyFromRecoveryCode(v.NewRecoveryCode))
	v.AIK = aik.PublicKey()
	id := must(DeriveUserID(v.AIK))
	v.UserID = id.String()
	fp, fp2 := must(AccountFingerprint(id, v.AIK)), must(AccountFingerprint(id, newAIK.PublicKey()))
	v.Fingerprint, v.NewFingerprint = fp[:], fp2[:]

	dev := must(NewDeviceKeys(v.DeviceKeys))
	v.Record = must(dev.Record(id, 1, v.CreatedAt))
	rh := RecordHash(v.Record)
	ident := NewDeviceIdent(fp, 1, rh)
	v.RecordHash, v.DeviceIdent = rh[:], ident[:]

	list := List{UserID: id, Version: 3, IssuedAt: testNow, NextDeviceID: 4, Username: v.Username, Host: v.Host,
		Entries: []ListEntry{{1, true, quietly.SuiteV2, rh}, {3, false, quietly.SuiteV2, [32]byte(pattern(0xa0, 32))}}}
	v.List = must(list.Encode())
	v.ListSig = sign(old.ListSig, aik, quietly.DomainV2DeviceList, v.List)
	v.ListRef = ListRef(3, ListHash(v.List))

	spk, otpk := must(cryptocore.NewHybrid1024Private(v.SignedPrekey)), must(cryptocore.NewHybrid1024Private(v.OneTimePrekey))
	v.Manifest = must((&Manifest{UserID: id, DeviceID: 1, ManifestID: 7, CreatedAt: testNow, SignedPrekey: PrekeyPublic{11, spk.Public()},
		OneTime: []OneTimeEntry{{100, OneTimeHash(otpk.Public().Bytes())}}}).Encode())
	v.ManifestSig = sign(old.ManifestSig, dev.DSK, quietly.DomainV2PrekeyManifest, v.Manifest)

	v.ResetStatement = must((&Reset{UserID: id, OldKey: v.AIK, NewKey: newAIK.PublicKey(), ListHash: ListHash(v.List)}).Encode())
	v.ResetSig = sign(old.ResetSig, aik, quietly.DomainV2IdentityReset, v.ResetStatement)
	v.DeleteSig = sign(old.DeleteSig, aik, quietly.DomainV2AccountDelete, deleteMessage(id, testNow))
	v.SafetyNumber, v.SafetyCode = SafetyNumber(fp, fp2), SafetyCode(fp2, fp)

	req := Request{Host: v.Host, Method: "PUT", Path: "/v2/device-list?x=1", TimestampMS: int64(testNow), Nonce: "AAECAwQFBgcICQoLDA0ODw", Body: v.RequestBody}
	c := must(req.canonical())
	v.RequestCanonical = string(c)
	v.RequestSig = sign(old.RequestSig, dev.DSK, quietly.DomainV2Request, c)

	v.PoWNonce = must(pow.SolveRegistration(v.PoWChallenge, v.Username, v.PoWBits))
	in := pow.Intro{TimestampMS: testNow, UserID: id, DeviceID: 1, Sealed: v.IntroSealed}
	v.IntroNonce = must(in.Solve(v.PoWBits))
	return v
}

func TestVectors(t *testing.T) {
	if *update {
		b := must(json.MarshalIndent(makeVectors(t, &vectors{}), "", " "))
		if err := os.WriteFile(vectorFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var stored vectors
	if err := json.Unmarshal(b, &stored); err != nil {
		t.Fatal(err)
	}
	if len(stored.ListSig) == 0 || len(stored.ManifestSig) == 0 || len(stored.ResetSig) == 0 || len(stored.DeleteSig) == 0 || len(stored.RequestSig) == 0 {
		t.Fatal("the file has no signatures")
	}
	got := must(json.MarshalIndent(makeVectors(t, &stored), "", " "))
	if !bytes.Equal(bytes.TrimSpace(b), got) {
		t.Errorf("the code no longer gives the stored answers:\n%s", got)
	}
}
