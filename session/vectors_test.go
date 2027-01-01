package session

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

const vectorFile = "testdata/vectors.json"

type vectorParty struct {
	UserID     []byte `json:"user_id"`
	DeviceID   uint16 `json:"device_id"`
	Ident      []byte `json:"device_ident"`
	IDK        []byte `json:"idk_priv"`
	SignedID   uint32 `json:"spk_id"`
	Signed     []byte `json:"spk_priv"`
	OneTimeID  uint32 `json:"otpk_id"`
	OneTimeKey []byte `json:"otpk_priv"`
}

type vectorMessage struct {
	From string `json:"from"`
	Text string `json:"text"`
	Blob []byte `json:"blob"`
	// Random is every random draw made for this message, in order. Seeds of new
	// ratchet keys are the draws of 96 bytes.
	Random [][]byte `json:"random"`
}

type vectorSession struct {
	OneTime    bool            `json:"one_time"`
	Generation uint32          `json:"generation"`
	Start      [][]byte        `json:"start_random"` // EK_A, RA, ML-KEM m
	Transcript []byte          `json:"th"`
	Tag        []byte          `json:"session_tag"`
	Messages   []vectorMessage `json:"messages"` // in the order of receiving
}

type vectorFileData struct {
	A, B     vectorParty
	Sessions []vectorSession `json:"sessions"`
}

func makeVectors(t *testing.T) *vectorFileData {
	t.Helper()
	var log [][]byte
	ent := &testEntropy{seed: "quietly/2 session vectors", log: &log}
	a, b := newParty(ent), newParty(ent)
	describe := func(p *party) vectorParty {
		return vectorParty{p.dev.UserID[:], 1, p.dev.Ident[:], p.keys.IDK.Bytes(), 11, p.spk.Bytes(), 21, p.otpk.Bytes()}
	}
	out := &vectorFileData{A: describe(a), B: describe(b)}
	take := func() [][]byte { l := log; log = nil; return l }
	take()

	for gen, oneTime := range []bool{true, false} {
		v := vectorSession{OneTime: oneTime, Generation: uint32(gen + 1)}
		sa, err := initiate(ent, a.self, b.bundle(oneTime), v.Generation)
		if err != nil {
			t.Fatal(err)
		}
		v.Start, v.Transcript, v.Tag = take(), bytes.Clone(sa.th[:]), bytes.Clone(sa.tag[:])
		var sb *Session
		seal := func(s **Session, p *party, from, text string, bucket int) vectorMessage {
			blob, err := (*s).seal(ent, p.self, []byte(text), bucket, now)
			if err != nil {
				t.Fatal(err)
			}
			return vectorMessage{from, text, blob, take()}
		}
		read := func(m vectorMessage) {
			var got []byte
			var err error
			switch {
			case m.From == "B":
				got, err = sa.Open(a.self, must(Open(a.self, m.Blob)), now)
			case sb == nil:
				sb, got, err = b.respond(a, m.Blob)
			default:
				got, err = sb.Open(b.self, must(Open(b.self, m.Blob)), now)
			}
			if err != nil || string(got) != m.Text {
				t.Fatalf("%q: %q, %v", m.Text, got, err)
			}
			v.Messages = append(v.Messages, m)
		}
		sealA := func(text string) vectorMessage { return seal(&sa, a, "A", text, 0) }
		sealB := func(text string) vectorMessage { return seal(&sb, b, "B", text, 0) }

		m0, m1 := sealA("first"), sealA("second")
		read(m1) // the second message opens the session
		read(m0)
		r0, r1 := sealB("Привіт"), sealB("accept chain, 1")
		read(r0)
		n0 := sealA("normal")
		read(r1)
		read(n0)
		x0, x1, x2 := sealB("lost for now"), sealB("skipped"), sealB("after a gap")
		read(x2)
		read(x1)
		read(sealA("next step"))
		read(sealB("the chain before had three messages"))
		read(x0)
		read(seal(&sa, a, "A", "in a larger bucket", 16384))
		out.Sessions = append(out.Sessions, v)
	}
	return out
}

func TestVectors(t *testing.T) {
	got := append(must(json.MarshalIndent(makeVectors(t), "", " ")), '\n')
	if *update {
		if err := os.WriteFile(vectorFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, got) {
		t.Error("the code no longer gives the stored answers")
	}
}
