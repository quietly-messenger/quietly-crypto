package session

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/account"
)

// client is a small model of what the real client does with one peer device:
// it stores sessions in their exported form, keeps a replay cache, chooses
// sessions and starts new generations. The schedule test runs two of them
// against a network that loses, repeats and reorders.
type client struct {
	*party
	peer     *client
	sessions [][]byte
	replay   map[[32]byte]bool
	highest  uint32
	now      uint64
	got      map[string]int
	acks     int // ack messages owed to a certain session, see receive
	ackTag   Tag
}

func newClient() *client {
	return &client{party: newParty(systemEntropy{}), replay: map[[32]byte]bool{}, got: map[string]int{}, now: now}
}

func (c *client) infos() []Info {
	var out []Info
	for _, b := range c.sessions {
		out = append(out, must(Import(b)).Info())
	}
	return out
}

func (c *client) evict() {
	for i, at := range Evict(c.infos(), c.now) {
		c.sessions = append(c.sessions[:at-i], c.sessions[at-i+1:]...)
	}
}

// fetch is a fresh bundle; the model keeps the prekeys for good.
func (c *client) fetch() *account.Bundle {
	b := c.peer.bundle(true)
	b.FetchedAtMS = c.now
	return b
}

func (c *client) startOver() {
	c.highest = must(NextGeneration(c.highest, false))
	s := must(Initiate(c.self, c.fetch(), c.highest))
	c.sessions = append(c.sessions, s.Export())
	c.evict()
}

func (c *client) send(text string) []byte {
	at := Choose(c.infos(), c.now)
	if at < 0 {
		c.startOver()
		at = Choose(c.infos(), c.now)
	}
	return c.sendIn(at, text)
}

func (c *client) sendIn(at int, text string) []byte {
	s := must(Import(c.sessions[at]))
	blob := must(s.Seal(c.self, []byte(text), 0, c.now))
	c.sessions[at] = s.Export()
	return blob
}

// receive returns an error only for blobs that were not delivered before.
func (c *client) receive(blob []byte) (string, error) {
	e, err := Open(c.self, blob)
	if err != nil {
		return "", err
	}
	infos := c.infos()
	for i := range infos {
		if infos[i].Tag != e.Tag || infos[i].UserID != e.UserID || infos[i].DeviceID != e.DeviceID {
			continue
		}
		s := must(Import(c.sessions[i]))
		content, err := s.Open(c.self, e)
		if err != nil {
			if !bytes.Equal(s.Export(), c.sessions[i]) {
				panic("a failed message changed the session")
			}
			return "", err
		}
		c.sessions[i] = s.Export()
		if AnswerDue(c.infos(), i, e.Type, infos[i].Confirmed) {
			c.acks, c.ackTag = 1, e.Tag
		}
		return string(content), nil
	}
	if e.Type != TypeInitial {
		return "", errors.New("unknown session")
	}
	info := must(e.Initial())
	if c.replay[info.ReplayID] {
		return "", errors.New("replayed first message")
	}
	s, content, err := Respond(c.self, e, c.peer.dev, c.prekeys(info))
	if err != nil {
		return "", err
	}
	c.replay[info.ReplayID] = true
	c.highest = max(c.highest, info.Generation)
	c.sessions = append(c.sessions, s.Export())
	if AnswerDue(c.infos(), len(c.sessions)-1, e.Type, false) {
		c.acks, c.ackTag = 1, e.Tag
	}
	c.evict()
	return string(content), nil
}

func (c *client) ack() []byte {
	if c.acks == 0 {
		return nil
	}
	c.acks = 0
	for i, in := range c.infos() {
		if in.Tag == c.ackTag {
			return c.sendIn(i, "ack")
		}
	}
	return nil
}

func (c *client) chosen() [32]byte {
	infos := c.infos()
	return infos[Choose(infos, c.now)].Transcript
}

func TestRandomSchedules(t *testing.T) {
	runs := 150
	if testing.Short() {
		runs = 20
	}
	for run := range runs {
		t.Run(fmt.Sprint(run), func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewPCG(uint64(run), 7))
			a, b := newClient(), newClient()
			a.peer, b.peer = b, a
			type packet struct {
				to   *client
				text string
				blob []byte
			}
			var net, old []packet
			n := 0
			put := func(from *client, text string, blob []byte) { net = append(net, packet{from.peer, text, blob}) }
			say := func(from *client) {
				n++
				text := fmt.Sprintf("message %d", n)
				put(from, text, from.send(text))
			}
			deliver := func(p packet) {
				got, err := p.to.receive(p.blob)
				if err != nil {
					t.Fatalf("%s was not delivered: %v", p.text, err)
				}
				if got != p.text {
					t.Fatalf("got %q instead of %q", got, p.text)
				}
				p.to.got[got]++
				old = append(old, p)
				if blob := p.to.ack(); blob != nil {
					put(p.to, "ack", blob)
				}
			}
			for range 60 {
				who := a
				if rng.IntN(2) == 0 {
					who = b
				}
				switch r := rng.IntN(20); {
				case r < 9:
					say(who)
				case r < 16 && len(net) > 0:
					i := rng.IntN(len(net))
					p := net[i]
					net = append(net[:i], net[i+1:]...)
					deliver(p)
				case r == 16 && len(net) > 0: // lost
					i := rng.IntN(len(net))
					net = append(net[:i], net[i+1:]...)
				case r == 17 && len(old) > 0: // repeated by the server
					p := old[rng.IntN(len(old))]
					before := fmt.Sprintf("%x", p.to.sessions)
					if _, err := p.to.receive(p.blob); err == nil {
						t.Fatalf("%s was accepted twice", p.text)
					}
					if fmt.Sprintf("%x", p.to.sessions) != before {
						t.Fatal("a repeated message changed the state")
					}
				case r == 18 && len(who.sessions) > 0 && rng.IntN(3) == 0: // starts over
					who.startOver()
				}
				// Sessions are limited, so the network may not get too old.
				if len(net) > 8 {
					p := net[0]
					net = net[1:]
					deliver(p)
				}
			}
			// The network calms down: both sides end up in one session.
			for range 4 {
				for len(net) > 0 {
					p := net[0]
					net = net[1:]
					deliver(p)
				}
				say(a)
				say(b)
			}
			for len(net) > 0 {
				p := net[0]
				net = net[1:]
				deliver(p)
			}
			if a.chosen() != b.chosen() {
				t.Error("the sides use different sessions")
			}
			for _, c := range []*client{a, b} {
				infos := c.infos()
				if at := Choose(infos, c.now); !infos[at].Confirmed {
					t.Error("the chosen session is not confirmed")
				}
				if len(infos) > MaxSessionsPerDevice {
					t.Errorf("%d sessions", len(infos))
				}
			}
		})
	}
}

// TestConvergence runs the rule for choosing a session alone, without
// cryptography, over many more schedules. A message is readable if its session
// is known or if it starts one.
func TestConvergence(t *testing.T) {
	type sess struct {
		gen uint32
		th  [32]byte
		by  int
	}
	type msg struct {
		to, s  int
		answer bool // sent by a side that has read in this session
		normal bool // sent after the sender's session was confirmed
	}
	runs := 20000
	if testing.Short() {
		runs = 2000
	}
	for run := range runs {
		rng := rand.New(rand.NewPCG(uint64(run), 99))
		var all []sess
		var infos [2]map[int]*Info
		infos[0], infos[1] = map[int]*Info{}, map[int]*Info{}
		var net []msg
		choose := func(me int) int {
			var list []Info
			var ids []int
			for id, in := range infos[me] {
				list, ids = append(list, *in), append(ids, id)
			}
			at := Choose(list, now)
			if at < 0 {
				return -1
			}
			return ids[at]
		}
		start := func(me int) int {
			var h uint32
			for _, in := range infos[me] {
				h = max(h, in.Generation)
			}
			s := sess{gen: h + 1, by: me}
			s.th[0], s.th[1] = byte(rng.IntN(256)), byte(rng.IntN(256))
			s.th[2] = byte(len(all))
			all = append(all, s)
			infos[me][len(all)-1] = &Info{Initiator: true, Generation: s.gen, Transcript: s.th, FetchedAtMS: now}
			return len(all) - 1
		}
		sendIn := func(me, s int) {
			in := infos[me][s]
			net = append(net, msg{1 - me, s, in.Proven, in.Confirmed})
		}
		send := func(me int) {
			s := choose(me)
			if s < 0 {
				s = start(me)
			}
			sendIn(me, s)
		}
		receive := func(m msg) {
			was := false
			if in := infos[m.to][m.s]; in != nil {
				was = in.Confirmed
				if in.Initiator && m.answer || !in.Initiator && m.normal {
					in.Proven, in.Confirmed = true, true
				}
			} else {
				infos[m.to][m.s] = &Info{Proven: true, Generation: all[m.s].gen, Transcript: all[m.s].th}
			}
			msgType := byte(TypeNormal)
			if all[m.s].by != m.to && !m.normal {
				msgType = TypeInitial
			} else if all[m.s].by == m.to && !m.normal {
				msgType = TypeAccept
			}
			list, at := []Info{*infos[m.to][m.s]}, 0
			for id, in := range infos[m.to] {
				if id != m.s {
					list = append(list, *in)
				}
			}
			if AnswerDue(list, at, msgType, was) {
				sendIn(m.to, m.s)
			}
		}
		for range 40 {
			switch r := rng.IntN(10); {
			case r < 4:
				send(rng.IntN(2))
			case r < 8 && len(net) > 0:
				i := rng.IntN(len(net))
				m := net[i]
				net = append(net[:i], net[i+1:]...)
				receive(m)
			case r == 8 && len(net) > 0:
				i := rng.IntN(len(net))
				net = append(net[:i], net[i+1:]...)
			case r == 9 && len(all) < 5:
				start(rng.IntN(2))
			}
		}
		for range 4 {
			send(0)
			send(1)
			for len(net) > 0 {
				m := net[0]
				net = net[1:]
				receive(m)
			}
		}
		if choose(0) != choose(1) {
			t.Fatalf("run %d: the sides use sessions %d and %d", run, choose(0), choose(1))
		}
	}
}
