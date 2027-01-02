package session

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/account"
)

// stored is a session as the client keeps it, with what the client itself has
// to know about it (§5.5, §5.6).
type stored struct {
	blob  []byte
	rs    bool // we started it to replace broken ones: first messages carry "rs"
	mark  bool // the peer did, and we have not acted on it yet
	order int  // when the first message was decrypted, 0 if none was
}

// client is a small model of what the real client does with one peer device:
// it stores sessions in their exported form, keeps a replay cache, chooses
// sessions, starts over, and acts on the peer's mark. The schedule test runs two
// of them against a network that loses, repeats and reorders.
type client struct {
	*party
	peer     *client
	sessions []stored
	replay   map[[32]byte]bool
	highest  uint32
	hist     History
	now      uint64
	count    int
	got      map[string]int
	owed     *Tag // an answer owed to a certain session
}

func newClient() *client {
	return &client{party: newParty(systemEntropy{}), replay: map[[32]byte]bool{}, got: map[string]int{}, now: now}
}

func (c *client) infos() []Info {
	var out []Info
	for _, s := range c.sessions {
		out = append(out, must(Import(s.blob)).Info())
	}
	return out
}

func (c *client) evict(at int) {
	for i, gone := range Evict(c.infos(), c.hist, c.now, at) {
		c.sessions = append(c.sessions[:gone-i], c.sessions[gone-i+1:]...)
	}
}

// fetch is a fresh bundle; the model keeps the prekeys for good.
func (c *client) fetch() *account.Bundle {
	b := c.peer.bundle(true)
	b.FetchedAtMS = c.now
	return b
}

func (c *client) start(rs bool) {
	c.highest = must(NextGeneration(c.highest, false))
	s := must(Initiate(c.self, c.fetch(), c.highest))
	c.sessions = append(c.sessions, stored{blob: s.Export(), rs: rs})
	c.evict(len(c.sessions) - 1)
}

func (c *client) setAside(which func(stored) bool) {
	for i := range c.sessions {
		if which(c.sessions[i]) {
			s := must(Import(c.sessions[i].blob))
			s.SetAside()
			c.sessions[i].blob = s.Export()
		}
	}
}

func (c *client) startOver() {
	c.setAside(func(stored) bool { return true })
	c.start(true)
}

func (c *client) send(text string) []byte {
	at := Choose(c.infos(), c.hist, c.now)
	if at < 0 {
		c.start(len(c.sessions) > 0)
		at = Choose(c.infos(), c.hist, c.now)
	}
	return c.sendIn(at, text)
}

func (c *client) sendIn(at int, text string) []byte {
	s := must(Import(c.sessions[at].blob))
	if in := s.Info(); c.sessions[at].rs && !in.Confirmed {
		text = "rs:" + text
	}
	blob := must(s.Seal(c.self, []byte(text), 0, c.now))
	c.sessions[at].blob = s.Export()
	return blob
}

// receive returns an error only for blobs that were not delivered before.
func (c *client) receive(blob []byte) (string, error) {
	e, err := Open(c.self, blob)
	if err != nil {
		return "", err
	}
	at := -1
	for i, in := range c.infos() {
		if in.Tag == e.Tag && in.UserID == e.UserID && in.DeviceID == e.DeviceID {
			at = i
		}
	}
	var content []byte
	if at >= 0 {
		s := must(Import(c.sessions[at].blob))
		if content, err = s.Open(c.self, e, c.now); err != nil {
			if !bytes.Equal(s.Export(), c.sessions[at].blob) {
				panic("a failed message changed the session")
			}
			return "", err
		}
		c.sessions[at].blob = s.Export()
	} else {
		if e.Type != TypeInitial {
			return "", errors.New("unknown session")
		}
		info := must(e.Initial())
		if c.replay[info.ReplayID] {
			return "", errors.New("replayed first message")
		}
		var s *Session
		if s, content, err = Respond(c.self, e, c.peer.dev, c.prekeys(info), c.now); err != nil {
			return "", err
		}
		c.replay[info.ReplayID] = true
		at = len(c.sessions)
		c.sessions = append(c.sessions, stored{blob: s.Export()})
	}

	me := &c.sessions[at]
	if me.order == 0 {
		c.count++
		me.order = c.count
	}
	text, marked := strings.CutPrefix(string(content), "rs:")
	me.mark = me.mark || marked
	in := c.infos()[at]
	if in.Confirmed {
		c.hist = History{EverConfirmed: true}
		c.highest = max(c.highest, in.Generation)
		if me.mark {
			me.mark = false
			before := me.order
			c.setAside(func(s stored) bool { return s.order != 0 && s.order < before })
		}
	}
	if AnswerDue(c.infos(), at, e.Type, false) {
		c.owed = &e.Tag
	}
	c.evict(at)
	return text, nil
}

func (c *client) answer() []byte {
	if c.owed == nil {
		return nil
	}
	tag := *c.owed
	c.owed = nil
	for i, in := range c.infos() {
		if in.Tag == tag {
			return c.sendIn(i, "ack")
		}
	}
	return nil
}

func (c *client) chosen() [32]byte {
	infos := c.infos()
	at := Choose(infos, c.hist, c.now)
	if at < 0 {
		return [32]byte{}
	}
	return infos[at].Transcript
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
				if blob := p.to.answer(); blob != nil {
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
					before := fmt.Sprint(p.to.sessions)
					if _, err := p.to.receive(p.blob); err == nil {
						t.Fatalf("%s was accepted twice", p.text)
					}
					if fmt.Sprint(p.to.sessions) != before {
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
				if at := Choose(infos, c.hist, c.now); at < 0 || !infos[at].Confirmed {
					t.Error("the chosen session is not confirmed")
				}
				if len(infos) > 3*MaxSessionsPerDevice {
					t.Errorf("%d sessions", len(infos))
				}
			}
		})
	}
}

// TestConvergence runs the rules of §5.5 and §5.6 alone, without cryptography,
// over many more schedules: loss, reordering, sessions that get lost, days
// without contact, and forged first messages as somebody could make them who
// breaks X25519. Afterwards both sides must end up in one confirmed session and
// read each other.
func TestConvergence(t *testing.T) {
	runs := 20000
	if testing.Short() {
		runs = 2000
	}
	failed := 0
	for run := range runs {
		if why := runRules(rand.New(rand.NewPCG(uint64(run), 99))); why != "" {
			failed++
			if failed < 5 {
				t.Errorf("run %d: %s", run, why)
			}
		}
	}
	if failed > 0 {
		t.Errorf("%d of %d runs failed", failed, runs)
	}
}

const hour = 60 * 60 * 1000

type ruleSession struct {
	Info
	rs, mark bool
	order    int
}

type ruleSide struct {
	sessions map[int]*ruleSession
	deleted  map[int]bool // in the replay cache
	highest  uint32
	hist     History
	count    int
	bad      int // envelopes in a row that did not decrypt
	broken   bool
	last     uint64 // last recovery
}

type ruleMessage struct {
	to, s   int
	msgType byte
	rs      bool
	sentAt  uint64
}

func runRules(rng *rand.Rand) string {
	type made struct {
		by      int // -1 for a forged one
		gen     uint32
		th      [32]byte
		startMS uint64
	}
	clock := now
	var all []made
	var net []ruleMessage
	var side [2]*ruleSide
	for i := range side {
		side[i] = &ruleSide{sessions: map[int]*ruleSession{}, deleted: map[int]bool{}}
	}
	list := func(me int) (infos []Info, ids []int) {
		for id := range len(all) {
			if s := side[me].sessions[id]; s != nil {
				infos, ids = append(infos, s.Info), append(ids, id)
			}
		}
		return
	}
	choose := func(me int) int {
		infos, ids := list(me)
		if at := Choose(infos, side[me].hist, clock); at >= 0 {
			return ids[at]
		}
		return -1
	}
	evict := func(me, processing int) {
		infos, ids := list(me)
		for _, i := range Evict(infos, side[me].hist, clock, slices.Index(ids, processing)) {
			delete(side[me].sessions, ids[i])
			side[me].deleted[ids[i]] = true
		}
	}
	start := func(me int, rs bool) int {
		s := made{by: me, gen: side[me].highest + 1, startMS: clock}
		side[me].highest = s.gen
		s.th = [32]byte{byte(rng.IntN(256)), byte(rng.IntN(256)), byte(len(all)), byte(len(all) >> 8)}
		all = append(all, s)
		side[me].sessions[len(all)-1] = &ruleSession{Info: Info{Initiator: true, Generation: s.gen, Transcript: s.th, FetchedAtMS: clock}, rs: rs}
		evict(me, len(all)-1)
		return len(all) - 1
	}
	startOver := func(me int) int {
		for _, s := range side[me].sessions {
			s.SetAside = true
		}
		side[me].broken, side[me].bad, side[me].last = false, 0, clock
		return start(me, true)
	}
	sendIn := func(me, id int) {
		s := side[me].sessions[id]
		m := ruleMessage{to: 1 - me, s: id, msgType: TypeNormal, sentAt: clock}
		if !s.Confirmed {
			m.msgType = TypeAccept
			if s.Initiator {
				m.msgType, m.rs = TypeInitial, s.rs
			} else if s.WaitingSinceMS == 0 {
				s.WaitingSinceMS = clock
				if side[me].hist.WaitingSinceMS == 0 {
					side[me].hist.WaitingSinceMS = clock
				}
			}
		}
		net = append(net, m)
	}
	send := func(me int) {
		id := choose(me)
		if side[me].broken && clock-side[me].last > 24*hour {
			id = startOver(me)
		} else if id < 0 {
			id = start(me, len(side[me].sessions) > 0)
		}
		sendIn(me, id)
	}
	receive := func(m ruleMessage) bool {
		me := side[m.to]
		s := me.sessions[m.s]
		readable := s != nil && (m.msgType == TypeInitial && !s.Initiator || m.msgType == TypeAccept && s.Initiator || m.msgType == TypeNormal && s.Proven)
		if s == nil && m.msgType == TypeInitial && !me.deleted[m.s] && clock-all[m.s].startMS < 7*24*hour {
			s = &ruleSession{Info: Info{Proven: true, Generation: all[m.s].gen, Transcript: all[m.s].th}}
			me.sessions[m.s] = s
			readable = true
		}
		if !readable {
			if me.bad++; me.bad >= 3 {
				me.broken = true
			}
			return false
		}
		if m.msgType != TypeInitial {
			s.Proven, s.Confirmed, s.WaitingSinceMS = true, true, 0
		}
		s.SetAside, s.LastDecryptedMS = false, clock
		if s.order == 0 {
			me.count++
			s.order = me.count
		}
		s.mark = s.mark || m.rs
		if s.Confirmed {
			me.bad = 0
			me.hist = History{EverConfirmed: true}
			me.highest = max(me.highest, s.Generation)
			if s.mark {
				s.mark = false
				for _, o := range me.sessions {
					if o.order != 0 && o.order < s.order {
						o.SetAside = true
					}
				}
			}
		}
		infos, ids := list(m.to)
		if AnswerDue(infos, slices.Index(ids, m.s), m.msgType, false) {
			sendIn(m.to, m.s)
		}
		evict(m.to, m.s)
		return true
	}
	take := func(i int) ruleMessage {
		m := net[i]
		net = append(net[:i], net[i+1:]...)
		return m
	}

	for range 50 {
		switch r := rng.IntN(24); {
		case r < 8:
			send(rng.IntN(2))
		case r < 17 && len(net) > 0:
			receive(take(rng.IntN(len(net))))
		case r == 17 && len(net) > 0:
			take(rng.IntN(len(net)))
		case r == 18:
			startOver(rng.IntN(2))
		case r == 19: // a stored session is damaged
			me := rng.IntN(2)
			if _, ids := list(me); len(ids) > 0 {
				id := ids[rng.IntN(len(ids))]
				delete(side[me].sessions, id)
				side[me].deleted[id] = true
				startOver(me)
			}
		case r == 20: // forged
			gens := []uint32{1, 1, 2, 3, uint32(len(all)), maxGeneration}
			all = append(all, made{by: -1, gen: gens[rng.IntN(len(gens))], startMS: clock, th: [32]byte{0, 0, byte(len(all))}})
			net = append(net, ruleMessage{to: rng.IntN(2), s: len(all) - 1, msgType: TypeInitial, rs: rng.IntN(2) == 0, sentAt: clock})
		case r == 21:
			clock += uint64(rng.IntN(30)) * hour
		case r == 22:
			clock += uint64(rng.IntN(60)) * hour / 60
		}
	}
	// Both are online again and write every few hours.
	for range 14 {
		send(0)
		send(1)
		for len(net) > 0 {
			receive(take(0))
		}
		clock += 7 * hour
	}
	for me := range 2 {
		id := choose(me)
		if id < 0 || !side[me].sessions[id].Confirmed {
			return fmt.Sprintf("side %d is not in a confirmed session", me)
		}
		sendIn(me, id)
		for len(net) > 0 {
			if !receive(take(0)) {
				return fmt.Sprintf("side %d is not read", me)
			}
		}
	}
	if choose(0) != choose(1) {
		return fmt.Sprintf("the sides use sessions %d and %d", choose(0), choose(1))
	}
	return ""
}
