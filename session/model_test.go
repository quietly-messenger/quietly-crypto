package session

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// This model of two clients was written by the independent auditor of the rules
// for sessions, from the text of §5.2 and §5.5 to §5.7 and not from the library.
// It uses the library only for the choice, the answer, and what to delete. It
// follows every text until the other side shows it, and has what
// schedule_test.go leaves out: held content, limits for answers, sending again,
// restored stores, and attacks that do not stop.
//
// Where an earlier text lost messages, the model followed corrections that §5.5
// to §5.7 now contain:
//
//   - at most heldMax messages, receipts included, go into an own session before
//     it is confirmed, and heldMax counts for each session;
//   - an answer that confirmed nothing is repeated after 1, 6 and 24 hours;
//   - whoever acts on "rs" forgets what it sent in its own unconfirmed sessions.
const (
	heldMax    = 200
	acksPerDay = 20
)

// symbolic twin of Session: keys are hashes of their history.
type symChain struct {
	id, ck  uint64
	open    bool
	next    uint32
	skipped map[uint32]bool
}
type sym struct {
	info              Info // only static fields + marks
	rk, own, sendKey  uint64
	sendType          byte
	part, peerRatchet uint64
	sent, prev        uint32
	accept            uint64
	ek                uint64
	pre               preID
	chains            []symChain
}
type preID struct{ man, otpk int }
type symEnv struct {
	typ    byte
	tag    Tag
	gen    uint32
	ek, ra uint64
	th     [32]byte
	pre    preID
	part   uint64 // part id, also names R
	ck     uint64
	n, pn  uint32
	rk0    uint64 // proof for handshakes (shared secret); receiver with the prekey computes it
}

func hx(v ...uint64) uint64 {
	h := fnv.New64a()
	var b [8]byte
	for _, x := range v {
		binary.BigEndian.PutUint64(b[:], x)
		h.Write(b[:])
	}
	return h.Sum64() | 1
}

func symInitiate(rnd func() uint64, gen uint32, pre preID, fetched uint64, th0 *[32]byte) *sym {
	s := &sym{ek: rnd() | 1, pre: pre}
	var th [32]byte
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint64(th[8*i:], rnd())
	}
	if th0 != nil {
		copy(th[:24], th0[:24])
	}
	s.info = Info{Initiator: true, Generation: gen, Transcript: th, FetchedAtMS: fetched}
	h := hx(s.ek, binary.BigEndian.Uint64(th[24:]))
	binary.BigEndian.PutUint64(s.info.Tag[:], h)
	s.rk = hx(s.ek, h)
	s.sendKey = hx(s.rk, 1)
	s.own = rnd() | 1
	s.part = s.own
	s.sendType = TypeInitial
	return s
}
func (s *sym) clone() *sym {
	c := *s
	c.chains = slices.Clone(s.chains)
	for i := range c.chains {
		c.chains[i].skipped = maps.Clone(c.chains[i].skipped)
	}
	return &c
}
func (s *sym) seal(rnd func() uint64, now uint64) (*symEnv, error) {
	if s.info.ReceiveOnly {
		return nil, ErrReceiveOnly
	}
	if !s.info.CanSend(now) {
		return nil, ErrUnanswered
	}
	if !s.info.Initiator && !s.info.Confirmed && s.info.WaitingSinceMS == 0 {
		s.info.WaitingSinceMS = now
	}
	if s.peerRatchet != 0 {
		s.own = rnd() | 1
		s.part = s.own
		if !s.info.Initiator && s.sendType == 0 {
			s.sendType = TypeAccept
		} else {
			s.sendType = TypeNormal
		}
		ck := hx(s.rk, s.part, s.peerRatchet)
		s.rk = hx(ck, 2)
		s.sendKey = ck
		s.prev, s.sent = s.sent, 0
		s.peerRatchet = 0
	}
	e := &symEnv{typ: s.sendType, tag: s.info.Tag, part: s.part, ck: s.sendKey, n: s.sent, pn: s.prev}
	if s.sendType == TypeInitial {
		e.gen, e.ek, e.ra, e.th, e.pre, e.rk0 = s.info.Generation, s.ek, s.part, s.info.Transcript, s.pre, s.rk
	}
	s.sent++
	return e, nil
}
func symRespond(e *symEnv, now uint64) (*sym, error) {
	s := &sym{ek: e.ek, rk: e.rk0, peerRatchet: e.ra}
	s.info = Info{Generation: e.gen, Transcript: e.th, Tag: e.tag, Proven: true}
	s.chains = []symChain{{id: e.ra, ck: hx(e.rk0, 1), open: true}}
	if err := s.openMsg(e, now); err != nil {
		return nil, err
	}
	return s, nil
}
func (s *sym) openMsg(e *symEnv, now uint64) error {
	err := s.open1(e)
	if err == ErrOutOfReach && !s.info.Confirmed {
		return ErrDecrypt
	}
	if err != nil {
		return err
	}
	s.info.SetAside = false
	s.info.Proven = true
	if s.info.Confirmed {
		s.info.WaitingSinceMS = 0
	}
	s.info.LastDecryptedMS = now
	return nil
}
func (c *symChain) skipTo(to uint32) {
	if c.skipped == nil {
		c.skipped = map[uint32]bool{}
	}
	for c.next < to {
		c.skipped[c.next] = true
		c.next++
	}
}
func (s *sym) open1(e *symEnv) error {
	switch {
	case e.typ == TypeInitial && !s.info.Initiator:
		if e.ek != s.ek {
			return ErrDecrypt
		}
	case e.typ == TypeAccept && s.info.Initiator, e.typ == TypeNormal && (!s.info.Initiator || s.info.Confirmed):
		if e.typ == TypeAccept && s.info.Confirmed && e.part != s.accept {
			return ErrDecrypt
		}
	default:
		return ErrDecrypt
	}
	for i := range s.chains {
		c := &s.chains[i]
		if c.id != e.part {
			continue
		}
		if c.ck != e.ck {
			return ErrDecrypt
		}
		if e.n < c.next {
			if !c.skipped[e.n] {
				return ErrDuplicate
			}
			delete(c.skipped, e.n)
			return nil
		}
		if !c.open {
			return ErrKeyDropped
		}
		c.skipTo(e.n)
		c.next = e.n + 1
		return nil
	}
	if e.typ == TypeInitial || s.own == 0 {
		return ErrDecrypt
	}
	ck := hx(s.rk, e.part, s.own)
	if ck != e.ck {
		return ErrDecrypt
	}
	c := symChain{id: e.part, ck: ck, open: true}
	c.skipTo(e.n)
	c.next = e.n + 1
	if n := len(s.chains); n > 0 {
		s.chains[n-1].skipTo(e.pn)
		s.chains[n-1].open = false
	}
	s.chains = append(s.chains, c)
	if len(s.chains) > MaxSkippedChains {
		s.chains = slices.Clone(s.chains[1:])
	}
	if e.typ == TypeAccept {
		s.accept = e.part
	}
	s.info.Confirmed = true
	s.rk = hx(ck, 2)
	s.peerRatchet = e.part
	s.own = 0
	return nil
}

const (
	aMinute = uint64(60_000)
	anHour  = 60 * aMinute
	aDay    = 24 * anHour
)

type item struct {
	kind byte // t text, s sync/edit/hello (no receipt)
	id   int
	ts   uint64
	rcpt bool
	own  bool         // went out in a start of our own that was not confirmed then
	sent map[int]bool // session sids
}
type content struct {
	kind byte // t, s, a ack, r reset, R receipt
	id   int
	rs   bool
}
type envl struct {
	id   int
	e    *symEnv // nil: garbage
	c    content
	from int // true author: 0,1 clients, 2 attacker
	lost bool
}
type cs struct {
	s       *sym
	sid     int
	first   int // receive order of first 0x01 (peer's) / start
	dec     int // receive order of first decrypted message, 0 none
	rsSeen  bool
	rsActed bool
	rsOwn   bool
	owed    bool
	lastAck uint64
	forged  bool // ground truth
	holding bool
	nack    int
}
type heldC struct {
	sid    int
	c      content
	at     uint64
	marked bool
}
type simClient struct {
	w          *world
	me         int
	ss         []*cs
	ever       bool
	highest    uint32
	replay     map[uint64]bool
	done       map[int]bool
	row        int
	rowSince   uint64
	lastRec    uint64
	recAt      uint64 // auto timer of a recovery, 0 none
	needNew    bool   // cause c: before anything else is sent
	out        []*item
	held       []heldC
	rcpts      []int
	order      int
	acksDay    uint64
	acks       int
	last       int // sid of last chosen
	lastAside  bool
	restored   bool
	pre        map[preID]bool
	manUp      uint64
	man        int
	waitSince  uint64 // fix
	rsPending  bool
	stranger   bool // the peer is not an accepted contact on this device (§9.6)
	peerSilent bool // the peer has not accepted us as far as we know: limits of §5.2
	nstart     int
	tstart     uint64
}

type world struct {
	r                  *rand.Rand
	now                uint64
	c                  [2]*simClient
	q                  [2][]*envl // queues at the server for device i
	online             [2]bool
	shown              [2]map[int]uint64 // id -> time first shown
	marked             [2]map[int]uint64
	synced             [2]map[int]uint64
	born               map[int]uint64
	bornBy             map[int]int
	kind               map[int]byte
	nid                int
	nenv               int
	loss, dup, reorder float64
	netLost            map[int]int // content id -> envelopes lost by network
	heldDrop           map[int]int
	stats              map[string]int
	log                []string
	logOn              bool
	curMan             [2]int
	manKeys            [2]map[preID]bool // all ever published
	captured           []*envl
	forgotten          map[int]bool
	firstReal          map[int]uint64 // content id -> first time sent in a session the peer really can read
}

func (w *world) logf(f string, a ...any) {
	if w.logOn {
		w.log = append(w.log, fmt.Sprintf("%6.1fh ", float64(w.now-now)/float64(anHour))+fmt.Sprintf(f, a...))
	}
}

func name(i int) string { return [3]string{"A", "B", "X"}[i] }

func newWorld(seed uint64) *world {
	w := &world{r: rand.New(rand.NewPCG(seed, 77)), now: now, born: map[int]uint64{}, bornBy: map[int]int{}, kind: map[int]byte{},
		netLost: map[int]int{}, heldDrop: map[int]int{}, stats: map[string]int{}, firstReal: map[int]uint64{}, forgotten: map[int]bool{}}
	for i := range 2 {
		w.shown[i], w.marked[i], w.synced[i] = map[int]uint64{}, map[int]uint64{}, map[int]uint64{}
		w.manKeys[i] = map[preID]bool{}
		w.c[i] = &simClient{w: w, me: i, replay: map[uint64]bool{}, done: map[int]bool{}, pre: map[preID]bool{}}
		w.online[i] = true
		w.c[i].upload()
	}
	return w
}

func (c *simClient) upload() {
	c.w.curMan[c.me]++
	c.man = c.w.curMan[c.me]
	c.manUp = c.w.now
	c.pre[preID{c.man, 0}] = true
	for _, k := range slices.Collect(maps.Keys(c.pre)) {
		if k.man < c.man-10 { // ≥ 30 days old (3 days each)
			delete(c.pre, k)
		}
	}
}

func (w *world) post(to, from int, e *symEnv, ct content) {
	w.nenv++
	v := &envl{id: w.nenv, e: e, c: ct, from: from}
	w.stats["env"]++
	if from < 2 {
		w.captured = append(w.captured, v)
		if len(w.captured) > 50 {
			w.captured = w.captured[1:]
		}
		if w.r.Float64() < w.loss {
			if ct.kind == 't' || ct.kind == 's' {
				w.netLost[ct.id]++
			}
			w.stats["lost"]++
			w.logf("   (network loses %s->%s type %d %c%d)", name(from), name(to), e.typ, ct.kind, ct.id)
			return
		}
	}
	w.q[to] = append(w.q[to], v)
	if w.r.Float64() < w.dup {
		d := *v
		if w.r.IntN(2) == 0 { // sealed anew: other envelope id, same inner message
			w.nenv++
			d.id = w.nenv
		}
		w.q[to] = append(w.q[to], &d)
	}
}

func (c *simClient) infos() []Info {
	out := make([]Info, len(c.ss))
	for i, s := range c.ss {
		out[i] = s.s.info
	}
	return out
}
func (c *simClient) bySid(sid int) *cs {
	for _, s := range c.ss {
		if s.sid == sid {
			return s
		}
	}
	return nil
}
func (c *simClient) history() History {
	return History{EverConfirmed: c.ever, WaitingSinceMS: c.waitSince}
}

func (c *simClient) choose() int { return Choose(c.infos(), c.history(), c.w.now) }

func (c *simClient) evict(at int) {
	del := Evict(c.infos(), c.history(), c.w.now, at)
	for i := len(del) - 1; i >= 0; i-- {
		s := c.ss[del[i]]
		c.w.stats["evicted"]++
		if s.s.info.Confirmed {
			c.w.stats["evicted-confirmed"]++
		}
		if s.s.info.Initiator && !s.s.info.Proven {
			c.w.stats["evicted-own"]++
		}
		c.w.logf("%s evicts s%d (own=%v conf=%v)", name(c.me), s.sid, s.s.info.Initiator, s.s.info.Confirmed)
		c.ss = slices.Delete(c.ss, del[i], del[i]+1)
	}
}

func (w *world) sid() int { w.nid++; return w.nid }

// start a session of our own
func (c *simClient) start(rs bool) *cs {
	if c.peerSilent {
		if c.nstart == 0 {
			c.tstart = c.w.now
		}
		if c.nstart > 3 || c.nstart > 0 && c.w.now-c.tstart < []uint64{0, 1, 3, 9}[c.nstart]*aDay {
			c.w.stats["start-refused"]++
			return nil
		}
		c.nstart++
	}
	g, err := NextGeneration(c.highest, c.restored)
	if err != nil {
		c.w.stats["nogen"]++
		return nil
	}
	c.restored = false
	c.highest = g
	peer := 1 - c.me
	pre := preID{c.w.curMan[peer], 0}
	s := &cs{s: symInitiate(c.w.r.Uint64, g, pre, c.w.now, nil), sid: c.w.sid(), rsOwn: rs || c.rsPending}
	c.rsPending = s.rsOwn
	c.ss = append(c.ss, s)
	c.w.stats["starts"]++
	c.w.logf("%s starts s%d gen %d rs=%v", name(c.me), s.sid, g, s.rsOwn)
	c.evict(-1)
	return s
}

func (c *simClient) sealIn(s *cs, ct content) bool {
	if k := heldMax; ct.kind != 'a' && ct.kind != 'r' && s.s.info.Initiator && !s.s.info.Confirmed && int(s.s.sent) >= k {
		c.w.stats["capped"]++
		return false
	}
	e, err := s.s.seal(c.w.r.Uint64, c.w.now)
	if err != nil {
		c.w.stats["sealerr"]++
		return false
	}
	if e.typ == TypeInitial && s.rsOwn {
		ct.rs = true
	}
	s.owed = false
	if !s.s.info.Initiator && !s.s.info.Confirmed && c.waitSince == 0 {
		c.waitSince = c.w.now
	}
	c.w.logf("%s -> s%d type %d %c%d rs=%v", name(c.me), s.sid, e.typ, ct.kind, ct.id, ct.rs)
	if !s.forged && (ct.kind == 't' || ct.kind == 's') {
		if _, ok := c.w.firstReal[ct.id]; !ok {
			c.w.firstReal[ct.id] = c.w.now
		}
	}
	if s.forged {
		c.w.stats["into-forged"]++
	}
	c.w.post(1-c.me, c.me, e, ct)
	return true
}

// pick returns the session to send in and resends as §5.7 says.
func (c *simClient) pick() *cs {
	if c.needNew {
		c.needNew = false
		c.recover("c")
	}
	i := c.choose()
	var s *cs
	fresh := false
	if i < 0 {
		s = c.start(false)
		fresh = true
		if s == nil {
			return nil
		}
		if j := c.choose(); j < 0 || c.ss[j] != s {
			if j >= 0 {
				s = c.ss[j]
			}
		}
	} else {
		s = c.ss[i]
	}
	c.resend(s, fresh)
	return s
}
func (c *simClient) resend(s *cs, fresh bool) {
	take := false
	if c.last != s.sid {
		if l := c.bySid(c.last); l != nil {
			in := l.s.info
			take = in.SetAside
		} else if c.last != 0 {
			take = true
		}
		c.w.logf("%s now sends in s%d", name(c.me), s.sid)
	}
	c.last = s.sid
	if !(fresh || take || s.s.info.Confirmed || s.s.info.Initiator) {
		return
	}
	for _, m := range c.out {
		if m.rcpt || m.sent[s.sid] || c.w.now-m.ts > 30*aDay {
			continue
		}
		if c.sealIn(s, content{kind: m.kind, id: m.id}) {
			if len(m.sent) > 0 {
				c.w.stats["resent"]++
			}
			m.sent[s.sid] = true
			m.own = m.own || s.s.info.Initiator && !s.s.info.Confirmed
		}
	}
}
func (c *simClient) recover(cause string) {
	c.w.stats["recover-"+cause]++
	c.w.logf("%s recovers, cause %s", name(c.me), cause)
	for _, s := range c.ss {
		s.s.info.SetAside = true
	}
	c.lastRec = c.w.now
	c.recAt = 0
	c.row = 0
	s := c.start(true)
	if s == nil {
		return
	}
	n := c.w.stats["env"]
	c.resend(s, true)
	if c.w.stats["env"] == n {
		c.sealIn(s, content{kind: 'r'})
	}
}

func (c *simClient) user(kind byte) int {
	c.w.nid++
	c.stranger = false
	m := &item{kind: kind, id: c.w.nid, ts: c.w.now, sent: map[int]bool{}}
	c.w.born[m.id], c.w.bornBy[m.id], c.w.kind[m.id] = c.w.now, c.me, kind
	c.w.logf("%s writes %c%d", name(c.me), kind, m.id)
	if c.recAt != 0 && kind == 't' {
		c.recover("a-user")
	}
	c.out = append(c.out, m)
	s := c.pick()
	if s != nil && !m.sent[s.sid] && c.sealIn(s, content{kind: kind, id: m.id}) {
		m.sent[s.sid] = true
		m.own = m.own || s.s.info.Initiator && !s.s.info.Confirmed
	}
	return m.id
}

func (c *simClient) bad(why string) {
	if c.row == 0 {
		c.rowSince = c.w.now
	}
	c.row++
	c.w.stats["bad"]++
	c.w.logf("%s cannot read an envelope (%s), row %d", name(c.me), why, c.row)
}

func (c *simClient) accept(s *cs, ct content) {
	w := c.w
	c.peerSilent = false
	switch ct.kind {
	case 't':
		_, had := w.shown[c.me][ct.id]
		if !had {
			w.shown[c.me][ct.id] = w.now
		}
		if !c.stranger {
			c.rcpts = append(c.rcpts, ct.id)
		}
	case 's':
		if _, had := w.synced[c.me][ct.id]; !had {
			w.synced[c.me][ct.id] = w.now
		}
	case 'R':
		for _, m := range c.out {
			if m.id == ct.id {
				m.rcpt = true
			}
		}
	}
}

func (c *simClient) receive(v *envl) {
	w := c.w
	if c.done[v.id] {
		return
	}
	c.done[v.id] = true
	if v.e == nil {
		c.bad("garbage")
		return
	}
	var s *cs
	at := -1
	for i, x := range c.ss {
		if x.s.info.Tag == v.e.tag {
			s, at = x, i
			break
		}
	}
	c.order++
	wasConf := false
	if s != nil {
		wasConf = s.s.info.Confirmed
		err := s.s.openMsg(v.e, w.now)
		if err == ErrDuplicate {
			return
		}
		if err != nil {
			c.bad(fmt.Sprintf("s%d type %d: %v", s.sid, v.e.typ, err))
			return
		}
	} else if v.e.typ == TypeInitial {
		if c.replay[v.e.ek] {
			c.bad("replayed EK")
			return
		}
		if !c.pre[v.e.pre] {
			c.bad("prekey gone")
			return
		}
		n, err := symRespond(v.e, w.now)
		if err != nil {
			c.bad("respond")
			return
		}
		c.replay[v.e.ek] = true
		s = &cs{s: n, sid: w.sid(), first: c.order, forged: v.from == 2}
		// the same name on both sides helps the traces
		for _, p := range w.c[1-c.me].ss {
			if p.s.info.Tag == v.e.tag {
				s.sid = p.sid
			}
		}
		c.ss = append(c.ss, s)
		at = len(c.ss) - 1
	} else {
		c.bad(fmt.Sprintf("unknown tag, type %d %c%d", v.e.typ, v.c.kind, v.c.id))
		return
	}
	w.logf("%s reads s%d type %d gen %d %c%d forged=%v conf=%v", name(c.me), s.sid, v.e.typ, s.s.info.Generation, v.c.kind, v.c.id, s.forged, s.s.info.Confirmed)
	if s.dec == 0 {
		s.dec = c.order
	}
	if v.e.typ == TypeInitial && v.c.rs {
		s.rsSeen = true
	}
	conf := s.s.info.Confirmed
	if conf {
		c.row = 0
		if s.forged {
			panic("forged session confirmed")
		}
	}
	if conf && !wasConf {
		c.ever = true
		c.waitSince = 0
		c.rsPending = false
		c.highest = max(c.highest, s.s.info.Generation)
		for i := range c.held {
			if c.held[i].sid == s.sid {
				c.accept(s, c.held[i].c)
			}
		}
		sid := s.sid
		c.held = slices.DeleteFunc(c.held, func(h heldC) bool { return h.sid == sid })
		s.holding = false
	}
	if conf && s.rsSeen && !s.rsActed {
		s.rsActed = true
		for _, x := range c.ss {
			if x != s && x.dec != 0 && x.dec < s.first {
				x.s.info.SetAside = true
			}
		}
		for _, x := range c.ss {
			if in := x.s.info; in.Initiator && !in.Confirmed {
				for _, m := range c.out {
					if !m.rcpt {
						delete(m.sent, x.sid)
					}
				}
			}
		}
		w.logf("%s acts on rs of s%d", name(c.me), s.sid)
	}
	if v.c.kind != 'a' || v.c.rs {
		if !conf && (c.ever || v.c.kind == 's' || v.c.kind == 'R' || v.c.rs) {
			if v.c.kind == 's' || v.c.kind == 't' || v.c.kind == 'R' {
				c.held = append(c.held, heldC{sid: s.sid, c: v.c, at: w.now})
				c.trimHeld(s.sid)
			}
			s.holding = true
			if !c.ever && v.c.kind == 't' {
				c.accept(s, v.c)
			} // rs held, text shown
		} else {
			c.accept(s, v.c)
		}
	}
	in := c.infos()
	if AnswerDue(in, at, v.e.typ, s.holding) {
		s.owed = true
	}
	if at == len(c.ss)-1 && s.first == c.order {
		c.evict(at)
	}
}

func (c *simClient) trimHeld(sid int) {
	drop := func(i int) {
		h := c.held[i]
		if s := c.bySid(h.sid); s != nil && !s.forged {
			c.w.heldDrop[h.c.id]++
			c.w.stats["held-dropped"]++
		}
		c.held = slices.Delete(c.held, i, i+1)
	}
	n := 0
	for _, h := range c.held {
		if h.sid == sid {
			n++
		}
	}
	if n > heldMax {
		for i, h := range c.held {
			if h.sid == sid {
				drop(i)
				break
			}
		}
	}
}

func (c *simClient) ackOK(s *cs) bool {
	w := c.w
	if s.s.info.Initiator {
		return s.lastAck == 0 || w.now-s.lastAck >= aMinute
	}
	if d := w.now / aDay; d != c.acksDay {
		c.acksDay, c.acks = d, 0
	}
	return (s.lastAck == 0 || w.now-s.lastAck >= anHour) && c.acks < acksPerDay
}

// step is one wake of the app.
func (c *simClient) step() {
	w := c.w
	if w.now-c.manUp > 3*aDay {
		c.upload()
	}
	q := w.q[c.me]
	w.q[c.me] = nil
	if w.r.Float64() < w.reorder {
		w.r.Shuffle(len(q), func(i, j int) { q[i], q[j] = q[j], q[i] })
	}
	for i, v := range q {
		if w.reorder > 0 && w.r.Float64() < w.reorder/4 {
			w.q[c.me] = append(w.q[c.me], q[i])
			continue
		}
		c.receive(v)
	}
	// held for a aDay: shown with the mark
	for i := range c.held {
		h := &c.held[i]
		if !h.marked && h.c.kind == 't' && w.now-h.at > aDay {
			h.marked = true
			if _, ok := w.marked[c.me][h.c.id]; !ok {
				w.marked[c.me][h.c.id] = w.now
			}
		}
	}
	c.held = slices.DeleteFunc(c.held, func(h heldC) bool { return w.now-h.at > 30*aDay })
	// time to live of sessions
	ch := c.choose()
	for i := len(c.ss) - 1; i >= 0; i-- {
		in := c.ss[i].s.info
		if i != ch && w.now-in.lastUsed(w.now) > 30*aDay {
			c.ss = slices.Delete(c.ss, i, i+1)
			ch = c.choose()
		}
	}
	// recovery
	rowHit := !c.stranger && c.row >= 3
	if rowHit && c.recAt == 0 && (c.lastRec == 0 || w.now-c.lastRec >= aDay) {
		c.recAt = w.now + anHour + uint64(w.r.Int64N(int64(11*anHour)))
	}
	if c.recAt != 0 && w.now >= c.recAt {
		c.recover("a-auto")
	}
	if c.needNew && w.r.IntN(6) == 0 {
		c.needNew = false
		c.recover("c")
	}
	// acks owed in their own sessions
	var owed []*cs
	for _, s := range c.ss {
		if in := s.s.info; !in.Initiator && !in.Confirmed && !s.owed && s.nack > 0 && s.nack < 4 && w.now-s.lastAck >= []uint64{0, 1, 6, 24}[s.nack]*anHour && AnswerDue(c.infos(), slices.Index(c.ss, s), TypeInitial, s.holding) {
			s.owed = true
		}
	}
	for _, s := range c.ss {
		if s.owed && !c.stranger {
			owed = append(owed, s)
		}
	}
	// service: resend, replace expired, leave sessions that waited too long
	if !c.needNew {
		if i := c.choose(); i >= 0 {
			c.resend(c.ss[i], false)
		} else if c.waiting() && len(c.ss) > 0 {
			s := c.pick()
			if s != nil && s.rsOwn && s.s.sent == 0 {
				c.sealIn(s, content{kind: 'r'})
			}
		}
	}
	if len(c.rcpts) > 0 && !c.needNew {
		r := c.rcpts
		c.rcpts = nil
		if s := c.pick(); s != nil {
			for _, id := range r {
				if !c.sealIn(s, content{kind: 'R', id: id}) {
					c.rcpts = append(c.rcpts, id)
				}
			}
		}
	}
	slices.SortStableFunc(owed, func(a, b *cs) int { return cmp.Compare(b.s.info.LastDecryptedMS, a.s.info.LastDecryptedMS) })
	for _, s := range owed {
		if !s.owed || c.bySid(s.sid) != s || s.s.info.ReceiveOnly {
			continue
		}
		if !c.ackOK(s) {
			continue
		}
		if c.sealIn(s, content{kind: 'a'}) {
			s.lastAck = w.now
			s.nack++
			if !s.s.info.Initiator {
				c.acks++
			}
		}
	}
}

func (c *simClient) waiting() bool {
	if c.rsPending {
		return true
	}
	for _, m := range c.out {
		if !m.rcpt && w30(c.w.now, m.ts) && (m.kind == 't' || len(m.sent) == 0 || !c.anyConfirmed(m)) {
			return true
		}
	}
	return false
}
func w30(now, ts uint64) bool { return now-ts <= 30*aDay }
func (c *simClient) anyConfirmed(m *item) bool {
	for _, s := range c.ss {
		if m.sent[s.sid] && s.s.info.Confirmed {
			return true
		}
	}
	return false
}

func (c *simClient) snapshot() *simClient {
	n := *c
	n.ss = nil
	for _, s := range c.ss {
		x := *s
		x.s = s.s.clone()
		n.ss = append(n.ss, &x)
	}
	n.replay, n.done, n.pre = maps.Clone(c.replay), maps.Clone(c.done), maps.Clone(c.pre)
	n.out = nil
	for _, m := range c.out {
		x := *m
		x.sent = maps.Clone(m.sent)
		n.out = append(n.out, &x)
	}
	n.held = slices.Clone(c.held)
	n.rcpts = slices.Clone(c.rcpts)
	return &n
}
func (w *world) restore(i int, snap *simClient) {
	w.stats["restores"]++
	w.logf("%s: store restored from an old copy", name(i))
	c := snap.snapshot()
	for _, s := range c.ss {
		s.s.info.ReceiveOnly = true
	}
	c.restored, c.needNew = true, true
	c.recAt = 0
	w.c[i] = c
	c.upload()
	known := map[int]bool{}
	for _, m := range c.out {
		known[m.id] = true
	}
	for id, by := range w.bornBy {
		if by == i && !known[id] {
			w.forgotten[id] = true
		}
	}
}
func (w *world) lose(i, k int) {
	c := w.c[i]
	w.stats["sessions-lost"]++
	w.logf("%s: s%d does not load any more", name(i), c.ss[k].sid)
	c.ss = slices.Delete(c.ss, k, k+1)
	c.needNew = true
}

// forge a session of the attacker in the name of 1-to
func (w *world) forge(to int, gen uint32, th *[32]byte, msgs ...content) *sym {
	s := symInitiate(w.r.Uint64, gen, preID{w.curMan[to], 0}, w.now, th)
	for _, m := range msgs {
		w.forgeIn(to, s, m)
	}
	return s
}
func (w *world) forgeIn(to int, s *sym, m content) {
	s.info.FetchedAtMS = w.now
	e, err := s.seal(w.r.Uint64, w.now)
	if err != nil {
		panic(err)
	}
	w.stats["forged"]++
	w.post(to, 2, e, m)
}

type scen struct{ loss, offline, lose, restore, attack, syncs bool }

func scenario(mode string) scen {
	h := func(s string) bool { return strings.Contains(mode, s) || mode == "all" }
	return scen{h("loss"), h("off"), h("lose"), h("restore"), h("attack"), h("sync")}
}

func chaos(w *world, sc scen, steps int) {
	r := w.r
	if sc.loss {
		w.loss, w.dup, w.reorder = r.Float64()*0.3, 0.1, 0.2
	}
	var snap [2]*simClient
	var offUntil [2]uint64
	var fs []*sym
	var fto []int
	rate := 1 + r.IntN(8)
	for range steps {
		w.now += uint64(r.Int64N(int64(40 * aMinute)))
		if r.IntN(60) == 0 {
			w.now += uint64(r.Int64N(int64(30 * anHour)))
		}
		for i := range 2 {
			if sc.offline && w.now > offUntil[i] && r.IntN(80) == 0 {
				offUntil[i] = w.now + uint64(r.Int64N(int64(5*aDay)))
				w.logf("%s offline until %.1fh", name(i), float64(offUntil[i]-now)/float64(anHour))
			}
			w.online[i] = w.now > offUntil[i]
		}
		if sc.restore {
			for i := range 2 {
				if snap[i] == nil && r.IntN(100) == 0 {
					snap[i] = w.c[i].snapshot()
				}
				if snap[i] != nil && r.IntN(150) == 0 {
					w.restore(i, snap[i])
					snap[i] = nil
				}
			}
		}
		if sc.lose && r.IntN(100) == 0 {
			i := r.IntN(2)
			if n := len(w.c[i].ss); n > 0 {
				w.lose(i, r.IntN(n))
			}
		}
		if sc.attack && r.IntN(10) < 2 {
			to := r.IntN(2)
			switch r.IntN(6) {
			case 0, 1, 2:
				g := []uint32{1, 2, w.c[to].highest, w.c[to].highest + 1, 1 + r.Uint32N(50), maxGeneration}[r.IntN(6)]
				g = max(g, 1)
				var th *[32]byte
				if r.IntN(2) == 0 {
					th = new([32]byte)
				}
				k := content{kind: "tsrR"[r.IntN(4)], id: -1, rs: r.IntN(2) == 0}
				fs, fto = append(fs, w.forge(to, g, th, k)), append(fto, to)
			case 3:
				if len(fs) > 0 {
					j := r.IntN(len(fs))
					w.forgeIn(fto[j], fs[j], content{kind: 't', id: -1})
				}
			case 4:
				for range 3 {
					w.post(to, 2, nil, content{})
				}
			case 5:
				if len(w.captured) > 0 {
					v := *w.captured[r.IntN(len(w.captured))]
					w.nenv++
					v.id = w.nenv
					w.q[to] = append(w.q[to], &v)
				}
			}
		}
		i := r.IntN(2)
		for range 2 {
			if w.online[i] {
				w.c[i].step()
				if r.IntN(20) < rate {
					k := byte('t')
					if sc.syncs && r.IntN(4) == 0 {
						k = 's'
					}
					w.c[i].user(k)
				}
			}
			i = 1 - i
		}
	}
	w.loss, w.dup, w.reorder = 0, 0, 0
}

func calm(w *world, days int, talk bool) {
	w.logf("---- calm")
	w.online = [2]bool{true, true}
	end := w.now + uint64(days)*aDay
	next := w.now
	for w.now < end {
		w.now += uint64(w.r.Int64N(int64(30 * aMinute)))
		i := w.r.IntN(2)
		w.c[i].step()
		w.c[1-i].step()
		if talk && w.now > next && w.now < end-5*anHour {
			w.c[w.r.IntN(2)].user('t')
			next = w.now + uint64(w.r.Int64N(int64(8*anHour)))
		}
	}
}

// verdict returns the problems of a finished run.
func verdict(w *world) []string {
	var out []string
	var id [2]string
	for i, c := range w.c {
		k := c.choose()
		if k < 0 {
			id[i] = "none"
			continue
		}
		s := c.ss[k]
		in := s.s.info
		id[i] = fmt.Sprint(in.Tag)
		if s.forged {
			out = append(out, name(i)+" sends in a forged session")
		}
		if !in.Confirmed {
			out = append(out, name(i)+" chosen not confirmed")
		}
		if in.SetAside {
			out = append(out, name(i)+" chosen set aside")
		}
	}
	if id[0] != id[1] {
		out = append(out, "different sessions")
	}
	for m, by := range w.bornBy {
		if w.forgotten[m] {
			continue
		}
		if w.kind[m] == 't' {
			if _, ok := w.shown[1-by][m]; !ok {
				l := "text lost"
				if w.netLost[m] > 0 {
					l += " (network lost a copy)"
				}
				if _, ok := w.marked[1-by][m]; ok {
					l += " (shown with mark)"
				}
				if w.heldDrop[m] > 0 {
					l += " (held overflow)"
				}
				out = append(out, l)
			}
		} else if _, ok := w.synced[1-by][m]; !ok {
			l := "sync lost"
			if w.netLost[m] > 0 {
				l += " (network lost a copy)"
			}
			out = append(out, l)
		}
	}
	return out
}

func establish(w *world) {
	w.c[0].user('t')
	w.tick(20)
	w.c[1].user('t')
	w.tick(20)
}

// tick lets both wake every 10 minutes for n rounds
func (w *world) tick(n int) {
	for range n {
		w.now += 10 * aMinute
		for i := range 2 {
			if w.online[i] {
				w.c[i].step()
			}
		}
	}
}

// symbolic twin against the real session: same accept/refuse and same info.
func TestModelAgainstSession(t *testing.T) {
	ops := 0
	for seed := uint64(0); seed < 60; seed++ {
		r := rand.New(rand.NewPCG(seed, 1))
		p := newPair(t, seed%2 == 0)
		type mm struct {
			blob []byte
			e    *symEnv
		}
		sa := symInitiate(r.Uint64, 1, preID{}, now, nil)
		var sb *sym
		var toA, toB []mm
		tm := now
		cmpI := func(w string, real *Session, s *sym) {
			a, b := real.Info(), s.info
			if a.Proven != b.Proven || a.Confirmed != b.Confirmed || a.SetAside != b.SetAside || a.LastDecryptedMS != b.LastDecryptedMS || a.WaitingSinceMS != b.WaitingSinceMS {
				t.Fatalf("seed %d %s: %+v\n%+v", seed, w, a, b)
			}
		}
		for i := 0; i < 60; i++ {
			ops++
			tm += uint64(r.IntN(3600_000) / 2)
			switch k := r.IntN(10); {
			case k < 3:
				blob, err := p.sa.Seal(p.a.self, []byte("x"), 0, tm)
				e, err2 := sa.seal(r.Uint64, tm)
				if (err == nil) != (err2 == nil) {
					t.Fatal(seed, err, err2)
				}
				if err == nil {
					toB = append(toB, mm{blob, e})
				}
			case k < 5 && sb != nil:
				blob, err := p.sb.Seal(p.b.self, []byte("x"), 0, tm)
				e, err2 := sb.seal(r.Uint64, tm)
				if (err == nil) != (err2 == nil) {
					t.Fatal(seed, err, err2)
				}
				if err == nil {
					toA = append(toA, mm{blob, e})
				}
			case k == 5 && r.IntN(4) == 0:
				p.sa.SetAside()
				sa.info.SetAside = true
			case k < 8 && len(toB) > 0:
				j := r.IntN(min(len(toB), 3))
				m := toB[j]
				if r.IntN(5) > 0 {
					toB = append(toB[:j:j], toB[j+1:]...)
				}
				if sb == nil {
					s, _, err := p.b.respond(p.a, m.blob)
					if err != nil {
						t.Fatal(err)
					}
					s.lastDecrypted = tm
					p.sb = s
					sb, err = symRespond(m.e, tm)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					e, _ := Open(p.b.self, m.blob)
					_, err := p.sb.Open(p.b.self, e, tm)
					err2 := sb.openMsg(m.e, tm)
					if err != err2 {
						t.Fatal(seed, i, "B", err, err2)
					}
				}
			case len(toA) > 0:
				j := r.IntN(min(len(toA), 3))
				m := toA[j]
				if r.IntN(5) > 0 {
					toA = append(toA[:j:j], toA[j+1:]...)
				}
				e, _ := Open(p.a.self, m.blob)
				_, err := p.sa.Open(p.a.self, e, tm)
				err2 := sa.openMsg(m.e, tm)
				if err != err2 {
					t.Fatal(seed, i, "A", err, err2)
				}
			}
			cmpI("A", p.sa, sa)
			if sb != nil {
				cmpI("B", p.sb, sb)
			}
			if r.IntN(10) == 0 {
				p.sa = must(Import(p.sa.Export()))
			}
		}
	}
	t.Log("ops", ops)
}

// TestModel: random schedules. In calm traffic afterwards, both sides must send
// in one confirmed session, and everything that the network did not lose must
// have arrived.
func TestModel(t *testing.T) {
	runs := uint64(300)
	if testing.Short() {
		runs = 30
	}
	for _, mode := range []string{"off", "loss off lose", "off lose restore", "off lose attack", "all"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			failed := 0
			for seed := range runs {
				w := newWorld(seed)
				chaos(w, scenario(mode), 60+w.r.IntN(200))
				calm(w, 6, true)
				for _, v := range verdict(w) {
					if strings.Contains(v, "network lost") {
						continue // §5.7 has no remedy inside a session that works
					}
					if failed++; failed < 5 {
						t.Errorf("seed %d: %s", seed, v)
					}
				}
			}
		})
	}
}

// arrived reports how many texts of one side after t0 the other side shows, of
// how many, and the longest delay in hours.
func (w *world) arrived(by int, t0 uint64) (shown, all int, worst uint64) {
	for id, b := range w.bornBy {
		if b != by || w.born[id] < t0 || w.kind[id] != 't' {
			continue
		}
		all++
		if at, ok := w.shown[1-by][id]; ok {
			shown++
			worst = max(worst, (at-w.born[id])/anHour)
		}
	}
	return
}

// TestAttacks are the schedules with which the auditor broke earlier versions
// of the rules. garbage is an envelope in the peer's name that does not open;
// everyone can send that. Forged first messages need a quantum computer.
func TestAttacks(t *testing.T) {
	text := content{kind: 't', id: -1}
	check := func(t *testing.T, w *world, by int, t0, limit uint64) {
		t.Helper()
		if shown, all, worst := w.arrived(by, t0); shown != all || worst > limit {
			t.Errorf("%s: %d of %d texts arrived, the slowest after %d hours", name(by), shown, all, worst)
		}
	}
	t.Run("one forged message a day before the first contact", func(t *testing.T) {
		w := newWorld(1)
		w.c[0].stranger = true
		w.forge(1, 10, nil, text)
		t0 := w.now
		for h := range 30 * 24 {
			w.tick(6)
			if h%8 == 1 {
				w.c[1].user('t')
			}
			if h%23 == 22 {
				w.forge(1, 10, nil, text)
			}
		}
		check(t, w, 1, t0, 26)
	})
	t.Run("a forged receipt for a message that a forger caught", func(t *testing.T) {
		w := newWorld(3)
		t0 := w.now
		s := w.forge(1, 10, nil, text)
		w.tick(6)
		id := w.c[1].user('t')
		w.tick(6)
		if w.stats["into-forged"] == 0 {
			t.Fatal("the forger caught nothing")
		}
		w.forgeIn(1, s, content{kind: 'R', id: id})
		w.tick(6 * 24 * 3)
		check(t, w, 1, t0, 48)
	})
	t.Run("forged messages use up the answers of a day", func(t *testing.T) {
		w := newWorld(23)
		establish(w)
		t0 := w.now
		for h := range 20 * 24 * 6 {
			if x := w.now % aDay; x < 40*aMinute || x > 23*anHour+40*aMinute {
				for range 5 {
					w.forge(1, 1<<20, nil, text)
				}
			}
			w.tick(1)
			if h%24 == 1 {
				w.c[1].user('t')
			}
			if h%24 == 13 {
				w.c[0].user('t')
			}
		}
		w.tick(6)
		check(t, w, 0, t0, 6)
		check(t, w, 1, t0, 6)
	})
	t.Run("garbage while the peer is offline for three weeks", func(t *testing.T) {
		w := newWorld(5)
		establish(w)
		w.online[1] = false
		for range 3 {
			w.post(0, 2, nil, content{})
		}
		for range 21 * 24 {
			w.tick(6)
			w.c[0].user('t')
		}
		if n := len(w.q[1]); n > 1000 {
			t.Errorf("%d envelopes for %d texts", n, 21*24)
		}
	})
	for name, garbage := range map[string]int{"damaged session": 0, "garbage": 3} {
		t.Run(name+" and hundreds of messages to a peer that is offline", func(t *testing.T) {
			w := newWorld(4)
			establish(w)
			t0 := w.now
			w.online[1] = false
			if garbage == 0 {
				w.lose(0, 0)
			}
			for range garbage {
				w.post(0, 2, nil, content{})
			}
			for range 72 {
				w.tick(6)
				for range 12 {
					w.c[0].user('t')
				}
			}
			w.online[1] = true
			w.tick(300)
			w.c[1].user('t')
			w.tick(20)
			w.c[0].user('t')
			w.tick(300)
			check(t, w, 0, t0, 96)
		})
	}
	t.Run("forged messages fill the place of real ones", func(t *testing.T) {
		w := newWorld(10)
		establish(w)
		t0 := w.now
		w.online[1] = false
		w.lose(0, 0)
		for range 20 {
			w.c[0].user('t')
			w.tick(5)
		}
		x := w.forge(1, 9, nil, text)
		for range heldMax - 1 {
			w.forgeIn(1, x, text)
		}
		w.online[1] = true
		w.tick(300)
		w.c[1].user('t')
		w.tick(20)
		w.c[0].user('t')
		w.tick(6 * 24 * 5)
		check(t, w, 0, t0, 48)
	})
	t.Run("the one answer that confirms is lost", func(t *testing.T) {
		w := newWorld(8)
		establish(w)
		t0 := w.now
		w.lose(0, 0)
		for w.c[0].needNew {
			w.c[0].step()
		}
		w.tick(0)
		w.now += 10 * aMinute
		w.c[1].step()
		w.now += 10 * aMinute
		w.loss = 1
		w.c[0].step()
		w.loss = 0
		w.tick(60)
		w.c[1].user('t')
		w.tick(6 * 24 * 3)
		check(t, w, 1, t0, 30)
	})
}

// TestAttackWithoutEnd: two weeks of forged first messages, garbage, lost
// sessions and days offline. Nothing may be lost, and nobody may end up in a
// forged session.
func TestAttackWithoutEnd(t *testing.T) {
	runs := uint64(60)
	if testing.Short() {
		runs = 6
	}
	for seed := range runs {
		w := newWorld(seed)
		r := w.r
		if r.IntN(3) > 0 {
			establish(w)
		} else {
			w.c[r.IntN(2)].stranger = true
		}
		pForge, pGarbage, burst := r.Float64()*0.3, r.Float64()*0.05, 1+r.IntN(6)
		both, highest, off := r.IntN(2) == 0, r.IntN(2) == 0, [2]uint64{}
		for end := w.now + 20*aDay; w.now < end; {
			w.now += 5*aMinute + uint64(r.Int64N(int64(20*aMinute)))
			calm := w.now > end-6*aDay
			for i := range 2 {
				if !calm && w.now > off[i] && r.Float64() < 0.004 {
					off[i] = w.now + uint64(r.Int64N(int64(2*aDay)))
				}
				w.online[i] = calm || w.now > off[i]
				if n := len(w.c[i].ss); !calm && n > 0 && r.Float64() < 0.002 {
					w.lose(i, r.IntN(n))
				}
			}
			to := 1
			if both {
				to = r.IntN(2)
			}
			if !calm && r.Float64() < pForge {
				for range burst {
					g := uint32(maxGeneration)
					if !highest {
						g = w.c[to].highest + 1 + r.Uint32N(3)
					}
					w.forge(to, g, new([32]byte), content{kind: 't', id: -1, rs: r.IntN(3) == 0})
				}
			}
			if !calm && r.Float64() < pGarbage {
				for range 3 {
					w.post(r.IntN(2), 2, nil, content{})
				}
			}
			for _, i := range r.Perm(2) {
				if w.online[i] {
					w.c[i].step()
					if !calm && r.IntN(20) == 0 {
						w.c[i].user('t')
					}
				}
				if n := len(w.c[i].ss); n > 3*MaxSessionsPerDevice {
					t.Fatalf("seed %d: %d sessions", seed, n)
				}
			}
		}
		calm(w, 1, true)
		for _, v := range verdict(w) {
			t.Errorf("seed %d: %s", seed, v)
		}
	}
}
