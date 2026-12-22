package archive

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"slices"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// ncompress up to 5.0 at -b 9 never widens its codes, yet makes one table
// entry too many for nine bits: 512. That code goes out as a 0 whose tenth
// bit lands on the low bit of the next field. So a 0 may be 512, and after a
// 512 an odd field may be the even code below it.
//
// What the bits leave open, the writer's habits may settle: it always takes
// the longest string its table holds, and starts the table over when, and only
// when, its measure of the ratio falls. nineBits keeps every reading the
// writer could have meant. Where two last to the end, two different files
// compress to these same bytes, and no reader can tell which it was.
//
// A tar settles more: each header has to stand where the one before puts it,
// and add up. The file as it was is always among the readings kept, so a byte
// they all have in the same place is right, and one they do not is in doubt.

const (
	nineFull   = 512      // the entry too many
	nineGap    = 10000    // bytes from one look at the ratio to the next
	nineWindow = 32 << 10 // input looked at to tell the two kinds of -b 9 apart

	// readings past the first that a file may cost: some, more for each field,
	// and never above the most, which take some fifteen seconds
	nineWork    = 1 << 23
	nineWorkPer = 32
	nineWorkMax = 1 << 27
)

// nineLimits bound the readings held: at once, and in all until they agree.
type nineLimits struct{ readings, held int }

var (
	ninePlain = nineLimits{16, 1 << 16} // more hardly ever settle
	nineTar   = nineLimits{1 << 11, 1 << 18}
	nineSmall = nineLimits{1 << 9, 1 << 17} // for content with checks of its own
)

var (
	errNineBits   = failf(fileformat.Corrupt, "compress: written by ncompress -b 9, which lost a bit that the next byte needs")
	errNineOrTen  = failf(fileformat.Corrupt, "compress: reads as 9-bit codes and as 10-bit ones, and nothing tells which")
	errNineDamage = failf(fileformat.Corrupt, "compress: codes that ncompress -b 9 does not write")
)

// nineTable is a table of LZW strings.
type nineTable struct {
	str   [nineFull]string
	child [nineFull][4]uint64 // the bytes a string has an entry for
	next  int
	last  int  // the code before; once the table is full, the last one before that
	twice bool // an entry was made again: not a greedy writer's table
}

var nineBytes = func() (s [256]string) {
	for i := range s {
		s[i] = string([]byte{byte(i)})
	}
	return s
}()

func (t *nineTable) has(code int, b byte) bool {
	return code < nineFull && t.child[code][b>>6]>>(b&63)&1 != 0
}

func (t *nineTable) begin(code int) {
	*t = nineTable{next: 257, last: code}
	copy(t.str[:], nineBytes[:])
}

// add takes a code while the table fills; "" when the table has no such code.
func (t *nineTable) add(code int) string {
	if code == 256 || code > t.next {
		return ""
	}
	p := t.str[t.last]
	b := p[0]
	if code < t.next {
		b = t.str[code][0]
	}
	t.twice = t.twice || t.has(t.last, b)
	t.child[t.last][b>>6] |= 1 << (b & 63)
	t.str[t.next] = p + nineBytes[b]
	t.next++
	t.last = code
	return t.str[code]
}

// nineReading is one way to read the fields so far, by its last code and the
// writer's state after it.
type nineReading struct {
	code  int
	tail  byte  // the last byte of entry 512, which the code after the table fills makes
	ended bool  // holds only if nothing follows
	in    int64 // bytes the writer had taken in: one more than those read
	check int64 // when it looks at the ratio next
	ratio int64
	block nineBlock
}

// nineBlock is where in a tar a reading is: before the header at at, or pos
// bytes into it. Of the header it has what tells whether it holds, and where
// the next one is.
type nineBlock struct {
	at    int64
	size  int64
	want  int64 // the sum it says
	value int64 // of the number being read
	sum   int32 // of its bytes, the sum's own as spaces
	high  int32 // its bytes past 127, which some tars add up as negative
	pos   int16
	kind  byte
	num   tarNum
	magic byte // the first of its magic; zero for none
	some  bool // not all zeros
	end   bool // past the end mark, zeros follow
}

// tarNum is how far a number in a header is read.
type tarNum byte

const (
	numLead tarNum = iota
	numDigits
	numTrail
	numBinary
)

// nineNode is a string of a reading; edges lead to those that may come before.
type nineNode struct {
	s    string
	end  int64
	edge int32
}

type nineEdge struct{ from, next int32 }

// nineBits reads the fields of a file.
type nineBits struct {
	limits nineLimits
	tar    bool // the bytes are a tar's
	proved bool // the tar has ruled readings out
	table  nineTable
	fresh  bool  // the table is just full, and entry 512 is still to be made
	pad    int   // fields of padding to come
	start  bool  // the next field starts a table
	out    int64 // bits written, the header's with them

	live, next   []nineReading
	liveN, nextN []int32 // their nodes, -1 for what is settled
	index        []int64 // the places in next by hash, each with the field it is for
	hashed       int64   // the field that index has all of next for
	nodes        []nineNode
	edges        []nineEdge
	settledTo    int64
	doubtTo      int64 // bytes up to here are in doubt whatever the readings say
	spent, fed   int64 // readings past the first, and fields
	spill        bool  // too many strings are held: the reader has to settle
	coarse       int   // how many readings make it worth to coarsen again
}

func newNineBits(l nineLimits) *nineBits {
	return &nineBits{limits: l, start: true, out: 24, live: []nineReading{{code: -1, in: 1, check: nineGap}}, liveN: []int32{-1}}
}

// full reports whether the table is, so that codes may overlap.
func (n *nineBits) full() bool { return !n.start && n.pad == 0 && n.table.next == nineFull }

// nineOpen is the check of a reading that stands for several, which differ in
// when they look at the ratio: such a one may reset the table or not.
const nineOpen = -1

// turn is the writer's look at the ratio after the code r ends with. It says
// whether the writer may reset the table there, and whether it may go on.
func (n *nineBits) turn(r *nineReading) (resets, goesOn bool) {
	if r.check == nineOpen {
		return true, true
	}
	if r.in < r.check {
		return false, true
	}
	r.check = r.in + nineGap
	ratio := int64(1<<31 - 1)
	if written := n.out >> 3; r.in <= 1<<23-1 {
		ratio = r.in << 8 / written
	} else if written>>8 != 0 {
		ratio = r.in / (written >> 8)
	}
	if ratio < r.ratio {
		r.ratio = 0
		return true, false
	}
	r.ratio = ratio
	return false, true
}

// feed takes the next field. An error leaves the readings of the fields before.
func (n *nineBits) feed(field int) error {
	n.next, n.nextN = n.next[:0], n.nextN[:0]
	nodes, edges := len(n.nodes), len(n.edges)
	var err error
	broken := false // the tar rules a reading out
	full, s := false, ""
	switch {
	case n.pad > 0:
		if field != 0 {
			return errNineDamage
		}
		n.pad--
		n.out += 9
		return nil
	case n.start:
		if field > 255 || !n.keep(func(r nineReading) bool {
			return r.code < 0 || !n.table.has(r.code, byte(field)) && (r.code != n.table.last || byte(field) != r.tail)
		}) {
			return errNineDamage
		}
		n.start = false
		n.table.begin(field)
		s = nineBytes[field]
		broken, err = n.all(field, s)
	case n.table.next < nineFull:
		if s = n.table.add(field); s == "" {
			return errNineDamage
		}
		n.fresh = n.table.next == nineFull
		broken, err = n.all(field, s)
	default:
		if n.table.twice {
			return errNineDamage
		}
		if took, err := n.resetAt(field); took || err != nil {
			return err
		}
		full = true
		broken, err = n.overlapped(field)
	}
	if err == nil && len(n.next) == 0 && broken && !n.proved {
		n.hashed = -1
		n.tar = false // it is not one a reader would follow, and has settled nothing
		if full {
			_, err = n.overlapped(field)
		} else {
			_, err = n.all(field, s)
		}
		broken = false
	}
	if err != nil || len(n.next) == 0 {
		n.nodes, n.edges = n.nodes[:nodes], n.edges[:edges]
		switch {
		case err != nil:
			return err
		case !broken:
			return errNineDamage
		}
		return errNineBits
	}
	n.proved = n.proved || broken
	n.fresh = n.fresh && !full
	n.live, n.next = n.next, n.live
	n.liveN, n.nextN = n.nextN, n.liveN
	n.out += 9
	n.fed++
	n.spent += int64(len(n.live) - 1)
	if n.tar && len(n.live) > max(n.limits.readings/8, n.coarse) {
		n.coarsen()
		n.coarse = 2 * len(n.live)
	}
	if n.spent > min(nineWork+nineWorkPer*n.fed, nineWorkMax) {
		return errNineBits
	}
	if len(n.nodes) <= n.limits.held {
		return nil
	}
	if n.spill = n.tar && n.apart(); n.spill || n.tar && len(n.nodes) <= 4*n.limits.held {
		return nil
	}
	return errNineBits
}

// apart reports whether all readings are in the content of one member. There
// the reader can settle for the bytes that are certain so far, and go on.
func (n *nineBits) apart() bool {
	var last int64
	for _, r := range n.live {
		last = max(last, r.in-1)
	}
	return !slices.ContainsFunc(n.live, func(r nineReading) bool { return r.block.pos != 0 || r.block.at < last })
}

// all has every reading go on with the same code.
func (n *nineBits) all(code int, s string) (broken bool, err error) {
	for i, r := range n.live {
		if r.ended {
			continue
		}
		r.code = code
		b, err := n.lead(r, i, s)
		if broken = broken || b; err != nil {
			return broken, err
		}
	}
	return broken, nil
}

func (n *nineBits) overlapped(field int) (broken bool, err error) {
	for i, r := range n.live {
		carry := r.code == nineFull
		if r.ended || carry && field&1 == 0 {
			continue
		}
		_, goesOn := n.turn(&r)
		codes := [3]int{field, -1, -1}
		if carry {
			codes[1] = field &^ 1
		}
		if field == 0 || carry && field == 1 {
			codes[2] = nineFull
		}
		for _, c := range codes {
			if c < 0 || c == 256 || !goesOn && c > 255 {
				continue
			}
			to := r
			to.code, to.ended = c, !goesOn // it does not look when one last byte is left
			s := ""
			if c == nineFull {
				p := n.table.str[n.table.last]
				if n.fresh {
					to.tail = p[0]
				}
				s = p + nineBytes[to.tail]
			} else {
				s = n.table.str[c]
				if n.fresh {
					to.tail = s[0]
				}
			}
			// had there been an entry for this the last string had not ended
			if n.table.has(r.code, s[0]) || !n.fresh && r.code == n.table.last && s[0] == r.tail {
				continue
			}
			b, err := n.lead(to, i, s)
			if broken = broken || b; err != nil {
				return broken, err
			}
		}
	}
	return broken, nil
}

// resetAt takes the field when it is the reset. After a 512 it could be code
// 257 as well, but which of the two the writer's ratio says.
func (n *nineBits) resetAt(field int) (took bool, err error) {
	if field&^1 != 256 {
		return false, nil
	}
	due := func(r nineReading) bool {
		resets, _ := n.turn(&r)
		return resets && !r.ended && (r.code == nineFull) == (field&1 != 0)
	}
	dues := 0
	for _, r := range n.live {
		if due(r) {
			dues++
			if field&1 != 0 && r.check == nineOpen {
				return false, errNineBits
			}
		}
	}
	switch dues {
	case 0:
		return false, nil
	case len(n.live):
	default:
		if field&1 != 0 {
			return false, errNineBits // a reset in some readings and not in others
		}
		n.keep(due)
	}
	for i := range n.live {
		n.live[i].check, n.live[i].ratio = n.live[i].in+nineGap, 0
	}
	n.out += 9
	n.pad = int((72 - (n.out-24)%72) % 72 / 9)
	n.start = true
	return true, nil
}

// lead adds a reading that the i'th before it leads to with s. Two readings
// with the same state go on as one: nothing to come will tell them apart.
func (n *nineBits) lead(to nineReading, i int, s string) (broken bool, err error) {
	if n.tar && !to.block.advance(to.in-1, s) {
		return true, nil
	}
	to.in += int64(len(s))
	at := n.find(to)
	if at == len(n.next) {
		if at == n.limits.readings {
			return false, errNineBits
		}
		n.next = append(n.next, to)
		n.nextN = append(n.nextN, int32(len(n.nodes)))
		n.nodes = append(n.nodes, nineNode{s: s, end: to.in - 1, edge: -1})
	}
	node := &n.nodes[n.nextN[at]]
	n.edges = append(n.edges, nineEdge{from: n.liveN[i], next: node.edge})
	node.edge = int32(len(n.edges) - 1)
	return false, nil
}

// find is the place of to in next, or the one after the last. The hash is
// checked against next itself, so what older fields left in it does no harm.
func (n *nineBits) find(to nineReading) int {
	if len(n.next) < 8 {
		if at := slices.Index(n.next, to); at >= 0 {
			return at
		}
		return len(n.next)
	}
	if n.index == nil {
		n.index = make([]int64, 4*n.limits.readings)
	}
	if len(n.next) == 8 && n.hashed != n.fed {
		n.hashed = n.fed
		for i, r := range n.next {
			n.slot(r, i)
		}
	}
	return n.slot(to, len(n.next))
}

// slot is where to is in next by the hash; if nowhere, it is entered as at.
func (n *nineBits) slot(to nineReading, at int) int {
	h := uint64(to.in)*0x9e3779b97f4a7c15 ^ uint64(to.code)*0xc2b2ae3d27d4eb4f ^ uint64(to.check)*0x165667b19e3779f9 ^
		uint64(to.block.sum)*0xd6e8feb86659fd93 ^ uint64(to.block.value)*0xa0761d6478bd642f
	h ^= h >> 29
	for ; ; h++ {
		slot := &n.index[h%uint64(len(n.index))]
		if stamp := n.fed << 12; *slot&^0xfff != stamp || *slot == 0 {
			*slot = stamp | int64(at+1)
			return at
		}
		if i := int(*slot&0xfff) - 1; i < len(n.next) && n.next[i] == to {
			return i
		}
	}
}

// coarsen makes one of the readings that differ in the writer's clock alone. It
// can then mean more than the writer would have written, never less.
func (n *nineBits) coarsen() {
	seen := make(map[nineReading]int32, len(n.live))
	kept := 0
	for i, r := range n.live {
		r.check, r.ratio = nineOpen, 0
		node := n.liveN[i]
		if first, ok := seen[r]; ok {
			a := &n.nodes[first]
			for e := n.nodes[node].edge; e >= 0; {
				next := n.edges[e].next
				n.edges[e].next, a.edge = a.edge, e
				e = next
			}
			continue
		}
		seen[r] = node
		n.live[kept], n.liveN[kept] = r, node
		kept++
	}
	n.live, n.liveN = n.live[:kept], n.liveN[:kept]
}

// keep drops the readings that do not hold; when none does they all stay.
func (n *nineBits) keep(holds func(nineReading) bool) bool {
	if !slices.ContainsFunc(n.live, holds) {
		return false
	}
	kept := 0
	for i, r := range n.live {
		if holds(r) {
			n.live[kept], n.liveN[kept] = r, n.liveN[i]
			kept++
		}
	}
	n.live, n.liveN = n.live[:kept], n.liveN[:kept]
	return true
}

// used marks the nodes that a reading leads back to.
func (n *nineBits) used() []bool {
	used := make([]bool, len(n.nodes))
	for _, node := range n.liveN {
		if node >= 0 {
			used[node] = true
		}
	}
	for i := len(n.nodes) - 1; i >= 0; i-- {
		for e := n.nodes[i].edge; used[i] && e >= 0; e = n.edges[e].next {
			if f := n.edges[e].from; f >= 0 {
				used[f] = true
			}
		}
	}
	return used
}

// settle appends the bytes that every reading has read, one reading's, and for
// each whether another has a different one there.
func (n *nineBits) settle(buf []byte, doubt []bool) ([]byte, []bool) {
	from, to, last := n.settledTo, n.live[0].in-1, n.settledTo
	for _, r := range n.live {
		to, last = min(to, r.in-1), max(last, r.in-1)
	}
	size := int(to - from)
	if len(n.nodes) == 1 && len(n.nodes[0].s) == size && n.doubtTo <= from {
		buf, doubt = append(buf, n.nodes[0].s...), append(doubt, make([]bool, size)...)
	} else if size > 0 {
		at := len(buf)
		buf, doubt = append(buf, make([]byte, size)...), append(doubt, make([]bool, size)...)
		out, odd := buf[at:], doubt[at:]
		// one reading as a whole, so that a tar's header in doubt still adds up
		for i := n.liveN[0]; i >= 0; i = n.edges[n.nodes[i].edge].from {
			node := &n.nodes[i]
			if off := node.end - int64(len(node.s)) - from; off < int64(size) {
				copy(out[off:], node.s)
			}
		}
		for i, u := range n.used() {
			if !u {
				continue
			}
			node := &n.nodes[i]
			off := int(node.end - int64(len(node.s)) - from)
			for j := range min(len(node.s), size-off) {
				odd[off+j] = odd[off+j] || out[off+j] != node.s[j]
			}
		}
		for i := range min(int64(size), n.doubtTo-from) {
			odd[i] = true
		}
	}
	n.spill = false
	n.settledTo = to
	if last > to { // the strings that reach past the others are dropped too
		n.doubtTo = last
	}
	n.nodes, n.edges = n.nodes[:0], n.edges[:0]
	for i := range n.liveN {
		n.liveN[i] = -1
	}
	return buf, doubt
}

// finish takes the bits left at the end of the file: too few for a code, they
// show the tenth bit of the last one unless it ended with a byte.
func (n *nineBits) finish(left uint32, have uint) error {
	if n.start || have > 7 || left > 1 || have > 0 && !n.keep(func(r nineReading) bool { return (r.code == nineFull) == (left != 0) }) {
		return io.ErrUnexpectedEOF
	}
	// without its end mark a tar may as well be cut off, and proves nothing here
	if n.tar && slices.ContainsFunc(n.live, func(r nineReading) bool { return r.block.end && r.block.closes(r.in-1) }) {
		n.keep(func(r nineReading) bool { return r.block.closes(r.in - 1) })
	}
	return nil
}

// advance takes s, which starts at off, and reports whether it can be a tar's.
func (b *nineBlock) advance(off int64, s string) bool {
	for i := 0; i < len(s); i++ {
		if b.end {
			if s[i] != 0 {
				return false
			}
			continue
		}
		if skip := b.at - off - int64(i); b.pos == 0 && skip > 0 { // content
			if skip >= int64(len(s)-i) {
				return true
			}
			i += int(skip)
		}
		if !b.take(s[i]) {
			return false
		}
	}
	return true
}

// take reads one byte of a header.
func (b *nineBlock) take(c byte) bool {
	i := int(b.pos)
	b.some = b.some || c != 0
	if i >= 100 && i < 156 {
		if start := i < 124 && (i-100)%8 == 0 || i == 124 || i == 136 || i == 148; start {
			b.num, b.value = numLead, 0
		}
		if !b.digit(c) {
			return false
		}
		switch {
		case i == 135:
			b.size, b.value = b.value, 0
		case i == 155:
			b.want, b.value, b.num = b.value, 0, numLead
		case i < 124 || i >= 136 && i < 148:
			b.value = 0 // only its form counts
		}
	}
	switch {
	case i >= 148 && i < 156:
		c = ' '
	case i == 156:
		b.kind = c
	case i == 257:
		b.magic = c
		if c != 'u' && c != 0 {
			return false
		}
	case i > 257 && i < 262:
		if b.magic != 0 && c != "ustar"[i-257] || b.magic == 0 && c != 0 {
			return false
		}
	}
	b.sum += int32(c)
	if c > 127 {
		b.high++
	}
	if b.pos++; b.pos < 512 {
		return true
	}
	if !b.some {
		b.end = true
		return true
	}
	if b.want != int64(b.sum) && b.want != int64(b.sum-256*b.high) || b.size > 1<<50 {
		return false
	}
	if b.kind >= '1' && b.kind <= '6' { // these have no content, whatever they say
		b.size = 0
	}
	*b = nineBlock{at: b.at + 512 + (b.size+511)&^511}
	return true
}

// digit reads one byte of a number: octal among spaces and zeros, or binary
// when its first bit says so.
func (b *nineBlock) digit(c byte) bool {
	switch {
	case b.num == numBinary:
		if b.value >= 1<<54 {
			return false
		}
		b.value = b.value<<8 | int64(c)
	case c == ' ' || c == 0:
		if b.num == numDigits {
			b.num = numTrail
		}
	case c >= '0' && c <= '7' && b.num != numTrail:
		b.num, b.value = numDigits, b.value<<3|int64(c-'0')
	case (c == 0x80 || c == 0xff) && b.num == numLead:
		b.num = numBinary
	default:
		return false
	}
	return true
}

// ended reports whether no reading has anything but zeros left to tell apart.
func (n *nineBits) ended() bool {
	return n.tar && !slices.ContainsFunc(n.live, func(r nineReading) bool { return !r.block.end })
}

// closes reports whether a tar can end at off.
func (b *nineBlock) closes(off int64) bool {
	if b.end {
		return off%512 == 0
	}
	return off == b.at && b.pos == 0
}

// tells decides how a file whose header says 9 goes on from the first full
// table: in overlapping codes of nine bits, or, from other writers, in codes
// of ten. input is what follows, whole when nothing comes after it.
func (n *nineBits) tells(input []byte, whole bool) (nine bool, err error) {
	nineOut, nineAt, nineFits := n.tryNine(input, whole)
	tenOut, tenAt, tenFits := n.tryTen(input, whole)
	switch {
	case nineFits != tenFits:
		return nineFits, nil
	case nineFits && whole && nineOut != nil && tenOut != nil && bytes.Equal(nineOut, tenOut):
		return true, nil // too short a rest to differ
	case nineFits || nineAt == tenAt:
		return false, errNineOrTen
	}
	return nineAt > tenAt, nil // damaged: both end in an error, and this one later
}

// tryNine reads the input as overlapping codes. It returns the bytes when
// there is one reading, how much it got through, and whether that is all.
func (n *nineBits) tryNine(input []byte, whole bool) (out []byte, at int, fits bool) {
	try := *n
	try.limits, try.tar = ninePlain, false
	try.live, try.liveN = slices.Clone(n.live), slices.Clone(n.liveN)
	try.next, try.nextN, try.index, try.nodes, try.edges = nil, nil, nil, nil, nil
	in := bitsOf{b: input}
	for in.left() >= 9 {
		switch err := try.feed(in.take(9)); {
		case errors.Is(err, errNineBits):
			return nil, in.at / 8, true
		case err != nil:
			return nil, in.at / 8, false
		case try.start:
			return nil, in.at / 8, true
		}
	}
	have := in.left()
	if !whole {
		return nil, len(input), true
	}
	if try.finish(uint32(in.take(have)), uint(have)) != nil {
		return nil, len(input), false
	}
	if len(try.live) > 1 {
		return nil, len(input), true
	}
	out, doubt := try.settle([]byte{}, nil)
	if slices.Contains(doubt, true) {
		out = nil
	}
	return out, len(input), true
}

// tryTen does the same for codes of ten bits, from a writer that stops at 512
// entries (compress 4.0) or goes on to 1024. Where the codes could be read but
// neither would write them it got nowhere: the reader would not stop there.
func (n *nineBits) tryTen(input []byte, whole bool) (out []byte, at int, fits bool) {
	in := bitsOf{b: input}
	str := append(make([]string, 0, 1024), n.table.str[:]...)
	made := map[string]bool{}
	stops, goes := true, true
	last := n.table.last
	out = []byte{}
	for in.left() >= 10 {
		c := in.take(10)
		if c == 256 {
			for in.at%80 != 0 && in.left() > 0 {
				if in.take(1) != 0 {
					return nil, 0, false
				}
			}
			x := 0
			if in.left() >= 9 {
				x = in.take(9)
			}
			return nil, 0, x < 256 && !n.table.has(last, byte(x))
		}
		if c > len(str) || c == len(str) && c == 1024 {
			return nil, in.at / 8, false
		}
		b := str[last][0]
		if c < len(str) {
			b = str[c][0]
		}
		entry := str[last] + nineBytes[b]
		stops = stops && c < nineFull
		goes = goes && !made[entry]
		if n.table.has(last, b) || !stops && !goes {
			return nil, 0, false
		}
		if len(str) < 1024 {
			made[entry] = true
			str = append(str, entry)
		}
		if out != nil && len(out) < 1<<16 {
			out = append(out, str[c]...)
		} else {
			out = nil // more than a rest that reads both ways alike
		}
		last = c
	}
	have := in.left()
	if whole && (have > 7 || in.take(have) != 0) {
		return nil, len(input), false
	}
	return out, len(input), true
}

// bitsOf reads fields from bytes, the low bit first.
type bitsOf struct {
	b  []byte
	at int
}

func (r *bitsOf) left() int { return len(r.b)*8 - r.at }

func (r *bitsOf) take(n int) int {
	v := 0
	for i := range n {
		v |= int(r.b[r.at>>3]>>(r.at&7)&1) << i
		r.at++
	}
	return v
}

// nineMembers carries the doubt about bytes to the members of a tar they are
// in: a member with one is corrupt, and the others read clean.
type nineMembers struct {
	z    *lzwReader
	next int64 // where the header after this member is
}

// entry looks at a member that the tar's reader has come to.
func (m *nineMembers) entry(h *tar.Header, e *entry) error {
	header, body := m.next, m.z.at
	doubts := m.z.doubts
	m.next = body
	if h.Typeflag < '1' || h.Typeflag > '6' {
		m.next += (h.Size + 511) &^ 511
	}
	if isSparse(h) {
		m.next = body // its size is not what it takes up; a doubt in it is passed on, to be safe
	}
	m.z.doubts, m.z.doubtsFrom = nil, m.next
	if len(doubts) == 0 {
		return nil
	}
	if _, moved := h.PAXRecords["size"]; moved {
		return errNineBits // where the next header is, is in doubt as well
	}
	name := h.Name
	if body-header != 512 {
		name = "" // it is in a block of its own, and which has the doubt is not known
	}
	for _, d := range doubts {
		for _, f := range [][2]int64{{0, 100}, {156, 157}, {345, 500}} { // name, type, the name's start
			if d[0] < header+f[1] && d[1] > header+f[0] {
				name = ""
			}
		}
	}
	// a file, whatever it is: of those the error is reported
	*e = entry{name: name, Member: Member{Type: File}, err: errNineBits}
	return nil
}

// content reads a member until a byte in doubt.
func (m *nineMembers) content(tr io.Reader) io.Reader { return &nineContent{m.z, tr} }

type nineContent struct {
	z  *lzwReader
	tr io.Reader
}

func (c *nineContent) Read(p []byte) (int, error) {
	from := c.z.at
	n, err := c.tr.Read(p)
	if c.z.doubted > from {
		return 0, errNineBits
	}
	return n, err
}
