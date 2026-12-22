package archive

import (
	"errors"
	"io"
	"math/bits"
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

const (
	nineFull     = 512      // the entry too many
	nineGap      = 10000    // bytes from one look at the ratio to the next
	nineWindow   = 32 << 10 // input looked at to tell the two kinds of -b 9 apart
	nineReadings = 16       // readings held at once; more hardly ever settle
	nineHeld     = 1 << 16  // steps of readings held before the search is given up
)

var (
	errNineBits   = failf(fileformat.Corrupt, "compress: written by ncompress -b 9, which lost a bit that the next byte needs")
	errNineOrTen  = failf(fileformat.Corrupt, "compress: reads as 9-bit codes and as 10-bit ones, and nothing tells which")
	errNineDamage = failf(fileformat.Corrupt, "compress: codes that ncompress -b 9 does not write")
)

// nineTable is a table of LZW strings by what the search asks of them.
type nineTable struct {
	first [nineFull + 1]byte
	size  [nineFull + 1]int32
	child [nineFull][4]uint64 // the bytes a string has an entry for
	twice bool                // an entry was made again: not a greedy writer's table
}

func (t *nineTable) has(code int, b byte) bool {
	return code < nineFull && t.child[code][b>>6]>>(b&63)&1 != 0
}

func (t *nineTable) clear() {
	*t = nineTable{}
	for i := range 256 {
		t.first[i], t.size[i] = byte(i), 1
	}
}

func (t *nineTable) add(entry, prefix int, b byte) {
	t.twice = t.twice || t.has(prefix, b)
	t.child[prefix][b>>6] |= 1 << (b & 63)
	t.first[entry], t.size[entry] = t.first[prefix], t.size[prefix]+1
}

// nineReading is one way to read the fields so far, by its last code and the
// writer's state after it.
type nineReading struct {
	code  int
	tail  byte  // the last byte of entry 512, which the code after the table fills makes
	ended bool  // holds only if nothing follows
	in    int64 // bytes the writer had taken in
	check int64 // when it looks at the ratio next
	ratio int64
}

// nineStep is a code of a reading, and which of the readings before lead to it.
type nineStep struct {
	code int
	from uint
}

// nineBits reads the fields from where the table is full to its reset.
type nineBits struct {
	table  nineTable
	base   int   // the last code before the table was full
	fresh  bool  // entry 512 is still to be made
	out    int64 // bits written, the header's with them
	live   []nineReading
	next   []nineReading
	steps  []nineStep
	ends   []int // where the steps of each field end
	resets bool  // the last field was the reset, and its padding is next
}

// fill starts the search: code was the last before the table was full.
func (n *nineBits) fill(code int) {
	n.live[0].code = code
	n.base, n.fresh, n.resets = code, true, false
	n.steps, n.ends = n.steps[:0], n.ends[:0]
}

// turn is the writer's look at the ratio after the code r ends with; true
// means that it resets the table.
func (n *nineBits) turn(r *nineReading) bool {
	if r.in < r.check {
		return false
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
		return true
	}
	r.ratio = ratio
	return false
}

// feed takes the next field. An error leaves the readings of the fields before.
func (n *nineBits) feed(field int) error {
	if took, err := n.resetAt(field); took || err != nil {
		return err
	}
	n.next = n.next[:0]
	start := len(n.steps)
	for i, r := range n.live {
		carry := r.code == nineFull
		if r.ended || carry && field&1 == 0 {
			continue
		}
		reset := n.turn(&r)
		codes := [3]int{field, -1, -1}
		if carry {
			codes[1] = field &^ 1
		}
		if field == 0 || carry && field == 1 {
			codes[2] = nineFull
		}
		for _, c := range codes {
			if c < 0 || c == 256 || reset && c > 255 {
				continue
			}
			to := r
			to.code, to.ended = c, reset // it does not look when one last byte is left
			if !n.follow(&to, r.code) {
				continue
			}
			if !n.lead(to, i, start) {
				n.steps = n.steps[:start]
				return errNineBits
			}
		}
	}
	if len(n.next) == 0 {
		return errNineDamage
	}
	n.ends = append(n.ends, len(n.steps))
	n.live, n.next = n.next, n.live
	n.out += 9
	n.fresh = false
	if len(n.steps) > nineHeld {
		return errNineBits
	}
	return nil
}

// resetAt takes the field when it is the reset. After a 512 it could be code
// 257 as well, but which of the two the writer's ratio says.
func (n *nineBits) resetAt(field int) (took bool, err error) {
	if field&^1 != 256 {
		return false, nil
	}
	due := func(r nineReading) bool {
		return !r.ended && (r.code == nineFull) == (field&1 != 0) && n.turn(&r)
	}
	dues := 0
	for _, r := range n.live {
		if due(r) {
			dues++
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
		n.turn(&n.live[i])
	}
	n.resets = true
	n.out += 9
	n.out += (72 - (n.out-24)%72) % 72
	return true, nil
}

// follow reports whether the writer would have ended a string at last with
// to.code coming next, and counts that in.
func (n *nineBits) follow(to *nineReading, last int) bool {
	b := n.table.first[to.code]
	if to.code == nineFull {
		b = n.table.first[n.base]
	}
	if n.fresh {
		to.tail = b
	} else if last == n.base && b == to.tail {
		return false
	}
	if n.table.has(last, b) {
		return false
	}
	if to.code == nineFull {
		to.in += int64(n.table.size[n.base]) + 1
	} else {
		to.in += int64(n.table.size[to.code])
	}
	return true
}

// lead adds a reading that the i'th before it leads to. Two readings with the
// same state go on as one: nothing to come will tell them apart.
func (n *nineBits) lead(to nineReading, i, start int) bool {
	for j := range n.next {
		if n.next[j] == to {
			n.steps[start+j].from |= 1 << i
			return true
		}
	}
	if len(n.next) == nineReadings {
		return false
	}
	n.next = append(n.next, to)
	n.steps = append(n.steps, nineStep{code: to.code, from: 1 << i})
	return true
}

// keep drops the last readings that do not hold; when none does they all stay.
func (n *nineBits) keep(holds func(nineReading) bool) bool {
	var mask uint
	for i, r := range n.live {
		if holds(r) {
			mask |= 1 << i
		}
	}
	if mask == 0 {
		return false
	}
	start := len(n.steps) - len(n.live)
	kept := 0
	for i, r := range n.live {
		if mask>>i&1 == 0 {
			continue
		}
		n.live[kept] = r
		if len(n.ends) > 0 {
			n.steps[start+kept] = n.steps[start+i]
		}
		kept++
	}
	n.live = n.live[:kept]
	if len(n.ends) > 0 {
		n.steps = n.steps[:start+kept]
		n.ends[len(n.ends)-1] = len(n.steps)
	}
	return true
}

// settled appends to codes those that all readings agree on, and reports
// whether that is all of them. What it took is dropped.
func (n *nineBits) settled(codes []int) ([]int, bool) {
	at := len(codes)
	mask := uint(1)<<len(n.live) - 1 // the readings of a field that lead to the end
	first := len(n.ends)             // the first field with more than one
	for i := len(n.ends) - 1; i >= 0; i-- {
		start := 0
		if i > 0 {
			start = n.ends[i-1]
		}
		if bits.OnesCount(mask) > 1 {
			first = i
		}
		codes = append(codes, n.steps[start+bits.TrailingZeros(mask)].code)
		var from uint
		for m := mask; m != 0; m &= m - 1 {
			from |= n.steps[start+bits.TrailingZeros(m)].from
		}
		mask = from
	}
	got := codes[at:]
	for i, j := 0, len(got)-1; i < j; i, j = i+1, j-1 {
		got[i], got[j] = got[j], got[i]
	}
	sure := first == len(n.ends)
	n.steps, n.ends = n.steps[:0], n.ends[:0]
	return codes[:at+first], sure
}

// finish takes the bits left at the end of the file: too few for a code, they
// show the tenth bit of the last one unless it ended with a byte.
func (n *nineBits) finish(left uint32, have uint) error {
	if n.resets || have > 7 || left > 1 || have > 0 && !n.keep(func(r nineReading) bool { return (r.code == nineFull) == (left != 0) }) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// restart takes the byte after a reset, which the writer had read before it.
func (n *nineBits) restart(field int) error {
	if field > 255 || !n.keep(func(r nineReading) bool {
		return !n.table.has(r.code, byte(field)) && (r.code != n.base || byte(field) != r.tail)
	}) {
		return errNineDamage
	}
	return nil
}

// begin starts a table with its first code, grow makes the entry that a code
// after it does.
func (n *nineBits) begin() {
	r := nineReading{in: 1}
	if len(n.live) > 0 {
		r = n.live[0]
	} else {
		r.check, n.out = nineGap, 24
	}
	n.table.clear()
	r.in++
	n.out += 9
	n.live = append(n.live[:0], r)
	n.resets = false
}

func (n *nineBits) grow(entry, last, code int, b byte) {
	n.table.add(entry, last, b)
	n.live[0].in += int64(n.table.size[code])
	n.out += 9
}

// tells decides how a file whose header says 9 goes on from the first full
// table: in overlapping codes of nine bits, or, from other writers, in codes
// of ten. input is what follows, whole when nothing comes after it.
func (n *nineBits) tells(input []byte, whole bool) (nine bool, err error) {
	nineCodes, nineAt, nineFits := n.tryNine(input, whole)
	tenCodes, tenAt, tenFits := n.tryTen(input, whole)
	switch {
	case nineFits != tenFits:
		return nineFits, nil
	case nineFits && whole && nineCodes != nil && slices.Equal(nineCodes, tenCodes):
		return true, nil // too short a rest to differ
	case nineFits || nineAt == tenAt:
		return false, errNineOrTen
	}
	return nineAt > tenAt, nil // damaged: both end in an error, and this one later
}

// tryNine reads the input as overlapping codes. It returns the codes when
// there is one reading, the bytes it got through, and whether that is all.
func (n *nineBits) tryNine(input []byte, whole bool) (codes []int, at int, fits bool) {
	if n.table.twice {
		return nil, 0, false
	}
	try := *n
	try.next, try.steps, try.ends = nil, nil, nil
	try.live = slices.Clone(n.live)
	in := bitsOf{b: input}
	for in.left() >= 9 {
		switch err := try.feed(in.take(9)); {
		case errors.Is(err, errNineBits):
			return nil, in.at / 8, true
		case err != nil:
			return nil, in.at / 8, false
		case try.resets:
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
	codes, sure := try.settled([]int{})
	if !sure {
		codes = nil
	}
	return codes, len(input), true
}

// tryTen does the same for codes of ten bits, from a writer that stops at 512
// entries (compress 4.0) or goes on to 1024. Where the codes could be read but
// neither would write them it got nowhere: the reader would not stop there.
func (n *nineBits) tryTen(input []byte, whole bool) (codes []int, at int, fits bool) {
	in := bitsOf{b: input}
	first := append(make([]byte, 0, 1024), n.table.first[:nineFull]...)
	made := map[[2]int]bool{}
	stops, goes := true, true
	last := n.base
	codes = []int{}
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
		if c > len(first) {
			return nil, in.at / 8, false
		}
		b := first[last]
		if c < len(first) {
			b = first[c]
		}
		stops = stops && c < nineFull
		goes = goes && !made[[2]int{last, int(b)}]
		if n.table.has(last, b) || !stops && !goes {
			return nil, 0, false
		}
		if len(first) < 1024 {
			made[[2]int{last, int(b)}] = true
			first = append(first, first[last])
		}
		codes = append(codes, c)
		last = c
	}
	have := in.left()
	if whole && (have > 7 || in.take(have) != 0) {
		return nil, len(input), false
	}
	return codes, len(input), true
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
