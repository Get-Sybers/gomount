package archive

// The decoder of RAR 1.5's compression, which RAR 2.0 replaced and
// rardecode does not carry. The method and its tables are those of UnRAR
// (Alexander Roshal), whose terms ask for this paragraph:
//
// UnRAR source code may be used in any software to handle RAR archives
// without limitations free of charge, but cannot be used to develop RAR
// (WinRAR) compatible archiver and to re-create RAR compression algorithm,
// which is proprietary. Distribution of modified UnRAR source code in
// separate form or as a part of other software is permitted, provided that
// full text of this paragraph, starting from "UnRAR source code" words, is
// included in license, or in documentation if license is not available, and
// in source code comments of resulting package.
//
// The method is LZ77 over a 64 KiB window. A stream of flag bits, itself
// coded a byte at a time, says what comes next: a literal, a short match or a
// long one. Literals, flags and distances go through tables that move what is
// used often to the front, and running averages pick the code each is read by.

import "io"

const window15 = 1 << 16

// code15 is one of the fixed prefix codes: the codes of
// one length lie below its limit, and its base is the number the first of them
// stands for.
type code15 struct {
	short  uint // the length of the first codes; each step on is one longer
	limits []uint
	bases  []uint
}

var (
	long1 = code15{2, []uint{0x8000, 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf200, 0xffff},
		[]uint{0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32}}
	long2 = code15{3, []uint{0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf240, 0xffff},
		[]uint{0, 5, 7, 9, 13, 18, 22, 26, 34, 36}}
	// from a flat distribution of places to one crowded at the front
	places = [5]code15{
		{4, []uint{0x8000, 0xc000, 0xe000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xffff}, []uint{0, 8, 16, 24, 33, 33, 33, 33, 33}},
		{5, []uint{0x2000, 0xc000, 0xe000, 0xf000, 0xf200, 0xf200, 0xf7e0, 0xffff}, []uint{0, 4, 44, 60, 76, 80, 80, 127}},
		{5, []uint{0x1000, 0x2400, 0x8000, 0xc000, 0xfa00, 0xffff, 0xffff, 0xffff}, []uint{0, 2, 7, 53, 117, 233, 0, 0}},
		{6, []uint{0x800, 0x2400, 0xee00, 0xfe80, 0xffff, 0xffff, 0xffff}, []uint{0, 2, 16, 218, 251, 0, 0}},
		{8, []uint{0xff00, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff}, []uint{0, 255, 0, 0, 0, 0}},
	}
)

// The codes of a short match's length, in two moods; values from 9 on are not
// lengths. One length of each trades its bits with the rare code 10.
var (
	shortBits = [2][15]uint{{1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4}, {2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4}}
	shortCode = [2][15]uint{
		{0, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0},
		{0, 0x40, 0x60, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0},
	}
	shortTraded = [2]int{1, 3}
)

// ranked is a table that keeps its values roughly by use: the high byte of an
// entry is the value, the low byte how often it was used of late, and count
// says where the entries of one use begin.
type ranked struct {
	entry [256]uint
	count [256]uint
}

// restart puts the entries back into eight classes of 32.
func (r *ranked) restart() {
	for i := range r.entry {
		r.entry[i] = r.entry[i]&^0xff | uint(7-i/32)
	}
	r.count = [256]uint{}
	for i := range 7 {
		r.count[i] = uint(7-i) * 32
	}
}

// use takes the value at place and moves it up among those used once more.
// Uses beyond most restart the table.
func (r *ranked) use(place, most uint) uint {
	for {
		e := r.entry[place]
		to := r.count[e&0xff] & 0xff
		r.count[e&0xff]++
		e++
		if e&0xff > most || e&0xff == 0 {
			r.restart()
			continue
		}
		r.entry[place] = r.entry[to]
		r.entry[to] = e
		return e >> 8 & 0xff
	}
}

// unpack15 is the decoder. What a solid archive carries over from one member
// to the next stays in it.
type unpack15 struct {
	in      io.ByteReader
	err     error // what in ended with
	bits    uint  // 32 bits, the next one on top
	have    int   // how many of them are read
	missing int   // how many of those are made up, past the end of in

	window [window15]byte
	pos    int // bytes put into the window, all told
	out    int // bytes read out of it
	end    int // where the member ends

	literals, flags, distances ranked
	near                       [256]uint // distances up to 256, the used ones to the front

	flagBits  uint
	flagsLeft int
	plain     bool // literals and no flags, until told otherwise
	inARow    int  // literals
	repeated  int  // short matches that were the last match again

	avgPlace, avgDistance, avgShort, avgLong, avgClose uint
	literalWeight, matchWeight                         uint // the heavier has the shorter flag
	far                                                uint // a distance from here on adds one to the length
	traded                                             uint
	recent                                             [4]uint
	recentAt                                           uint
	distance, length                                   uint // the last match
}

// member readies the decoder for a member of size bytes.
func (u *unpack15) member(in io.ByteReader, size int64, solid bool) {
	if !solid {
		*u = unpack15{avgPlace: 0x3500, far: 0x2001, literalWeight: 0x80, matchWeight: 0x80}
		for i := range uint(256) {
			u.literals.entry[i], u.distances.entry[i], u.near[i] = i<<8, i<<8, i
			u.flags.entry[i] = (-i & 0xff) << 8
		}
		u.distances.restart()
		for i := range u.recent { // no match yet: a distance from before any byte
			u.recent[i] = ^uint(0)
		}
		u.distance = ^uint(0)
	}
	u.in, u.err, u.bits, u.have, u.missing = in, nil, 0, 0, 0
	u.out, u.end = u.pos, u.pos+int(size)
	u.flagBits, u.flagsLeft, u.plain, u.repeated = 0, 0, false, 0
	if size > 0 {
		u.moreFlags()
		u.flagsLeft = 8
	}
}

func (u *unpack15) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for u.out == u.pos && u.pos < u.end {
		u.step()
		if u.missing > u.have { // it took bits that are not there
			u.pos, u.end = u.out, u.out
			return 0, unexpected(u.err)
		}
	}
	till := min(u.pos, u.end) // the last match may run past the member
	if u.out >= till {
		return 0, io.EOF
	}
	at := u.out % window15
	n := copy(p, u.window[at:min(at+till-u.out, window15)])
	u.out += n
	return n, nil
}

// peek shows the next 16 bits.
func (u *unpack15) peek() uint {
	for u.have < 16 {
		var b byte
		if u.err == nil {
			b, u.err = u.in.ReadByte()
		}
		if u.err != nil {
			b = 0
			u.missing += 8
		}
		u.bits |= uint(b) << (24 - u.have)
		u.have += 8
	}
	return u.bits >> 16
}

func (u *unpack15) skip(n uint) {
	u.bits = u.bits << n & 0xffffffff
	u.have -= int(n)
}

func (u *unpack15) number(c *code15) uint {
	v := u.peek() & 0xfff0
	i := 0
	for c.limits[i] <= v {
		i++
	}
	n := c.short + uint(i)
	u.skip(n)
	if i > 0 {
		v -= c.limits[i-1]
	}
	return v>>(16-n) + c.bases[i]
}

func (u *unpack15) put(b byte) {
	u.window[u.pos%window15] = b
	u.pos++
}

func (u *unpack15) copyMatch(distance, length uint) {
	// a match from before the first byte, or of nothing, is damage: zeros, as
	// UnRAR has it
	void := distance == 0 || distance > uint(u.pos)
	for range length {
		if void {
			u.put(0)
			continue
		}
		u.put(u.window[(uint(u.pos)-distance)%window15])
	}
}

// match is copyMatch for a match that is remembered.
func (u *unpack15) match(distance, length uint) {
	u.recent[u.recentAt] = distance
	u.recentAt = (u.recentAt + 1) & 3
	u.distance, u.length = distance, length
	u.copyMatch(distance, length)
}

func (u *unpack15) moreFlags() {
	if place := u.number(&places[2]); place < 256 {
		u.flagBits = u.flags.use(place, 0xff)
	}
}

func (u *unpack15) flag() bool {
	if u.flagsLeft--; u.flagsLeft < 0 {
		u.moreFlags()
		u.flagsLeft = 7
	}
	set := u.flagBits&0x80 != 0
	u.flagBits <<= 1
	return set
}

func (u *unpack15) step() {
	matches := u.matchWeight > u.literalWeight
	if u.plain {
		u.literal()
		return
	}
	// one flag for what has been the likelier of the two, two for the other
	likely := u.flag()
	switch {
	case !likely && !u.flag():
		u.shortMatch()
	case likely == matches:
		u.longMatch()
	default:
		u.literal()
	}
}

func (u *unpack15) literal() {
	code := 0
	switch {
	case u.avgPlace > 0x75ff:
		code = 4
	case u.avgPlace > 0x5dff:
		code = 3
	case u.avgPlace > 0x35ff:
		code = 2
	case u.avgPlace > 0x0dff:
		code = 1
	}
	ahead := u.peek()
	place := u.number(&places[code]) & 0xff
	if u.plain {
		if place == 0 && ahead > 0xfff {
			place = 0x100
		}
		if place == 0 {
			u.leavePlain()
			return
		}
		place--
	} else {
		if u.inARow >= 16 && u.flagsLeft == 0 {
			u.plain = true
		}
		u.inARow++
	}
	u.avgPlace += place
	u.avgPlace -= u.avgPlace >> 8
	if u.literalWeight += 16; u.literalWeight > 0xff {
		u.literalWeight = 0x90
		u.matchWeight >>= 1
	}
	u.put(byte(u.literals.use(place, 0xa1)))
}

// leavePlain is the escape of the literals-only mode: back to flags, or one
// match among the literals.
func (u *unpack15) leavePlain() {
	b := u.peek()
	u.skip(1)
	if b&0x8000 != 0 {
		u.plain, u.inARow = false, 0
		return
	}
	u.skip(1)
	length := uint(3)
	if b&0x4000 != 0 {
		length = 4
	}
	distance := u.number(&places[2]) << 5
	distance |= u.peek() >> 11
	u.skip(5)
	u.copyMatch(distance, length)
}

func (u *unpack15) longMatch() {
	u.inARow = 0
	if u.matchWeight += 16; u.matchWeight > 0xff {
		u.matchWeight = 0x90
		u.literalWeight >>= 1
	}
	wasLong, wasClose := u.avgLong, u.avgClose

	var length uint
	switch b := u.peek(); {
	case u.avgLong >= 122:
		length = u.number(&long2)
	case u.avgLong >= 64:
		length = u.number(&long1)
	case b < 0x100:
		length = b
		u.skip(16)
	default: // as many as the zeros in front of the first one
		for b<<length&0x8000 == 0 {
			length++
		}
		u.skip(length + 1)
	}
	u.avgLong += length
	u.avgLong -= u.avgLong >> 5

	code := 0
	switch {
	case u.avgDistance > 0x28ff:
		code = 2
	case u.avgDistance > 0x6ff:
		code = 1
	}
	place := u.number(&places[code])
	u.avgDistance += place
	u.avgDistance -= u.avgDistance >> 8
	distance := (u.distances.use(place&0xff, 0xff)<<8 | u.peek()>>8) >> 1
	u.skip(7)

	if length != 1 && length != 4 {
		if length == 0 && distance <= u.far {
			u.avgClose++
			u.avgClose -= u.avgClose >> 8
		} else if u.avgClose > 0 {
			u.avgClose--
		}
	}
	length += 3
	if distance >= u.far {
		length++
	}
	if distance <= 256 {
		length += 8
	}
	if wasClose > 0xb0 || u.avgPlace >= 0x2a00 && wasLong < 0x40 {
		u.far = 0x7f00
	} else {
		u.far = 0x2001
	}
	u.match(distance, length)
}

func (u *unpack15) shortMatch() {
	u.inARow = 0
	if u.repeated == 2 {
		again := u.peek()&0x8000 != 0
		u.skip(1)
		if again {
			u.copyMatch(u.distance, u.length)
			return
		}
		u.repeated = 0
	}
	mood := 0
	if u.avgShort >= 37 {
		mood = 1
	}
	width := func(i int) uint {
		if i == shortTraded[mood] {
			return u.traded + 3
		}
		return shortBits[mood][i]
	}
	b := u.peek() >> 8
	code := 0
	for (b^shortCode[mood][code])&^(0xff>>width(code)) != 0 {
		code++
	}
	u.skip(width(code))

	if code == 9 {
		u.repeated++
		u.copyMatch(u.distance, u.length)
		return
	}
	u.repeated = 0
	switch {
	case code == 14: // far away
		length := u.number(&long2) + 5
		distance := u.peek()>>1 | 0x8000
		u.skip(15)
		u.distance, u.length = distance, length
		u.copyMatch(distance, length)
	case code > 9: // at one of the last distances
		distance := u.recent[(u.recentAt-uint(code-9))&3]
		length := u.number(&long1) + 2
		if length == 0x101 && code == 10 {
			u.traded ^= 1
			return
		}
		if distance > 256 {
			length++
		}
		if distance >= u.far {
			length++
		}
		u.match(distance, length)
	default:
		u.avgShort += uint(code)
		u.avgShort -= u.avgShort >> 4
		place := u.number(&places[2]) & 0xff
		distance := u.near[place]
		if place > 0 {
			u.near[place], u.near[place-1] = u.near[place-1], distance
		}
		u.match(distance+1, uint(code)+2)
	}
}
