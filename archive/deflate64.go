package archive

// The Deflate64 decoder is clean-room, from RFC 1951 and the two things
// Deflate64 changes in it: the window is 64 KiB, with two more distance codes
// to reach through it, and length code 285 takes 16 extra bits.

import (
	"bufio"
	"io"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

const window64 = 64 << 10

var (
	lengthBase = [...]uint32{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 3}
	lengthBits = [...]uint{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16}
	codeOrder  = [...]int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}
)

// prefixCode is a canonical Huffman code, read a bit at a time past the first
// nine.
type prefixCode struct {
	count  [16]int
	symbol []uint16
	fast   [512]uint16 // the symbol << 4 | the length, by the next nine bits
}

var (
	errDeflate64    = failf(fileformat.Corrupt, "deflate64: data error")
	fixed64, dist64 = fixedCodes()
)

func fixedCodes() (lit, dist *prefixCode) {
	l := make([]byte, 288)
	for i := range l {
		switch {
		case i < 144:
			l[i] = 8
		case i < 256:
			l[i] = 9
		case i < 280:
			l[i] = 7
		default:
			l[i] = 8
		}
	}
	d := make([]byte, 32)
	for i := range d {
		d[i] = 5
	}
	lit, _ = newPrefixCode(l)
	dist, _ = newPrefixCode(d)
	return lit, dist
}

// newPrefixCode builds the code of the given lengths; ok is false when they
// are no code. One symbol alone may leave the code incomplete.
func newPrefixCode(lengths []byte) (*prefixCode, bool) {
	c := &prefixCode{}
	for _, n := range lengths {
		c.count[n]++
	}
	c.count[0] = 0
	left, used := 1, 0
	var at [17]int
	for n := 1; n < 16; n++ {
		left = left<<1 - c.count[n]
		if left < 0 {
			return nil, false
		}
		at[n+1] = at[n] + c.count[n]
		used += c.count[n]
	}
	c.symbol = make([]uint16, used)
	for s, n := range lengths {
		if n != 0 {
			c.symbol[at[n]] = uint16(s)
			at[n]++
		}
	}
	code, index := 0, 0
	for n := 1; n <= 9; n++ {
		for range c.count[n] {
			rev := 0
			for b := range n {
				rev |= code >> b & 1 << (n - 1 - b)
			}
			for ; rev < len(c.fast); rev += 1 << n {
				c.fast[rev] = c.symbol[index]<<4 | uint16(n)
			}
			code++
			index++
		}
		code <<= 1
	}
	return c, left == 0 || used <= 1
}

type inflate64 struct {
	in     io.ByteReader
	acc    uint64
	have   uint
	window [window64]byte
	pos    int   // where the next byte goes
	out    int   // the first byte not yet delivered
	total  int64 // bytes unpacked, up to the window's size
	lit    *prefixCode
	dist   *prefixCode
	raw    int // bytes left of a stored block
	run    int // bytes left of a match
	back   int // its distance
	open   bool
	last   bool
	err    error
}

func openDeflate64(r io.Reader) io.Reader {
	return &inflate64{in: bufio.NewReader(r)}
}

func (z *inflate64) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for z.out == z.pos {
		if z.err != nil {
			return 0, z.err
		}
		z.fill()
	}
	end := z.pos
	if end < z.out {
		end = window64
	}
	n := copy(p, z.window[z.out:end])
	z.out = (z.out + n) % window64
	return n, nil
}

// fill unpacks until half a window waits, or the stream ends.
func (z *inflate64) fill() {
	for n := 0; n < window64/2 && z.err == nil; {
		switch {
		case z.run > 0:
			z.run--
			z.put(z.window[(z.pos-z.back)&(window64-1)])
			n++
		case z.raw > 0:
			z.raw--
			if b := byte(z.bits(8)); z.err == nil {
				z.put(b)
				n++
			}
		case !z.open:
			if z.last {
				z.err = io.EOF
				return
			}
			z.block()
		case z.lit == nil: // the end of a stored block
			z.open = false
		default:
			s := z.symbol(z.lit)
			switch {
			case z.err != nil:
			case s < 256:
				z.put(byte(s))
				n++
			case s == 256:
				z.open = false
			default:
				z.match(s - 257)
			}
		}
	}
}

func (z *inflate64) put(b byte) {
	z.window[z.pos] = b
	z.pos = (z.pos + 1) % window64
	z.total = min(z.total+1, window64)
}

func (z *inflate64) match(s int) {
	if s >= len(lengthBase) {
		z.err = errDeflate64
		return
	}
	run := int(lengthBase[s] + z.bits(lengthBits[s]))
	d := z.symbol(z.dist)
	back := d + 1
	if d > 3 {
		n := uint(d/2 - 1)
		back = (2+d&1)<<n + int(z.bits(n)) + 1
	}
	if z.err == nil && int64(back) > z.total {
		z.err = errDeflate64
	}
	if z.err == nil {
		z.run, z.back = run, back
	}
}

func (z *inflate64) block() {
	z.last = z.bits(1) == 1
	kind := z.bits(2)
	z.open = true
	z.lit, z.dist = nil, nil
	switch kind {
	case 0:
		z.bits(z.have % 8)
		n := z.bits(16)
		if not := z.bits(16); z.err == nil && n != not^0xffff {
			z.err = errDeflate64
		}
		z.raw = int(n)
	case 1:
		z.lit, z.dist = fixed64, dist64
	case 2:
		z.codes()
	default:
		if z.err == nil {
			z.err = errDeflate64
		}
	}
	if z.err != nil {
		z.raw = 0
	}
}

func (z *inflate64) codes() {
	nlit, ndist, ncode := int(z.bits(5))+257, int(z.bits(5))+1, int(z.bits(4))+4
	var l [288 + 32]byte
	for _, i := range codeOrder[:ncode] {
		l[i] = byte(z.bits(3))
	}
	c, ok := newPrefixCode(l[:19])
	if z.err == nil && (!ok || nlit > 286) {
		z.err = errDeflate64
	}
	clear(l[:19])
	for i := 0; i < nlit+ndist && z.err == nil; {
		s := z.symbol(c)
		if s < 16 {
			l[i] = byte(s)
			i++
			continue
		}
		var v byte
		var n int
		switch s {
		case 16:
			if i == 0 {
				z.err = errDeflate64
				return
			}
			v, n = l[i-1], 3+int(z.bits(2))
		case 17:
			n = 3 + int(z.bits(3))
		default:
			n = 11 + int(z.bits(7))
		}
		if i+n > nlit+ndist {
			z.err = errDeflate64
			return
		}
		for range n {
			l[i] = v
			i++
		}
	}
	if z.err != nil {
		return
	}
	var okLit, okDist bool
	z.lit, okLit = newPrefixCode(l[:nlit])
	z.dist, okDist = newPrefixCode(l[nlit : nlit+ndist])
	if !okLit || !okDist || l[256] == 0 {
		z.err = errDeflate64
	}
}

// more takes input until n bits wait, or it ends.
func (z *inflate64) more(n uint) {
	for z.have < n {
		b, err := z.in.ReadByte()
		if err != nil {
			if z.err == nil {
				z.err = unexpected(err)
			}
			return
		}
		z.acc |= uint64(b) << z.have
		z.have += 8
	}
}

func (z *inflate64) bits(n uint) uint32 {
	z.more(n)
	if z.have < n {
		return 0
	}
	v := uint32(z.acc & (1<<n - 1))
	z.acc >>= n
	z.have -= n
	return v
}

func (z *inflate64) symbol(c *prefixCode) int {
	if z.err != nil {
		return 0
	}
	if z.have < 15 { // the last code may be shorter than what is asked for
		z.more(15)
		if z.err != nil && isShort(z.err) {
			z.err = nil
		}
	}
	if f := c.fast[z.acc&511]; f != 0 && uint(f&15) <= z.have {
		z.acc >>= f & 15
		z.have -= uint(f & 15)
		return int(f >> 4)
	}
	code, first, index := 0, 0, 0
	for n := uint(1); n < 16; n++ {
		if n > z.have {
			z.err = io.ErrUnexpectedEOF
			return 0
		}
		code |= int(z.acc >> (n - 1) & 1)
		count := c.count[n]
		if code-count < first {
			z.acc >>= n
			z.have -= n
			return int(c.symbol[index+code-first])
		}
		index += count
		first = (first + count) << 1
		code <<= 1
	}
	z.err = errDeflate64
	return 0
}

func isShort(err error) bool { return err == io.ErrUnexpectedEOF } //nolint:errorlint // identity is the point
