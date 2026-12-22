package archive

// The LZX decoder is clean-room, from Microsoft's description of the format
// as cabinets use it: a stream of blocks, stored or Huffman-coded, over a
// window of 32 KiB to 2 MiB, cut into frames of 32 KiB that each start on a
// 16-bit boundary and fill one data block of the cabinet.

import (
	"encoding/binary"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

const (
	lzxChars     = 256
	lzxLengths   = 249
	lzxCallsUpTo = 32768 // frames: the call translation stops at 1 GiB
)

var (
	// the first distance of each position slot, and how many bits add to it
	lzxBase  [51]int
	lzxExtra [50]uint
	lzxSlots = map[uint]int{15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}

	errLZX = failf(fileformat.Corrupt, "cab: LZX data error")
)

func init() {
	for i := range lzxExtra {
		if i >= 4 {
			lzxExtra[i] = min(uint(i/2-1), 17)
		}
		lzxBase[i+1] = lzxBase[i] + 1<<lzxExtra[i]
	}
}

type lzxDecoder struct {
	window []byte
	pos    int
	total  int64 // bytes unpacked
	recent [3]int

	started  bool
	callSize int32 // of the file the calls were translated for; 0: they were not
	calls    bool  // a call can have come up yet

	kind        uint32 // of the current block
	left        int    // bytes to come of it
	odd         bool   // its size is odd
	mainLengths []byte
	lengthLens  [lzxLengths]byte
	main        lzxCode
	lengths     lzxCode
	aligned     lzxCode

	in  []byte
	at  int // the next byte of it
	acc uint64
	// have counts the bits in acc. Past the end of in zeros follow, over by so
	// many bits.
	have uint
	over int
}

const (
	lzxVerbatim = 1
	lzxAligned  = 2
	lzxStored   = 3
)

func newLZX(bits uint) *lzxDecoder {
	return &lzxDecoder{window: make([]byte, 1<<bits), recent: [3]int{1, 1, 1}, mainLengths: make([]byte, lzxChars+8*lzxSlots[bits])}
}

// ---- codes ------------------------------------------------------------------

// lzxCode is a canonical Huffman code of up to 16 bits, first bit first.
type lzxCode struct {
	count  [17]int
	symbol []uint16
	fast   [1 << 9]uint16 // the symbol << 5 | the length, by the next nine bits
}

// set builds the code of the given lengths, which has to be complete. One
// without symbols is one, until a symbol is asked of it.
func (c *lzxCode) set(lengths []byte) error {
	*c = lzxCode{symbol: c.symbol[:0]}
	for _, n := range lengths {
		c.count[n]++
	}
	c.count[0] = 0
	left := 1
	var at [18]int
	for n := 1; n <= 16; n++ {
		if left = left<<1 - c.count[n]; left < 0 {
			return errLZX
		}
		at[n+1] = at[n] + c.count[n]
	}
	used := at[17]
	if left != 0 && used != 0 {
		return errLZX
	}
	if cap(c.symbol) < used {
		c.symbol = make([]uint16, len(lengths))
	}
	c.symbol = c.symbol[:used]
	for s, n := range lengths {
		if n != 0 {
			c.symbol[at[n]] = uint16(s)
			at[n]++
		}
	}
	code, index := 0, 0
	for n := 1; n <= 9; n++ {
		for range c.count[n] {
			for i := code << (9 - n); i < (code+1)<<(9-n); i++ {
				c.fast[i] = c.symbol[index]<<5 | uint16(n)
			}
			code++
			index++
		}
		code <<= 1
	}
	return nil
}

// ---- input ------------------------------------------------------------------

// peek returns the next 32 bits. They come in 16-bit little-endian words, the
// high bit first.
func (z *lzxDecoder) peek() uint32 {
	for z.have < 32 {
		w := uint64(0)
		if z.at+1 < len(z.in) {
			w = uint64(binary.LittleEndian.Uint16(z.in[z.at:]))
			z.at += 2
		} else {
			z.over += 16
		}
		z.acc = z.acc<<16 | w
		z.have += 16
	}
	return uint32(z.acc >> (z.have - 32))
}

func (z *lzxDecoder) bits(n uint) uint32 {
	if n == 0 {
		return 0
	}
	v := z.peek() >> (32 - n)
	z.have -= n
	return v
}

// spent reports that more bits were taken than there were.
func (z *lzxDecoder) spent() bool { return z.over > int(z.have) }

// align goes to the bytes behind the current word, or behind the next one
// when no bit of it is taken yet.
func (z *lzxDecoder) align() {
	n := z.have % 16
	if n == 0 {
		z.bits(16)
	} else {
		z.have -= n
	}
	z.at -= max(int(z.have)-z.over, 0) / 8
	z.have, z.acc, z.over = 0, 0, 0
}

func (z *lzxDecoder) symbol(c *lzxCode) (int, error) {
	next := z.peek()
	if f := c.fast[next>>23]; f != 0 {
		z.have -= uint(f & 31)
		return int(f >> 5), nil
	}
	if len(c.symbol) == 0 {
		return 0, errLZX
	}
	code, first, index := 0, 0, 0
	for n := uint(1); n <= 16; n++ {
		code |= int(next >> (32 - n) & 1)
		count := c.count[n]
		if code-count < first {
			z.have -= n
			return int(c.symbol[index+code-first]), nil
		}
		index += count
		first = (first + count) << 1
		code <<= 1
	}
	return 0, errLZX
}

// readLengths updates code lengths, which are sent as differences from the
// block before, in a code of their own.
func (z *lzxDecoder) readLengths(l []byte) error {
	var pre [20]byte
	for i := range pre {
		pre[i] = byte(z.bits(4))
	}
	var c lzxCode
	if err := c.set(pre[:]); err != nil {
		return err
	}
	for i := 0; i < len(l); {
		s, err := z.symbol(&c)
		if err != nil {
			return err
		}
		if z.spent() {
			return errLZX
		}
		run, v := 1, byte(0)
		switch s {
		case 17:
			run = int(z.bits(4)) + 4
		case 18:
			run = int(z.bits(5)) + 20
		case 19:
			run = int(z.bits(1)) + 4
			if s, err = z.symbol(&c); err != nil {
				return err
			}
			if s > 16 {
				return errLZX
			}
			v = byte((int(l[i]) - s + 17) % 17)
		default:
			v = byte((int(l[i]) - s + 17) % 17)
		}
		for ; run > 0 && i < len(l); run-- {
			l[i] = v
			i++
		}
	}
	return nil
}

// ---- blocks -----------------------------------------------------------------

func (z *lzxDecoder) header() error {
	z.kind = z.bits(3)
	z.left = int(z.bits(24))
	z.odd = z.left%2 != 0
	switch z.kind {
	case lzxAligned:
		var l [8]byte
		for i := range l {
			l[i] = byte(z.bits(3))
		}
		if err := z.aligned.set(l[:]); err != nil {
			return err
		}
	case lzxVerbatim:
	case lzxStored:
		z.align()
		if z.at+12 > len(z.in) {
			return errLZX
		}
		for i := range z.recent {
			z.recent[i] = int(binary.LittleEndian.Uint32(z.in[z.at:]))
			z.at += 4
		}
		z.calls = true
		return nil
	default:
		return errLZX
	}
	for _, l := range [][]byte{z.mainLengths[:lzxChars], z.mainLengths[lzxChars:]} {
		if err := z.readLengths(l); err != nil {
			return err
		}
	}
	if err := z.main.set(z.mainLengths); err != nil {
		return err
	}
	z.calls = z.calls || z.mainLengths[0xe8] != 0
	if err := z.readLengths(z.lengthLens[:]); err != nil {
		return err
	}
	return z.lengths.set(z.lengthLens[:])
}

// frame unpacks one data block of size bytes. No match goes past its end; a
// block may.
func (z *lzxDecoder) frame(in []byte, size int) ([]byte, error) {
	z.in, z.at, z.acc, z.have, z.over = in, 0, 0, 0, 0
	if !z.started {
		z.started = true
		if z.bits(1) == 1 {
			z.callSize = int32(z.bits(16)<<16 | z.bits(16))
		}
	}
	out := make([]byte, 0, size)
	for len(out) < size {
		if z.left == 0 {
			if err := z.header(); err != nil {
				return nil, err
			}
			if z.spent() {
				return nil, errLZX
			}
			continue
		}
		var err error
		had := len(out)
		n := min(z.left, size-had)
		if z.kind == lzxStored {
			if z.at+n > len(z.in) {
				return nil, errLZX
			}
			for _, b := range z.in[z.at : z.at+n] {
				out = append(out, z.put(b))
			}
			z.at += n
		} else if out, err = z.coded(out, had+n); err != nil {
			return nil, err
		}
		z.left -= len(out) - had
		if z.kind == lzxStored && z.left == 0 && z.odd {
			z.at++ // a stored block of an odd size is padded
		}
	}
	z.translate(out)
	return out, nil
}

// coded unpacks up to end, of the block or the frame.
func (z *lzxDecoder) coded(out []byte, end int) ([]byte, error) {
	for len(out) < end {
		s, err := z.symbol(&z.main)
		if err != nil {
			return nil, err
		}
		if z.spent() {
			return nil, errLZX
		}
		if s < lzxChars {
			out = append(out, z.put(byte(s)))
			continue
		}
		length, slot := s&7+2, (s-lzxChars)>>3
		if length == 9 {
			more, err := z.symbol(&z.lengths)
			if err != nil {
				return nil, err
			}
			length += more
		}
		distance := 0
		if slot < 3 {
			distance = z.recent[slot]
			z.recent[slot] = z.recent[0]
			z.recent[0] = distance
		} else {
			n := lzxExtra[slot]
			distance = lzxBase[slot] - 2
			if z.kind == lzxAligned && n >= 3 {
				distance += int(z.bits(n-3)) << 3
				low, err := z.symbol(&z.aligned)
				if err != nil {
					return nil, err
				}
				distance += low
			} else {
				distance += int(z.bits(n))
			}
			z.recent = [3]int{distance, z.recent[0], z.recent[1]}
		}
		if length > end-len(out) || distance <= 0 || distance > len(z.window) || int64(distance) > z.total {
			return nil, errLZX
		}
		for range length {
			out = append(out, z.put(z.window[(z.pos-distance)&(len(z.window)-1)]))
		}
	}
	if z.spent() {
		return nil, errLZX
	}
	return out, nil
}

func (z *lzxDecoder) put(b byte) byte {
	z.window[z.pos] = b
	z.pos = (z.pos + 1) & (len(z.window) - 1)
	z.total++
	return b
}

// translate undoes what the packer did to x86 calls: their targets were made
// absolute, to repeat more. The window keeps them so.
func (z *lzxDecoder) translate(out []byte) {
	start := z.total - int64(len(out))
	if z.callSize == 0 || !z.calls || start/cabBlock >= lzxCallsUpTo {
		return
	}
	for i := 0; i < len(out)-10; i++ {
		if out[i] != 0xe8 {
			continue
		}
		at := int32(start) + int32(i)
		target := int32(binary.LittleEndian.Uint32(out[i+1:]))
		if target >= -at && target < z.callSize {
			if target >= 0 {
				target -= at
			} else {
				target += z.callSize
			}
			binary.LittleEndian.PutUint32(out[i+1:], uint32(target))
		}
		i += 4
	}
}
