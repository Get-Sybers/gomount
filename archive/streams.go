package archive

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"

	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz/lzma"
)

// ---- compress ---------------------------------------------------------------

// lzwReader reads the output of Unix compress (.Z): codes of 9 bits growing
// to a maximum the header names, code 256 starting the table over. The writer
// put codes out eight at a time, so where the width changes the rest of the
// group is padding. The format has no checksum and no end mark.
type lzwReader struct {
	r       *bufio.Reader
	maxBits uint
	reset   bool // code 256 is the reset
	bits    uint
	acc     uint32
	have    uint
	inGroup int // codes read at this width, by eights
	next    int // the next free entry
	last    int // the previous code, -1 at the start of a table
	first   byte
	prefix  [1 << 16]uint16
	suffix  [1 << 16]byte
	stack   [1 << 16]byte
	n       int // bytes waiting on the stack
	err     error

	nine     *nineBits // for a header that says 9, until it proves to mean 10
	overlaps bool      // it proved to mean 9
	sure     []int     // codes read and settled, with nine
	then     error     // what comes after them
	restart  int       // or the first code of the next table; -1 for none
}

func openCompress(r io.Reader) (io.Reader, error) {
	br := bufio.NewReaderSize(r, nineWindow)
	var h [3]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return nil, unexpected(err)
	}
	z := &lzwReader{r: br, maxBits: uint(h[2] & 0x1f), reset: h[2]&0x80 != 0, bits: 9, last: -1}
	if h[0] != 0x1f || h[1] != 0x9d || z.maxBits < 9 || z.maxBits > 16 {
		return nil, failf(Corrupt, "compress: bad header")
	}
	if z.maxBits == 9 {
		z.maxBits = 10 // what compress 4.0 did, and the readers all take it to mean
		if z.reset {
			z.nine, z.restart = &nineBits{}, -1
		}
	}
	z.next = z.start()
	return z, nil
}

func (z *lzwReader) start() int {
	if z.reset {
		return 257
	}
	return 256
}

func (z *lzwReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := 0
	for n < len(p) {
		if z.n == 0 {
			if z.err == nil {
				z.err = z.step()
			}
			if z.err != nil {
				if n > 0 {
					return n, nil
				}
				return 0, z.err
			}
			continue
		}
		z.n--
		p[n] = z.stack[z.n]
		n++
	}
	return n, nil
}

// code reads the next code. What is left at the end of the file is padding
// when it is less than a code.
func (z *lzwReader) code() (int, error) {
	for z.have < z.bits {
		c, err := z.r.ReadByte()
		if err != nil {
			if isEOF(err) && z.acc != 0 {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		z.acc |= uint32(c) << z.have
		z.have += 8
	}
	c := int(z.acc & (1<<z.bits - 1))
	z.acc >>= z.bits
	z.have -= z.bits
	z.inGroup = (z.inGroup + 1) % 8
	return c, nil
}

// width changes the code width, past the padding of the group.
func (z *lzwReader) width(bits uint) error {
	for z.inGroup != 0 {
		if _, err := z.code(); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return io.EOF
			}
			return err
		}
	}
	z.bits = bits
	return nil
}

func (z *lzwReader) step() error {
	if z.nine != nil && z.last >= 0 && z.next >= nineFull {
		if z.next == nineFull {
			z.nine.fill(z.last)
		}
		if !z.overlaps {
			input, end := z.r.Peek(nineWindow)
			nine, err := z.nine.tells(input, end != nil)
			if err != nil {
				if end != nil && !isEOF(end) {
					return end
				}
				return err
			}
			z.overlaps = nine
		}
		if z.overlaps {
			return z.overlapped()
		}
		z.nine = nil
	}
	if z.next == 1<<z.bits && z.bits < z.maxBits && z.last >= 0 {
		if err := z.width(z.bits + 1); err != nil {
			return err
		}
	}
	c, err := z.code()
	if err != nil {
		return err
	}
	if z.reset && c == 256 {
		if z.overlaps {
			return errNineDamage
		}
		z.nine = nil // ncompress resets only a full table
		z.last, z.next = -1, z.start()
		return z.width(9)
	}
	return z.take(c, 1<<z.maxBits)
}

// take puts out the string of a code, and makes the entry it completes while
// there are fewer than full.
func (z *lzwReader) take(c, full int) error {
	if z.last < 0 {
		if c > 255 {
			return failf(Corrupt, "compress: the table starts with code %d", c)
		}
		z.last, z.first = c, byte(c)
		z.stack[0], z.n = byte(c), 1
		if z.nine != nil {
			z.nine.begin()
		}
		return nil
	}
	at := c
	if c >= z.next {
		if c > z.next || z.next == full {
			return failf(Corrupt, "compress: code %d of %d", c, z.next)
		}
		z.stack[0], z.n = z.first, 1 // the entry this very code makes
		at = z.last
	}
	for at > 255 {
		z.stack[z.n] = z.suffix[at]
		z.n++
		at = int(z.prefix[at])
	}
	z.first = byte(at)
	z.stack[z.n] = z.first
	z.n++
	if z.next < full {
		z.prefix[z.next], z.suffix[z.next] = uint16(z.last), z.first
		if z.nine != nil && z.next < nineFull {
			z.nine.grow(z.next, z.last, c, z.first)
		}
		z.next++
	}
	z.last = c
	return nil
}

// overlapped puts out the next code of a full table that ncompress -b 9 wrote,
// reading on until the readings of the fields agree on one.
func (z *lzwReader) overlapped() error {
	n := z.nine
	if n.table.twice {
		return errNineDamage
	}
	for len(z.sure) == 0 && z.then == nil && z.restart < 0 {
		var agreed bool
		z.then = z.field()
		if z.then == nil && z.restart < 0 && len(n.live) > 1 {
			continue
		}
		if z.sure, agreed = n.settled(z.sure); !agreed && (z.then == nil || isEOF(z.then)) {
			z.then = errNineBits
		}
	}
	if len(z.sure) > 0 {
		c := z.sure[0]
		z.sure = z.sure[1:]
		return z.take(c, nineFull+1)
	}
	if z.then != nil {
		return z.then
	}
	c := z.restart
	z.last, z.next, z.restart = -1, z.start(), -1
	return z.take(c, nineFull+1)
}

// field gives nine the next field, and with a reset what belongs to it.
func (z *lzwReader) field() error {
	c, err := z.code()
	if err != nil {
		if isEOF(err) || errors.Is(err, io.ErrUnexpectedEOF) {
			if err = z.nine.finish(z.acc, z.have); err == nil {
				err = io.EOF
			}
		}
		return err
	}
	if err := z.nine.feed(c); err != nil || !z.nine.resets {
		return err
	}
	for z.inGroup != 0 {
		if c, err := z.code(); err != nil {
			return unexpected(err)
		} else if c != 0 {
			return errNineDamage
		}
	}
	if c, err = z.code(); err != nil {
		return unexpected(err)
	}
	if err := z.nine.restart(c); err != nil {
		return err
	}
	z.restart = c
	return nil
}

// ---- LZ4 --------------------------------------------------------------------

// lz4Reader reads the frames of an LZ4 file one after another.
type lz4Reader struct {
	br *bufio.Reader
	zr *lz4.Reader
}

func openLZ4(r io.Reader) (io.Reader, error) {
	z := &lz4Reader{br: bufio.NewReader(r)}
	z.zr = lz4.NewReader(z.br)
	return z, z.zr.Apply(lz4.ConcurrencyOption(1))
}

func (z *lz4Reader) Read(p []byte) (int, error) {
	for {
		n, err := z.zr.Read(p)
		if n > 0 && isEOF(err) {
			err = nil // the next call finds the end again
		}
		if n > 0 || !isEOF(err) {
			return n, err
		}
		head, err := z.br.Peek(4)
		if len(head) == 0 {
			return 0, err
		}
		if len(head) < 4 || !isLZ4(binary.LittleEndian.Uint32(head)) {
			return 0, failf(Corrupt, "lz4: data after the end of the stream")
		}
		z.zr.Reset(z.br)
	}
}

func isLZ4(magic uint32) bool {
	return magic == 0x184d2204 || magic == 0x184c2102 || magic&^0xf == 0x184d2a50 // a frame, a legacy one, one to skip
}

// ---- LZMA alone ---------------------------------------------------------------

// isLZMA recognises the header of a .lzma file. It has no magic: the
// properties, a dictionary size of a form the encoders write, a plausible
// unpacked size or none, and the zero byte every range coder starts with have
// to come together.
func isLZMA(head []byte) bool {
	if len(head) < 18 || head[0] >= 9*5*5 || head[13] != 0 {
		return false
	}
	if lc, lp := head[0]%9, head[0]/9%5; lc+lp > 4 {
		return false
	}
	dict := binary.LittleEndian.Uint32(head[1:])
	size := binary.LittleEndian.Uint64(head[5:])
	top := dict
	for top&(top-1) != 0 {
		top &= top - 1
	}
	if dict < 4<<10 || dict != top && dict != top|top>>1 && dict != 1<<32-1 {
		return false
	}
	return size == 1<<64-1 || size > 0 && size < 1<<38
}

// openLZMAFile reads a .lzma file. lzma holds nothing back past its end, so
// anything there is data no lzma tool would show.
func openLZMAFile(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	d, err := lzma.ReaderConfig{DictCap: maxDictionary}.NewReader(br)
	if err != nil {
		return nil, unexpected(err)
	}
	return &lzmaFile{d, br}, nil
}

type lzmaFile struct {
	d  io.Reader
	br *bufio.Reader
}

func (z *lzmaFile) Read(p []byte) (int, error) {
	n, err := z.d.Read(p)
	if isEOF(err) {
		if _, end := z.br.Peek(1); end == nil {
			err = failf(Corrupt, "lzma: data after the end of the stream")
		}
	}
	return n, err
}
