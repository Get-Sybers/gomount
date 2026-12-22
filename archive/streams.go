package archive

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"slices"

	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz/lzma"

	"github.com/Get-Sybers/gopinfo/fileformat"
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
	ready    []byte    // bytes read and settled, with nine
	doubt    []bool    // which of them are not
	then     error     // what comes after them

	// for the reader of a tar, which takes bytes in doubt
	at         int64      // bytes delivered
	doubted    int64      // up to the last one in doubt
	doubts     [][2]int64 // where the others were, from doubtsFrom
	doubtsFrom int64

	choices *[]nineChoice // set while the one file of a .Z is read on past a doubt
}

func openCompress(r io.Reader) (io.Reader, error) {
	br := bufio.NewReaderSize(r, nineWindow)
	var h [3]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return nil, unexpected(err)
	}
	z := &lzwReader{r: br, maxBits: uint(h[2] & 0x1f), reset: h[2]&0x80 != 0, bits: 9, last: -1}
	if h[0] != 0x1f || h[1] != 0x9d || z.maxBits < 9 || z.maxBits > 16 {
		return nil, failf(fileformat.Corrupt, "compress: bad header")
	}
	if z.maxBits == 9 {
		z.maxBits = 10 // what compress 4.0 did, and the readers all take it to mean
		if z.reset {
			z.nine = newNineBits(ninePlain)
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
	n, err := z.read(p)
	z.at += int64(n)
	return n, err
}

func (z *lzwReader) read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if z.overlaps {
		return z.settled(p)
	}
	n := 0
	for n < len(p) && !z.overlaps {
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
	if n == 0 {
		return z.settled(p)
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
	if z.nine != nil && z.nine.full() {
		input, end := z.r.Peek(nineWindow)
		nine, err := z.nine.tells(input, end != nil)
		if err != nil {
			if end != nil && !isEOF(end) {
				return end
			}
			return err
		}
		if nine {
			z.overlaps = true
			return nil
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
	if z.nine != nil {
		if z.nine.feed(c) != nil {
			z.nine = nil // ncompress does not write this
		} else {
			z.nine.settle(nil, nil) // it is put out below
		}
	}
	if z.reset && c == 256 {
		z.last, z.next = -1, z.start()
		return z.width(9)
	}
	if z.last < 0 {
		if c > 255 {
			return failf(fileformat.Corrupt, "compress: the table starts with code %d", c)
		}
		z.last, z.first = c, byte(c)
		z.stack[0], z.n = byte(c), 1
		return nil
	}
	at := c
	if c >= z.next {
		if c > z.next || z.next == 1<<z.maxBits {
			return failf(fileformat.Corrupt, "compress: code %d of %d", c, z.next)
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
	if z.next < 1<<z.maxBits {
		z.prefix[z.next], z.suffix[z.next] = uint16(z.last), z.first
		z.next++
	}
	z.last = c
	return nil
}

// settled reads a file that ncompress -b 9 wrote, from where its codes may
// overlap: on to where the readings of the fields agree.
func (z *lzwReader) settled(p []byte) (int, error) {
	n := z.nine
	for len(z.ready) == 0 {
		if z.then != nil {
			return 0, z.then
		}
		z.ready, z.doubt = z.ready[:0], z.doubt[:0]
		z.then = z.field()
		if n.tar && z.then == nil && n.spill {
			z.ready, z.doubt = n.settle(z.ready, z.doubt)
			continue
		}
		if z.then != nil || len(n.live) == 1 {
			more := len(n.live) > 1
			if z.choices != nil && (z.then == nil || isEOF(z.then)) {
				z.choose()
				continue
			}
			z.ready, z.doubt = n.settle(z.ready, z.doubt)
			if more && (z.then == nil || isEOF(z.then)) && !n.ended() {
				z.then = errNineBits
			}
		}
	}
	size := min(len(p), len(z.ready))
	if at := slices.Index(z.doubt[:size], !z.doubt[0]); at > 0 {
		size = at
	}
	if z.doubt[0] {
		if !n.tar && z.choices == nil {
			z.ready, z.then = nil, errNineBits
			return 0, z.then
		}
		z.doubted = z.at + int64(size)
		if z.doubted > z.doubtsFrom {
			z.doubts = append(z.doubts, [2]int64{z.at, z.doubted})
		}
	}
	copy(p, z.ready[:size])
	z.ready, z.doubt = z.ready[size:], z.doubt[size:]
	return size, nil
}

// choose puts out one of the readings that are left, and notes the others.
func (z *lzwReader) choose() {
	if len(z.nine.nodes) == 0 {
		return // it was padding
	}
	from, all := z.nine.settledTo, z.nine.strings()
	if all == nil {
		z.then = errNineBits
		return
	}
	z.nine.settle(nil, nil)
	z.ready = []byte(all[0])
	z.doubt = slices.Repeat([]bool{len(all) > 1}, len(all[0]))
	if len(all) > 1 {
		*z.choices = append(*z.choices, nineChoice{from, all})
	}
}

// field gives nine the next field.
func (z *lzwReader) field() error {
	c, err := z.code()
	if err == nil {
		return z.nine.feed(c)
	}
	if isEOF(err) || errors.Is(err, io.ErrUnexpectedEOF) {
		if err = z.nine.finish(z.acc, z.have); err == nil {
			err = io.EOF
		}
	}
	return err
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
		if fileformat.Sniff(append(bytes.Clone(head), 0, 0, 0)) != fileformat.LZ4 { // a head of seven is asked for
			return 0, failf(fileformat.Corrupt, "lz4: data after the end of the stream")
		}
		z.zr.Reset(z.br)
	}
}

// ---- LZMA alone ---------------------------------------------------------------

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
			err = failf(fileformat.Corrupt, "lzma: data after the end of the stream")
		}
	}
	return n, err
}
