package archive

// The .xz container is read here, from its specification, for the filters
// that may stand behind LZMA2, which comes from ulikunitz/xz.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"

	"github.com/ulikunitz/xz/lzma"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

const xzMagic = "\xfd7zXZ\x00"

// xzReader reads the streams of an .xz file one after another.
type xzReader struct {
	in      xzInput
	check   byte
	streams int
	inside  bool // a stream
	block   io.Reader
	sum     hash.Hash
	size    uint64 // unpacked, of the block
	head    uint64 // the length of the block's header
	start   uint64 // where its data start
	packed  uint64 // what the header says of the sizes, or none
	plain   uint64
	index   hash.Hash32 // of what the index has to list
	blocks  uint64
	err     error
}

const xzNone = ^uint64(0)

// xzInput counts what is read, and hands out single bytes, so that LZMA2
// takes none past its end.
type xzInput struct {
	br *bufio.Reader
	n  uint64
}

func (x *xzInput) Read(p []byte) (int, error) {
	n, err := x.br.Read(p)
	x.n += uint64(n)
	return n, err
}

func (x *xzInput) ReadByte() (byte, error) {
	c, err := x.br.ReadByte()
	if err == nil {
		x.n++
	}
	return c, err
}

func (x *xzInput) take(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(x, b)
	return b, unexpected(err)
}

func openXZ(r io.Reader) (io.Reader, error) {
	z := &xzReader{in: xzInput{br: bufio.NewReader(r)}}
	return z, z.stream()
}

func errXZ(what string) error { return failf(fileformat.Corrupt, "xz: %s", what) }

func (z *xzReader) Read(p []byte) (int, error) {
	for z.err == nil {
		if z.block == nil {
			z.err = z.next()
			continue
		}
		n, err := z.block.Read(p)
		z.sum.Write(p[:n])
		z.size += uint64(n)
		if err != nil && isEOF(err) {
			err = z.endBlock()
		}
		z.err = err
		if n > 0 || len(p) == 0 {
			return n, nil // an error waits for the next call
		}
	}
	return 0, z.err
}

// stream reads a stream's header.
func (z *xzReader) stream() error {
	h, err := z.in.take(12)
	if err != nil {
		return err
	}
	if string(h[:6]) != xzMagic {
		return errXZ("data after the end of the stream")
	}
	if crc32.ChecksumIEEE(h[6:8]) != binary.LittleEndian.Uint32(h[8:]) {
		return errXZ("header checksum error")
	}
	if h[6] != 0 || h[7]&0xf0 != 0 {
		return failf(fileformat.Unsupported, "xz: stream flags %#x", h[6:8])
	}
	z.check = h[7]
	z.inside, z.index, z.blocks = true, crc32.NewIEEE(), 0
	z.streams++
	return nil
}

// next goes on to the next block, over the end of a stream and what pads it.
func (z *xzReader) next() error {
	if !z.inside {
		for n := 0; ; n++ {
			c, err := z.in.br.Peek(1)
			if err != nil {
				if isEOF(err) && n%4 != 0 {
					return errXZ("bad padding")
				}
				return err
			}
			if c[0] != 0 {
				break
			}
			if _, err := z.in.ReadByte(); err != nil {
				return err
			}
		}
		if err := z.stream(); err != nil {
			return err
		}
	}
	size, err := z.in.ReadByte()
	if err != nil {
		return unexpected(err)
	}
	if size == 0 {
		return z.endStream()
	}
	rest, err := z.in.take(int(size)*4 + 3)
	if err != nil {
		return err
	}
	h := append([]byte{size}, rest...)
	z.head = uint64(len(h))
	z.start = z.in.n
	n := len(h) - 4
	if crc32.ChecksumIEEE(h[:n]) != binary.LittleEndian.Uint32(h[n:]) {
		return errXZ("block header checksum error")
	}
	return z.header(h[1:n])
}

// xzNumber takes a variable-length number off b.
func xzNumber(b []byte) (uint64, []byte, error) {
	v, n := binary.Uvarint(b)
	if n <= 0 || n > 9 {
		return 0, nil, errXZ("bad number")
	}
	return v, b[n:], nil
}

func (z *xzReader) header(h []byte) error {
	flags := h[0]
	h = h[1:]
	if flags&0x3c != 0 {
		return failf(fileformat.Unsupported, "xz: block flags %#x", flags)
	}
	var err error
	z.packed, z.plain = xzNone, xzNone
	if flags&0x40 != 0 {
		if z.packed, h, err = xzNumber(h); err != nil {
			return err
		}
	}
	if flags&0x80 != 0 {
		if z.plain, h, err = xzNumber(h); err != nil {
			return err
		}
	}
	// the filters stand in the order they were applied, the compression last
	type filter struct {
		id    uint64
		props []byte
	}
	filters := make([]filter, flags&3+1)
	for i := range filters {
		var n uint64
		if filters[i].id, h, err = xzNumber(h); err != nil {
			return err
		}
		if n, h, err = xzNumber(h); err != nil {
			return err
		}
		if n > uint64(len(h)) {
			return errXZ("bad filter")
		}
		filters[i].props, h = h[:n], h[n:]
	}
	last := filters[len(filters)-1]
	if last.id != 0x21 {
		return failf(fileformat.Unsupported, "xz: compression %#x", last.id)
	}
	if z.block, err = openLZMA2(last.props, &z.in); err != nil {
		return err
	}
	for i := len(filters) - 2; i >= 0; i-- {
		id, props := filters[i].id, filters[i].props
		open := branchFilters[id]
		switch {
		case id == 0x03 && len(props) == 1:
			z.block = &deltaReader{r: z.block, distance: int(props[0]) + 1}
		case open != nil && (len(props) == 0 || len(props) == 4):
			f := &branchReader{r: z.block, filter: open()}
			if len(props) == 4 {
				f.pos = binary.LittleEndian.Uint32(props)
			}
			z.block = f
		default:
			return failf(fileformat.Unsupported, "xz: filter %#x", id)
		}
	}
	z.size = 0
	switch z.check {
	case 1:
		z.sum = crc32.NewIEEE()
	case 4:
		z.sum = crc64.New(crc64.MakeTable(crc64.ECMA))
	case 10:
		z.sum = sha256.New()
	default: // none, or one nobody writes
		z.sum = nothing{}
	}
	return nil
}

// openLZMA2 reads a raw LZMA2 stream, whose one property is the size of its
// dictionary.
func openLZMA2(props []byte, r io.Reader) (io.Reader, error) {
	if len(props) != 1 || props[0] > 40 {
		return nil, failf(fileformat.Corrupt, "bad LZMA2 properties")
	}
	dict := int64(2|props[0]&1) << (props[0]/2 + 11)
	if err := checkDictionary(dict); err != nil {
		return nil, err
	}
	return lzma.Reader2Config{DictCap: int(dict)}.NewReader2(r)
}

type nothing struct{ hash.Hash }

func (nothing) Write(p []byte) (int, error) { return len(p), nil }
func (nothing) Sum(b []byte) []byte         { return b }

func (z *xzReader) endBlock() error {
	z.block = nil
	packed := z.in.n - z.start
	if z.packed != xzNone && z.packed != packed || z.plain != xzNone && z.plain != z.size {
		return errXZ("a block is not of the size it says")
	}
	pad, err := z.in.take(int(-packed & 3))
	if err != nil {
		return err
	}
	if len(bytes.Trim(pad, "\x00")) > 0 {
		return errXZ("bad padding")
	}
	length := 0
	if z.check > 0 {
		length = 4 << ((z.check - 1) / 3)
	}
	sum, err := z.in.take(length)
	if err != nil {
		return err
	}
	if want := z.sum.Sum(nil); len(want) > 0 {
		if len(want) <= 8 { // the CRCs are little-endian
			for i, j := 0, len(want)-1; i < j; i, j = i+1, j-1 {
				want[i], want[j] = want[j], want[i]
			}
		}
		if !bytes.Equal(sum, want) {
			return errXZ("checksum error")
		}
	}
	z.blocks++
	b := binary.AppendUvarint(nil, z.head+packed+uint64(length))
	z.index.Write(binary.AppendUvarint(b, z.size))
	return nil
}

// endStream reads the index and the footer. The index has to list the blocks
// as they came: one left out would hide what it held.
func (z *xzReader) endStream() error {
	z.inside = false
	sum := crc32.NewIEEE()
	sum.Write([]byte{0})
	n := uint64(1)
	number := func(also io.Writer) (uint64, error) {
		var b []byte
		for {
			c, err := z.in.ReadByte()
			if err != nil {
				return 0, unexpected(err)
			}
			b = append(b, c)
			if c < 0x80 || len(b) == 9 {
				break
			}
		}
		n += uint64(len(b))
		sum.Write(b)
		if also != nil {
			_, _ = also.Write(b)
		}
		v, _, err := xzNumber(b)
		return v, err
	}
	blocks, err := number(nil)
	if err != nil {
		return err
	}
	if blocks != z.blocks {
		return errXZ("the index lists another number of blocks")
	}
	listed := crc32.NewIEEE()
	for range blocks {
		for range 2 {
			if _, err := number(listed); err != nil {
				return err
			}
		}
	}
	pad, err := z.in.take(int(-n & 3))
	if err != nil {
		return err
	}
	sum.Write(pad)
	n += uint64(len(pad)) + 4
	end, err := z.in.take(4 + 12)
	if err != nil {
		return err
	}
	le := binary.LittleEndian
	foot := end[4:]
	switch {
	case listed.Sum32() != z.index.Sum32() || sum.Sum32() != le.Uint32(end):
		return errXZ("the index does not match the blocks")
	case string(foot[10:]) != "YZ" || crc32.ChecksumIEEE(foot[4:10]) != le.Uint32(foot) ||
		(uint64(le.Uint32(foot[4:]))+1)*4 != n || foot[8] != 0 || foot[9] != z.check:
		return errXZ("bad footer")
	}
	return nil
}

var _ io.ByteReader = (*xzInput)(nil)

// isUnsupported7z is what the 7z reader says of a method it has no decoder for.
func isUnsupported7z(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if err.Error() == "sevenzip: unsupported compression algorithm" {
			return true
		}
	}
	return false
}
