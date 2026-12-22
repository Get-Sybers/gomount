package archive

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// The 7z reader allocates by the counts a header claims, before it reads what
// they count: a file of a few dozen bytes can ask for hundreds of gigabytes,
// which ends the process and not only the archive. So the header is read here
// first, for its counts alone. Whatever a 7z header counts takes at least a
// byte of it, and a count beyond the bytes that are left is false.

// max7zHeader bounds a decoded header; a member takes some tens of bytes.
const max7zHeader = 128 << 20

// The property ids of a 7z header.
const (
	sevenEnd          = 0x00
	sevenHeader       = 0x01
	sevenMainStreams  = 0x04
	sevenFiles        = 0x05
	sevenPackInfo     = 0x06
	sevenUnpackInfo   = 0x07
	sevenSubStreams   = 0x08
	sevenSize         = 0x09
	sevenCRC          = 0x0a
	sevenFolder       = 0x0b
	sevenUnpackSize   = 0x0c
	sevenStreamCounts = 0x0d
	sevenEncoded      = 0x17
)

// max7zCoderStreams is 7-Zip's own bound on the streams of a folder.
const max7zCoderStreams = 32

// check7zHeader reports what keeps the archive's header from being read: the
// end of the file before it, a password on it, or counts that cannot be.
func check7zHeader(src source) (err error) {
	var h [32]byte
	if n, _ := src.ra.ReadAt(h[:], 0); n < len(h) {
		return failf(fileformat.Truncated, "7z: the archive ends in its first header")
	}
	// the library would look for another signature further on
	if crc32.ChecksumIEEE(h[12:]) != binary.LittleEndian.Uint32(h[8:]) {
		return failf(fileformat.Corrupt, "7z: the start header's checksum does not hold")
	}
	off, size := binary.LittleEndian.Uint64(h[12:]), binary.LittleEndian.Uint64(h[20:])
	if room := uint64(src.size) - 32; off > room || size > room-off {
		return failf(fileformat.Truncated, "7z: the archive ends before its directory: %d bytes, %d of them there", 32+off+size, src.size)
	}
	if size == 0 {
		return nil // an empty archive
	}
	if size > max7zHeader {
		return failf(fileformat.Limit, "7z: a %d byte directory: more than the %d gomount reads", size, max7zHeader)
	}
	b := make([]byte, size)
	if _, err := src.ra.ReadAt(b, int64(32+off)); err != nil && !isEOF(err) {
		return err
	}
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(sevenBad)
			if !ok {
				panic(r)
			}
			err = failf(fileformat.Corrupt, "7z: bad directory: %s", string(e))
		}
	}()
	p := &sevenParser{b: b}
	id := p.byte()
	if id == sevenEncoded {
		packed, coders, unpacked := p.streams()
		if b, err = decode7zHeader(src, packed, coders, unpacked); err != nil {
			return err
		}
		p = &sevenParser{b: b}
		id = p.byte()
	}
	if id != sevenHeader {
		p.bad("no header in it")
	}
	if id = p.byte(); id == sevenMainStreams {
		p.streams()
		id = p.byte()
	}
	if id == sevenFiles {
		p.count()
	}
	return nil
}

// decode7zHeader unpacks an encoded header: one folder of plain LZMA is the
// only kind 7-Zip writes, behind AES when the names are encrypted too.
func decode7zHeader(src source, pos uint64, coders []sevenCoder, size uint64) ([]byte, error) {
	for _, c := range coders {
		if bytes.Equal(c.id, []byte{0x06, 0xf1, 0x07, 0x01}) {
			return nil, errEncrypted
		}
	}
	if pos > uint64(src.size)-32 {
		return nil, failf(fileformat.Corrupt, "7z: its directory lies outside the archive")
	}
	if size > max7zHeader {
		return nil, failf(fileformat.Limit, "7z: a %d byte directory: more than the %d gomount reads", size, max7zHeader)
	}
	if len(coders) != 1 {
		return nil, failf(fileformat.Unsupported, "7z: a directory packed by %d methods", len(coders))
	}
	var r io.Reader = io.NewSectionReader(src.ra, int64(32+pos), src.size-32-int64(pos))
	switch c := coders[0]; {
	case bytes.Equal(c.id, []byte{0x00}):
	case bytes.Equal(c.id, []byte{0x03, 0x01, 0x01}) && len(c.props) == 5:
		var err error
		if r, err = openLZMA(c.props, size, r); err != nil {
			return nil, err
		}
	default:
		return nil, failf(fileformat.Unsupported, "7z: a directory packed by method %x", c.id)
	}
	return io.ReadAll(io.LimitReader(r, int64(size)))
}

// sevenBad is a parse failure on its way out of the parser.
type sevenBad string

type sevenCoder struct{ id, props []byte }

type sevenParser struct{ b []byte }

func (p *sevenParser) bad(why string) { panic(sevenBad(why)) }

func (p *sevenParser) byte() byte { return p.take(1)[0] }

func (p *sevenParser) take(n uint64) []byte {
	if n > uint64(len(p.b)) {
		p.bad("it ends early")
	}
	out := p.b[:n]
	p.b = p.b[n:]
	return out
}

// number reads 7z's variable-length integer: the leading ones of the first
// byte count the little-endian bytes after it, its other bits go on top.
func (p *sevenParser) number() uint64 {
	first := p.byte()
	var v uint64
	mask := byte(0x80)
	for i := range 8 {
		if first&mask == 0 {
			return v | uint64(first&(mask-1))<<(8*i)
		}
		v |= uint64(p.byte()) << (8 * i)
		mask >>= 1
	}
	return v
}

// count reads a number of things yet to come.
func (p *sevenParser) count() uint64 {
	n := p.number()
	if n > uint64(len(p.b)) {
		p.bad("it counts more than it holds")
	}
	return n
}

func (p *sevenParser) numbers(n uint64) {
	for range n {
		p.number()
	}
}

func (p *sevenParser) expect(id byte) {
	if p.byte() != id {
		p.bad("unexpected property")
	}
}

// digests passes over n optional CRC32s and says which are there.
func (p *sevenParser) digests(n uint64) []bool {
	defined := make([]bool, n)
	var bits []byte
	if p.byte() == 0 {
		bits = p.take((n + 7) / 8)
	}
	for i := range defined {
		defined[i] = bits == nil || bits[i/8]&(0x80>>(i%8)) != 0
		if defined[i] {
			p.take(4)
		}
	}
	return defined
}

// streams passes over a StreamsInfo. It returns where the packed streams
// begin, and the first folder's coders and unpacked size.
func (p *sevenParser) streams() (packed uint64, coders []sevenCoder, unpacked uint64) {
	id := p.byte()
	if id == sevenPackInfo {
		packed = p.number()
		n := p.count()
		if id = p.byte(); id == sevenSize {
			p.numbers(n)
			id = p.byte()
		}
		if id == sevenCRC {
			p.digests(n)
			id = p.byte()
		}
		if id != sevenEnd {
			p.bad("unexpected property")
		}
		id = p.byte()
	}
	var folders uint64
	var hasCRC []bool
	if id == sevenUnpackInfo {
		p.expect(sevenFolder)
		folders = p.count()
		if p.byte() != 0 {
			p.bad("folders kept elsewhere")
		}
		outs := make([]uint64, folders)
		for i := range outs {
			var c []sevenCoder
			c, outs[i] = p.folder()
			if i == 0 {
				coders = c
			}
		}
		p.expect(sevenUnpackSize)
		for i, n := range outs {
			for j := range n {
				if v := p.number(); i == 0 && j == 0 {
					unpacked = v
				}
			}
		}
		if id = p.byte(); id == sevenCRC {
			hasCRC = p.digests(folders)
			id = p.byte()
		}
		if id != sevenEnd {
			p.bad("unexpected property")
		}
		id = p.byte()
	}
	if id == sevenSubStreams {
		p.subStreams(folders, hasCRC)
		id = p.byte()
	}
	if id != sevenEnd {
		p.bad("unexpected property")
	}
	return packed, coders, unpacked
}

func (p *sevenParser) subStreams(folders uint64, hasCRC []bool) {
	counts := make([]uint64, folders)
	for i := range counts {
		counts[i] = 1
	}
	id := p.byte()
	if id == sevenStreamCounts {
		for i := range counts {
			counts[i] = p.count()
		}
		id = p.byte()
	}
	var sizes, digests uint64 // the last size of a folder is what is left of it
	for i, n := range counts {
		sizes += max(n, 1) - 1
		if n != 1 || hasCRC == nil || !hasCRC[i] {
			digests += n
		}
	}
	if sizes > uint64(len(p.b)) {
		p.bad("it counts more than it holds")
	}
	if id == sevenSize {
		p.numbers(sizes)
		id = p.byte()
	}
	if id == sevenCRC {
		p.digests(digests)
		id = p.byte()
	}
	if id != sevenEnd {
		p.bad("unexpected property")
	}
}

// folder passes over one folder and returns its coders and the number of
// streams they put out.
func (p *sevenParser) folder() (coders []sevenCoder, outs uint64) {
	n := p.count()
	if n == 0 || n > max7zCoderStreams {
		p.bad("a folder of too many coders")
	}
	var ins uint64
	for range n {
		flags := p.byte()
		c := sevenCoder{id: p.take(uint64(flags & 0x0f))}
		in, out := uint64(1), uint64(1)
		if flags&0x10 != 0 {
			in, out = p.number(), p.number()
		}
		if in > max7zCoderStreams || out > max7zCoderStreams {
			p.bad("a coder of too many streams")
		}
		if flags&0x20 != 0 {
			c.props = p.take(p.number())
		}
		ins, outs = ins+in, outs+out
		coders = append(coders, c)
	}
	if outs == 0 || ins < outs-1 {
		p.bad("a folder whose streams do not join up")
	}
	p.numbers(2 * (outs - 1)) // the pairs that join them
	if packed := ins - (outs - 1); packed > 1 {
		p.numbers(packed)
	}
	return coders, outs
}
