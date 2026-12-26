// Package xpress unpacks LZXPRESS Huffman ([MS-XCA] section 2.2), which Windows packs
// its prefetch files with, and single files on NTFS (package wof).
package xpress

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrDamaged tells of data that no packer writes, or that break off.
var ErrDamaged = errors.New("damaged xpress data")

const (
	block     = 64 << 10 // bytes that one table is for
	tableSize = 256      // bytes: two code lengths in each
	maxCode   = 15       // bits
)

// Unpack gives the size bytes that in stands for. What came before the place where
// damaged data cannot be followed is in the result beside the error. The data are blocks
// for 64 KB each, behind a table with the length of the code of every symbol: a byte, or
// a match of so many bytes so far back.
func Unpack(in []byte, size int) ([]byte, error) {
	if size > len(in)/tableSize*block {
		return nil, fmt.Errorf("%w: %d bytes cannot stand for %d", ErrDamaged, len(in), size)
	}
	out := make([]byte, 0, size)
	for len(out) < size {
		if len(in) < tableSize {
			return out, ErrDamaged
		}
		symbols, err := decodingTable(in[:tableSize])
		if err != nil {
			return out, err
		}
		r := &bitReader{b: in[tableSize:]}
		r.refill()
		r.refill()
		for end := min(len(out)+block, size); len(out) < end; {
			s := symbols[r.bits>>(32-maxCode)]
			if r.skip(int(s.length)); r.left < 0 || s.length == 0 {
				return out, ErrDamaged
			}
			if s.value < 256 {
				out = append(out, byte(s.value))
				continue
			}
			length := r.matchLength(int(s.value) & 15)
			n := int(s.value-256) >> 4
			back := 1<<n | int(r.bits>>1>>(31-n))
			if r.skip(n); r.left < 0 || back > len(out) {
				return out, ErrDamaged
			}
			for range min(length, size-len(out)) {
				out = append(out, out[len(out)-back])
			}
		}
		in = r.b
	}
	return out, nil
}

type symbol struct {
	value  uint16
	length uint8 // of its code; 0 where no code leads
}

// decodingTable gives the symbol for each 15 bits that may come next. The codes are
// canonical: in the order of their length, and of the symbols of one length.
func decodingTable(lengths []byte) ([]symbol, error) {
	t := make([]symbol, 0, 1<<maxCode)
	for n := 1; n <= maxCode; n++ {
		for s := range 2 * len(lengths) {
			if int(lengths[s/2]>>(4*(s%2))&15) != n {
				continue
			}
			if len(t)+1<<(maxCode-n) > cap(t) {
				return nil, ErrDamaged
			}
			for range 1 << (maxCode - n) {
				t = append(t, symbol{uint16(s), uint8(n)})
			}
		}
	}
	return t[:cap(t)], nil
}

// bitReader reads bits from words of 16, up to two of them ahead, and whole bytes
// from behind those.
type bitReader struct {
	b    []byte
	bits uint32 // that come next, from the top
	left int    // of them; below 0 once more were taken than there are
}

func (r *bitReader) refill() {
	if len(r.b) >= 2 {
		r.bits |= uint32(binary.LittleEndian.Uint16(r.b)) << (16 - r.left)
		r.left += 16
		r.b = r.b[2:]
	}
}

func (r *bitReader) skip(n int) {
	r.bits <<= n
	if r.left -= n; r.left >= 0 && r.left < 16 {
		r.refill()
	}
}

func (r *bitReader) byte() int {
	if len(r.b) == 0 {
		r.left = -1
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return int(v)
}

// matchLength reads the rest of the length of a match, whose symbol has n of it.
func (r *bitReader) matchLength(n int) int {
	if n == 15 {
		n += r.byte()
		if n == 15+255 {
			n = r.byte() | r.byte()<<8
		}
	}
	return n + 3
}
