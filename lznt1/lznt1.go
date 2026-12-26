// Package lznt1 unpacks LZNT1, which NTFS compresses files with ([MS-XCA] section 2.5).
package lznt1

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

// ErrDamaged tells of data that break off, or that nothing packed.
var ErrDamaged = errors.New("the compressed data are damaged or break off")

const (
	block    = 4096    // bytes that a block stands for, whatever it holds
	header   = 2       // bytes in front of each
	packed   = 1 << 15 // the bit of the header that tells a packed block from a stored one
	shortest = 3       // bytes that one match copies at least
)

// Unpack gives the size bytes that in stands for, with zeros where it says nothing of
// them. So it does from where on damaged data cannot be followed, beside ErrDamaged.
func Unpack(in []byte, size int) ([]byte, error) {
	out := make([]byte, 0, size+block)
	var err error
	for err == nil && len(out) < size && len(in) >= header {
		head := binary.LittleEndian.Uint16(in)
		if head == 0 {
			break // no block follows
		}
		n := int(head&0xFFF) + header + 1
		if n > len(in) {
			n, err = len(in), ErrDamaged
		}
		end := len(out) + block
		all := true
		if head&packed == 0 {
			out = append(out, in[header:n]...)
		} else {
			out, all = unpack(out, in[header:n])
		}
		if !all {
			err = ErrDamaged
		}
		out, in = fill(out, end), in[n:]
	}
	return fill(out, size), err
}

// fill makes b n bytes long: with zeros, or without its end.
func fill(b []byte, n int) []byte {
	return append(b, make([]byte, max(0, n-len(b)))...)[:n]
}

// unpack appends what a packed block holds, and tells whether that was all of it. A byte
// says of the eight items behind it which are a byte of the file and which a match: two
// bytes with how far back in the block to copy from, and how much. The more of the block
// there is, the more of their bits tell how far.
func unpack(out, in []byte) ([]byte, bool) {
	start := len(out)
	for len(in) > 0 {
		matches := in[0]
		in = in[1:]
		for i := 0; i < 8 && len(in) > 0; i++ {
			at := len(out) - start
			if at >= block {
				return out, false
			}
			if matches>>i&1 == 0 {
				out, in = append(out, in[0]), in[1:]
				continue
			}
			if at == 0 || len(in) < 2 {
				return out, false
			}
			item := int(binary.LittleEndian.Uint16(in))
			in = in[2:]
			short := 16 - max(4, bits.Len(uint(at-1))) // bits for how much
			back, n := item>>short+1, item&(1<<short-1)+shortest
			if back > at || n > block-at {
				return out, false
			}
			for range n {
				out = append(out, out[len(out)-back])
			}
		}
	}
	return out, true
}
