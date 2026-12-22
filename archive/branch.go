package archive

import (
	"encoding/binary"
	"io"
)

// Filters that make machine code pack better, which xz and 7z put behind the
// compression: branch targets turned from relative to absolute, one way for
// each processor, and differences between bytes a fixed distance apart. The
// conversions are those of Igor Pavlov's public-domain LZMA SDK.

// branchFilter undoes one filter on b, which starts at pos of the stream, and
// returns how much of it is done. The rest is wanted again with more behind.
type branchFilter func(pos uint32, b []byte) int

// branchFilters by the ids xz gives them.
var branchFilters = map[uint64]func() branchFilter{
	0x04: newX86,
	0x05: func() branchFilter { return branchPPC },
	0x06: func() branchFilter { return branchIA64 },
	0x07: func() branchFilter { return branchARM },
	0x08: func() branchFilter { return branchARMT },
	0x09: func() branchFilter { return branchSPARC },
	0x0a: func() branchFilter { return branchARM64 },
}

// branchReader runs a filter over a stream. What the filter never takes at
// the end is as it was.
type branchReader struct {
	r      io.Reader
	filter branchFilter
	pos    uint32
	buf    []byte // read, from done on not filtered
	at     int    // delivered
	done   int
	err    error
}

func (f *branchReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for f.at == f.done {
		if f.err != nil {
			return 0, f.err
		}
		f.buf = append(f.buf[:0], f.buf[f.done:]...)
		f.at = 0
		had := len(f.buf)
		if cap(f.buf) < 32<<10 {
			f.buf = append(make([]byte, 0, 32<<10), f.buf...)
		}
		n, err := io.ReadFull(f.r, f.buf[had:cap(f.buf)])
		f.buf = f.buf[:had+n]
		f.done = f.filter(f.pos, f.buf)
		f.pos += uint32(f.done)
		if err != nil {
			f.done = len(f.buf)
			f.err = err
			if err == io.ErrUnexpectedEOF && n < cap(f.buf)-had { //nolint:errorlint // ReadFull's own word for a short read
				f.err = io.EOF
			}
		}
	}
	n := copy(p, f.buf[f.at:f.done])
	f.at += n
	return n, nil
}

func branchARM(pos uint32, b []byte) int {
	i := 0
	for ; i+4 <= len(b); i += 4 {
		if b[i+3] == 0xeb {
			v := uint32(b[i]) | uint32(b[i+1])<<8 | uint32(b[i+2])<<16
			v = (v<<2 - (pos + uint32(i) + 8)) >> 2
			b[i], b[i+1], b[i+2] = byte(v), byte(v>>8), byte(v>>16)
		}
	}
	return i
}

func branchARMT(pos uint32, b []byte) int {
	i := 0
	for ; i+4 <= len(b); i += 2 {
		if b[i+1]&0xf8 != 0xf0 || b[i+3]&0xf8 != 0xf8 {
			continue
		}
		v := uint32(b[i+1]&7)<<19 | uint32(b[i])<<11 | uint32(b[i+3]&7)<<8 | uint32(b[i+2])
		v = (v<<1 - (pos + uint32(i) + 4)) >> 1
		b[i+1], b[i] = 0xf0|byte(v>>19)&7, byte(v>>11)
		b[i+3], b[i+2] = 0xf8|byte(v>>8)&7, byte(v)
		i += 2
	}
	return i
}

func branchARM64(pos uint32, b []byte) int {
	i := 0
	for ; i+4 <= len(b); i += 4 {
		v, pc := binary.LittleEndian.Uint32(b[i:]), pos+uint32(i)
		switch {
		case v>>26 == 0x25: // BL
			v = 0x94000000 | (v-pc>>2)&0x03ffffff
		case v&0x9f000000 == 0x90000000: // ADRP
			t := v>>29&3 | v>>3&0x001ffffc
			if (t+0x00020000)&0x001c0000 != 0 {
				continue
			}
			t -= pc >> 12
			v = v&0x9000001f | t&3<<29 | t&0x0003fffc<<3 | -(t&0x00020000)&0x00e00000
		default:
			continue
		}
		binary.LittleEndian.PutUint32(b[i:], v)
	}
	return i
}

func branchPPC(pos uint32, b []byte) int {
	i := 0
	for ; i+4 <= len(b); i += 4 {
		if v := binary.BigEndian.Uint32(b[i:]); v&0xfc000003 == 0x48000001 {
			binary.BigEndian.PutUint32(b[i:], 0x48000001|(v&0x03fffffc-(pos+uint32(i)))&0x03fffffc)
		}
	}
	return i
}

func branchSPARC(pos uint32, b []byte) int {
	i := 0
	for ; i+4 <= len(b); i += 4 {
		v := binary.BigEndian.Uint32(b[i:])
		if v>>22 != 0x100 && v>>22 != 0x1ff {
			continue
		}
		v = (v<<2 - (pos + uint32(i))) >> 2
		v = -(v>>22&1)<<22&0x3fffffff | v&0x3fffff | 0x40000000
		binary.BigEndian.PutUint32(b[i:], v)
	}
	return i
}

func branchIA64(pos uint32, b []byte) int {
	// which of a bundle's three instructions branch, by its template
	slots := [32]byte{16: 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0}
	i := 0
	for ; i+16 <= len(b); i += 16 {
		for slot := range uint(3) {
			if slots[b[i]&0x1f]>>slot&1 == 0 {
				continue
			}
			at := 5 + 41*slot
			w := b[i+int(at/8) : i+int(at/8)+6]
			raw := uint64(binary.LittleEndian.Uint32(w)) | uint64(binary.LittleEndian.Uint16(w[4:]))<<32
			v := raw >> (at % 8)
			if v>>37&0xf != 5 || v>>9&7 != 0 {
				continue
			}
			t := uint32(v>>13&0xfffff) | uint32(v>>36&1)<<20
			t = (t<<4 - (pos + uint32(i))) >> 4
			v = v&^(uint64(0x8fffff)<<13) | uint64(t&0xfffff)<<13 | uint64(t&0x100000)<<16
			raw = raw&(1<<(at%8)-1) | v<<(at%8)
			binary.LittleEndian.PutUint32(w, uint32(raw))
			binary.LittleEndian.PutUint16(w[4:], uint16(raw>>32))
		}
	}
	return i
}

// newX86 converts calls and jumps. Whether four bytes behind an opcode are a
// target is a guess the packer made from the ones just before, so the filter
// keeps count of those.
func newX86() branchFilter {
	last := ^uint32(4) // the last opcode seen
	mask := uint32(0)
	outer := func(b byte) bool { return b == 0 || b == 0xff }
	return func(pos uint32, b []byte) int {
		if len(b) < 5 {
			return 0
		}
		if pos-last > 5 {
			last = pos - 5
		}
		i := 0
		for i <= len(b)-5 {
			if b[i]&0xfe != 0xe8 {
				i++
				continue
			}
			gap := pos + uint32(i) - last
			last = pos + uint32(i)
			if gap > 5 {
				mask = 0
			} else {
				for range gap {
					mask = mask & 0x77 << 1
				}
			}
			top := b[i+4]
			if m := mask >> 1; !outer(top) || m >= 0x10 || m&7 == 3 || m&7 > 4 {
				i++
				mask |= 1
				if outer(top) {
					mask |= 0x10
				}
				continue
			}
			v := binary.LittleEndian.Uint32(b[i+1:])
			for {
				v -= pos + uint32(i) + 5
				if mask == 0 {
					break
				}
				n := [8]uint32{0, 1, 2, 2, 3, 3, 3, 3}[mask>>1&7]
				if !outer(byte(v >> (24 - n*8))) {
					break
				}
				v ^= 1<<(32-n*8) - 1
			}
			v = v&0x01ffffff | -(v>>24&1)<<24
			binary.LittleEndian.PutUint32(b[i+1:], v)
			i += 5
			mask = 0
		}
		return i
	}
}

// deltaReader adds each byte to the one distance before it.
type deltaReader struct {
	r        io.Reader
	past     [256]byte
	distance int
	at       int
}

func (d *deltaReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	for i := range p[:n] {
		p[i] += d.past[d.at]
		d.past[d.at] = p[i]
		d.at = (d.at + 1) % d.distance
	}
	return n, err
}
