package xpress

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// Pack packs with one fixed code: 8 bits for a match up to 255 bytes back, 9 for a byte.
func pack(data []byte) []byte {
	var out []byte
	for start := 0; start < len(data); start += block {
		part := data[start:min(start+block, len(data))]
		out = append(out, bytes.Repeat([]byte{0x99}, 128)...)
		out = append(out, bytes.Repeat([]byte{0x88}, 64)...)
		out = append(out, make([]byte, 64)...)

		// the reader is two words ahead, so the bits go to a word that it has reached
		// already, and whole bytes behind that
		words := []int{len(out), len(out) + 2}
		out = append(out, 0, 0, 0, 0)
		used, loaded := 0, 32
		put := func(v uint32, n int) {
			for i := n - 1; i >= 0; i-- {
				if v>>i&1 == 1 {
					out[words[used/16]+1-used%16/8] |= 0x80 >> (used % 8)
				}
				used++
			}
			if loaded -= n; loaded < 16 {
				words = append(words, len(out))
				out = append(out, 0, 0)
				loaded += 16
			}
		}
		for i := 0; i < len(part); {
			best, length := 0, 0
			for back := 1; back <= min(255, i); back++ {
				n := 0
				for i+n < len(part) && part[i+n] == part[i+n-back] {
					n++
				}
				if n > length {
					best, length = back, n
				}
			}
			if length < 3 {
				put(256+uint32(part[i]), 9)
				i++
				continue
			}
			i += length
			length -= 3
			bits := 0
			for best>>(bits+1) > 0 {
				bits++
			}
			put(uint32(bits)<<4|uint32(min(length, 15)), 8)
			switch {
			case length >= 15+255:
				out = append(out, 255, byte(length), byte(length>>8))
			case length >= 15:
				out = append(out, byte(length-15))
			}
			put(uint32(best)&(1<<bits-1), bits)
		}
	}
	return out
}

func TestUnpack(t *testing.T) {
	for what, s := range map[string]string{
		"nothing": "", "a byte": "x", "text": strings.Repeat("a match of so many bytes so far back. ", 40),
		"two blocks": strings.Repeat("x", block) + "and a second one", "a long match": strings.Repeat("ab", 20_000),
	} {
		in := pack([]byte(s))
		if got, err := Unpack(in, len(s)); err != nil || string(got) != s {
			t.Errorf("%s: %d bytes of %d (%v)", what, len(got), len(s), err)
		}
		if len(s) < 100 {
			continue
		}
		got, err := Unpack(in[:len(in)-len(in)/4], len(s))
		if !errors.Is(err, ErrDamaged) || !strings.HasPrefix(s, string(got)) {
			t.Errorf("%s, cut: %d bytes (%v)", what, len(got), err)
		}
	}
	if _, err := Unpack(make([]byte, 300), 1<<30); !errors.Is(err, ErrDamaged) {
		t.Errorf("300 bytes for a gigabyte: %v", err)
	}
}

// FuzzUnpack: any data give no more bytes than were asked for, and all of them unless there
// is an error; what was packed comes back.
func FuzzUnpack(f *testing.F) {
	f.Add(pack([]byte("abcabcabcabcabcabcabcabcabcabc")), 30)
	f.Add([]byte(strings.Repeat("\x99", 200)), 5)
	f.Fuzz(func(t *testing.T, in []byte, size int) {
		size = max(0, size%(3*block))
		if out, err := Unpack(in, size); len(out) > size || err == nil && len(out) != size || err != nil && !errors.Is(err, ErrDamaged) {
			t.Fatalf("%d bytes of %d (%v)", len(out), size, err)
		}
		if out, err := Unpack(pack(in), len(in)); err != nil || !bytes.Equal(out, in) {
			t.Fatalf("%d bytes come back as %d others (%v)", len(in), len(out), err)
		}
	})
}
