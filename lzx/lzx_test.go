package lzx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// bitWriter writes bits as LZX has them: in words of 16, the high bit first.
type bitWriter struct {
	b    []byte
	acc  uint32
	have int
}

func (w *bitWriter) put(v uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		w.acc = w.acc<<1 | v>>i&1
		if w.have++; w.have == 16 {
			w.b, w.acc, w.have = binary.LittleEndian.AppendUint16(w.b, uint16(w.acc)), 0, 0
		}
	}
}

func (w *bitWriter) end() []byte {
	if w.have > 0 {
		w.put(0, 16-w.have)
	}
	return w.b
}

// size writes that of a block.
func (w *bitWriter) size(n int) {
	if n == Frame {
		w.put(1, 1)
	} else {
		w.put(0, 1)
		w.put(uint32(n), 16)
	}
}

// pack packs up to a Frame in one block of the variant of WIM, with fixed codes: 496 main
// symbols of 8 or 9 bits, and lengths of 8. It takes matches up to 60 bytes back.
func pack(in []byte) []byte {
	w := &bitWriter{}
	w.put(verbatim, 3)
	w.size(len(in))
	// 16 symbols of 8 bits and 480 of 9 are a complete code
	mainLen := func(s int) int {
		if s < 16 {
			return 8
		}
		return 9
	}
	mainCode := func(s int) uint32 {
		if s < 16 {
			return uint32(s)
		}
		return uint32(32 + s - 16)
	}
	// the lengths come as differences from none, in a code of 12 symbols of 4 bits and 8 of 5
	send := func(count int, length func(int) int) {
		pre := func(s int) (uint32, int) {
			if s < 12 {
				return uint32(s), 4
			}
			return uint32(24 + s - 12), 5
		}
		for s := range 20 {
			_, n := pre(s)
			w.put(uint32(n), 4)
		}
		for i := range count {
			w.put(pre((17 - length(i)) % 17))
		}
	}
	send(chars, mainLen)
	send(496-chars, func(i int) int { return mainLen(chars + i) })
	// 249 lengths: seven of 7 bits and 242 of 8 are a complete code
	lengthLen := func(s int) int {
		if s < 7 {
			return 7
		}
		return 8
	}
	lengthCode := func(s int) uint32 {
		if s < 7 {
			return uint32(s)
		}
		return uint32(14 + s - 7)
	}
	send(lengths, lengthLen)
	for i := 0; i < len(in); {
		best, length := 0, 0
		for back := 1; back <= min(60, i); back++ {
			n := 0
			for i+n < len(in) && n < 257 && in[i+n] == in[i+n-back] {
				n++
			}
			if n > length {
				best, length = back, n
			}
		}
		if length < 2 {
			w.put(mainCode(int(in[i])), mainLen(int(in[i])))
			i++
			continue
		}
		i += length
		slot := 3
		for best+2 >= base[slot+1] {
			slot++
		}
		s := chars + slot<<3 | min(length-2, 7)
		w.put(mainCode(s), mainLen(s))
		if length >= 9 {
			w.put(lengthCode(length-9), lengthLen(length-9))
		}
		w.put(uint32(best+2-base[slot]), int(extra[slot]))
	}
	return w.end()
}

// store puts up to a Frame into one block as it is.
func store(in []byte) []byte {
	w := &bitWriter{}
	w.put(stored, 3)
	w.size(len(in))
	b := w.end()
	for range 3 {
		b = binary.LittleEndian.AppendUint32(b, 1)
	}
	return append(b, in...)
}

// calls is what a packer does to the calls in a program: their targets become absolute.
func calls(in []byte) []byte {
	out := bytes.Clone(in)
	for i := 0; i < len(out)-10; i++ {
		if out[i] != 0xe8 {
			continue
		}
		target := int32(binary.LittleEndian.Uint32(out[i+1:]))
		if at := int32(i); target >= -at && target < wimCalls {
			if target < wimCalls-at {
				target += at
			} else {
				target -= wimCalls
			}
			binary.LittleEndian.PutUint32(out[i+1:], uint32(target))
		}
		i += 4
	}
	return out
}

func TestUnpack(t *testing.T) {
	program := []byte(strings.Repeat("code \xe8\x10\x00\x00\x00 and \xe8\xf0\xff\xff\xff more, ", 300))
	for what, s := range map[string]string{
		"a byte": "x", "text": strings.Repeat("a match of so many bytes so far back. ", 40),
		"a whole frame": strings.Repeat("frame ", 6000)[:Frame], "a program": string(program),
	} {
		for how, in := range map[string][]byte{"packed": pack(calls([]byte(s))), "stored": store(calls([]byte(s)))} {
			if got, err := Unpack(in, len(s)); err != nil || string(got) != s {
				t.Errorf("%s, %s: %d bytes of %d (%v)", what, how, len(got), len(s), err)
			}
			if _, err := Unpack(in[:len(in)/2], len(s)); !errors.Is(err, ErrDamaged) {
				t.Errorf("%s, %s and cut: %v", what, how, err)
			}
		}
	}
	if _, err := Unpack(store([]byte("x")), Frame+1); !errors.Is(err, ErrDamaged) {
		t.Errorf("more than a frame: %v", err)
	}
}

// FuzzUnpack: any data give the bytes that were asked for or an error, in both variants, and
// what was packed comes back.
func FuzzUnpack(f *testing.F) {
	f.Add(pack([]byte("abcabcabcabcabcabcabcabcabcabc\xe8\x01\x00\x00\x00 and more than ten bytes")), 58)
	f.Add(store([]byte("as it is")), 8)
	f.Fuzz(func(t *testing.T, in []byte, size int) {
		size = max(0, size%(Frame+1))
		if out, err := Unpack(in, size); err == nil && len(out) != size || err != nil && !errors.Is(err, ErrDamaged) {
			t.Fatalf("%d bytes of %d (%v)", len(out), size, err)
		}
		z := New(16)
		for range 3 {
			if out, err := z.Next(in, size); err == nil && len(out) != size || err != nil && !errors.Is(err, ErrDamaged) {
				t.Fatalf("cabinet: %d bytes of %d (%v)", len(out), size, err)
			}
		}
		if in = in[:min(len(in), Frame)]; len(in) == 0 {
			return
		}
		if out, err := Unpack(pack(calls(in)), len(in)); err != nil || !bytes.Equal(out, in) {
			t.Fatalf("%q comes back as %q (%v)", in, out, err)
		}
	})
}
