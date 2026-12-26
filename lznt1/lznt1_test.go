package lznt1

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/bits"
	"strings"
	"testing"
)

// The example of [MS-XCA] section 3.3.
func TestUnpackExample(t *testing.T) {
	in, err := hex.DecodeString("38b08846232000204720410010a2470" + "1a045204400084501507900c0452005241388" +
		"05b4024a44ef0358028c091601484500be009e000401189000")
	if err != nil {
		t.Fatal(err)
	}
	want := "F# F# G A A G F# E D D E F# F# E E F# F# G A A G F# E D D E F# E D D E E F# D E F# G F# D E F# G F# E D E A F# F# G A A G F# E D D E F# E D D\x00"
	got, err := Unpack(in, len(want))
	if err != nil || string(got) != want {
		t.Errorf("%q (%v)", got, err)
	}
}

func TestUnpack(t *testing.T) {
	stored := append([]byte{0xFF, 0x3F}, bytes.Repeat([]byte("s"), block)...)
	run := []byte{0x03, 0xB0, 0x02, 'x', 0xFC, 0x0F} // an x and 4095 more
	half := []byte{0x01, 0xB0, 0x00, 'h', 'i'}[:4]   // one letter, of a block that holds no more
	zeros := strings.Repeat("\x00", block)
	for _, tc := range []struct {
		what string
		in   []byte
		size int
		want string
		err  error
	}{
		{"nothing", nil, 10, zeros[:10], nil},
		{"a stored block and a packed one", append(bytes.Clone(stored), run...), 2 * block, strings.Repeat("s", block) + strings.Repeat("x", block), nil},
		{"less than a block is asked for", run, 5, "xxxxx", nil},
		{"a short block is 4096 bytes all the same", append(bytes.Clone(half), run...), block + 3, "h" + zeros[1:] + "xxx", nil},
		{"the end, and what is behind it", append(append(bytes.Clone(run), 0, 0), "rubbish"...), block + 5, strings.Repeat("x", block) + zeros[:5], nil},
		{"a stored block that breaks off", stored[:100], block, strings.Repeat("s", 98) + zeros[98:], ErrDamaged},
		{"a packed block that breaks off", run[:5], block, "x" + zeros[1:], ErrDamaged},
		{"a match before any byte", []byte{0x02, 0xB0, 0x01, 0xFC, 0x0F}, block, zeros, ErrDamaged},
		{"a match from before the block", append(bytes.Clone(run), 0x03, 0xB0, 0x02, 'y', 0xFC, 0x1F), 2 * block, strings.Repeat("x", block) + "y" + zeros[1:], ErrDamaged},
	} {
		got, err := Unpack(tc.in, tc.size)
		if string(got) != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: %d bytes %.40q (%v)", tc.what, len(got), got, err)
		}
	}
}

// pack is a packer to test with: it takes the longest match of the last few places.
func pack(in []byte) []byte {
	var out []byte
	for len(in) > 0 {
		b := in[:min(block, len(in))]
		in = in[len(b):]
		data := []byte{}
		for at := 0; at < len(b); {
			kinds := len(data)
			data = append(data, 0)
			for i := 0; i < 8 && at < len(b); i++ {
				short := 0
				if at > 0 {
					short = 16 - max(4, bits.Len(uint(at-1)))
				}
				back, n := 0, 0
				for d := 1; d <= min(at, 1<<(16-short), 64) && at > 0; d++ {
					l := 0
					for at+l < len(b) && b[at+l] == b[at+l-d] && l < 1<<short-1+shortest {
						l++
					}
					if l > n {
						back, n = d, l
					}
				}
				if n < shortest {
					data = append(data, b[at])
					at++
					continue
				}
				data[kinds] |= 1 << i
				data = binary.LittleEndian.AppendUint16(data, uint16((back-1)<<short|(n-shortest)))
				at += n
			}
		}
		if len(data) >= block {
			out = append(binary.LittleEndian.AppendUint16(out, uint16(len(b)-1)|3<<12), b...)
			continue
		}
		out = append(binary.LittleEndian.AppendUint16(out, uint16(len(data)-1)|3<<12|packed), data...)
	}
	return out
}

// FuzzUnpack: any data give as many bytes as were asked for, the same ones each time, and
// what was packed comes back.
func FuzzUnpack(f *testing.F) {
	f.Add([]byte("F# F# G A A G F# E D D E F# F# E E F# F# G A A G"), 300)
	f.Add([]byte{0x03, 0xB0, 0x02, 'x', 0xFC, 0x0F, 0x03, 0xB0, 0x02, 'y', 0xFC, 0x1F}, 9000)
	f.Fuzz(func(t *testing.T, in []byte, size int) {
		size = max(0, size%(4*block))
		out, err := Unpack(in, size)
		again, err2 := Unpack(in, size)
		if len(out) != size || !bytes.Equal(out, again) || !errors.Is(err, err2) {
			t.Fatalf("%d bytes of %d (%v), then %v", len(out), size, err, err2)
		}
		whole := bytes.Repeat(in, 1+size/(len(in)+1))
		if out, err := Unpack(pack(whole), len(whole)); err != nil || !bytes.Equal(out, whole) {
			t.Fatalf("%d bytes come back as %d others (%v)", len(whole), len(out), err)
		}
	})
}
