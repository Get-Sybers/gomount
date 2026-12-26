package wof

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

var le = binary.LittleEndian

// file packs nothing: each chunk is as it is, behind the table.
func file(content string, chunk int) (packed []byte) {
	for at := chunk; at < len(content); at += chunk {
		packed = le.AppendUint32(packed, uint32(at))
	}
	return append(packed, content...)
}

func read(t testing.TB, r *Reader) string {
	t.Helper()
	b, err := io.ReadAll(io.NewSectionReader(r, 0, r.Size()))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Both formats have packers in the tests of their packages; here it is about the chunks.
func TestReader(t *testing.T) {
	content := strings.Repeat("0123456789", 7000)
	for how, chunk := range chunks {
		for _, size := range []int64{0, 1, chunk - 1, chunk, chunk + 1, int64(len(content))} {
			want := content[:size]
			packed := file(want, int(chunk))
			r, err := New(bytes.NewReader(packed), int64(len(packed)), size, how)
			if err != nil {
				t.Fatal(err)
			}
			if got := read(t, r); got != want || r.Damaged() != 0 {
				t.Errorf("%d: %d bytes of %d, %d damaged", how, len(got), size, r.Damaged())
			}
			b := make([]byte, 100)
			for _, off := range []int64{chunk - 50, 0, size - 10, size, -1} {
				n, err := r.ReadAt(b, off)
				if off < 0 || off >= size {
					if n != 0 || !errors.Is(err, io.EOF) {
						t.Errorf("%d: %d bytes from %d (%v)", how, n, off, err)
					}
				} else if got := string(b[:n]); got != want[off:min(off+100, size)] || (err != nil) != (off+100 > size) {
					t.Errorf("%d: %q from %d (%v)", how, got, off, err)
				}
			}
		}
	}
}

// A chunk that is damaged has zeros, and costs no other.
func TestDamage(t *testing.T) {
	const chunk = 4 << 10
	content := strings.Repeat("a", chunk) + strings.Repeat("b", chunk) + strings.Repeat("c", chunk) + "d"
	for what, tc := range map[string]struct {
		change func([]byte) []byte
		lost   string // the letters of the chunks that are not there
	}{
		"nothing":                     {func(b []byte) []byte { return b }, ""},
		"an end before its beginning": {func(b []byte) []byte { le.PutUint32(b[4:], 100); return b }, "bc"},
		"a beginning far outside":     {func(b []byte) []byte { le.PutUint32(b[4:], 1<<31); return b }, "bc"},
		"it breaks off":               {func(b []byte) []byte { return b[:12+2*chunk+10] }, "cd"},
	} {
		packed := tc.change(file(content, chunk))
		r, err := New(bytes.NewReader(packed), int64(len(packed)), int64(len(content)), Xpress4K)
		if err != nil {
			t.Fatal(err)
		}
		want := content
		for _, c := range tc.lost {
			want = strings.ReplaceAll(want, string(c), "\x00")
		}
		if got := read(t, r); got != want || r.Damaged() != len(tc.lost) {
			t.Errorf("%s: %d damaged, want %d", what, r.Damaged(), len(tc.lost))
		}
	}
	if _, err := New(bytes.NewReader(nil), 0, 1<<40, LZX32K); err == nil {
		t.Error("a file of a terabyte without a table")
	}
}

func TestParse(t *testing.T) {
	point := func(tag uint32, info ...uint32) []byte {
		b := le.AppendUint32(le.AppendUint32(nil, tag), uint32(4*len(info)))
		for _, v := range info {
			b = le.AppendUint32(b, v)
		}
		return b
	}
	for what, tc := range map[string]struct {
		point []byte
		how   Algorithm
		ok    bool
		err   bool
	}{
		"none": {nil, 0, false, false}, "a link": {point(0xA000000C, 1, 2, 1, 1), 0, false, false},
		"packed with LZX": {point(tag, 1, inFile, 1, 1), LZX32K, true, false}, "with Xpress": {point(tag, 1, inFile, 1, 3), Xpress16K, true, false},
		"in another way": {point(tag, 1, inFile, 1, 4), 0, true, true}, "in an image": {point(tag, 1, inImage, 1, 0), 0, true, true},
		"cut": {point(tag, 1, inFile, 1), 0, true, true},
	} {
		if how, ok, err := Parse(tc.point); how != tc.how || ok != tc.ok || (err != nil) != tc.err {
			t.Errorf("%s: %d, %v, %v", what, how, ok, err)
		}
	}
	if _, _, err := Parse(point(tag, 1, inImage, 1, 0)); !errors.Is(err, ErrElsewhere) {
		t.Errorf("in an image: %v", err)
	}
}

// FuzzReader: whatever is packed, a file has the size that it says, and reads the same in
// one go and in pieces.
func FuzzReader(f *testing.F) {
	f.Add(file(strings.Repeat("x", 9000), 4<<10), uint16(9000), uint8(0))
	f.Add(append([]byte{0, 1, 0, 0}, make([]byte, 600)...), uint16(5000), uint8(1))
	f.Fuzz(func(t *testing.T, packed []byte, size uint16, how uint8) {
		open := func() *Reader {
			r, err := New(bytes.NewReader(packed), int64(len(packed)), int64(size), Algorithm(how%4))
			if err != nil {
				t.Skip()
			}
			return r
		}
		whole := []byte(read(t, open()))
		if len(whole) != int(size) {
			t.Fatalf("%d bytes of %d", len(whole), size)
		}
		var parts [][]byte
		r := open()
		for off := int64(size) / 777 * 777; off >= 0; off -= 777 {
			b := make([]byte, min(777, int64(size)-off))
			if n, err := r.ReadAt(b, off); err != nil || n != len(b) {
				t.Fatalf("%d bytes from %d (%v)", n, off, err)
			}
			parts = append(parts, b)
		}
		slices.Reverse(parts)
		if !bytes.Equal(slices.Concat(parts...), whole) {
			t.Error("it reads another way in pieces")
		}
	})
}
