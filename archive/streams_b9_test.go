package archive

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"testing"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// The fixtures are ncompress 5.0's own output:
//
//	seq 100 100 400000 | compress -b 9 > testdata/seq.b9.Z
//	head -c 33300 /dev/zero | compress -b 9 > testdata/zeros.b9.Z

// The compress programs whose header says 9, by the table entries they fill
// and the width they go on in.
var nineWriters = map[string][2]int{
	"ncompress":    {513, 9},
	"compress 4.0": {512, 10},
	"ten bits":     {1024, 10},
}

// nineWriter packs codes the way they do: one that is too wide runs into the
// next.
type nineWriter struct {
	out []byte
	at  int // bits
}

func (w *nineWriter) put(code, width int) {
	for len(w.out) < w.at/8+3 {
		w.out = append(w.out, 0)
	}
	v := code << (w.at % 8)
	w.out[w.at/8] |= byte(v)
	w.out[w.at/8+1] |= byte(v >> 8)
	w.out[w.at/8+2] |= byte(v >> 16)
	w.at += width
}

func writeNine(in []byte, writer string) []byte {
	entries, width := nineWriters[writer][0], nineWriters[writer][1]
	w := nineWriter{out: []byte{0x1f, 0x9d, 0x89}, at: 24}
	if len(in) == 0 {
		return w.out
	}
	type entry struct {
		prefix int
		b      byte
	}
	table := map[entry]int{}
	next, bits, group := 257, 9, w.at
	check, ratio := nineGap, 0
	last := int(in[0])
	for i := 1; i < len(in); i++ {
		b := in[i]
		if c, ok := table[entry{last, b}]; ok {
			last = c
			continue
		}
		w.put(last, bits)
		if next < entries {
			table[entry{last, b}] = next
			next++
		}
		last = int(b)
		if bits < width && w.at-group == 256*9 {
			bits, group = width, w.at
		}
		if taken := i + 1; next == entries && taken >= check && taken < len(in) {
			check = taken + nineGap
			now := taken << 8 / (w.at / 8)
			if taken > 1<<23-1 {
				now = taken / max(w.at/8>>8, 1)
			}
			if now >= ratio {
				ratio = now
				continue
			}
			w.put(256, bits)
			for (w.at-group)%(8*bits) != 0 {
				w.at++
			}
			clear(table)
			next, bits, group, ratio = 257, 9, w.at, 0
		}
	}
	w.put(last, bits)
	return w.out[:(w.at+7)/8]
}

func seqLines(from, step, to int) []byte {
	var b bytes.Buffer
	for i := from; i <= to; i += step {
		fmt.Fprintln(&b, i)
	}
	return b.Bytes()
}

func readZ(t *testing.T, z []byte) ([]byte, error) {
	t.Helper()
	r, err := openCompress(bytes.NewReader(z))
	if err != nil {
		t.Fatal(err)
	}
	return io.ReadAll(r)
}

// TestNineBits: the 513th entry is used eight times before the table starts
// over, and each time only one reading is what the writer would have written.
func TestNineBits(t *testing.T) {
	z, err := os.ReadFile("testdata/seq.b9.Z")
	if err != nil {
		t.Fatal(err)
	}
	want := seqLines(100, 100, 400000)
	if !bytes.Equal(writeNine(want, "ncompress"), z) {
		t.Error("the writer here is not what ncompress is")
	}
	if got, err := readZ(t, z); err != nil || !bytes.Equal(got, want) {
		t.Errorf("read %d bytes of %d: %v", len(got), len(want), err)
	}
}

// TestNineBitsLost: 33300 zeros and 33301 compress to the same bytes, so the
// read says so and gives only what both have.
func TestNineBitsLost(t *testing.T) {
	z, err := os.ReadFile("testdata/zeros.b9.Z")
	if err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 33301)
	for _, n := range []int{33300, 33301} {
		if !bytes.Equal(writeNine(zeros[:n], "ncompress"), z) {
			t.Fatalf("%d zeros do not compress to the fixture", n)
		}
	}
	got, err := readZ(t, z)
	if OutcomeOf(err) != fileformat.Corrupt {
		t.Errorf("read %d bytes with %v, want them to end as corrupt", len(got), err)
	}
	if len(got) < 32000 || !bytes.HasPrefix(zeros[:33300], got) {
		t.Errorf("%d bytes before the error, want the zeros that are certain", len(got))
	}
}

// TestNineBitsNeverGuesses: whatever the file and the writer, the read gives
// the original, or an error after bytes that are its own.
func TestNineBitsNeverGuesses(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	numbers := seqLines(1000, 7, 700000)
	kinds := []struct {
		name string
		make func(n int) []byte
	}{
		{"zeros", func(n int) []byte { return make([]byte, n) }},
		{"random", func(n int) []byte { b := make([]byte, n); rng.Read(b); return b }},
		{"few letters", func(n int) []byte {
			b := make([]byte, n)
			for i := range b {
				b[i] = byte(rng.Intn(1 + n%7))
			}
			return b
		}},
		{"numbers", func(n int) []byte { return numbers[rng.Intn(len(numbers)-n):][:n] }},
		{"lines", func(n int) []byte { return bytes.Repeat([]byte("the quick brown fox\n"), n/20+1)[:n] }},
	}
	sizes := []int{0, 1, 2, 255, 256, 257, 9999, 10000, 10001, 20000, 33024, 60000}
	for range 40 {
		sizes = append(sizes, 250+rng.Intn(3000), rng.Intn(40000))
	}
	for _, kind := range kinds {
		read := map[string]int{}
		for _, n := range sizes {
			in := kind.make(n)
			for writer := range nineWriters {
				got, err := readZ(t, writeNine(in, writer))
				switch {
				case err == nil && bytes.Equal(got, in):
					read[writer]++
				case err == nil:
					t.Errorf("%s by %s: %d bytes read as %d others with no error", kind.name, writer, n, len(got))
				case OutcomeOf(err) != fileformat.Corrupt || errors.Is(err, errNineDamage) || !bytes.HasPrefix(in, got):
					t.Errorf("%s by %s: %d bytes: %d read, then %v", kind.name, writer, n, len(got), err)
				}
			}
		}
		t.Logf("%s: of %d read %v", kind.name, len(sizes), read)
		// a little past the full table, codes of ten bits may read as nine too
		for writer := range nineWriters {
			if writer != "ncompress" && read[writer] < len(sizes)*8/10 {
				t.Errorf("%s by %s: only %d of %d read", kind.name, writer, read[writer], len(sizes))
			}
		}
		if read["ncompress"] == 0 {
			t.Errorf("%s by ncompress: none read", kind.name)
		}
	}
}

// TestNineBitsDamaged: a damaged file ends, without a panic, and soon.
func TestNineBitsDamaged(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	in := seqLines(100, 100, 400000)
	for _, writer := range []string{"ncompress", "compress 4.0", "ten bits"} {
		z := writeNine(in, writer)
		for range 300 {
			bad := bytes.Clone(z[:3+rng.Intn(len(z)-3)])
			for range rng.Intn(3) {
				bad[rng.Intn(len(bad))] ^= 1 << rng.Intn(8)
			}
			bad[0], bad[1], bad[2] = z[0], z[1], z[2]
			readZ(t, bad)
		}
	}
	// fields that nearly all may be 512 or not
	z := writeNine(make([]byte, 33000), "ncompress")
	for range 1 << 16 {
		z = append(z, byte(rng.Intn(256)&rng.Intn(256)&rng.Intn(256)&rng.Intn(256)))
	}
	readZ(t, z)
}
