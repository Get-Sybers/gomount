package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// The fixtures are ncompress 5.0's own output:
//
//	seq 100 100 400000 | compress -b 9 > testdata/seq.b9.Z
//	head -c 33300 /dev/zero | compress -b 9 > testdata/zeros.b9.Z
//
//	seq -f '%g items' 1 33 9999 | head -60 > a.txt
//	seq -f '%g items' 100 33 3000 > b.txt
//	seq 5000 7 8000 > c.txt
//	seq 1000 13 9000 > d.txt
//	tar --format=ustar --mtime=@1500000000 --owner=0 --group=0 --numeric-owner --mode=644 \
//	  -cf - a.txt b.txt c.txt d.txt | compress -b 9 > testdata/seq.b9.tar.Z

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
	for range 5 {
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
			if writer != "ncompress" && read[writer] < len(sizes)*7/10 {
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
		for range 80 {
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

// TestNineBitsTarFixture: a lost bit in b.txt leaves the other files as they
// were, and b.txt with the bytes before it.
func TestNineBitsTarFixture(t *testing.T) {
	z, err := os.ReadFile("testdata/seq.b9.tar.Z")
	if err != nil {
		t.Fatal(err)
	}
	items := func(from, n int) (s string) {
		for i := range n {
			s += fmt.Sprintf("%d items\n", from+33*i)
		}
		return s
	}
	want := map[string]string{"/a.txt": items(1, 60), "/b.txt": items(100, 88)[:247],
		"/c.txt": string(seqLines(5000, 7, 8000)), "/d.txt": string(seqLines(1000, 13, 9000))}
	a, ok := Open(bytes.NewReader(z), int64(len(z)), Options{})
	if !ok || a.Format() != fileformat.TarZ {
		t.Fatalf("opened as %v", a)
	}
	rep, err := a.Walk(func(it *Item) error {
		_, r, err := it.Content()
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := io.ReadAll(r); string(got) != want[it.Path] {
			t.Errorf("%s: %d bytes, want %d", it.Path, len(got), len(want[it.Path]))
		}
		delete(want, it.Path)
		return nil
	})
	if err != nil || len(want) > 0 || len(rep.Problems) != 1 || rep.Problems[0].Path != "/b.txt" || rep.Problems[0].Outcome != fileformat.Corrupt {
		t.Errorf("not come to: %v; %v, %v", want, rep.Problems, err)
	}
}

// nineTree makes a tar of n files, some of the kinds that leave most in doubt.
func nineTree(t *testing.T, rng *rand.Rand, n int, format tar.Format) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for i := range n {
		c := seqLines(rng.Intn(9999), 1+rng.Intn(99), 1<<20)[:rng.Intn(6000)]
		switch rng.Intn(6) {
		case 0:
			c = c[:len(c)/8]
			rng.Read(c)
		case 1:
			clear(c)
		}
		h := &tar.Header{Name: fmt.Sprintf("d%d/%x.txt", i, rng.Intn(1<<20)), Mode: 0o644, Size: int64(len(c)), Format: format,
			ModTime: time.Unix(int64(1.5e9+rng.Float64()*1e8), 0), Uid: rng.Intn(2000), Uname: "user", Typeflag: tar.TypeReg}
		if rng.Intn(8) == 0 {
			h.Name = strings.Repeat("long/", 25) + h.Name
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(c)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return append(b.Bytes(), make([]byte, 10240-b.Len()%10240)...)
}

// checkNineTar walks z, which is in compressed, and counts the members that
// read clean, that are reported and that the walk does not come to.
func checkNineTar(t *testing.T, in, z []byte) (clean, reported, lost int) {
	t.Helper()
	a, ok := Open(bytes.NewReader(z), int64(len(z)), Options{})
	if !ok || a.Format() != fileformat.TarZ {
		t.Fatalf("opened as %v", a)
	}
	tr := tar.NewReader(bytes.NewReader(in))
	rep, err := a.Walk(func(it *Item) error {
		if it.Nesting != nil {
			return nil
		}
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("%s: a member more than there are", it.Path)
		}
		want, _ := io.ReadAll(tr)
		var got []byte
		if it.Readable() {
			r, _ := it.Open()
			got, _ = io.ReadAll(r)
		}
		unnamed := strings.HasPrefix(it.Path, "/unnamed-") && it.Outcome == fileformat.Corrupt
		if it.Path != "/"+h.Name && !unnamed || !bytes.HasPrefix(want, got) {
			t.Errorf("%s: %d bytes that are not those of %s", it.Path, len(got), h.Name)
		}
		if it.Outcome != "" {
			reported++
			return nil
		}
		if len(got) != len(want) || !it.Mtime.Equal(h.ModTime) || it.UID != uint32(h.Uid) {
			t.Errorf("%s: not what it was, and not reported", it.Path)
		}
		clean++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, err := tr.Next(); err == nil; _, err = tr.Next() {
		lost++
	}
	if lost > 0 && !slices.ContainsFunc(rep.Problems, func(p Problem) bool { return p.Path == "/" && p.Outcome == fileformat.Corrupt }) {
		t.Errorf("%d members lost and nothing said", lost)
	}
	return clean, reported, lost
}

// TestNineBitsTar: the headers of a tar prove where its members are, so a
// doubt is one member's and not the end of the read.
func TestNineBitsTar(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	limits, good, all := nineTar, 0, 0
	defer func() { nineTar = limits }()
	for _, held := range []int{limits.held, 200, 20} { // the small ones settle in the middle of members
		nineTar.held = held
		for _, f := range []tar.Format{tar.FormatUSTAR, tar.FormatGNU, tar.FormatPAX} {
			clean, reported, lost := 0, 0, 0
			for range 2 {
				in := nineTree(t, rng, 1+rng.Intn(12), f)
				c, r, l := checkNineTar(t, in, writeNine(in, "ncompress"))
				clean, reported, lost = clean+c, reported+r, lost+l
			}
			t.Logf("%v, %d held: %d members clean, %d reported, %d lost", f, held, clean, reported, lost)
			if held == limits.held {
				good, all = good+clean, all+clean+reported+lost
			}
		}
	}
	if good < all/3 {
		t.Errorf("%d of %d members clean at the real limits", good, all)
	}
}

// TestNineBitsChecked: a small file with checksums is read by the one reading
// that holds; one whose own checksum is wrong has none.
func TestNineBitsChecked(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	text := func() []byte {
		b := seqLines(rng.Intn(9999), 1+rng.Intn(99), 1<<20)[:800+rng.Intn(1500)]
		for range len(b) / 4 {
			b[rng.Intn(len(b))] = byte('a' + rng.Intn(26))
		}
		return b
	}
	kinds := []struct {
		name string
		make func() []byte
		harm int // where, from the end, a checksum is
	}{
		{"gzip", func() []byte {
			var b bytes.Buffer
			w := gzip.NewWriter(&b)
			w.Name, w.ModTime = "a.txt", time.Unix(int64(1.5e9+rng.Float64()*1e8), 0)
			_, _ = w.Write(text())
			_ = w.Close()
			return b.Bytes()
		}, 8},
		{"PNG", func() []byte { // of no image, but the chunks add up
			b := []byte(pngMagic)
			for _, c := range []string{"IHDR0123456789abc", "IDAT" + string(text()), "IEND"} {
				b = binary.BigEndian.AppendUint32(b, uint32(len(c)-4))
				b = binary.BigEndian.AppendUint32(append(b, c...), crc32.ChecksumIEEE([]byte(c)))
			}
			return b
		}, 16},
	}
	for _, kind := range kinds {
		plain, read := 0, 0
		for range 12 {
			in := kind.make()
			z := writeNine(in, "ncompress")
			if _, err := readZ(t, z); err == nil {
				plain++
			}
			if got, outcome := readSingle(t, z); outcome == "" && bytes.Equal(got, in) {
				read++
			} else if outcome != fileformat.Corrupt || !bytes.HasPrefix(in, got) {
				t.Errorf("%s: %d of %d bytes, %q", kind.name, len(got), len(in), outcome)
			}
			in[len(in)-kind.harm] ^= 0x55
			if got, outcome := readSingle(t, writeNine(in, "ncompress")); outcome == "" && !bytes.Equal(got, in) || !bytes.HasPrefix(in, got) {
				t.Errorf("%s with a wrong checksum: %d bytes that it does not have", kind.name, len(got))
			}
		}
		t.Logf("%s: %d of 12 read, %d without the checksums", kind.name, read, plain)
		if read < 8 || read <= plain {
			t.Errorf("%s: %d of 12 read, %d without the checksums", kind.name, read, plain)
		}
	}
}

// TestNineBitsPlist: a lost bit in a tag leaves one reading that is a property
// list, one in a value leaves two.
func TestNineBitsPlist(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	words := strings.Fields("agent apple cache daemon dock finder helper label launch login path program root run window")
	plain, read := 0, 0
	for range 60 {
		in := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" " +
			"\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n"
		for i := range 8 + rng.Intn(20) {
			key, word := words[rng.Intn(len(words))], words[rng.Intn(len(words))]
			in += fmt.Sprintf("\t<key>%s%d</key>\n", key, i) + []string{"\t<string>" + word + "</string>\n", "\t<true/>\n",
				fmt.Sprintf("\t<integer>%d</integer>\n", rng.Intn(1e6)), "\t<array>\n\t\t<string>/" + word + "</string>\n\t</array>\n"}[rng.Intn(4)]
		}
		in += "</dict>\n</plist>\n"
		z := writeNine([]byte(in), "ncompress")
		if _, err := readZ(t, z); err == nil {
			plain++
		}
		if got, outcome := readSingle(t, z); outcome == "" && string(got) == in {
			read++
		} else if outcome != fileformat.Corrupt || !strings.HasPrefix(in, string(got)) {
			t.Errorf("%d of %d bytes, %q", len(got), len(in), outcome)
		}
	}
	t.Logf("%d of 60 read, %d without the decoder", read, plain)
	if read <= plain || read == 60 {
		t.Errorf("%d of 60 read, %d without the decoder", read, plain)
	}
}

// readSingle reads the one file of a .Z through a walk.
func readSingle(t *testing.T, z []byte) (got []byte, outcome fileformat.Kind) {
	t.Helper()
	a, ok := Open(bytes.NewReader(z), int64(len(z)), Options{Limits: &Limits{Members: 1 << 10, Bytes: 1 << 30}})
	if !ok || a.Format() != fileformat.Compress {
		t.Fatalf("opened as %v", a)
	}
	if _, err := a.Walk(func(it *Item) error {
		r, err := it.Open()
		if err != nil {
			return err
		}
		got, _ = io.ReadAll(r)
		outcome = it.Outcome
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return got, outcome
}
