package archive

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// openIn opens a file of a directory the way gomount opens an image.
func openIn(t *testing.T, dir fstest.MapFS, name string) *Archive {
	t.Helper()
	f, ok := dir[name]
	if !ok {
		t.Fatalf("no %s", name)
	}
	a, ok := Open(bytes.NewReader(f.Data), int64(len(f.Data)), Options{Name: name, Dir: dir})
	if !ok {
		t.Fatalf("%s: not recognised", name)
	}
	return a
}

func dirOf(files map[string][]byte) fstest.MapFS {
	dir := fstest.MapFS{"unrelated.txt": {Data: []byte("x")}, "sub": {Mode: fs.ModeDir}}
	for n, b := range files {
		dir[n] = &fstest.MapFile{Data: b}
	}
	return dir
}

// checkSet opens the set from each of its parts, then with each part missing.
func checkSet(t *testing.T, names []string, files map[string][]byte, want map[string]string) {
	t.Helper()
	for _, from := range names {
		a := openIn(t, dirOf(files), from)
		gs, rep := walkAll(t, a)
		wantClean(t, rep)
		have := bodies(gs)
		for p, body := range want {
			if have[p] != body {
				t.Errorf("from %s: %s has %d bytes, want %d", from, p, len(have[p]), len(body))
			}
		}
		if len(have) != len(want) {
			t.Errorf("from %s: %d files, want %d", from, len(have), len(want))
		}
		if !slices.Equal(rep.Volumes, names) {
			t.Errorf("from %s: volumes %q, want %q", from, rep.Volumes, names)
		}
		for _, gone := range names {
			if gone == from {
				continue
			}
			dir := dirOf(files)
			delete(dir, gone)
			_, rep := walkAll(t, openIn(t, dir, from))
			if rep.Outcomes[fileformat.Truncated] == 0 || rep.Outcomes[fileformat.Truncated] != rep.Count() {
				t.Errorf("from %s without %s: outcomes %v (%v)", from, gone, rep.Outcomes, rep.Problems)
			} else if !strings.Contains(fmt.Sprint(rep.Problems), "goes on in "+gone) {
				t.Errorf("from %s without %s: %v", from, gone, rep.Problems)
			}
		}
	}
	// inside another archive the parts are not put together, and that is said
	var parts []file
	for _, n := range names {
		parts = append(parts, file{n, string(files[n])})
	}
	_, rep := walkAll(t, open(t, tarOfFiles(t, parts...), nil))
	if rep.Outcomes[fileformat.Unsupported] == 0 {
		t.Errorf("in a tar: outcomes %v (%v)", rep.Outcomes, rep.Problems)
	}
}

func TestRARVolumes(t *testing.T) {
	for _, names := range [][]string{
		{"rar3-vols.part1.rar", "rar3-vols.part2.rar", "rar3-vols.part3.rar"},
		{"rar3-old.rar", "rar3-old.r00", "rar3-old.r01"},
		{"rar5-vols.part1.rar", "rar5-vols.part2.rar", "rar5-vols.part3.rar"},
	} {
		t.Run(names[0], func(t *testing.T) {
			files := map[string][]byte{}
			for _, n := range names {
				files[n] = fixture(t, n)
			}
			gs, _ := walkAll(t, openIn(t, dirOf(files), names[0]))
			want := bodies(gs)
			if len(want["/vols/bigfile.txt"]) != 205000 || len(want["/vols/smallfile.txt"]) != 2050 {
				t.Fatalf("%d and %d bytes", len(want["/vols/bigfile.txt"]), len(want["/vols/smallfile.txt"]))
			}
			checkSet(t, names, files, want)
		})
	}
	// names match whatever their case
	files := map[string][]byte{"A.RAR": fixture(t, "rar3-old.rar"), "a.R00": fixture(t, "rar3-old.r00"), "A.r01": fixture(t, "rar3-old.r01")}
	_, rep := walkAll(t, openIn(t, dirOf(files), "a.R00"))
	wantClean(t, rep)
}

func TestVolumeNames(t *testing.T) {
	for name, want := range map[string]string{"x.rar": "x.r00", "x.r00": "x.r01", "x.r09": "x.r10", "x.r99": "x.s00", "a.b.R41": "a.b.R42"} {
		if got := nextOldVolume(name); got != want {
			t.Errorf("after %s: %s, want %s", name, got, want)
		}
	}
	n := newNeighbours(dirOf(map[string][]byte{"y.part01.rar": nil, "y.exe": nil, "w.part1.rar": nil}))
	for name, want := range map[string]string{"y.part07.rar": "y.part01.rar", "y.r03": "y.exe", "w.part002.rar": "w.part1.rar"} {
		if got, err := n.firstVolume(name, strings.Contains(name, "part")); err != nil || got != want {
			t.Errorf("first of %s: %s, %v, want %s", name, got, err, want)
		}
	}
}

// ---- RAR 1.5 ------------------------------------------------------------------

func sumOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

const rar15Sum = "204d2fb966c01ce1e4bb0cae78e56d96d4f7b5cc957f0f7cd93ba3460f5ac6c3"

func TestRAR15(t *testing.T) {
	gs, rep := walkAll(t, open(t, fixture(t, "rar15-comment.rar"), nil))
	wantClean(t, rep)
	if b := bodies(gs); b["/FILE1.TXT"] != "foooo\r\n" || b["/FILE2.TXT"] != "baaaar\r\n" {
		t.Errorf("%q", b)
	}

	data := fixture(t, "rar15-solid.rar")
	gs, rep = walkAll(t, open(t, data, nil))
	wantClean(t, rep)
	all := ""
	for _, g := range gs {
		all += g.body
	}
	if len(gs) != 4 || sumOf(all) != rar15Sum {
		t.Errorf("%d members, %d bytes, sum %s", len(gs), len(all), sumOf(all))
	}
	// one alone, reached over the ones before it, and then an earlier one
	fsys := open(t, data, nil).FS()
	for _, i := range []int{2, 1, 3} {
		if readPath(t, fsys, gs[i].m.Path) != gs[i].body {
			t.Errorf("%s differs on its own", gs[i].m.Path)
		}
	}
}

// TestRAR15Volumes cuts the solid archive into volumes, in the old way: the
// member goes on under a header of its own in each.
func TestRAR15Volumes(t *testing.T) {
	le := binary.LittleEndian
	src := fixture(t, "rar15-solid.rar")
	whole, _ := walkAll(t, open(t, src, nil))
	header := func(kind byte, flags uint16, rest []byte) []byte {
		h := le.AppendUint16([]byte{kind}, flags)
		h = append(le.AppendUint16(h, uint16(7+len(rest))), rest...)
		return append(le.AppendUint16(nil, uint16(crc32.ChecksumIEEE(h))), h...)
	}
	const room = 4000
	var vols [][]byte
	var v []byte
	start := func() { v = append([]byte("Rar!\x1a\x07\x00"), header(0x73, 0x0009, make([]byte, 6))...) }
	start()
	for off := 20; off < len(src); {
		size := int(le.Uint16(src[off+5:]))
		h, packed := src[off:off+size], int(le.Uint32(src[off+7:]))
		d := src[off+size : off+size+packed]
		off += size + packed
		before := uint16(0)
		for {
			n := min(len(d), room-len(v))
			flags := le.Uint16(h[3:]) | before
			if n < len(d) {
				flags |= 0x2
			}
			rest := bytes.Clone(h[7:])
			le.PutUint32(rest, uint32(n))
			v = append(append(v, header(0x74, flags, rest)...), d[:n]...)
			if d = d[n:]; len(d) == 0 {
				break
			}
			vols = append(vols, v)
			start()
			before = 0x1
		}
	}
	vols = append(vols, v)
	files := map[string][]byte{}
	var names []string
	for i, b := range vols {
		n := "old.rar"
		if i > 0 {
			n = fmt.Sprintf("old.r%02d", i-1)
		}
		names, files[n] = append(names, n), b
	}
	if len(names) != 3 {
		t.Fatalf("%d volumes", len(names))
	}
	checkSet(t, names, files, bodies(whole))
}

// ---- split zip ------------------------------------------------------------------

// splitZip cuts a zip into parts of n bytes, the way zip -s does.
func splitZip(data []byte, n int) map[string][]byte {
	le := binary.LittleEndian
	data = append([]byte("PK\x07\x08"), data...)
	end := len(data) - zipEndLen
	dir := int(le.Uint32(data[end+16:])) + 4
	for at := dir; at < end; at += 46 + int(le.Uint16(data[at+28:])) + int(le.Uint16(data[at+30:])) + int(le.Uint16(data[at+32:])) {
		off := int(le.Uint32(data[at+42:])) + 4
		le.PutUint16(data[at+34:], uint16(off/n))
		le.PutUint32(data[at+42:], uint32(off%n))
	}
	last := (len(data) - 1) / n
	le.PutUint16(data[end+4:], uint16(last))
	le.PutUint16(data[end+6:], uint16(dir/n))
	le.PutUint32(data[end+16:], uint32(dir%n))
	out := map[string][]byte{}
	for i := range last {
		out[fmt.Sprintf("set.z%02d", i+1)] = data[i*n : (i+1)*n]
	}
	out["set.zip"] = data[last*n:]
	return out
}

func TestSplitZip(t *testing.T) {
	want := map[string]string{"/a.txt": "one", "/long.txt": longText(), "/z.txt": "the last"}
	data := zipOf(t, file{"a.txt", "one"}, file{"long.txt", longText()}, file{"z.txt", "the last"})
	for _, parts := range []int{2, 3, 4, 12} {
		t.Run(fmt.Sprint(parts), func(t *testing.T) {
			files := splitZip(data, (len(data)+4)/parts+1)
			var names []string
			for i := 1; i < parts; i++ {
				names = append(names, fmt.Sprintf("set.z%02d", i))
			}
			names = append(names, "set.zip")
			for _, n := range names { // whichever part it is opened by
				gs, rep := walkAll(t, openIn(t, dirOf(files), n))
				wantClean(t, rep)
				if got := bodies(gs); fmt.Sprint(got) != fmt.Sprint(want) {
					t.Errorf("from %s: %d files", n, len(got))
				}
				if !slices.Equal(rep.Volumes, names) {
					t.Errorf("volumes %q", rep.Volumes)
				}
			}
			for _, gone := range names[:parts-1] {
				dir := dirOf(files)
				delete(dir, gone)
				_, rep := walkAll(t, openIn(t, dir, "set.zip"))
				if rep.Outcomes[fileformat.Truncated] == 0 || !strings.Contains(fmt.Sprint(rep.Problems), gone) {
					t.Errorf("without %s: %v (%v)", gone, rep.Outcomes, rep.Problems)
				}
			}
		})
	}
	files := splitZip(data, len(data)/2)
	if _, rep := walkAll(t, open(t, files["set.z01"], nil)); rep.Outcomes[fileformat.Unsupported] != 1 {
		t.Errorf("one part alone: %v", rep.Outcomes)
	}
}

// ---- cabinets -------------------------------------------------------------------

const cabSum = 68537 // bytes in each of the two

func TestCABCodecs(t *testing.T) {
	for name, want := range map[string]string{
		"lzx.cab":     "8ab33fcd5089e98836bbd44a8e985d1cd2ff8750b2f6d52386a70ab5f3c6ae3f",
		"quantum.cab": "c05f7504d27ee2f6ea2b5acf48563a5a26024dde658af0c2e8cd43698f887b8c",
	} {
		gs, rep := walkAll(t, open(t, fixture(t, name), nil))
		wantClean(t, rep)
		if len(gs) != 1 || len(gs[0].body) != cabSum || sumOf(gs[0].body) != want {
			t.Errorf("%s: %d members, %d bytes, sum %s", name, len(gs), len(gs[0].body), sumOf(gs[0].body))
		}
	}
}

// cabSetOf spreads one MSZIP folder over cabinets of about room bytes of
// data each, blocks cut where the room ends.
func cabSetOf(t *testing.T, room int, files ...file) map[string][]byte {
	t.Helper()
	le := binary.LittleEndian
	all := ""
	for _, f := range files {
		all += f.body
	}
	type chunk struct {
		data []byte
		size int // unpacked; 0 when the block goes on
	}
	cabs := [][]chunk{nil}
	starts := []int{0} // the folder's offset each cabinet begins at
	left := room
	var dict []byte
	for off := 0; off < len(all); off += cabBlock {
		plain := []byte(all[off:min(off+cabBlock, len(all))])
		var buf bytes.Buffer
		buf.WriteString("CK")
		w, err := flate.NewWriterDict(&buf, 9, dict)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(plain)
		_ = w.Close()
		dict = plain
		d := buf.Bytes()
		for {
			n := min(left, len(d))
			c := chunk{d[:n], 0}
			if n == len(d) {
				c.size = len(plain)
			}
			cabs[len(cabs)-1] = append(cabs[len(cabs)-1], c)
			left -= n
			if d = d[n:]; len(d) == 0 {
				break
			}
			cabs, starts, left = append(cabs, nil), append(starts, off), room
		}
	}
	starts = append(starts, len(all)+1)
	name := func(i int) string { return fmt.Sprintf("disk%d.cab", i+1) }
	out := map[string][]byte{}
	for i, chunks := range cabs {
		var head, dir, data []byte
		flags := uint16(0)
		if i > 0 {
			flags |= cabHasPrev
			head = append(head, name(i-1)+"\x00Disk\x00"...)
		}
		if i < len(cabs)-1 {
			flags |= cabHasNext
			head = append(head, name(i+1)+"\x00Disk\x00"...)
		}
		count, off := 0, 0
		for _, f := range files {
			from, to := off, off+len(f.body)
			off = to
			// a block cut in two belongs to both cabinets
			prev := i > 0 && from < starts[i]+cabBlock && to > starts[i]
			next := i < len(cabs)-1 && to > starts[i+1]
			first := 0
			for first+1 < len(cabs) && from >= starts[first+1]+cabBlock {
				first++
			}
			if first > i || to <= starts[i] && i > first {
				continue
			}
			folder := uint16(0)
			switch {
			case i > first && next:
				folder = cabBoth
			case i > first:
				folder = cabFromPrev
			case next:
				folder = cabToNext
			}
			_ = prev
			dir = le.AppendUint32(dir, uint32(len(f.body)))
			dir = le.AppendUint32(dir, uint32(from))
			for _, x := range []uint16{folder, 0x5c22, 0x1883, 0x20} {
				dir = le.AppendUint16(dir, x)
			}
			dir = append(append(dir, f.name...), 0)
			count++
		}
		for _, c := range chunks {
			h := le.AppendUint16(nil, uint16(len(c.data)))
			h = le.AppendUint16(h, uint16(c.size))
			data = le.AppendUint32(data, cabChecksum(h, cabChecksum(c.data, 0)))
			data = append(append(data, h...), c.data...)
		}
		at := 36 + len(head) + 8
		b := []byte("MSCF")
		for _, x := range []int{0, at + len(dir) + len(data), 0, at, 0} {
			b = le.AppendUint32(b, uint32(x))
		}
		b = append(b, 3, 1)
		for _, x := range []uint16{1, uint16(count), flags, 77, uint16(i)} {
			b = le.AppendUint16(b, x)
		}
		b = append(b, head...)
		b = le.AppendUint32(b, uint32(at+len(dir)))
		b = le.AppendUint16(b, uint16(len(chunks)))
		b = le.AppendUint16(b, 1)
		out[name(i)] = append(append(b, dir...), data...)
	}
	return out
}

func TestCABSet(t *testing.T) {
	long := longText() + strings.ToUpper(longText()) + longText()
	files := cabSetOf(t, 4000, file{"first.txt", "at the start"}, file{"long.txt", long}, file{"last.txt", "at the end"})
	names := make([]string, len(files))
	for i := range names {
		names[i] = fmt.Sprintf("disk%d.cab", i+1)
	}
	if len(names) < 3 {
		t.Fatalf("%d cabinets", len(names))
	}
	checkSet(t, names, files, map[string]string{"/first.txt": "at the start", "/long.txt": long, "/last.txt": "at the end"})

	// a cabinet of another set under the right name is none of this one
	other := bytes.Clone(files["disk2.cab"])
	other[32]++
	files["disk2.cab"] = other
	_, rep := walkAll(t, openIn(t, dirOf(files), "disk1.cab"))
	if rep.Outcomes[fileformat.Truncated] == 0 {
		t.Errorf("a foreign cabinet: %v", rep.Outcomes)
	}
	// and one that names itself ends
	loop := bytes.Clone(files["disk1.cab"])
	copy(loop[36:], "disk1.cab")
	_, rep = walkAll(t, openIn(t, dirOf(map[string][]byte{"disk1.cab": loop}), "disk1.cab"))
	if rep.Count() == 0 {
		t.Error("a circle passed for clean")
	}
}

// ---- streams ----------------------------------------------------------------------

// TestXZFilters reads eight streams of the same bytes, one behind each filter
// xz has.
func TestXZFilters(t *testing.T) {
	data := fixture(t, "filters.xz")
	gs, rep := walkAll(t, open(t, data, nil))
	wantClean(t, rep)
	if got := sumOf(gs[0].body); len(gs[0].body) != 12800 || got != "608f195d20311899b31bbceedb00b0a33968299b93987a27d7fef259d368d210" {
		t.Errorf("%d bytes, sum %s", len(gs[0].body), got)
	}
	// small reads leave a filter's look-ahead in many places
	d, err := openXZ(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	for n := 1; ; n = n%23 + 1 {
		b := make([]byte, n)
		got, err := d.Read(b)
		out = append(out, b[:got]...)
		if err != nil {
			if !isEOF(err) {
				t.Error(err)
			}
			break
		}
	}
	if string(out) != gs[0].body {
		t.Errorf("%d bytes in small reads", len(out))
	}
}

// ---- the issue's list ---------------------------------------------------------------

// TestFilePatterns opens a file for every name the issue lists. The name
// never decides: an unhelpful one opens the same.
func TestFilePatterns(t *testing.T) {
	covered := map[string]bool{}
	patterns := []string{"*.rar", "*.r[0-9][0-9]", "*.7z", "*.zip", "*.epub", "*.cbz", "*.cbr", "*.tar", "*.tgz", "*.tar.*", "*.gz", "*.bz2",
		"*.xz", "*.zst", "*.lz", "*.iso", "*.cab", "*.jar", "*.docx", "*.odt"}
	plainTar := tarOfFiles(t, file{"a.txt", "a"})
	files := map[string][]byte{
		"a.rar": fixture(t, "rar3-solid.rar"), "a.7z": fixture(t, "solid.7z"), "a.zip": zipOf(t, file{"a", "a"}), "a.epub": epub(t),
		"a.cbz": zipOf(t, file{"01.jpg", "a"}), "a.cbr": fixture(t, "rar5-solid.rar"), "a.tar": plainTar, "a.tgz": gzipOf(t, "", plainTar),
		"a.tar.gz": fixture(t, "tree.tar.gz"), "a.tar.bz2": fixture(t, "tree.tar.bz2"), "a.tar.xz": fixture(t, "tree.tar.xz"),
		"a.tar.zst": fixture(t, "tree.tar.zst"), "a.tar.lz": fixture(t, "tree.tar.lz"), "a.tar.Z": fixture(t, "tree.tar.Z"),
		"a.tar.lz4": fixture(t, "tree.tar.lz4"), "a.tar.lzma": fixture(t, "tree.tar.lzma"),
		"a.gz": gzipOf(t, "", []byte("a")), "a.bz2": fixture(t, "long.txt.bz2"), "a.xz": fixture(t, "long.txt.xz"), "a.zst": fixture(t, "long.txt.zst"),
		"a.lz": fixture(t, "long.txt.lz"), "a.iso": fixture(t, "udf.iso"), "a.cab": fixture(t, "tree.cab"),
		"a.jar": zipOf(t, file{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n"}), "a.docx": zipOf(t, file{"[Content_Types].xml", "<Types/>"}),
		"a.odt": zipOf(t, file{"mimetype", "application/vnd.oasis.opendocument.text"}),
		"b.rar": fixture(t, "rar3-old.rar"), "b.r00": fixture(t, "rar3-old.r00"), "b.r01": fixture(t, "rar3-old.r01"),
	}
	dir := dirOf(files)
	for name := range files {
		for _, p := range patterns {
			if ok, err := path.Match(p, name); err != nil {
				t.Fatal(err)
			} else if ok {
				covered[p] = true
			}
		}
		gs, rep := walkAll(t, openIn(t, dir, name))
		if len(gs) == 0 || rep.Count() != 0 {
			t.Errorf("%s: %d members, %v", name, len(gs), rep.Problems)
		}
		if strings.HasPrefix(name, "b.") {
			continue // a set goes by its names
		}
		dir["nameless"] = dir[name]
		if gs, rep := walkAll(t, openIn(t, dir, "nameless")); len(gs) == 0 || rep.Count() != 0 {
			t.Errorf("%s under another name: %d members, %v", name, len(gs), rep.Problems)
		}
	}
	for _, p := range patterns {
		if !covered[p] {
			t.Errorf("no sample for %s", p)
		}
	}
}
