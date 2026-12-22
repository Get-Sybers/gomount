package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Get-Sybers/gomount/fsx"
	"github.com/Get-Sybers/gopinfo/fileformat"
)

// The tree every generated fixture holds (testdata/gen.sh).
const (
	helloText = "hello from the archive\n"
	linkText  = "[InternetShortcut]\r\nURL=http://example.invalid/\r\n"
)

func longText() string {
	var b strings.Builder
	for i := range 1500 {
		fmt.Fprintf(&b, "line %d of a longer member\n", i)
	}
	return b.String()
}

// got is what a walk delivered for one member.
type got struct {
	m    Member
	body string
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if errors.Is(err, os.ErrNotExist) {
		f, gerr := os.Open(filepath.Join("testdata", name+".gz"))
		if gerr != nil {
			t.Fatal(err)
		}
		defer f.Close()
		zr, gerr := gzip.NewReader(f)
		if gerr != nil {
			t.Fatal(gerr)
		}
		b, err = io.ReadAll(zr)
	}
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func open(t *testing.T, data []byte, limits *Limits) *Archive {
	t.Helper()
	a, ok := Open(bytes.NewReader(data), int64(len(data)), Options{Name: "sample.bin", Limits: limits})
	if !ok {
		t.Fatalf("not recognised: % x", data[:min(16, len(data))])
	}
	return a
}

// walkAll reads every member through Content, the way a tar is made.
func walkAll(t *testing.T, a *Archive) ([]got, *Report) {
	t.Helper()
	var out []got
	rep, err := a.Walk(func(it *Item) error {
		g := got{}
		if it.Type == File && it.Readable() {
			n, r, err := it.Content()
			if r != nil {
				b, rerr := io.ReadAll(r)
				if rerr != nil || int64(len(b)) != n {
					t.Errorf("%s: Content gave %d of %d bytes: %v", it.Path, len(b), n, rerr)
				}
				g.body = string(b)
			} else if it.Outcome == "" {
				t.Errorf("%s: no content and no outcome: %v", it.Path, err)
			}
		}
		g.m = it.Member
		out = append(out, g)
		return nil
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	return out, rep
}

func bodies(gs []got) map[string]string {
	m := map[string]string{}
	for _, g := range gs {
		if g.m.Type == File {
			m[g.m.Path] = g.body
		}
	}
	return m
}

func wantClean(t *testing.T, rep *Report) {
	t.Helper()
	if rep.Count() != 0 {
		t.Errorf("problems: %v", rep.Problems)
	}
}

func wantOutcomes(t *testing.T, rep *Report, want map[Outcome]int) {
	t.Helper()
	if fmt.Sprint(rep.Outcomes) != fmt.Sprint(want) {
		t.Errorf("outcomes = %v, want %v (%v)", rep.Outcomes, want, rep.Problems)
	}
}

func TestFormats(t *testing.T) {
	tree := map[string]string{"/hello.txt": helloText, "/docs/link.url": linkText, "/docs/long.txt": longText()}
	upper := map[string]string{"/HELLO.TXT": helloText, "/DOCS/LINK.URL": linkText, "/DOCS/LONG.TXT": longText()}
	for _, tc := range []struct {
		file   string
		format Format
		want   map[string]string
	}{
		{"solid.7z", SevenZip, tree},
		{"tree.ppmd.7z", SevenZip, tree},
		{"tree.bzip2.zip", Zip, tree},
		{"tree.lzma.zip", Zip, tree},
		{"tree.xz.zip", Zip, tree},
		{"tree.deflate64.zip", Zip, tree},
		{"tree.ppmd.zip", Zip, tree},
		{"tree.tar.gz", TarGzip, tree},
		{"tree.tar.bz2", TarBzip2, tree},
		{"tree.tar.xz", TarXZ, tree},
		{"tree.tar.zst", TarZstd, tree},
		{"tree.tar.lz", TarLzip, tree},
		{"tree.tar.lzma", TarLZMA, tree},
		{"tree.tar.lz4", TarLZ4, tree},
		{"tree.tar.Z", TarZ, tree},
		{"tree.cab", CAB, tree},
		{"tree.stored.cab", CAB, tree},
		{"rockridge.iso", ISO9660, tree},
		{"joliet.iso", ISO9660, tree},
		{"plain.iso", ISO9660, upper},
		{"udf.iso", ISO9660, tree},
	} {
		t.Run(tc.file, func(t *testing.T) {
			a := open(t, fixture(t, tc.file), nil)
			if a.Format() != tc.format {
				t.Errorf("format = %s, want %s", a.Format(), tc.format)
			}
			gs, rep := walkAll(t, a)
			wantClean(t, rep)
			have := bodies(gs)
			for p, body := range tc.want {
				if have[p] != body {
					t.Errorf("%s: %d bytes %.40q, want %d", p, len(have[p]), have[p], len(body))
				}
			}
			if len(have) != len(tc.want) || rep.Files != len(tc.want) {
				t.Errorf("files = %d (report %d), want %d", len(have), rep.Files, len(tc.want))
			}
			mtime := time.Date(2026, 1, 2, 3, 4, 6, 0, time.UTC)
			for _, g := range gs {
				if g.m.Type == File && !g.m.Mtime.Equal(mtime) {
					t.Errorf("%s: mtime %v", g.m.Path, g.m.Mtime)
				}
			}
			// the path view agrees, member by member
			for p, body := range tc.want {
				if s := readPath(t, a.FS(), p); s != body {
					t.Errorf("FS.Open(%s) = %d bytes, want %d", p, len(s), len(body))
				}
				if e, err := a.FS().Stat(p); err != nil || e.Size != int64(len(body)) {
					t.Errorf("FS.Stat(%s) = %+v, %v", p, e, err)
				}
			}
		})
	}
}

func readPath(t *testing.T, fsys *FS, p string) string {
	t.Helper()
	rc, err := fsys.Open(p)
	if err != nil {
		t.Errorf("open %s: %v", p, err)
		return ""
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Errorf("read %s: %v", p, err)
	}
	return string(b)
}

func TestRARFixtures(t *testing.T) {
	for _, tc := range []struct {
		file     string
		format   Format
		files    int
		outcomes map[Outcome]int
	}{
		{"rar202-comment-nopsw.rar", RAR, 2, nil},
		{"rar15-comment.rar", RAR, 2, nil}, // one packed by 1.5's own method, one stored
		{"rar3-solid.rar", RAR, 2, nil},
		{"rar3-versions.rar", RAR, 3, nil},
		{"rar3-comment-psw.rar", RAR, 2, map[Outcome]int{Encrypted: 2}},
		{"rar3-comment-hpsw.rar", RAR, 0, map[Outcome]int{Encrypted: 1}},
		{"rar5-crc.rar", RAR5, 2, nil},
		{"rar5-solid.rar", RAR5, 2, nil},
		{"rar5-psw.rar", RAR5, 2, map[Outcome]int{Encrypted: 2}},
		{"rar5-vols.part3.rar", RAR5, 0, map[Outcome]int{Unsupported: 1}},
		{"rar5-hpsw.rar", RAR5, 0, map[Outcome]int{Encrypted: 1}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			a := open(t, fixture(t, tc.file), nil)
			if a.Format() != tc.format {
				t.Errorf("format = %s, want %s", a.Format(), tc.format)
			}
			gs, rep := walkAll(t, a)
			wantOutcomes(t, rep, tc.outcomes)
			if rep.Files != tc.files {
				t.Errorf("files = %d, want %d", rep.Files, tc.files)
			}
			for _, g := range gs {
				if g.m.Outcome == "" && g.m.Type == File && int64(len(g.body)) != g.m.Size {
					t.Errorf("%s: %d bytes of %d", g.m.Path, len(g.body), g.m.Size)
				}
			}
		})
	}
	gs, _ := walkAll(t, open(t, fixture(t, "rar202-comment-nopsw.rar"), nil))
	if b := bodies(gs); b["/FILE1.TXT"] != "file1\r\n" {
		t.Errorf("RAR 2.0 content = %q", b)
	}
	if want := time.Date(2010, 11, 3, 0, 27, 28, 0, time.UTC); !gs[0].m.Mtime.Equal(want) {
		t.Errorf("RAR 2.0 mtime = %v, want %v", gs[0].m.Mtime, want)
	}
}

func TestRARLinks(t *testing.T) {
	links := func(file string) map[string]Member {
		gs, rep := walkAll(t, open(t, fixture(t, file), nil))
		wantClean(t, rep)
		out := map[string]Member{}
		for _, g := range gs {
			if g.m.LinkTarget != "" {
				out[g.m.Path] = g.m
			}
		}
		return out
	}
	for p, m := range links("rar3-symlink-unix.rar") {
		if m.Type != Symlink {
			t.Errorf("%s: %+v", p, m)
		}
	}
	hl := links("rar5-hlink.rar")
	if len(hl) == 0 {
		t.Error("no hard link in rar5-hlink.rar")
	}
	for p, m := range hl {
		if m.Type != Hardlink || !strings.HasPrefix(m.LinkTarget, "/") {
			t.Errorf("%s: %+v", p, m)
		}
	}
}

func TestEncrypted(t *testing.T) {
	for file, files := range map[string]int{"encrypted.zip": 3, "encrypted.7z": 3, "encrypted-stored.7z": 3, "encrypted-names.7z": 0} {
		t.Run(file, func(t *testing.T) {
			gs, rep := walkAll(t, open(t, fixture(t, file), nil))
			wantOutcomes(t, rep, map[Outcome]int{Encrypted: max(files, 1)})
			if len(gs) != files {
				t.Errorf("%d members, want %d", len(gs), files)
			}
			for _, g := range gs {
				if g.body != "" || g.m.Size == 0 || g.m.Outcome != Encrypted {
					t.Errorf("%s: %+v", g.m.Path, g.m)
				}
			}
		})
	}
}

// TestTruncated cuts every format short, at several places: whatever is left
// must never pass for a clean archive.
func TestTruncated(t *testing.T) {
	for _, file := range []string{
		"solid.7z", "tree.ppmd.7z", "tree.bzip2.zip", "tree.lzma.zip", "tree.tar.gz", "tree.tar.bz2", "tree.tar.xz", "tree.tar.zst", "tree.tar.lz",
		"tree.deflate64.zip", "tree.ppmd.zip", "tree.tar.lzma", "tree.tar.lz4", "tree.tar.Z", "filters.xz", "lzx.cab", "quantum.cab", "rar15-solid.rar",
		"tree.cab", "tree.stored.cab", "rockridge.iso", "joliet.iso", "rar5-crc.rar", "rar3-solid.rar",
	} {
		t.Run(file, func(t *testing.T) {
			data := fixture(t, file)
			for _, percent := range []int{30, 60, 90} {
				cut := data[:len(data)*percent/100]
				a, ok := Open(bytes.NewReader(cut), int64(len(cut)), Options{})
				if !ok {
					continue // cut inside its magic: no archive any more
				}
				_, rep := walkAll(t, a)
				if rep.Outcomes[Truncated] == 0 {
					t.Errorf("cut at %d%%: outcomes %v (%v)", percent, rep.Outcomes, rep.Problems)
				}
			}
		})
	}
}

// TestCorrupt flips bytes everywhere: no crash, no hang, and content that
// differs from the original never goes unreported where the format carries a
// checksum over it.
func TestCorrupt(t *testing.T) {
	for _, file := range []string{
		"solid.7z", "tree.ppmd.7z", "tree.lzma.zip", "tree.tar.gz", "tree.tar.xz", "tree.tar.lz", "tree.cab", "rar5-crc.rar", "rar3-solid.rar", "joliet.iso",
		"tree.deflate64.zip", "tree.ppmd.zip", "tree.tar.lz4", "filters.xz", "rar15-solid.rar",
	} {
		t.Run(file, func(t *testing.T) {
			data := fixture(t, file)
			clean, _ := walkAll(t, open(t, data, nil))
			want := bodies(clean)
			step := max(len(data)/60, 1)
			for i := 0; i < len(data); i += step {
				bad := bytes.Clone(data)
				bad[i] ^= 0x55
				a, ok := Open(bytes.NewReader(bad), int64(len(bad)), Options{Limits: &Limits{Members: 1000, Bytes: 64 << 20, Depth: 2}})
				if !ok {
					continue
				}
				gs, rep := walkAll(t, a)
				if rep.Count() > 0 || a.Format() == ISO9660 {
					continue // reported; ISO 9660 has no checksum
				}
				for p, body := range bodies(gs) {
					if w, ok := want[p]; ok && w != body {
						t.Errorf("byte %d: %s changed and nothing was reported", i, p)
					}
				}
			}
		})
	}
}

// ---- built archives ----------------------------------------------------------

type file struct{ name, body string }

func zipOf(t *testing.T, files ...file) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, f := range files {
		w, err := zw.Create(f.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, f.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func tarOfFiles(t *testing.T, files ...file) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Size: int64(len(f.body)), Mode: 0o644, Format: tar.FormatPAX}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, f.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gzipOf(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Name = name
	if _, err := zw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// rar20 writes a RAR archive the way RAR 2.0 on Windows does, members stored:
// no end-of-archive block, DOS times, backslashes in names.
func rar20(files ...file) []byte {
	return rar20Archive(0x30, func(b string) []byte { return []byte(b) }, files...)
}

// rar20Archive writes the archive with each body packed by pack, under the
// method byte that says so (0x30 is stored).
func rar20Archive(method byte, pack func(string) []byte, files ...file) []byte {
	block := func(typ byte, flags uint16, fields, data []byte) []byte {
		h := []byte{typ}
		h = binary.LittleEndian.AppendUint16(h, flags)
		h = binary.LittleEndian.AppendUint16(h, uint16(7+len(fields)))
		h = append(h, fields...)
		out := binary.LittleEndian.AppendUint16(nil, uint16(crc32.ChecksumIEEE(h)))
		return append(append(out, h...), data...)
	}
	out := []byte("Rar!\x1a\x07\x00")
	out = append(out, block(0x73, 0, make([]byte, 6), nil)...)
	for _, f := range files {
		data := pack(f.body)
		h := binary.LittleEndian.AppendUint32(nil, uint32(len(data)))
		h = binary.LittleEndian.AppendUint32(h, uint32(len(f.body)))
		h = append(h, 2) // Windows
		h = binary.LittleEndian.AppendUint32(h, crc32.ChecksumIEEE([]byte(f.body)))
		h = binary.LittleEndian.AppendUint32(h, (2001-1980)<<25|2<<21|3<<16|4<<11|5<<5)
		h = append(h, 20, method)
		h = binary.LittleEndian.AppendUint16(h, uint16(len(f.name)))
		h = binary.LittleEndian.AppendUint32(h, 0x20)
		h = append(h, f.name...)
		out = append(out, block(0x74, 0x8000, h, data)...)
	}
	return out
}

func epub(t *testing.T) []byte {
	return zipOf(t, file{"mimetype", "application/epub+zip"}, file{"OEBPS/ch1.xhtml", "<p>one</p>"})
}

// TestRAR20Ebooks is the issue's sample: a RAR 2.0 made on Windows, holding
// an EPUB, a MOBI and a PDF beside shortcuts.
func TestRAR20Ebooks(t *testing.T) {
	data := rar20(file{`Books\a.epub`, string(epub(t))}, file{`Books\a.mobi`, "BOOKMOBI"}, file{`Books\a.pdf`, "%PDF-1.4"},
		file{"More books.url", linkText})
	gs, rep := walkAll(t, open(t, data, nil))
	wantClean(t, rep)
	b := bodies(gs)
	for p, want := range map[string]string{
		"/Books/a.epub": string(epub(t)), "/Books/a.epub!/OEBPS/ch1.xhtml": "<p>one</p>", "/Books/a.mobi": "BOOKMOBI",
		"/Books/a.pdf": "%PDF-1.4", "/More books.url": linkText,
	} {
		if b[p] != want {
			t.Errorf("%s = %.30q", p, b[p])
		}
	}
	for _, g := range gs {
		if g.m.StoredName != "" {
			t.Errorf("%s: a backslash is a separator, not an odd name (%q)", g.m.Path, g.m.StoredName)
		}
	}
}

// TestRAR20Packed reads members RAR 2.0's own method packed. unrar and unar
// extract the same archive to the same bytes.
func TestRAR20Packed(t *testing.T) {
	text := strings.Repeat("abab cccccccccccc 0123 ", 40) + "end\n"
	data := rar20Archive(0x33, packRAR20, file{`Books\a.epub`, string(epub(t))}, file{"text.txt", text})
	if p := os.Getenv("GOMOUNT_KEEP_RAR20"); p != "" { // for a look with other tools
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if len(packRAR20(text)) >= len(text) {
		t.Error("nothing was packed")
	}
	gs, rep := walkAll(t, open(t, data, nil))
	wantClean(t, rep)
	if b := bodies(gs); b["/text.txt"] != text || b["/Books/a.epub!/mimetype"] != "application/epub+zip" {
		t.Errorf("content = %.60q", b["/text.txt"])
	}
}

// packRAR20 packs body as one RAR 2.0 LZ block with fixed codes: nine bits a
// literal, four a match length from 3 to 10, two a distance from 1 to 4.
func packRAR20(body string) []byte {
	var out []byte
	free := 0
	put := func(v, n int) {
		for n--; n >= 0; n-- {
			if free == 0 {
				out, free = append(out, 0), 8
			}
			free--
			out[len(out)-1] |= byte(v>>n&1) << free
		}
	}
	put(0, 2) // no audio, no table kept
	level := map[int]int{}
	for sym := range 19 { // the code lengths' own code: eight symbols of three bits
		switch sym {
		case 0, 1, 2, 4, 9, 16, 17, 18:
			level[sym] = len(level)
			put(3, 4)
		default:
			put(0, 4)
		}
	}
	length := func(n, times int) {
		for range times {
			put(level[n], 3)
		}
	}
	zeros := func(n int) { length(18, 1); put(n-11, 7) }
	length(9, 1) // the literals
	for range 42 {
		length(16, 1)
		put(3, 2) // six more of the last
	}
	length(16, 1)
	put(0, 2) // three more
	zeros(14)
	length(4, 8) // the match lengths
	zeros(20)
	length(2, 4) // the distances
	zeros(44)
	length(1, 2) // the repeated lengths, unused
	zeros(26)
	for i := 0; i < len(body); {
		best, dist := 0, 0
		for d := 1; d <= min(4, i); d++ {
			n := 0
			for n < 10 && i+n < len(body) && body[i+n] == body[i+n-d] {
				n++
			}
			if n > best {
				best, dist = n, d
			}
		}
		if best < 3 {
			put(256+int(body[i]), 9) // canonical: the shorter codes come first
			i++
			continue
		}
		put(best-3, 4)
		put(dist-1, 2)
		i += best
	}
	return append(out, 0, 0, 0, 0)
}

func TestNested(t *testing.T) {
	inner := rar20(file{"payload.exe", "MZ payload"})
	data := zipOf(t, file{"in/a.rar", string(inner)}, file{"b.tar.gz", string(gzipOf(t, "", tarOfFiles(t, file{"c.zip", string(epub(t))})))},
		file{"notes.txt.gz", string(gzipOf(t, "", []byte("notes")))}, file{"last.txt", "last"})
	a := open(t, data, nil)
	gs, rep := walkAll(t, a)
	wantClean(t, rep)
	b := bodies(gs)
	for p, want := range map[string]string{
		"/in/a.rar": string(inner), "/in/a.rar!/payload.exe": "MZ payload",
		"/b.tar.gz!/c.zip!/OEBPS/ch1.xhtml": "<p>one</p>", "/notes.txt.gz!/notes.txt": "notes", "/last.txt": "last",
	} {
		if b[p] != want {
			t.Errorf("%s = %.30q, want %.30q", p, b[p], want)
		}
		if s := readPath(t, a.FS(), p); s != want {
			t.Errorf("FS.Open(%s) = %.30q", p, s)
		}
	}
	for _, g := range gs {
		switch g.m.Path {
		case "/in/a.rar":
			if g.m.Nested != RAR || g.m.Format != Zip || g.m.Nesting != nil {
				t.Errorf("%+v", g.m)
			}
		case "/b.tar.gz!/c.zip!/mimetype":
			if g.m.Format != Zip || fmt.Sprint(g.m.Nesting) != "[/b.tar.gz /b.tar.gz!/c.zip]" {
				t.Errorf("%+v", g.m)
			}
		}
	}
	want := "[{/in/a.rar rar 1} {/b.tar.gz tar.gz 1} {/b.tar.gz!/c.zip zip 2} {/notes.txt.gz gzip 1}]"
	if fmt.Sprint(rep.Nested) != want {
		t.Errorf("nested = %v\nwant %s", rep.Nested, want)
	}
}

// TestNestedProblems: what is wrong inside is told apart from what is wrong
// around it, and the siblings still read.
func TestNestedProblems(t *testing.T) {
	broken := zipOf(t, file{"x", strings.Repeat("x", 5000)})
	data := zipOf(t, file{"cut.zip", string(broken[:len(broken)-30])}, file{"locked.rar", string(fixture(t, "rar5-hpsw.rar"))}, file{"ok.txt", "ok"})
	gs, rep := walkAll(t, open(t, data, nil))
	wantOutcomes(t, rep, map[Outcome]int{Truncated: 1, Encrypted: 1})
	for i, want := range []string{"/cut.zip", "/locked.rar"} {
		if p := rep.Problems[i]; p.Path != want || !p.Archive {
			t.Errorf("problem %d = %+v", i, p)
		}
	}
	if bodies(gs)["/ok.txt"] != "ok" {
		t.Error("the sibling after them was lost")
	}
}

func TestLimits(t *testing.T) {
	many := make([]file, 20)
	for i := range many {
		many[i] = file{fmt.Sprintf("f%02d", i), "x"}
	}
	deep := []byte("core")
	for range 4 {
		deep = zipOf(t, file{"in.zip", string(deep)})
	}
	bomb := zipOf(t, file{"zeros", string(make([]byte, 8<<20))}, file{"after", "x"})
	for _, tc := range []struct {
		name    string
		data    []byte
		limits  Limits
		members int
		detail  string
	}{
		{"members", zipOf(t, many...), Limits{Members: 5, Bytes: 1 << 20, Depth: 1}, 5, "more than 5 members"},
		{"depth", deep, Limits{Members: 100, Bytes: 1 << 20, Depth: 2}, 3, "nested more than 2 deep"},
		{"bytes", bomb, Limits{Members: 100, Bytes: 1 << 20, Depth: 1}, 1, "bytes unpacked"},
		{"bytes of a tar.gz", gzipOf(t, "", tarOfFiles(t, file{"zeros", string(make([]byte, 8<<20))}, file{"after", "x"})), Limits{Members: 100, Bytes: 1 << 20, Depth: 1}, 1, "bytes unpacked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, rep := walkAll(t, open(t, tc.data, &tc.limits))
			wantOutcomes(t, rep, map[Outcome]int{Limit: 1})
			if rep.Members != tc.members || !strings.Contains(rep.Problems[0].Detail, tc.detail) {
				t.Errorf("members %d, problems %v", rep.Members, rep.Problems)
			}
			// a listing that skips the bytes is held to the same bound
			if _, err := open(t, tc.data, &tc.limits).Index(); err != nil {
				t.Error(err)
			}
		})
	}
	// at the limit is not over it
	_, rep := walkAll(t, open(t, zipOf(t, many...), &Limits{Members: 20, Bytes: 20, Depth: 0}))
	wantClean(t, rep)
}

func TestOddNames(t *testing.T) {
	data := tarOfFiles(t, file{"../../etc/passwd", "1"}, file{"/abs", "2"}, file{"./plain", "3"}, file{`win\dir\f`, "4"}, file{"twice", "5"}, file{"twice", "6"})
	gs, rep := walkAll(t, open(t, data, nil))
	wantClean(t, rep)
	want := []struct{ path, stored, body string }{
		{"/etc/passwd", "../../etc/passwd", "1"}, {"/abs", "/abs", "2"}, {"/plain", "", "3"}, {"/win/dir/f", "", "4"}, {"/twice", "", "5"}, {"/twice", "", "6"},
	}
	if len(gs) != len(want) {
		t.Fatalf("%d members, want %d", len(gs), len(want))
	}
	for i, w := range want {
		if g := gs[i]; g.m.Path != w.path || g.m.StoredName != w.stored || g.body != w.body {
			t.Errorf("member %d = %q %q %q, want %+v", i, g.m.Path, g.m.StoredName, g.body, w)
		}
	}
	if c, odd := cleanName("a.exe\x00.txt"); c != "a.exe%00.txt" || !odd {
		t.Errorf("NUL: %q %v", c, odd)
	}
	gs, _ = walkAll(t, open(t, zipOf(t, file{"..", "hidden"}), nil))
	if len(gs) != 1 || gs[0].m.Path != "/unnamed-0" || gs[0].m.StoredName != ".." || gs[0].body != "hidden" {
		t.Errorf("a file named .. = %+v", gs)
	}
}

// TestEPUB: a ZIP-based document opens on its own, whatever it is called.
func TestEPUB(t *testing.T) {
	a := open(t, epub(t), nil)
	gs, rep := walkAll(t, a)
	wantClean(t, rep)
	if b := bodies(gs); a.Format() != Zip || len(b) != 2 || b["/mimetype"] != "application/epub+zip" || b["/OEBPS/ch1.xhtml"] != "<p>one</p>" {
		t.Errorf("%s: %v", a.Format(), b)
	}
}

// TestCompressedFileFormats: a stream that holds no tar is one file, in every
// compression.
func TestCompressedFileFormats(t *testing.T) {
	for name, format := range map[string]Format{"long.txt.gz": Gzip, "long.txt.bz2": Bzip2, "long.txt.xz": XZ, "long.txt.zst": Zstd, "long.txt.lz": Lzip,
		"long.txt.lzma": LZMA, "long.txt.lz4": LZ4, "long.txt.Z": Compress} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		a, ok := Open(bytes.NewReader(data), int64(len(data)), Options{Name: name})
		if !ok || a.Format() != format {
			t.Fatalf("%s: not opened as %s", name, format)
		}
		gs, rep := walkAll(t, a)
		wantClean(t, rep)
		if len(gs) != 1 || gs[0].m.Path != "/long.txt" || gs[0].body != longText() {
			t.Errorf("%s: %d members", name, len(gs))
		}
	}
}

func TestCompressedFile(t *testing.T) {
	data := gzipOf(t, "report.txt", []byte("body"))
	gs, rep := walkAll(t, open(t, data, nil))
	wantClean(t, rep)
	if len(gs) != 1 || gs[0].m.Path != "/report.txt" || gs[0].body != "body" {
		t.Fatalf("%+v", gs)
	}
	a, _ := Open(bytes.NewReader(data), int64(len(data)), Options{})
	if e, err := a.FS().Stat("/report.txt"); err != nil || e.Size != 4 {
		t.Errorf("listing: %+v, %v", e, err)
	}
	// two members and zero padding are one file; anything else after it is not
	two := append(append(bytes.Clone(data), data...), make([]byte, 700)...)
	gs, rep = walkAll(t, open(t, two, nil))
	wantClean(t, rep)
	if gs[0].body != "bodybody" {
		t.Errorf("two members = %q", gs[0].body)
	}
	_, rep = walkAll(t, open(t, append(bytes.Clone(data), "appended"...), nil))
	wantOutcomes(t, rep, map[Outcome]int{Corrupt: 1})
	if n := contentName("a.TXT.gz"); n != "a.TXT" {
		t.Errorf("contentName = %q", n)
	}
}

// TestLargeMembers goes past what is held in memory: exact sizes for a stream
// of unknown length, and a nested archive on the spool.
func TestLargeMembers(t *testing.T) {
	big := bytes.Repeat([]byte("0123456789abcdef"), (memoryCap+5<<20)/16)
	gz := gzipOf(t, "big", big)
	count := func(a *Archive) (map[string]int64, *Report) {
		sizes := map[string]int64{}
		rep, err := a.Walk(func(it *Item) error {
			n, r, err := it.Content()
			if err != nil {
				return err
			}
			h := crc32.NewIEEE()
			c, err := io.Copy(h, r)
			if c != n {
				t.Errorf("%s: %d bytes behind a count of %d", it.Path, c, n)
			}
			if n == int64(len(big)) && h.Sum32() != crc32.ChecksumIEEE(big) {
				t.Errorf("%s: content differs", it.Path)
			}
			sizes[it.Path] = n
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return sizes, rep
	}
	sizes, rep := count(open(t, gz, nil))
	wantClean(t, rep)
	if sizes["/big"] != int64(len(big)) {
		t.Errorf("sizes = %v", sizes)
	}

	stored := func() []byte { // a zip too large to hold, inside a tar.gz
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		w, err := zw.CreateHeader(&zip.FileHeader{Name: "big", Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(big); err != nil {
			t.Fatal(err)
		}
		zw.Close()
		return gzipOf(t, "", tarOfFiles(t, file{"in.zip", b.String()}))
	}()
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	sizes, rep = count(open(t, stored, nil))
	wantClean(t, rep)
	if sizes["/in.zip!/big"] != int64(len(big)) {
		t.Errorf("sizes = %v", sizes)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("the spool was left behind: %v", left)
	}

	// a spool that cannot be written is gomount's failure, not the archive's
	was := spoolTemp
	defer func() { spoolTemp = was }()
	spoolTemp = func() (*os.File, error) { // open for reading only; hold unlinks it, so a file of the test's own
		p := filepath.Join(dir, "read-only")
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			return nil, err
		}
		return os.Open(p)
	}
	if _, err := open(t, stored, nil).Walk(func(*Item) error { return nil }); err == nil {
		t.Error("an unwritable spool went unreported")
	}
}

// TestCountingIsBounded: the walks that count members of undeclared length
// share one budget, so many of them cannot multiply the work. Past it a member
// gives what fits in memory and says so.
func TestCountingIsBounded(t *testing.T) {
	const size = memoryCap + 1<<20
	gz := string(gzipOf(t, "z", make([]byte, size)))
	a := open(t, zipOf(t, file{"1.gz", gz}, file{"2.gz", gz}, file{"3.gz", gz}), nil)
	var sizes []int64
	rep, err := a.Walk(func(it *Item) error {
		if it.Nesting == nil {
			return nil
		}
		if len(sizes) == 0 {
			it.w.counted.left = size + size/2
		}
		n, r, err := it.Content()
		if err != nil {
			return err
		}
		if got, _ := io.Copy(io.Discard, r); got != n {
			t.Errorf("%s: %d bytes behind a count of %d", it.Path, got, n)
		}
		sizes = append(sizes, n)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprint([]int64{size, memoryCap, memoryCap}); fmt.Sprint(sizes) != want {
		t.Errorf("sizes = %v, want %s", sizes, want)
	}
	if rep.Outcomes[Limit] == 0 || sizes[2] != memoryCap {
		t.Errorf("outcomes = %v", rep.Outcomes)
	}
}

// TestShortLargeMember: a large member that breaks off past its header keeps
// the declared count, zeros for what is missing, and says so.
func TestShortLargeMember(t *testing.T) {
	const size = memoryCap + 3<<20
	data := tarOfFiles(t, file{"big", strings.Repeat("x", size)})
	a := open(t, data[:memoryCap+1<<20], nil)
	gs, rep := walkAll(t, a)
	if rep.Outcomes[Truncated] == 0 {
		t.Errorf("outcomes = %v", rep.Outcomes)
	}
	if len(gs[0].body) != size || gs[0].body[size-1] != 0 || gs[0].body[memoryCap] != 'x' {
		t.Errorf("%d bytes", len(gs[0].body))
	}
}

func TestVisitorErrorEndsWalk(t *testing.T) {
	boom := errors.New("boom")
	n := 0
	_, err := open(t, zipOf(t, file{"a", "1"}, file{"b", "2"}), nil).Walk(func(*Item) error { n++; return boom })
	if !errors.Is(err, boom) || n != 1 {
		t.Errorf("err = %v after %d members", err, n)
	}
}

// TestISOHidesNothing: a file only the primary tree lists shows up beside the
// Joliet tree.
func TestISOHidesNothing(t *testing.T) {
	data := fixture(t, "joliet.iso")
	// unlist hello.txt from the Joliet root by turning its record into padding
	name := []byte{0, 'h', 0, 'e', 0, 'l', 0, 'l', 0, 'o', 0, '.', 0, 't', 0, 'x', 0, 't'}
	i := bytes.Index(data, name)
	if i < 0 {
		t.Fatal("no Joliet record")
	}
	copy(data[i:], []byte{0, 'd', 0, 'o', 0, 'c', 0, 's', 0, '2'})
	binary.LittleEndian.PutUint32(data[i-33+2:], 16) // its extent: the volume descriptor
	gs, _ := walkAll(t, open(t, data, nil))
	if bodies(gs)["/HELLO.TXT"] != helloText {
		t.Errorf("hidden: %v", len(gs))
	}
}

func TestRockRidge(t *testing.T) {
	gs, _ := walkAll(t, open(t, fixture(t, "rockridge.iso"), nil))
	for _, g := range gs {
		if g.m.Path == "/docs/hello-link" {
			if g.m.Type != Symlink || g.m.LinkTarget != "../hello.txt" {
				t.Errorf("%+v", g.m)
			}
			return
		}
	}
	t.Error("no symlink")
}

// TestCABStoredLZX decodes an LZX folder of one uncompressed block, built by
// hand.
func TestCABStoredLZX(t *testing.T) {
	body := []byte("lzx says hello!!")
	// one bit "no E8 translation", three bits block type 3, 24 bits size,
	// zeros to the 16-bit boundary; three repeat offsets; the bytes
	bits := uint32(3)<<28 | uint32(len(body))<<4
	var block []byte
	block = binary.LittleEndian.AppendUint16(block, uint16(bits>>16))
	block = binary.LittleEndian.AppendUint16(block, uint16(bits))
	for range 3 {
		block = binary.LittleEndian.AppendUint32(block, 1)
	}
	block = append(block, body...)
	gs, rep := walkAll(t, open(t, cabOf(0x0f03, block, len(body), "x.txt"), nil))
	wantClean(t, rep)
	if len(gs) != 1 || gs[0].body != string(body) {
		t.Errorf("%+v", gs)
	}
	for _, method := range []uint16{0x0e03, 0x0902, 0x0004} { // a window no format has, and no such method
		_, rep = walkAll(t, open(t, cabOf(method, block, len(body), "q.txt"), nil))
		wantOutcomes(t, rep, map[Outcome]int{Corrupt: 1})
	}
}

// cabOf writes a cabinet of one folder, one block and one file.
func cabOf(method uint16, block []byte, size int, name string) []byte {
	le := binary.LittleEndian
	files := uint32(36 + 8)
	data := files + 16 + uint32(len(name)) + 1
	b := []byte("MSCF")
	for _, v := range []uint32{0, data + 8 + uint32(len(block)), 0, files, 0} {
		b = le.AppendUint32(b, v)
	}
	b = append(b, 3, 1)
	for _, v := range []uint16{1, 1, 0, 0, 0} {
		b = le.AppendUint16(b, v)
	}
	b = le.AppendUint32(b, data)
	b = le.AppendUint16(b, 1)
	b = le.AppendUint16(b, method)
	b = le.AppendUint32(b, uint32(size))
	b = le.AppendUint32(b, 0)
	for _, v := range []uint16{0, 0x5c22, 0x1883, 0x20} {
		b = le.AppendUint16(b, v)
	}
	b = append(append(b, name...), 0)
	b = le.AppendUint32(b, 0)
	b = le.AppendUint16(b, uint16(len(block)))
	b = le.AppendUint16(b, uint16(size))
	b = append(b, block...)
	if pad := 512 - len(b); pad > 0 {
		b = append(b, make([]byte, pad)...)
	}
	return b
}

// TestSevenZipFalseCounts: a header may claim billions of members in a few
// bytes; nothing may be allocated on its word.
func TestSevenZipFalseCounts(t *testing.T) {
	huge := []byte{0xf0, 0xf0, 0xff, 0xff, 0xff}
	seven := func(header []byte) []byte {
		start := binary.LittleEndian.AppendUint64(nil, 0)
		start = binary.LittleEndian.AppendUint64(start, uint64(len(header)))
		start = binary.LittleEndian.AppendUint32(start, crc32.ChecksumIEEE(header))
		b := binary.LittleEndian.AppendUint32([]byte("7z\xbc\xaf\x27\x1c\x00\x04"), crc32.ChecksumIEEE(start))
		return append(append(b, start...), header...)
	}
	for name, header := range map[string][]byte{
		"files":        append(append([]byte{1, 5}, huge...), 0, 0),
		"pack streams": append(append([]byte{1, 4, 6, 0}, huge...), 0, 0),
		"folders":      append(append([]byte{1, 4, 7, 11}, huge...), 0, 0),
		"coder inputs": append(append([]byte{1, 4, 7, 11, 1, 0, 1, 0x11, 0}, huge...), 1, 0, 0, 0),
		"substreams":   append(append([]byte{1, 4, 7, 11, 1, 0, 1, 1, 0, 12, 5, 0, 8, 13}, huge...), 0, 0, 0),
		"properties":   append(append([]byte{1, 4, 7, 11, 1, 0, 1, 0x21, 0}, huge...), 0, 0),
	} {
		_, rep := walkAll(t, open(t, seven(header), nil))
		if fmt.Sprint(rep.Outcomes) != "map[corrupt:1]" || !strings.Contains(rep.Problems[0].Detail, "bad directory") {
			t.Errorf("%s: %v", name, rep.Problems)
		}
	}
}

func TestSniff(t *testing.T) {
	v7 := make([]byte, 1024)
	copy(v7, "old.txt")
	copy(v7[100:], "0000644\x000000000\x000000000\x0000000000000\x0000000000000\x00")
	var sum int
	for i := range 512 {
		if i >= 148 && i < 156 {
			sum += ' '
		} else {
			sum += int(v7[i])
		}
	}
	copy(v7[148:], fmt.Sprintf("%06o\x00 ", sum))
	for _, tc := range []struct {
		name string
		head []byte
		want Format
	}{
		{"a tar from before ustar", v7, Tar},
		{"an empty zip", append([]byte("PK\x05\x06"), make([]byte, 18)...), Zip},
		{"zeros", make([]byte, fileformat.SniffLen), ""},
		{"text", []byte("BZh is how bzip2 files start"), ""},
		{"an MBR", append(make([]byte, 510), 0x55, 0xaa), ""},
		{"nothing", nil, ""},
	} {
		if got := sniff(tc.head); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestFSWalkReportsProblems(t *testing.T) {
	a := open(t, fixture(t, "encrypted.zip"), nil)
	n := 0
	err := a.FS().Walk(func(fsx.Entry, func() (io.ReadCloser, error)) error { n++; return nil })
	if err == nil || n != 3 {
		t.Errorf("err = %v after %d entries", err, n)
	}
	if _, err := a.FS().Open("/hello.txt"); err == nil {
		rc, _ := a.FS().Open("/hello.txt")
		if _, err := io.ReadAll(rc); OutcomeOf(err) != Encrypted {
			t.Errorf("reading an encrypted member: %v", err)
		}
	}
	if _, err := open(t, fixture(t, "encrypted-names.7z"), nil).FS().ReadDir("/"); err == nil {
		t.Error("an archive with nothing readable lists as an empty directory")
	}
}
