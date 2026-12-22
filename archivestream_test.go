package main

// An ordinary archive through the verb surface: what identify and stream say
// about it, what they exit with, and that the path verbs read it as a volume.
// The formats themselves are the archive package's tests.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Get-Sybers/gomount/archive"
	"github.com/Get-Sybers/gopinfo/fileformat"
)

func archiveFixture(name string) string { return filepath.Join("archive", "testdata", name) }

type zipFile struct{ name, body string }

func zipBytes(t *testing.T, files ...zipFile) []byte {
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

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// mixedArchive holds a readable file, a RAR with an encrypted header, a RAR
// that reads, and a shortcut.
func mixedArchive(t *testing.T) string {
	t.Helper()
	rar := func(name string) string {
		b, err := os.ReadFile(archiveFixture(name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// the name says nothing: detection is by content
	return writeTemp(t, "sample.dat", zipBytes(t, zipFile{"readme.txt", "read me\n"}, zipFile{"in/locked.rar", rar("rar5-hpsw.rar")},
		zipFile{"in/open.rar", rar("rar5-crc.rar")}, zipFile{"free.url", "[InternetShortcut]\r\n"}))
}

func openArchive(t *testing.T, p string, l *archive.Limits) *archive.Archive {
	t.Helper()
	fsys, closer, err := openVolumeFSLimited(p, 0, "", l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closer() })
	a := archiveOf(fsys)
	if a == nil {
		t.Fatalf("%s did not open as an archive", p)
	}
	return a
}

func TestStreamArchiveTar(t *testing.T) {
	var out, errOut bytes.Buffer
	sum, err := streamArchive(&out, &errOut, openArchive(t, mixedArchive(t), nil), "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	tr := tar.NewReader(&out)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg || h.Mode != 0o400 {
			t.Errorf("%s: type %c mode %o", h.Name, h.Typeflag, h.Mode)
		}
		names = append(names, h.Name)
	}
	want := "[readme.txt in/locked.rar in/open.rar in/open.rar!/stest1.txt in/open.rar!/stest2.txt free.url]"
	if fmt.Sprint(names) != want {
		t.Errorf("names = %v\nwant    %s", names, want)
	}
	if sum.Files != 6 || sum.Errors != 1 || sum.Members != 6 || sum.Format != "zip" || sum.Outcomes[fileformat.Encrypted] != 1 {
		t.Errorf("summary = %+v", sum)
	}
	if !strings.Contains(errOut.String(), "/in/locked.rar: encrypted: ") {
		t.Errorf("stderr = %q", errOut.String())
	}
}

func TestStreamArchiveJSONL(t *testing.T) {
	rows := func(p, filter string) []map[string]any {
		var out, errOut bytes.Buffer
		if _, err := streamArchive(&out, &errOut, openArchive(t, p, nil), filter, true, false); err != nil {
			t.Fatal(err)
		}
		var recs []map[string]any
		dec := json.NewDecoder(&out)
		for dec.More() {
			var r map[string]any
			if err := dec.Decode(&r); err != nil {
				t.Fatal(err)
			}
			recs = append(recs, r)
		}
		return recs
	}
	recs := rows(mixedArchive(t), "")
	if len(recs) != 7 {
		t.Fatalf("%d rows: %v", len(recs), recs)
	}
	if r := recs[3]; r["path"] != "/in/open.rar!/stest1.txt" || r["format"] != "rar5" || fmt.Sprint(r["nesting"]) != "[/in/open.rar]" || r["size"] != 2048.0 {
		t.Errorf("nested member = %v", r)
	}
	if r := recs[6]; r["type"] != "archive" || r["path"] != "/in/locked.rar" || r["outcome"] != "encrypted" || r["format"] != "rar5" {
		t.Errorf("archive row = %v", r)
	}
	// a name is evidence without its bytes: encrypted members list in full
	for _, r := range rows(archiveFixture("encrypted.zip"), "*.url") {
		if r["path"] != "/docs/link.url" || r["size"] != 49.0 || r["outcome"] != "encrypted" {
			t.Errorf("encrypted member = %v", r)
		}
	}
	types := map[string]any{}
	for _, r := range rows(archiveFixture("rar5-hlink.rar"), "") {
		types[r["path"].(string)] = r["type"]
	}
	if types["/stest1.txt"] != nil || types["/stest2.txt"] != "hardlink" {
		t.Errorf("types = %v", types)
	}
}

func TestStreamArchiveAll(t *testing.T) {
	var out, errOut bytes.Buffer
	if _, err := streamArchive(&out, &errOut, openArchive(t, archiveFixture("rar3-symlink-unix.rar"), nil), "", false, true); err != nil {
		t.Fatal(err)
	}
	links := 0
	tr := tar.NewReader(&out)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeSymlink && h.Linkname != "" {
			links++
		}
	}
	if links != 2 {
		t.Errorf("%d symlinks in the tar, want 2", links)
	}
}

// TestStreamArchiveExit: 0 is a clean read, 2 one with something missing, and
// the summary says which kind.
func TestStreamArchiveExit(t *testing.T) {
	cut, err := os.ReadFile(archiveFixture("tree.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	many := writeTemp(t, "many.zip", zipBytes(t, zipFile{"a", "1"}, zipFile{"b", "2"}, zipFile{"c", "3"}))
	for _, tc := range []struct {
		args    []string
		code    int
		outcome string
	}{
		{[]string{archiveFixture("solid.7z")}, 0, ""},
		{[]string{archiveFixture("encrypted.7z")}, 2, "encrypted"},
		{[]string{archiveFixture("rar5-hpsw.rar")}, 2, "encrypted"},
		{[]string{writeTemp(t, "cut", cut[:len(cut)/2])}, 2, "truncated"},
		{[]string{"--max-members", "2", many}, 2, "limit"},
		{[]string{"--max-unpacked", "2", many}, 2, "limit"},
		{[]string{"--max-depth", "0", mixedArchive(t)}, 2, "limit"},
		{[]string{"--max-members", "0", many}, 1, ""},
	} {
		saved := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = w
		var code int
		captureStdout(t, func() { code = runStream(tc.args) })
		w.Close()
		os.Stderr = saved
		stderr, _ := io.ReadAll(r)
		if code != tc.code {
			t.Errorf("stream %v: exit %d, want %d (%s)", tc.args, code, tc.code, stderr)
		}
		lines := strings.Split(strings.TrimSpace(string(stderr)), "\n")
		if tc.code == 1 {
			continue
		}
		var sum struct{ Outcomes map[string]int }
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &sum); err != nil {
			t.Errorf("stream %v: last line %q: %v", tc.args, lines[len(lines)-1], err)
		}
		if tc.outcome == "" && sum.Outcomes != nil || tc.outcome != "" && sum.Outcomes[tc.outcome] == 0 {
			t.Errorf("stream %v: outcomes %v, want %q", tc.args, sum.Outcomes, tc.outcome)
		}
	}
}

func TestIdentifyArchive(t *testing.T) {
	doc, err := identifyImageFile(mixedArchive(t), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := doc.Archive
	if a == nil || a.Format != "zip" || a.Members != 6 || a.Files != 6 || len(a.Nested) != 2 || a.Outcomes[fileformat.Encrypted] != 1 {
		t.Fatalf("archive = %+v", a)
	}
	if n := a.Nested[1]; n.Path != "/in/open.rar" || n.Format != "rar5" || n.Members != 2 {
		t.Errorf("nested = %+v", n)
	}
	if len(a.Problems) != 1 || a.Problems[0].Path != "/in/locked.rar" || a.Problems[0].Outcome != "encrypted" {
		t.Errorf("problems = %+v", a.Problems)
	}
	if len(doc.Volumes) != 1 || doc.Volumes[0].FSType != "archive" || doc.Volumes[0].Source != "archive" || doc.Collection != nil {
		t.Errorf("volumes = %+v", doc.Volumes)
	}
	doc, err = identifyImageFile(archiveFixture("solid.7z"), false, nil)
	if err != nil || doc.Image.Format != "7z" || doc.Archive.Outcomes != nil || doc.Archive.Problems != nil {
		t.Errorf("a clean 7z = %+v %+v, %v", doc.Image, doc.Archive, err)
	}
	// a collection is not described as an ordinary archive as well
	if doc, err = identifyImageFile(writeCollection(t), false, nil); err != nil || doc.Archive != nil {
		t.Errorf("collection: archive = %+v, %v", doc.Archive, err)
	}
}

func TestPathVerbsOverArchive(t *testing.T) {
	fsys, closer, err := openVolumeFS(mixedArchive(t), 0, "")
	if err != nil {
		t.Fatal(err)
	}
	defer closer()
	var out bytes.Buffer
	if err := catFile(&out, fsys, "/readme.txt"); err != nil || out.String() != "read me\n" {
		t.Errorf("cat = %q, %v", out.String(), err)
	}
	out.Reset()
	if err := catFile(&out, fsys, "/in/open.rar!/stest1.txt"); err != nil || out.Len() != 2048 {
		t.Errorf("cat of a nested member: %d bytes, %v", out.Len(), err)
	}
	ents, err := fsys.ReadDir("/in")
	if err != nil || len(ents) != 3 { // open.rar beside open.rar!
		t.Errorf("ls /in = %v, %v", ents, err)
	}
	if _, err := fsys.Stat("/nope"); err == nil {
		t.Error("stat of nothing succeeded")
	}
}

func isoBytes(t *testing.T) []byte {
	t.Helper()
	f, err := os.Open(archiveFixture("rockridge.iso.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestISOBesideMedia: an ISO 9660 descriptor on a file with a volume of its
// own. A hybrid image is an archive with that volume after it; on a file far
// longer than the image it is what a stick was left with, and the volume wins.
func TestISOBesideMedia(t *testing.T) {
	iso := isoBytes(t)
	ext4 := readImage(t, "ext4")
	hybrid := func(at int) []byte {
		b := make([]byte, at+len(ext4))
		copy(b, iso)
		copy(b[at:], ext4)
		e := b[446:462] // one MBR entry
		e[4] = 0x83
		putLE32(e[8:], uint32(at/512))
		putLE32(e[12:], uint32(len(ext4)/512))
		b[510], b[511] = 0x55, 0xaa
		return b
	}
	near := (len(iso) + 1<<20) &^ (1<<20 - 1)
	for _, tc := range []struct {
		name string
		data []byte
		want string
	}{
		{"plain", iso, "[archive]"},
		{"hybrid", hybrid(near), "[archive ext4]"},
		{"left over", append(hybrid(near), make([]byte, isoSlack)...), "[ext4]"},
	} {
		vols, _, err := resolveVolumes(bytes.NewReader(tc.data), int64(len(tc.data)), archive.Options{})
		if err != nil {
			t.Fatal(err)
		}
		var types []string
		for i, v := range vols {
			if v.Index != i+1 {
				t.Errorf("%s: volume %d has index %d", tc.name, i+1, v.Index)
			}
			types = append(types, v.FSType)
		}
		if fmt.Sprint(types) != tc.want {
			t.Errorf("%s: %v, want %s", tc.name, types, tc.want)
		}
	}
}

func putLE32(b []byte, v uint32) {
	b[0], b[1], b[2], b[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
}

func readImage(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(fixturePath(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
