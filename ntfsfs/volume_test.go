package ntfsfs

import (
	"bytes"
	"errors"
	"io"
	iofs "io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	nt "github.com/Get-Sybers/gomount/internal/ntfstest"
)

func open(t testing.TB, volume []byte) *FS {
	t.Helper()
	fs, err := Open(bytes.NewReader(volume), 0)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// Every file of a volume is there under each of its names, whole, by a walk, by the listing
// of its folder and by its path.
func TestVolume(t *testing.T) {
	volume, files := nt.Volume()
	fs := open(t, volume)
	var walked []string
	links := map[string]string{}
	if err := fs.Walk(func(e Entry, open func() (io.ReadCloser, error)) error {
		walked = append(walked, e.Path)
		if e.LinkOf != "" {
			links[e.Path] = e.LinkOf
		}
		r, err := open()
		if err != nil {
			t.Errorf("%s: %v", e.Path, err)
			return nil
		}
		b, err := io.ReadAll(r)
		if want, ok := files[e.Path]; err != nil || !ok || string(b) != want || e.Size != int64(len(want)) {
			t.Errorf("%s: %d bytes %.30q, and its size is %d (%v), want %d bytes %.30q", e.Path, len(b), b, e.Size, err, len(want), want)
		}
		if gone := strings.Contains(e.Path, "gone") || strings.Contains(e.Path, "#90"); e.Deleted != gone {
			t.Errorf("%s: deleted is %v", e.Path, e.Deleted)
		}
		return nil
	}); err != nil {
		t.Errorf("walk: %v", err)
	}
	var want []string
	for p := range files {
		if !strings.HasSuffix(p, "/") {
			want = append(want, p)
		}
	}
	slices.Sort(walked)
	slices.Sort(want)
	if !slices.Equal(walked, want) {
		t.Errorf("walked\n%q, want\n%q", walked, want)
	}
	if !maps.Equal(links, map[string]string{"/many/other": "/Windows/hosts"}) {
		t.Errorf("links: %v", links)
	}

	for _, dir := range []string{"/", "/Windows", "many"} {
		list, err := fs.ReadDir(dir)
		if err != nil {
			t.Errorf("%s: %v", dir, err)
		}
		for _, e := range list {
			if e.IsDir {
				e.Path += "/"
			}
			if _, ok := files[e.Path]; !ok || e.Err != nil || !strings.HasSuffix(strings.TrimSuffix(e.Path, "/"), "/"+e.Name) {
				t.Errorf("%s has %q at %q (%v)", dir, e.Name, e.Path, e.Err)
			}
		}
	}
	for p, content := range files {
		if strings.HasSuffix(p, "/") {
			continue
		}
		e, err := fs.Stat(p)
		if err != nil || e.Path != p || e.Size != int64(len(content)) {
			t.Errorf("stat %s: %+v (%v)", p, e, err)
		}
		r, err := fs.Open(p)
		if err != nil {
			t.Errorf("open %s: %v", p, err)
			continue
		}
		if b, err := io.ReadAll(r); err != nil || string(b) != content {
			t.Errorf("open %s: %d bytes of %d (%v)", p, len(b), len(content), err)
		}
	}
}

func TestLookup(t *testing.T) {
	volume, _ := nt.Volume()
	fs := open(t, volume)
	for p, want := range map[string]string{
		"/WINDOWS/HOSTS": "/Windows/hosts", `windows\longna~1.txt`: "/Windows/Long name.txt", "TWIN.TXT": "/Twin.txt",
		"/many/../plain.txt": "/plain.txt", "/plain.txt:zone.identifier": "/plain.txt", "/many/FILE0.TXT": "/many/file0.txt",
	} {
		if e, err := fs.Stat(p); err != nil || e.Path != want {
			t.Errorf("%s is %q (%v), want %q", p, e.Path, err, want)
		}
	}
	for _, p := range []string{"/none", "/plain.txt/x", "/many/reused.txt", "/Windows/../../x"} {
		if e, err := fs.Stat(p); !errors.Is(err, iofs.ErrNotExist) {
			t.Errorf("%s is %+v (%v)", p, e, err)
		}
	}
	for _, name := range []string{"Zone.Identifier", "zone.identifier"} {
		r, err := fs.OpenStream("/plain.txt", name)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(r); err != nil || string(b) != "[ZoneTransfer]" {
			t.Errorf("%s: %q (%v)", name, b, err)
		}
	}
	if e, err := fs.Stat("/Windows/hosts"); err != nil || e.Links != 2 {
		t.Errorf("hosts has %d names (%v)", e.Links, err)
	}
}

// The number that a record says it has is up to whoever made it.
func TestRecordNumbers(t *testing.T) {
	volume, files := nt.Volume()
	for n := range 8 {
		volume[(4+n)*nt.Cluster+44] = 5 // the first 16 records, with all folders
	}
	delete(files, "/$MFT")
	seen := map[string]int64{}
	if err := open(t, volume).Walk(func(e Entry, _ func() (io.ReadCloser, error)) error {
		seen[e.Path] = e.MFTID
		return nil
	}); err != nil {
		t.Error(err)
	}
	for p := range files {
		if seen[p] == 0 && !strings.HasSuffix(p, "/") {
			t.Errorf("%s is missing", p)
		}
	}
	if seen["/plain.txt"] != 20 || seen["/many/other"] != 23 {
		t.Errorf("%v", seen)
	}
}

// What cannot be read is told, and costs nothing else.
func TestDamage(t *testing.T) {
	for _, tc := range []struct {
		what   string
		record int      // that is torn; 0 for none
		lost   []string // the files that are not there
		broken []string // those that are, with an error in their content
	}{
		{"nothing", 0, nil, nil},
		{"the record of a file", 20, []string{"/plain.txt"}, nil},
		{"the record of a file with two names", 23, []string{"/Windows/hosts", "/many/other"}, nil},
		{"the record with a piece of a file", 52, nil, []string{"/many/pieces.bin"}},
		{"the record with the first piece of a file", 40, nil, []string{"/many/pieces.bin"}},
		{"the record with a piece of an index", 31, []string{
			"/many/file4.txt", "/many/file5.txt", "/many/file6.txt", "/many/file7.txt", "/many/file0.txt#90", "/many/gone.txt",
		}, nil},
	} {
		volume, files := nt.Volume()
		if tc.record > 0 {
			nt.Tear(volume, tc.record)
			delete(files, "/$MFT")
		}
		fs := open(t, volume)
		got := map[string]bool{}
		var broken []string
		err := fs.Walk(func(e Entry, open func() (io.ReadCloser, error)) error {
			got[e.Path] = true
			b, err := read(open())
			if err != nil {
				broken = append(broken, e.Path)
			} else if want, ok := files[e.Path]; ok && string(b) != want {
				t.Errorf("%s: %s has %d bytes of %d, and no error", tc.what, e.Path, len(b), len(want))
			}
			return nil
		})
		if (err != nil) != (len(tc.lost) > 0) {
			t.Errorf("%s: the walk says %v", tc.what, err)
		}
		if !slices.Equal(broken, tc.broken) {
			t.Errorf("%s: errors in the content of %q, want %q", tc.what, broken, tc.broken)
		}
		for p := range files {
			if !strings.HasSuffix(p, "/") && got[p] == slices.Contains(tc.lost, p) {
				t.Errorf("%s: %s is there: %v", tc.what, p, got[p])
			}
		}
	}
}

// read reads a file to its end, or as much of it as a test has the time for.
func read(r io.ReadCloser, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(r, 1<<20))
}

// Records that go-ntfs does not survive: all files are there, and so is what the volume
// has of the one with the record.
func TestHostileRecords(t *testing.T) {
	for what, bad := range map[string][]byte{
		"a unit of 2^63 clusters":                 nt.NonResident(nt.Data, "", 0, 100, 63, nt.Runs(1, 1, 1, 2)),
		"a name in clusters, with a unit of 2^63": nt.NonResident(nt.FileName, "", 0, 100, 63, nt.Runs(1, 1, 1, 2)),
		"a list of one-byte entries":              nt.Resident(nt.AttributeList, "", bytes.Repeat([]byte{1, 0}, 200)),
		"a list larger than its room":             append(nt.Resident(nt.AttributeList, "", nil)[:16], 0, 1, 0, 0, 24, 0, 0, 0),
		"an index of 2^40 bytes":                  nt.NonResident(nt.IndexAllocation, "$I30", 0, 1<<40, 0, nt.Runs(4, 210)),
		"a run of -2^51 clusters, 1 before it": nt.NonResident(nt.AttributeList, "", 0, 100, 4, // and as many behind it as make the 16 of a unit
			[]byte{0x11, 1, 1, 0x08, 0, 0, 0, 0, 0, 0, 0xF8, 0xFF, 0x17, 15, 0, 0, 0, 0, 0, 8, 1, 0}),
	} {
		volume, files := nt.Volume()
		nt.Replace(volume, 22, bad)
		seen := 0
		if err := open(t, volume).Walk(func(e Entry, open func() (io.ReadCloser, error)) error {
			seen++
			if b, err := read(open()); err != nil && e.Path != "/twin.txt" || err == nil && len(b) != int(min(e.Size, 1<<20)) {
				t.Errorf("%s: %s has %d bytes of %d (%v)", what, e.Path, len(b), e.Size, err)
			}
			return nil
		}); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		if want := len(files) - 2; seen != want { // without the folders
			t.Errorf("%s: %d files of %d", what, seen, want)
		}
	}
}

// FuzzVolume: whatever is in the records of a volume, a walk over it ends. Every file has a
// path of its own, which leads to it and not out of its folder, and content of the size that
// is told, or an error.
func FuzzVolume(f *testing.F) {
	volume, _ := nt.Volume()
	parts := nt.Parts(volume)
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, changes []byte) {
		fs, err := Open(bytes.NewReader(nt.Patch(volume, changes, parts)), 0)
		if err != nil {
			return
		}
		seen := map[string]bool{}
		if err := fs.Walk(func(e Entry, open func() (io.ReadCloser, error)) error {
			for _, name := range strings.Split(e.Path, "/")[1:] {
				if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "\\:\x00") {
					t.Errorf("a file at %q", e.Path)
				}
			}
			if seen[e.Path] {
				t.Errorf("two files at %q", e.Path)
			}
			seen[e.Path] = true
			if at, err := fs.Stat(e.Path); err != nil || at.MFTID != e.MFTID || at.Path != e.Path {
				t.Errorf("%q of record %d leads to %q of record %d (%v)", e.Path, e.MFTID, at.Path, at.MFTID, err)
			}
			if b, err := read(open()); err == nil && int64(len(b)) != min(e.Size, 1<<20) {
				t.Errorf("%q has %d bytes of %d", e.Path, len(b), e.Size)
			}
			return nil
		}); len(seen) > 0 && err != nil && !errors.As(err, new(*WalkErrors)) {
			t.Errorf("walk: %v", err) // without the record of the root there is nothing to walk
		}
	})
}
