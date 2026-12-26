package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	nt "github.com/Get-Sybers/gomount/internal/ntfstest"
)

// The verbs over an NTFS volume with names and pieces of every kind, which needs no mkntfs.
func ntfsImage(t *testing.T, torn ...int) (image string, fsys volumeFS, files map[string]string) {
	t.Helper()
	volume, files := nt.Volume()
	for _, record := range torn {
		nt.Tear(volume, record)
	}
	image = filepath.Join(t.TempDir(), "disk.raw")
	if err := os.WriteFile(image, volume, 0o600); err != nil {
		t.Fatal(err)
	}
	fsys, closer, err := openVolumeFS(image, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closer() })
	return image, fsys, files
}

func TestStreamHardLinks(t *testing.T) {
	_, fsys, files := ntfsImage(t)
	for filter, want := range map[string]struct {
		content, link string // paths of the file with two names
		files, links  int
	}{
		"":        {"Windows/hosts", "many/other", len(files) - 3, 1}, // less two folders and the link
		"other":   {"many/other", "", 1, 0},                           // the first name was not asked for
		"*/[ho]*": {"Windows/hosts", "many/other", 1, 1},
	} {
		var out, rows, log bytes.Buffer
		sum, err := streamVolume(&out, &log, fsys, filter, false, false)
		if err != nil || sum.Files != want.files || sum.Links != want.links || sum.Errors != 0 {
			t.Errorf("%q: %+v (%v) %s", filter, sum, err, log.String())
		}
		links := map[string]string{}
		for r := tar.NewReader(&out); ; {
			h, err := r.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if h.Typeflag == tar.TypeLink {
				links[h.Name] = h.Linkname
				continue
			}
			if b, err := io.ReadAll(r); err != nil || string(b) != files["/"+h.Name] {
				t.Errorf("%q: %s has %d bytes of %d (%v)", filter, h.Name, len(b), len(files["/"+h.Name]), err)
			}
			if h.Name == want.content {
				links[h.Name] = ""
			}
		}
		if _, ok := links[want.content]; !ok || links[want.link] != "" && links[want.link] != want.content || len(links) != 1+want.links {
			t.Errorf("%q: links are %v", filter, links)
		}

		if again, err := streamVolume(&rows, &log, fsys, filter, true, false); err != nil || !reflect.DeepEqual(again, sum) {
			t.Errorf("%q: the rows have %+v (%v), the tar %+v", filter, again, err, sum)
		}
		for d := json.NewDecoder(&rows); d.More(); {
			var r streamRecord
			if err := d.Decode(&r); err != nil {
				t.Fatal(err)
			}
			at := ""
			if r.Path == "/"+want.link {
				at = "/" + want.content
			}
			if r.LinkOf != at {
				t.Errorf("%q: %s is a link of %q, want %q", filter, r.Path, r.LinkOf, at)
			}
		}
	}
}

// A file that cannot be read to its end has zeros for the rest, and an error, and the files
// behind it are whole.
func TestStreamBrokenFile(t *testing.T) {
	_, fsys, files := ntfsImage(t, 52)
	var out, log bytes.Buffer
	sum, err := streamVolume(&out, &log, fsys, "*/*", false, false)
	if err != nil || sum.Errors != 1 || !strings.Contains(log.String(), "/many/pieces.bin: ") {
		t.Errorf("%+v (%v) %s", sum, err, log.String())
	}
	seen := 0
	for r := tar.NewReader(&out); ; seen++ {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		want := files["/"+h.Name]
		if h.Name == "many/pieces.bin" {
			good := strings.Index(want, "M") // the piece that is told of in the torn record
			want = want[:good] + strings.Repeat("\x00", len(want)-good)
		}
		if h.Typeflag == tar.TypeReg && (err != nil || string(b) != want) {
			t.Errorf("%s has %d bytes of %d (%v)", h.Name, len(b), len(want), err)
		}
	}
	if seen != sum.Files+sum.Links+1 {
		t.Errorf("%d entries for %+v", seen, sum)
	}
}

// A set takes a file by the name that its folder has for it. One that is not there is no
// error; one that is and cannot be read is.
func TestSetsOnNTFS(t *testing.T) {
	set := artefactSet{Primaries: []string{`\Windows\hosts`, `\MANY\oth*`, `\Windows\LONGNA~1.TXT`, `\many\file?.txt`, `\none\*`, `\Windows\none`, `\plain.txt`}}
	all := []string{
		"/Windows/Long name.txt", "/Windows/hosts", "/many/file0.txt", "/many/file1.txt", "/many/file2.txt", "/many/file3.txt",
		"/many/file4.txt", "/many/file5.txt", "/many/file6.txt", "/many/file7.txt", "/many/other", "/plain.txt",
	}
	for _, tc := range []struct {
		torn []int
		lost []string // paths
	}{
		{nil, nil},
		{[]int{20, 23, 82}, []string{"/MANY/other", "/Windows/hosts", "/many/file2.txt", "/plain.txt"}}, // as the set has them
	} {
		_, fsys, _ := ntfsImage(t, tc.torn...)
		targets, missed := newTargetSet(), []string(nil)
		resolveSet(fsys, set, true, targets, func(p string, err error) {
			if err != nil && !errors.Is(err, iofs.ErrNotExist) {
				missed = append(missed, "/"+strings.Trim(p, "/"))
			}
		})
		want := slices.DeleteFunc(slices.Clone(all), func(p string) bool {
			return slices.ContainsFunc(tc.lost, func(lost string) bool { return strings.EqualFold(lost, p) })
		})
		if got := sortedPaths(targets); !slices.Equal(got, want) {
			t.Errorf("without %v: %q, want %q", tc.torn, got, want)
		}
		slices.Sort(missed)
		if got := slices.Compact(missed); !slices.Equal(got, tc.lost) {
			t.Errorf("without %v: errors for %q, want %q", tc.torn, got, tc.lost)
		}
	}
	whole, _, _ := ntfsImage(t)
	broken, _, _ := ntfsImage(t, 20)
	for _, tc := range []struct {
		image, glob string
		code        int
	}{{whole, "hosts", 0}, {whole, "none", 1}, {broken, "hosts", 3}, {broken, "plain.txt", 3}} {
		if got := runMaterialise([]string{"--select", tc.glob, "--out", t.TempDir(), tc.image}); got != tc.code {
			t.Errorf("%s ends with %d, want %d", tc.glob, got, tc.code)
		}
	}
}

func TestListUnreadable(t *testing.T) {
	_, fsys, _ := ntfsImage(t, 20, 31)
	var out bytes.Buffer
	if err := listDir(&out, fsys, "/", false, false); err != nil || !strings.Contains(out.String(), "plain.txt  (unreadable: ") {
		t.Errorf("%v: %s", err, out.String())
	}
	out.Reset()
	if err := listDir(&out, fsys, "/many", false, false); err == nil || !strings.Contains(out.String(), "file3.txt\n") {
		t.Errorf("part of the folder is missing: %v, and what is there: %s", err, out.String())
	}
}
