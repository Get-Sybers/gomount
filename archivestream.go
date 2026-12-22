// archivestream — `stream` over an ordinary archive (the archive package).
// The verb's two outputs keep their shape, a tar of the files or one JSON
// object per member, but an archive is walked where a volume is looked up:
// members come in archive order, straight from the decoder, nested archives
// opened in turn, and what could not be read is counted by kind in the
// summary, so a consumer tells an encrypted or damaged archive from a clean
// one.
package main

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Get-Sybers/gomount/archive"
)

// archiveRecord is what a --jsonl row says beyond a volume's: the archive the
// member is in, and why its bytes do not read.
type archiveRecord struct {
	Format     string   `json:"format"`                // the archive holding the member
	Nesting    []string `json:"nesting,omitempty"`     // the nested archives around it, outermost first
	StoredName string   `json:"stored_name,omitempty"` // the recorded name, when path departs from it
	Outcome    string   `json:"outcome,omitempty"`     // encrypted | truncated | corrupt | unsupported | limit
	Detail     string   `json:"detail,omitempty"`
}

// limitFlags declares the flags that bound the work of an archive.
func limitFlags(fs *flag.FlagSet) *archive.Limits {
	l := archive.DefaultLimits
	fs.IntVar(&l.Members, "max-members", l.Members, "an archive: stop after this many members, nested ones included")
	fs.Int64Var(&l.Bytes, "max-unpacked", l.Bytes, "an archive: stop after unpacking this many bytes")
	fs.IntVar(&l.Depth, "max-depth", l.Depth, "an archive: open archives inside archives this deep (0 = none)")
	return &l
}

func checkLimits(l *archive.Limits) error {
	if l.Members < 1 || l.Bytes < 1 || l.Depth < 0 {
		return errors.New("--max-members and --max-unpacked must be positive, --max-depth not negative")
	}
	return nil
}

// archiveOf is the archive behind a volume, nil for any other volume.
func archiveOf(fsys volumeFS) *archive.Archive {
	if f, ok := fsys.(fsxFS); ok {
		if af, ok := f.fs.(*archive.FS); ok {
			return af.Archive()
		}
	}
	return nil
}

// streamArchive is streamVolume for an archive.
//
// The tar carries every file with bytes to give, in the size the decoder
// delivered; a damaged one carries the bytes before the damage, one with none
// (an encrypted member) no entry at all. With all set directories and links
// go out too, under the identity the archive records. The JSON listing has a
// row for every member whatever its type — a consumer judges an archive by a
// name alone — and a row of type "archive" for an archive that could not be
// read to its end. filter picks among everything but directories; nested
// archives are searched whether or not it picks them.
func streamArchive(w, errOut io.Writer, a *archive.Archive, filter string, jsonl, all bool) (streamSummary, error) {
	var sum streamSummary
	enc := json.NewEncoder(w)
	tw := tar.NewWriter(w)
	rep, err := a.Walk(func(it *archive.Item) error {
		if it.Type != archive.Dir && !matchGlob(filter, it.Path) {
			return nil
		}
		if jsonl {
			it.Measure()
			if it.Type == archive.File {
				sum.Files++
				sum.Bytes += it.Size
			}
			return enc.Encode(memberRecord(&it.Member))
		}
		hdr := memberHeader(&it.Member, all)
		if it.Type != archive.File {
			if !all || it.Type == archive.Special {
				return nil
			}
			return tw.WriteHeader(hdr)
		}
		if !it.Readable() {
			return nil // in the report
		}
		n, r, err := it.Content()
		if r == nil {
			if it.Outcome != "" {
				return nil
			}
			return err
		}
		hdr.Size = n
		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("%s: %w", it.Path, err)
		}
		if _, err := io.Copy(tw, r); err != nil {
			return fmt.Errorf("%s: %w", it.Path, err)
		}
		sum.Files++
		sum.Bytes += n
		return nil
	})
	if err != nil {
		return sum, err
	}
	if jsonl {
		for _, p := range rep.Problems {
			if p.Archive {
				row := streamRecord{Path: p.Path, Mtime: "-", Type: "archive",
					archiveRecord: &archiveRecord{Format: string(p.Format), Outcome: string(p.Outcome), Detail: p.Detail}}
				if err := enc.Encode(row); err != nil {
					return sum, err
				}
			}
		}
	} else if err := tw.Close(); err != nil {
		return sum, err
	}
	sum.Format, sum.Members, sum.Outcomes, sum.Errors = string(rep.Format), rep.Members, rep.Outcomes, rep.Count()
	for _, p := range rep.Problems {
		fmt.Fprintf(errOut, "gomount stream: %s\n", p)
	}
	if more := rep.Count() - len(rep.Problems); more > 0 {
		fmt.Fprintf(errOut, "gomount stream: … and %d more\n", more)
	}
	return sum, nil
}

func memberRecord(m *archive.Member) streamRecord {
	rec := streamRecord{Path: m.Path, Size: m.Size, Mtime: tsCol(m.Mtime), LinkTarget: m.LinkTarget,
		archiveRecord: &archiveRecord{Format: string(m.Format), Nesting: m.Nesting, StoredName: m.StoredName,
			Outcome: string(m.Outcome), Detail: m.Detail}}
	if m.Type != archive.File {
		rec.Type = string(m.Type)
	}
	return rec
}

// memberHeader is a member's tar header but for its size: read-only with the
// mtime alone, or, with all, everything the archive records.
func memberHeader(m *archive.Member, all bool) *tar.Header {
	e := fileEntry{Path: m.Path, Mode: m.Mode, UID: m.UID, GID: m.GID, Mtime: m.Mtime, Atime: m.Atime, Ctime: m.Ctime}
	if !all {
		return &tar.Header{Typeflag: tar.TypeReg, Name: strings.TrimPrefix(e.Path, "/"), Mode: 0o400, ModTime: m.Mtime}
	}
	hdr := fullHeader(e)
	hdr.Typeflag = tar.TypeReg
	switch m.Type {
	case archive.Dir:
		hdr.Typeflag = tar.TypeDir
		hdr.Name += "/"
		if m.Mode == 0 {
			hdr.Mode = 0o755
		}
	case archive.Symlink:
		hdr.Typeflag, hdr.Linkname = tar.TypeSymlink, strings.ReplaceAll(m.LinkTarget, "\x00", "%00")
	case archive.Hardlink:
		hdr.Typeflag, hdr.Linkname = tar.TypeLink, strings.TrimPrefix(m.LinkTarget, "/")
	}
	return hdr
}
