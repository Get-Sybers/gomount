package archive

import (
	"archive/tar"
	"errors"
	"io"
	"strings"
)

// readTar reads a tar in place.
func readTar(src source, b *budget, yield func(*entry) error) error {
	sr := src.reader()
	return tarMembers(tar.NewReader(sr), yield, nil, func(e *entry, tr io.Reader, sparse bool) {
		e.open = func() (io.Reader, error) { return b.meter(tr), nil }
		// archive/tar seeks over member bodies, so the reader stands at the
		// start of this one's
		if at, err := sr.Seek(0, io.SeekCurrent); err == nil && !sparse {
			if at+e.Size <= src.size {
				e.at = io.NewSectionReader(src.ra, at, e.Size)
			}
		}
	})
}

// tarMembers walks a tar stream; content says how a file's bytes are read.
// check, unless nil, has a look at each member first.
func tarMembers(tr *tar.Reader, yield func(*entry) error, check func(*tar.Header, *entry) error, content func(e *entry, tr io.Reader, sparse bool)) error {
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return err
		}
		e := &entry{name: h.Name, exact: true, Member: Member{
			Size: h.Size, Mode: uint32(h.Mode) & 0o7777, UID: uint32(h.Uid), GID: uint32(h.Gid),
			Mtime: h.ModTime, Atime: h.AccessTime, Ctime: h.ChangeTime,
		}}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeGNUSparse, tar.TypeCont:
			e.Type = File
			content(e, tr, isSparse(h))
		case tar.TypeDir:
			e.Type = Dir
		case tar.TypeSymlink:
			e.Type, e.LinkTarget = Symlink, h.Linkname
		case tar.TypeLink:
			e.Type, e.LinkTarget, e.Size = Hardlink, h.Linkname, 0
		default:
			e.Type = Special
		}
		if check != nil {
			if err := check(h, e); err != nil {
				return err
			}
		}
		if err := yield(e); err != nil {
			return err
		}
	}
}

// isSparse reports a GNU or PAX sparse member, stored in fewer bytes than its
// size and not in one piece.
func isSparse(h *tar.Header) bool {
	if h.Typeflag == tar.TypeGNUSparse {
		return true
	}
	for k := range h.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return true
		}
	}
	return false
}
