package archive

import (
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/nwaples/rardecode/v2"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// readRAR reads a RAR archive, 1.5 to 7: one file or, from any volume of a
// set, the whole set. A missing volume cuts the set short there. The volumes
// of a set inside another archive are not put together.
func readRAR(src source, f fileformat.Format, b *budget, yield func(*entry) error) error {
	flags := rarFlags(src, f)
	set := flags.volume && src.dir != nil
	first := src.name
	if set && !flags.first {
		var err error
		if first, err = src.dir.firstVolume(src.name, flags.numbered); err != nil {
			return err
		}
	}
	var old *rar15
	if f == fileformat.RAR {
		old = &rar15{solid: flags.solid}
		defer old.close()
		if err := old.scan(src, first, set); err != nil {
			return err
		}
		if old.any && (flags.solid || flags.volume) {
			return old.list(b, yield)
		}
	}

	alone := func(err error) error { // what a volume without the others runs into
		if flags.volume && !set && OutcomeOf(err) != fileformat.Encrypted {
			return failf(fileformat.Unsupported, "rar: one volume of a set, inside another archive: %v", err)
		}
		return err
	}
	var r interface {
		io.Reader
		Next() (*rardecode.FileHeader, error)
	}
	if set {
		rc, err := rardecode.OpenReader(first, rardecode.FileSystem(src.dir), rardecode.MaxDictionarySize(maxDictionary))
		if err != nil {
			return unexpected(err)
		}
		defer rc.Close()
		r = rc
	} else {
		var err error
		if r, err = rardecode.NewReader(src.reader(), rardecode.MaxDictionarySize(maxDictionary)); err != nil {
			return alone(unexpected(err))
		}
	}
	for n := 0; ; n++ {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if set && src.dir.lacks != nil {
				return src.dir.lacks // rardecode does not go on from there, whatever it says
			}
			return alone(err)
		}
		e := rarEntry(h, f)
		e.chained = flags.solid
		switch {
		case e.Type != File:
		case h.Encrypted:
			e.err = errEncrypted
		case h.HostOS == rardecode.HostOSUnix && h.Attributes&0xf000 == 0xa000: // the target is the content
			e.Type = Symlink
			t, _ := io.ReadAll(io.LimitReader(b.meter(r), 64<<10))
			e.LinkTarget = string(t)
		case old != nil && old.packed(n):
			e.chained = false
			e.open = func() (io.Reader, error) { return old.open(n, b) }
		default:
			e.open = func() (io.Reader, error) { return b.meter(r), nil }
		}
		if err := yield(e); err != nil {
			return err
		}
	}
}

func rarEntry(h *rardecode.FileHeader, f fileformat.Format) *entry {
	e := &entry{name: h.Name, Member: Member{
		Type: File, Size: h.UnPackedSize, Mode: permBits(h.Mode()), LinkTarget: h.LinkTarget,
		Mtime: rarTime(h.ModificationTime, f), Btime: rarTime(h.CreationTime, f), Atime: rarTime(h.AccessTime, f),
	}}
	if h.UnKnownSize || e.Size < 0 {
		e.Size = -1
	}
	if h.UnixOwnerUserID != nil {
		e.UID = uint32(*h.UnixOwnerUserID)
	}
	if h.UnixOwnerGroupID != nil {
		e.GID = uint32(*h.UnixOwnerGroupID)
	}
	switch {
	case h.IsDir:
		e.Type, e.Size = Dir, 0
	case h.LinkType == rardecode.LinkTypeHardLink || h.LinkType == rardecode.LinkTypeFileCopy:
		e.Type, e.Size = Hardlink, 0
	case h.LinkType != rardecode.LinkTypeNone:
		e.Type = Symlink
	}
	return e
}

// rarTime reads the RAR 1.5–4.x timestamps as UTC: they are DOS local times
// with no zone, and the machine reading them is not the one that wrote them.
func rarTime(t time.Time, f fileformat.Format) time.Time {
	if f != fileformat.RAR || t.IsZero() {
		return t
	}
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
}

// rarMain is what the main archive header says.
type rarMain struct {
	solid    bool // every member is unpacked on the way to the next
	volume   bool // a part of a set, which may start in the middle of a member
	first    bool // the first of its set, for certain
	numbered bool // the set counts in the name, x.part1.rar, not in the extension
}

func rarFlags(src source, f fileformat.Format) rarMain {
	var b [64]byte
	n, _ := src.ra.ReadAt(b[:], 0)
	if f == fileformat.RAR {
		flags := binary.LittleEndian.Uint16(b[10:])
		return rarMain{solid: flags&0x0008 != 0, volume: flags&0x0001 != 0, first: flags&0x0100 != 0, numbered: flags&0x0010 != 0}
	}
	p := b[min(n, 12):n] // the signature and the header's CRC32
	vint := func() uint64 {
		v, k := binary.Uvarint(p)
		if k <= 0 {
			p = nil
			return 0
		}
		p = p[k:]
		return v
	}
	_ = vint() // header size
	if vint() != 1 {
		return rarMain{} // an encryption header: nothing past it reads
	}
	if vint()&0x1 != 0 {
		_ = vint() // extra area size
	}
	flags := vint() // 0x2: a volume number follows, which the first volume has not
	return rarMain{solid: flags&0x4 != 0, volume: flags&0x1 != 0, first: flags&0x2 == 0, numbered: true}
}
