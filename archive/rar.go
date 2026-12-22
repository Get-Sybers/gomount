package archive

import (
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/nwaples/rardecode/v2"
)

// readRAR reads a single-volume RAR archive, 1.5 to 7. A member that goes on
// in the next volume of a set reports Unsupported, and so does one packed by
// RAR 1.5 itself (its method was replaced in 2.0; what 1.5 stored reads).
func readRAR(src source, f Format, b *budget, yield func(*entry) error) error {
	r, err := rardecode.NewReader(src.reader(), rardecode.MaxDictionarySize(maxDictionary))
	if err != nil {
		return unexpected(err)
	}
	solid, volume := rarFlags(src, f)
	for {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if volume && OutcomeOf(err) != Encrypted {
				return failf(Unsupported, "rar: one volume of a set: %v", err)
			}
			return err
		}
		e := &entry{name: h.Name, chained: solid, Member: Member{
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
		case h.Encrypted:
			e.err = errEncrypted
		case h.HostOS == rardecode.HostOSUnix && h.Attributes&0xf000 == 0xa000: // the target is the content
			e.Type = Symlink
			t, _ := io.ReadAll(io.LimitReader(b.meter(r), 64<<10))
			e.LinkTarget = string(t)
		default:
			e.open = func() (io.Reader, error) { return b.meter(r), nil }
		}
		if err := yield(e); err != nil {
			return err
		}
	}
}

// rarTime reads the RAR 1.5–4.x timestamps as UTC: they are DOS local times
// with no zone, and the machine reading them is not the one that wrote them.
func rarTime(t time.Time, f Format) time.Time {
	if f != RAR || t.IsZero() {
		return t
	}
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
}

// rarFlags reads the main archive header's flags. In a solid archive every
// member is unpacked on the way to the next; a volume is a part of a set, and
// may start in the middle of a member.
func rarFlags(src source, f Format) (solid, volume bool) {
	var b [64]byte
	n, _ := src.ra.ReadAt(b[:], 0)
	if f == RAR {
		flags := binary.LittleEndian.Uint16(b[10:])
		return flags&0x0008 != 0, flags&0x0001 != 0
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
		return false, false // an encryption header: nothing past it reads
	}
	if vint()&0x1 != 0 {
		_ = vint() // extra area size
	}
	flags := vint()
	return flags&0x4 != 0, flags&0x1 != 0
}
