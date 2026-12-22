package archive

import (
	"bufio"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"io/fs"
	"strings"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// rar15 reads the members RAR 1.5's own method packed. rardecode lists them
// in an archive that is neither solid nor a set, and then only their bytes are
// looked up here; the others are listed here too.
type rar15 struct {
	solid   bool
	any     bool // there are such members
	members []rar15Member
	missing error // the volume the set lacks, when its last member goes on there
	end     error // what ended the scan before the archive did
	parts   []*part
	u       *unpack15
	next    int // the member u goes on with, in a solid archive
}

type rar15Member struct {
	name      string
	pieces    []io.Reader // *io.SectionReader each, one a volume
	size      int64
	crc       uint32
	date      uint16
	clock     uint16
	attr      uint32
	host      byte
	version   byte
	method    byte
	encrypted bool
	cut       bool // it goes on in a volume that is missing
}

const (
	rarStored    = 0x30
	rar15Version = 15
	// maxRAR15 bounds the headers scanned; the walk's own limit is lower
	// unless it was raised.
	maxRAR15 = 1 << 20
)

// old reports a member packed by the method.
func (m *rar15Member) old() bool {
	return m.version == rar15Version && m.method != rarStored && !m.encrypted
}

func (r *rar15) close() {
	for _, p := range r.parts {
		_ = p.Close()
	}
}

// scan reads the headers of the archive or, when set, of every volume from
// first on.
func (r *rar15) scan(src source, first string, set bool) error {
	if !set {
		r.volume(src)
		return nil
	}
	for name := first; ; name = nextOldVolume(name) {
		p, err := src.dir.open(name)
		if errors.Is(err, fs.ErrNotExist) {
			if len(r.parts) == 0 {
				return err
			}
			if n := len(r.members); n > 0 && r.members[n-1].cut {
				r.missing = err
			}
			return nil
		}
		if err != nil {
			return err
		}
		r.parts = append(r.parts, p)
		if len(r.parts) == 1 {
			r.volume(p.source())
			if !r.any { // a later version's set: not this reader's
				return nil
			}
			continue
		}
		if len(r.parts) > 4096 || fileformat.Detect(p, p.size) != fileformat.RAR {
			return nil
		}
		r.volume(p.source())
	}
}

// volume reads the file headers of one volume. It stops at the first thing
// that is not a header.
func (r *rar15) volume(src source) {
	for off := int64(7); len(r.members) < maxRAR15; {
		h := make([]byte, 7)
		if n, _ := src.ra.ReadAt(h, off); n == 0 {
			return // the end: old archives have no mark for it
		} else if n < len(h) {
			r.end = io.ErrUnexpectedEOF
			return
		}
		kind, flags, size := h[2], binary.LittleEndian.Uint16(h[3:]), int64(binary.LittleEndian.Uint16(h[5:]))
		if size < 7 {
			r.end = failf(fileformat.Corrupt, "rar: bad block header")
			return
		}
		h = make([]byte, size)
		if _, err := src.ra.ReadAt(h, off); err != nil && !isEOF(err) || off+size > src.size {
			r.end = io.ErrUnexpectedEOF
			return
		}
		var data int64
		if flags&0x8000 != 0 && size >= 11 {
			data = int64(binary.LittleEndian.Uint32(h[7:]))
		}
		switch kind {
		case 0x7b: // the end block
			return
		case 0x74:
			var ok bool
			if data, ok = r.file(src, h, flags, off+size, data); !ok {
				r.end = failf(fileformat.Corrupt, "rar: bad file header")
				return
			}
		}
		if off += size + data; off < 0 || off > src.size {
			r.end = io.ErrUnexpectedEOF // whatever else there was is gone
			return
		}
	}
}

// file takes in one file header and returns the size of the data behind it.
func (r *rar15) file(src source, h []byte, flags uint16, off, data int64) (int64, bool) {
	le := binary.LittleEndian
	if len(h) < 32 {
		return 0, false
	}
	m := rar15Member{size: int64(le.Uint32(h[11:])), host: h[15], crc: le.Uint32(h[16:]), clock: le.Uint16(h[20:]), date: le.Uint16(h[22:]),
		version: h[24], method: h[25], attr: le.Uint32(h[28:]), encrypted: flags&0x4 != 0, cut: flags&0x2 != 0}
	at := 32
	if flags&0x100 != 0 { // the high halves of the sizes
		if len(h) < 40 {
			return 0, false
		}
		data |= int64(le.Uint32(h[32:])&0x7fffffff) << 32
		m.size |= int64(le.Uint32(h[36:])&0x7fffffff) << 32
		at = 40
	}
	end := at + int(le.Uint16(h[26:]))
	if end > len(h) {
		return 0, false
	}
	m.name = string(h[at:end])
	if flags&0x200 != 0 { // a Unicode form follows; this reader's archives have none
		m.name, _, _ = strings.Cut(m.name, "\x00")
	}
	sum := len(h)
	if flags&0x8 != 0 {
		sum = end // a comment behind the name has a checksum of its own
	}
	if m.version == rar15Version && uint16(crc32.ChecksumIEEE(h[2:sum])) != le.Uint16(h) {
		return 0, false
	}
	piece := io.NewSectionReader(src.ra, off, max(min(data, src.size-off), 0))
	if n := len(r.members); flags&0x1 != 0 {
		if n > 0 && r.members[n-1].cut {
			last := &r.members[n-1]
			last.pieces, last.cut, last.crc = append(last.pieces, piece), m.cut, m.crc
		}
		return data, true
	}
	m.pieces = []io.Reader{piece}
	r.any = r.any || m.old()
	r.members = append(r.members, m)
	return data, true
}

// packed reports whether the nth member is packed by the method.
func (r *rar15) packed(n int) bool { return n < len(r.members) && r.members[n].old() }

// list yields every member: this archive is one rardecode does not list.
func (r *rar15) list(b *budget, yield func(*entry) error) error {
	for n := range r.members {
		m := &r.members[n]
		e := &entry{name: m.name, Member: Member{Type: File, Size: m.size, Mtime: dosTime(m.date, m.clock)}}
		switch {
		case m.host < 3 && m.attr&0x10 != 0: // DOS, OS/2, Windows
			e.Type, e.Size = Dir, 0
		case m.host == 3 && m.attr&0xf000 == 0x4000: // Unix
			e.Type, e.Size, e.Mode = Dir, 0, m.attr&0o7777
		case m.encrypted:
			e.err = errEncrypted
		case m.method == rarStored:
			e.open = func() (io.Reader, error) { return r.checked(n, r.raw(n), b), nil }
		case m.old():
			e.open = func() (io.Reader, error) { return r.open(n, b) }
		default:
			e.err = failf(fileformat.Unsupported, "rar: packed by another version than the archive")
		}
		if m.host == 3 {
			e.Mode = m.attr & 0o7777
		}
		if err := yield(e); err != nil {
			return err
		}
	}
	if r.missing != nil {
		return r.missing
	}
	return r.end
}

// raw is the member's packed bytes, across the volumes.
func (r *rar15) raw(n int) io.Reader {
	m := &r.members[n]
	for _, p := range m.pieces {
		_, _ = p.(*io.SectionReader).Seek(0, io.SeekStart)
	}
	in := io.MultiReader(m.pieces...)
	if m.cut && r.missing != nil {
		return io.MultiReader(in, errReader{r.missing})
	}
	return in
}

func (r *rar15) checked(n int, in io.Reader, b *budget) io.Reader {
	m := &r.members[n]
	return b.meter(&crcReader{r: in, h: crc32.NewIEEE(), left: m.size, want: m.crc})
}

// open starts a packed member. In a solid archive it is reached by unpacking
// the ones before it that nobody read to the end.
func (r *rar15) open(n int, b *budget) (io.Reader, error) {
	if r.u == nil {
		r.u = &unpack15{}
	}
	if !r.solid {
		return r.checked(n, r.start(n, false), b), nil
	}
	if n < r.next {
		r.next = 0
	}
	from := r.next
	r.next = 0 // there is no going on from a member until it is read to its end
	begun := false
	for i := range n {
		if !r.members[i].old() {
			continue
		}
		if i >= from {
			if _, err := io.Copy(io.Discard, b.meter(r.start(i, begun))); err != nil {
				return nil, err
			}
		}
		begun = true
	}
	return &atEnd{r.checked(n, r.start(n, begun), b), func() { r.next = n + 1 }}, nil
}

func (r *rar15) start(n int, goesOn bool) io.Reader {
	r.u.member(bufio.NewReader(r.raw(n)), r.members[n].size, goesOn)
	return r.u
}

// atEnd calls done when its reader ends well.
type atEnd struct {
	io.Reader
	done func()
}

func (a *atEnd) Read(p []byte) (int, error) {
	n, err := a.Reader.Read(p)
	if err != nil && isEOF(err) {
		a.done()
	}
	return n, err
}
