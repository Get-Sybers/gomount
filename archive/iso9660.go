package archive

// The ISO 9660 reader is clean-room, from ECMA-119, the Joliet specification
// and the Rock Ridge (RRIP 1.12) and SUSP documents: volume descriptors,
// directory records, multi-extent files, Joliet names, and Rock Ridge names,
// modes, owners and symlinks. UDF, alone or on the same disc, is in udf.go.

import (
	"encoding/binary"
	"io"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

const (
	isoSector      = 2048
	isoDescriptors = 16 * isoSector
	isoMaxDepth    = 64       // directories inside directories
	isoMaxDir      = 64 << 20 // bytes of one directory
)

type isoReader struct {
	src   source
	b     *budget
	yield func(*entry) error
	// the directories on the way down and the files already handed out, by
	// first sector
	open map[uint32]bool
	seen map[uint32]bool
	skip int  // the SUSP bytes to pass over in each record
	rock bool // the tree carries Rock Ridge
	wide bool // the tree carries Joliet names

	yielded, stopped bool // of the UDF tree
}

type isoRecord struct {
	name   string
	lba    uint32
	size   int64
	flags  byte
	time   time.Time
	system []byte
}

const (
	isoDir         = 0x02
	isoMultiExtent = 0x80
)

func readISO(src source, b *budget, yield func(*entry) error) error {
	r := &isoReader{src: src, b: b, yield: yield, open: map[uint32]bool{}, seen: map[uint32]bool{}}
	var primary, joliet []byte
	udf := false
	var end int64
scan:
	for i := int64(0); i < 64; i++ {
		d, err := r.at(isoDescriptors+i*isoSector, isoSector)
		if err != nil {
			if primary == nil && !udf {
				return err
			}
			break scan
		}
		switch id := string(d[1:6]); {
		case strings.HasPrefix(id, "NSR0"):
			udf = true
		case id == "\x00\x00\x00\x00\x00": // UDF's descriptors stand a sector apart, which may be 4 KiB
		case id != "CD001" && id != "BEA01" && id != "TEA01" && id != "BOOT2":
			break scan
		case id == "CD001" && d[0] == 1 && primary == nil:
			primary = d
			end = int64(binary.LittleEndian.Uint32(d[80:])) * isoSector
		case id == "CD001" && d[0] == 2 && d[88] == '%' && d[89] == '/' && (d[90] == '@' || d[90] == 'C' || d[90] == 'E'):
			joliet = d
		}
	}
	if primary == nil && udf {
		return readUDF(r, false)
	}
	if primary == nil {
		return failf(fileformat.Corrupt, "iso9660: no primary volume descriptor")
	}
	// The primary tree reads first when Rock Ridge gives it real names, else
	// the Joliet one. The other follows for the files the first does not
	// name: an image may show one listing to one system and another to the
	// next.
	r.detectSUSP(primary)
	trees := []struct {
		desc       []byte
		wide, rock bool
	}{{primary, false, r.rock}, {joliet, true, false}}
	if !r.rock && joliet != nil {
		trees[0], trees[1] = trees[1], trees[0]
	}
	// UDF names everything in full, so it goes before all but Rock Ridge, which
	// says more of a file. When it does not read, the others still do.
	skip := r.skip
	rock := r.rock
	var udfErr error
	if udf && !rock {
		if udfErr = r.udf(false); udfErr != nil && r.stopped {
			return udfErr
		}
	}
	for i, t := range trees {
		if t.desc == nil {
			continue
		}
		r.wide, r.rock, r.skip = t.wide, t.rock, 0
		if t.rock {
			r.skip = skip
		}
		root, _, err := r.record(t.desc[156:190])
		if err != nil {
			return err
		}
		if err := r.dir(root, "", 0, i > 0 || udf && !rock && r.yielded); err != nil {
			return err
		}
	}
	if udf && rock {
		if udfErr = r.udf(true); udfErr != nil && r.stopped {
			return udfErr
		}
	}
	if end > src.size {
		return failf(fileformat.Truncated, "iso9660: the image ends at %d of %d bytes", src.size, end)
	}
	return udfErr
}

// udf reads the UDF tree of the disc, noting whether it gave any member and
// whether the walk was ended from outside.
func (r *isoReader) udf(rest bool) error {
	yield := r.yield
	defer func() { r.yield = yield }()
	r.yield = func(e *entry) error {
		r.yielded = true
		err := yield(e)
		r.stopped = r.stopped || err != nil
		return err
	}
	return readUDF(r, rest)
}

// at reads n bytes at off, whole.
func (r *isoReader) at(off, n int64) ([]byte, error) {
	if off < 0 || n < 0 || off+n > r.src.size {
		return nil, failf(fileformat.Truncated, "%d bytes at %d lie past the end of the image", n, off)
	}
	b := make([]byte, n)
	if _, err := r.src.ra.ReadAt(b, off); err != nil {
		return nil, unexpected(err)
	}
	return b, nil
}

// detectSUSP looks for the sharing protocol in the root's own record.
func (r *isoReader) detectSUSP(primary []byte) {
	root, _, err := r.record(primary[156:190])
	if err != nil {
		return
	}
	d, err := r.at(int64(root.lba)*isoSector, isoSector)
	if err != nil {
		return
	}
	self, _, err := r.record(d)
	if err != nil || len(self.system) < 7 || string(self.system[:2]) != "SP" || self.system[4] != 0xbe || self.system[5] != 0xef {
		return
	}
	r.skip, r.rock = int(self.system[6]), true
}

// record parses the directory record at the head of b, and its length.
func (r *isoReader) record(b []byte) (isoRecord, int, error) {
	bad := func() (isoRecord, int, error) {
		return isoRecord{}, 0, failf(fileformat.Corrupt, "iso9660: bad directory record")
	}
	if len(b) < 34 {
		return bad()
	}
	n, nameLen := int(b[0]), int(b[32])
	if n < 34 || n > len(b) || 33+nameLen > n {
		return bad()
	}
	rec := isoRecord{
		lba:   binary.LittleEndian.Uint32(b[2:]) + uint32(b[1]), // past the extended attributes
		size:  int64(binary.LittleEndian.Uint32(b[10:])),
		flags: b[25],
	}
	if b[19] != 0 {
		rec.time = time.Date(1900+int(b[18]), time.Month(b[19]), int(b[20]), int(b[21]), int(b[22]), int(b[23]), 0,
			time.FixedZone("", int(int8(b[24]))*15*60)).UTC()
	}
	raw := b[33 : 33+nameLen]
	switch {
	case nameLen == 1 && raw[0] <= 1:
		rec.name = string([]byte{'.', '.'}[:1+raw[0]])
	case r.wide:
		u := make([]uint16, nameLen/2)
		for i := range u {
			u[i] = binary.BigEndian.Uint16(raw[2*i:])
		}
		rec.name = string(utf16.Decode(u))
	default:
		rec.name = string(raw)
	}
	if !r.rock && rec.flags&isoDir == 0 {
		// "NAME.EXT;1", and "NAME." when there is no extension
		if i := strings.LastIndexByte(rec.name, ';'); i > 0 {
			rec.name = rec.name[:i]
		}
		rec.name = strings.TrimSuffix(rec.name, ".")
	}
	sys := 33 + nameLen + (1 - nameLen&1)
	if sys < n {
		rec.system = b[sys:n]
	}
	return rec, n, nil
}

// dir walks one directory. rest visits only files no earlier tree handed out.
func (r *isoReader) dir(d isoRecord, prefix string, depth int, rest bool) error {
	if depth > isoMaxDepth || d.size > isoMaxDir || r.open[d.lba] {
		return failf(fileformat.Corrupt, "iso9660: %s: directories nest in a loop, too deep or too large", "/"+prefix)
	}
	r.open[d.lba] = true
	defer delete(r.open, d.lba)
	b, err := r.at(int64(d.lba)*isoSector, d.size)
	if err != nil {
		return err
	}
	if err := r.b.charge(d.size); err != nil {
		return err
	}
	var extents []isoRecord // of a file still being put together
	for off := 0; off < len(b); {
		if b[off] == 0 { // records do not cross sectors
			off = (off/isoSector + 1) * isoSector
			continue
		}
		rec, n, err := r.record(b[off:])
		if err != nil {
			return err
		}
		off += n
		if rec.name == "." || rec.name == ".." {
			continue
		}
		if rec.flags&isoDir == 0 {
			extents = append(extents, rec)
			if rec.flags&isoMultiExtent != 0 {
				continue
			}
		}
		if err := r.member(rec, extents, prefix, depth, rest); err != nil {
			return err
		}
		extents = nil
	}
	return nil
}

func (r *isoReader) member(rec isoRecord, extents []isoRecord, prefix string, depth int, rest bool) error {
	e := &entry{name: prefix + rec.name, exact: true, Member: Member{Type: File, Mtime: rec.time}}
	moved := uint32(0)
	if r.rock {
		var relocated bool
		if moved, relocated = r.rockRidge(rec.system, e, prefix); relocated {
			return nil // listed where it stood before it was moved
		}
	}
	if rec.flags&isoDir != 0 || moved != 0 {
		if e.Type != File && e.Type != Dir {
			return failf(fileformat.Corrupt, "iso9660: /%s: a directory that is a %s", e.name, e.Type)
		}
		e.Type = Dir
		if moved != 0 { // a directory too deep for ISO 9660, kept elsewhere
			head, err := r.at(int64(moved)*isoSector, isoSector)
			if err != nil {
				return err
			}
			if rec, _, err = r.record(head); err != nil {
				return err
			}
			rec.lba = moved
		}
		if !rest {
			if err := r.yield(e); err != nil {
				return err
			}
		}
		return r.dir(rec, e.name+"/", depth+1, rest)
	}
	for _, x := range extents {
		e.Size += x.size
	}
	if e.Size > 0 && e.Type == File {
		if rest && r.seen[extents[0].lba] {
			return nil
		}
		r.seen[extents[0].lba] = true
	} else if rest {
		return nil
	}
	if e.Type == File {
		var parts []io.Reader
		for _, x := range extents {
			off := int64(x.lba) * isoSector
			have := min(max(r.src.size-off, 0), x.size)
			parts = append(parts, io.NewSectionReader(r.src.ra, off, have))
			if have < x.size {
				parts = append(parts, errReader{io.ErrUnexpectedEOF})
			} else if len(extents) == 1 {
				e.at = io.NewSectionReader(r.src.ra, off, x.size)
			}
		}
		e.open = func() (io.Reader, error) { return r.b.meter(io.MultiReader(parts...)), nil }
	}
	return r.yield(e)
}

// rockRidge applies the Rock Ridge fields of a record to e. moved is the
// sector of a relocated directory e stands in for; relocated says e is that
// directory in the place it was moved to.
func (r *isoReader) rockRidge(sys []byte, e *entry, prefix string) (moved uint32, relocated bool) {
	if len(sys) < r.skip {
		return 0, false
	}
	sys = sys[r.skip:]
	var name, link strings.Builder
	slash := false // the symlink text so far needs a separator
	for hops := 0; hops < 32; hops++ {
		var next []byte
		for len(sys) >= 4 {
			n := int(sys[2])
			if n < 4 || n > len(sys) {
				break
			}
			f := sys[4:n]
			switch string(sys[:2]) {
			case "CE":
				if len(f) >= 24 {
					off := int64(binary.LittleEndian.Uint32(f))*isoSector + int64(binary.LittleEndian.Uint32(f[8:]))
					next, _ = r.at(off, min(int64(binary.LittleEndian.Uint32(f[16:])), isoSector))
				}
			case "NM":
				if len(f) >= 1 && f[0]&0x6 == 0 {
					name.Write(f[1:])
				}
			case "PX":
				if len(f) >= 32 {
					mode := binary.LittleEndian.Uint32(f)
					e.Mode, e.UID, e.GID = mode&0o7777, binary.LittleEndian.Uint32(f[16:]), binary.LittleEndian.Uint32(f[24:])
					switch mode & 0o170000 {
					case 0o120000:
						e.Type = Symlink
					case 0o040000:
						e.Type = Dir
					case 0o100000, 0:
					default:
						e.Type = Special
					}
				}
			case "SL":
				if len(f) >= 1 {
					slash = rockLink(f[1:], &link, slash)
				}
			case "CL":
				if len(f) >= 4 {
					moved = binary.LittleEndian.Uint32(f)
				}
			case "RE":
				relocated = true
			}
			sys = sys[n:]
		}
		if next == nil {
			break
		}
		sys = next
	}
	if name.Len() > 0 {
		e.name = prefix + name.String()
	}
	if e.Type == Symlink {
		e.LinkTarget = link.String()
	}
	return moved, relocated
}

// rockLink appends the components of one SL field to a symlink's target.
func rockLink(f []byte, link *strings.Builder, slash bool) bool {
	for len(f) >= 2 && len(f) >= 2+int(f[1]) {
		if slash {
			link.WriteByte('/')
		}
		slash = f[0]&0x1 == 0 // the component goes on in the next one
		switch {
		case f[0]&0x2 != 0:
			link.WriteByte('.')
		case f[0]&0x4 != 0:
			link.WriteString("..")
		case f[0]&0x8 != 0:
			link.WriteByte('/')
			slash = false
		default:
			link.Write(f[2 : 2+int(f[1])])
		}
		f = f[2+int(f[1]):]
	}
	return slash
}
