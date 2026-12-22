package archive

// The UDF reader is clean-room, from ECMA-167 and OSTA's Universal Disk Format
// specification (1.02 to 2.60): the anchor, the volume descriptor sequence,
// the four kinds of partition — plain, virtual (write-once discs), sparable
// (rewritable ones) and metadata (2.50 and later) — file entries, directories,
// symlinks and named streams.

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

const (
	udfAnchor     = 2 // descriptor tags
	udfPointer    = 3
	udfPartition  = 5
	udfLogical    = 6
	udfTerminator = 8
	udfFileSet    = 256
	udfFileID     = 257
	udfMoreExtent = 258
	udfIndirect   = 259
	udfFile       = 261
	udfFileExt    = 266

	udfMaxExtents = 1 << 20
	udfMaxVAT     = 64 << 20 // bytes of a virtual partition's table
)

// span is a run of bytes in the image; off is -1 for one never written.
type span struct{ off, size int64 }

// udfPart is one partition as the logical volume refers to it.
type udfPart struct {
	start int64 // first block
	// one of these at most
	vat    []uint32         // where each block is
	packet uint32           // blocks to a packet, of a sparable partition
	spared map[uint32]int64 // the packets that moved, and the block they are at now
	meta   []span           // the partition is a file
}

type udfReader struct {
	*isoReader // for its source, budget and what the ISO 9660 tree has handed out
	bs         int64
	parts      []udfPart
	inside     map[int64]bool // the directories on the way down, by the offset of their entry
	rest       bool           // only the files no other tree has handed out
}

// udfEntry is a file entry.
type udfEntry struct {
	at         int64 // its offset in the image
	kind       byte
	flags      uint16
	size       int64
	mode       uint32
	uid, gid   uint32
	atime      time.Time
	mtime      time.Time
	ctime      time.Time
	btime      time.Time
	spans      []span
	short      bool // the extents hold less than the size
	streams    udfAddr
	hasStreams bool
}

// udfAddr is a block of a partition.
type udfAddr struct {
	size  int64
	block uint32
	part  uint16
}

func readUDF(iso *isoReader, rest bool) error {
	u := &udfReader{isoReader: iso, inside: map[int64]bool{}, rest: rest}
	root, err := u.volume()
	if err != nil {
		return err
	}
	e, err := u.entry(root)
	if err != nil {
		return err
	}
	return u.udfDir(e, "", 0)
}

// ---- descriptors ------------------------------------------------------------

// tagged reads n bytes at off that start with a descriptor tag, and checks it.
func (u *udfReader) tagged(off, n int64) (id uint16, b []byte, err error) {
	if b, err = u.at(off, n); err != nil {
		return 0, nil, err
	}
	if !udfTag(b) {
		return 0, nil, failf(fileformat.Corrupt, "udf: no descriptor at %d", off)
	}
	return binary.LittleEndian.Uint16(b), b, nil
}

// udfTag checks a descriptor's tag: its own sum and, where all of it is there,
// the CRC of the body.
func udfTag(b []byte) bool {
	if len(b) < 16 {
		return false
	}
	var sum byte
	for i, c := range b[:16] {
		if i != 4 {
			sum += c
		}
	}
	if sum != b[4] {
		return false
	}
	n := int(binary.LittleEndian.Uint16(b[10:]))
	return n > len(b)-16 || udfCRC(b[16:16+n]) == binary.LittleEndian.Uint16(b[8:])
}

func udfCRC(b []byte) uint16 {
	var crc uint16
	for _, c := range b {
		crc ^= uint16(c) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// volume finds the logical volume and returns the address of its root.
func (u *udfReader) volume() (udfAddr, error) {
	le := binary.LittleEndian
	var anchor []byte
scan:
	for _, bs := range []int64{2048, 512, 4096, 1024} {
		last := u.src.size / bs
		for _, at := range []int64{256, last - 257, last - 1, last - 256, 512} {
			if at <= 0 || (at+1)*bs > u.src.size {
				continue
			}
			if id, b, err := u.tagged(at*bs, 512); err == nil && id == udfAnchor && int64(le.Uint32(b[12:])) == at {
				u.bs, anchor = bs, b
				break scan
			}
		}
	}
	if anchor == nil {
		return udfAddr{}, failf(fileformat.Truncated, "udf: no anchor: the image ends early or its head is damaged")
	}
	var err error
	for _, x := range []int{16, 24} { // the main sequence, then the reserve one
		var root udfAddr
		if root, err = u.sequence(int64(le.Uint32(anchor[x+4:])), int64(le.Uint32(anchor[x:]))); err == nil {
			return root, nil
		}
	}
	return udfAddr{}, err
}

func (u *udfReader) sequence(at, size int64) (udfAddr, error) {
	le := binary.LittleEndian
	starts := map[uint16]int64{}
	seqs := map[uint16]uint32{}
	var logical []byte
	for i, hops := int64(0), 0; i < size/u.bs && i < 1024; i++ {
		id, b, err := u.tagged((at+i)*u.bs, u.bs)
		if err != nil {
			break // the sequence ends at the first block that is no descriptor, too
		}
		switch id {
		case udfPointer:
			if hops++; hops > 16 {
				return udfAddr{}, failf(fileformat.Corrupt, "udf: the volume descriptors go in a circle")
			}
			at, size, i = int64(le.Uint32(b[24:])), int64(le.Uint32(b[20:])), -1
		case udfPartition:
			if n, seq := le.Uint16(b[22:]), le.Uint32(b[16:]); starts[n] == 0 || seq >= seqs[n] {
				starts[n], seqs[n] = int64(le.Uint32(b[188:])), seq
			}
		case udfLogical:
			if logical == nil || le.Uint32(b[16:]) >= le.Uint32(logical[16:]) {
				logical = b
			}
		case udfTerminator:
			i = size
		}
	}
	if logical == nil {
		return udfAddr{}, failf(fileformat.Corrupt, "udf: no logical volume")
	}
	if int64(le.Uint32(logical[212:])) != u.bs {
		return udfAddr{}, failf(fileformat.Unsupported, "udf: blocks of %d bytes on sectors of %d", le.Uint32(logical[212:]), u.bs)
	}
	maps := logical[440:]
	if n := int64(le.Uint32(logical[264:])); n < int64(len(maps)) {
		maps = maps[:n]
	}
	u.parts = nil
	for range le.Uint32(logical[268:]) {
		if len(maps) < 6 || maps[1] < 6 || int(maps[1]) > len(maps) {
			return udfAddr{}, failf(fileformat.Corrupt, "udf: bad partition map")
		}
		m := maps[:maps[1]]
		maps = maps[len(m):]
		if err := u.partition(m, starts); err != nil {
			return udfAddr{}, err
		}
	}
	return u.fileSet(udfLong(logical[248:]))
}

func (u *udfReader) partition(m []byte, starts map[uint16]int64) error {
	le := binary.LittleEndian
	start := func(n uint16) (int64, error) {
		at, ok := starts[n]
		if !ok {
			return 0, failf(fileformat.Corrupt, "udf: no partition %d", n)
		}
		return at, nil
	}
	if m[0] == 1 {
		at, err := start(le.Uint16(m[4:]))
		u.parts = append(u.parts, udfPart{start: at})
		return err
	}
	if m[0] != 2 || len(m) < 64 {
		return failf(fileformat.Corrupt, "udf: bad partition map")
	}
	at, err := start(le.Uint16(m[38:]))
	if err != nil {
		return err
	}
	p := udfPart{start: at}
	switch id := string(bytes.TrimRight(m[5:28], "\x00")); id {
	case "*UDF Virtual Partition":
		p.vat, err = u.virtualTable(at)
	case "*UDF Sparable Partition":
		if p.packet = uint32(le.Uint16(m[40:])); p.packet == 0 {
			return failf(fileformat.Corrupt, "udf: bad partition map")
		}
		p.spared = map[uint32]int64{}
		for i := range min(int(m[42]), 4) {
			if u.sparingTable(p.spared, int64(le.Uint32(m[48+4*i:])), int64(le.Uint32(m[44:]))) {
				break // the others are copies
			}
		}
	case "*UDF Metadata Partition":
		// the file lies in the plain partition under this one
		n := len(u.parts)
		u.parts = append(u.parts, p)
		for _, x := range []int{40, 44} { // and has a mirror
			var e *udfEntry
			if e, err = u.entry(udfAddr{size: u.bs, block: le.Uint32(m[x:]), part: uint16(n)}); err == nil {
				p.meta = e.spans
				break
			}
		}
		u.parts = u.parts[:n]
		if err == nil && p.meta == nil {
			err = failf(fileformat.Corrupt, "udf: the metadata partition is empty")
		}
	default:
		return failf(fileformat.Unsupported, "udf: a partition of the kind %q", id)
	}
	u.parts = append(u.parts, p)
	return err
}

// virtualTable reads the table of a write-once disc, which is the last file
// written to it. What the drive and the imaging tool add behind it varies.
func (u *udfReader) virtualTable(start int64) ([]uint32, error) {
	le := binary.LittleEndian
	was := u.parts
	defer func() { u.parts = was }()
	u.parts = []udfPart{{start: start}}
	last := u.src.size / u.bs
	for i := last - 1; i >= max(start, last-512); i-- {
		id, b, err := u.tagged(i*u.bs, u.bs)
		if err != nil || id != udfFile && id != udfFileExt || b[27] != 248 && b[27] != 0 {
			continue
		}
		e, err := u.entry(udfAddr{size: u.bs, block: uint32(i - start)})
		if err != nil || e.size > udfMaxVAT || e.size < 36 {
			continue
		}
		t := make([]byte, e.size)
		if _, err := io.ReadFull(u.content(e), t); err != nil {
			continue
		}
		if err := u.b.charge(e.size); err != nil {
			return nil, err
		}
		switch {
		case b[27] == 0: // 1.50 closes the table with its name
			if !bytes.HasPrefix(t[len(t)-35:], []byte("*UDF Virtual Alloc Tbl")) {
				continue
			}
			t = t[:len(t)-36]
		default:
			head := int(le.Uint16(t))
			if head > len(t) {
				continue
			}
			t = t[head:]
		}
		vat := make([]uint32, len(t)/4)
		for j := range vat {
			vat[j] = le.Uint32(t[4*j:])
		}
		return vat, nil
	}
	return nil, failf(fileformat.Truncated, "udf: no virtual allocation table at the end: the image is cut short or the disc was not closed")
}

func (u *udfReader) sparingTable(into map[uint32]int64, at, size int64) bool {
	le := binary.LittleEndian
	if size < 56 || size > 1<<20 {
		return false
	}
	b, err := u.at(at*u.bs, size)
	if err != nil || !udfTag(b) || !bytes.HasPrefix(b[17:], []byte("*UDF Sparing Table")) {
		return false
	}
	n := int(le.Uint16(b[48:]))
	for e := b[56:]; n > 0 && len(e) >= 8; e, n = e[8:], n-1 {
		if from := le.Uint32(e); from < 0xfffffff0 { // past that: free, or defective
			into[from] = int64(le.Uint32(e[4:]))
		}
	}
	return true
}

func (u *udfReader) fileSet(at udfAddr) (udfAddr, error) {
	s, err := u.spans(at.part, at.block, u.bs)
	if err != nil {
		return udfAddr{}, err
	}
	id, b, err := u.tagged(s[0].off, u.bs)
	if err != nil {
		return udfAddr{}, err
	}
	if id != udfFileSet {
		return udfAddr{}, failf(fileformat.Corrupt, "udf: no file set")
	}
	return udfLong(b[400:]), nil
}

// udfLong reads a long allocation descriptor.
func udfLong(b []byte) udfAddr {
	le := binary.LittleEndian
	return udfAddr{size: int64(le.Uint32(b) & 0x3fffffff), block: le.Uint32(b[4:]), part: le.Uint16(b[8:])}
}

// ---- blocks -----------------------------------------------------------------

// spans finds size bytes from a block of a partition in the image.
func (u *udfReader) spans(part uint16, block uint32, size int64) ([]span, error) {
	if int(part) >= len(u.parts) {
		return nil, failf(fileformat.Corrupt, "udf: partition %d of %d", part, len(u.parts))
	}
	p := &u.parts[part]
	var out []span
	add := func(off, n int64) {
		if k := len(out) - 1; k >= 0 && off >= 0 && out[k].off >= 0 && out[k].off+out[k].size == off {
			out[k].size += n
			return
		}
		out = append(out, span{off, n})
	}
	switch {
	case p.vat != nil:
		for ; size > 0; block, size = block+1, size-u.bs {
			if int64(block) >= int64(len(p.vat)) {
				return nil, failf(fileformat.Corrupt, "udf: block %d of a virtual partition of %d", block, len(p.vat))
			}
			add((p.start+int64(p.vat[block]))*u.bs, min(size, u.bs))
		}
	case p.packet > 0:
		for size > 0 {
			first := block - block%p.packet
			n := min(size, int64(first+p.packet-block)*u.bs)
			at := p.start + int64(block)
			if moved, ok := p.spared[first]; ok {
				at = moved + int64(block-first)
			}
			add(at*u.bs, n)
			block, size = block+uint32((n+u.bs-1)/u.bs), size-n
		}
	case p.meta != nil:
		at := int64(block) * u.bs
		for _, m := range p.meta {
			if at >= m.size {
				at -= m.size
				continue
			}
			n := min(m.size-at, size)
			if m.off < 0 {
				add(-1, n)
			} else {
				add(m.off+at, n)
			}
			at, size = 0, size-n
			if size == 0 {
				break
			}
		}
		if size > 0 {
			return nil, failf(fileformat.Corrupt, "udf: block %d lies past the metadata partition", block)
		}
	default:
		add((p.start+int64(block))*u.bs, size)
	}
	if len(out) == 0 {
		out = []span{{-1, 0}}
	}
	return out, nil
}

// entry reads the file entry at a.
func (u *udfReader) entry(a udfAddr) (*udfEntry, error) {
	le := binary.LittleEndian
	var id uint16
	var b []byte
	var at int64
	for hops := 0; ; hops++ {
		s, err := u.spans(a.part, a.block, u.bs)
		if err != nil {
			return nil, err
		}
		at = s[0].off
		if id, b, err = u.tagged(at, u.bs); err != nil {
			return nil, err
		}
		// a write-once disc rewrites an entry by pointing on from behind it
		next := []byte(nil)
		if id == udfIndirect {
			next = b
		} else if le.Uint16(b[20:]) == 4096 {
			if nid, nb, err := u.tagged(at+u.bs, u.bs); err == nil && nid == udfIndirect {
				next = nb
			}
		}
		if next == nil || udfLong(next[36:]).size == 0 {
			break
		}
		if hops > 1000 {
			return nil, failf(fileformat.Corrupt, "udf: file entries go in a circle")
		}
		a = udfLong(next[36:])
	}
	e := &udfEntry{at: at, kind: b[27], flags: le.Uint16(b[34:]), uid: le.Uint32(b[36:]), gid: le.Uint32(b[40:]),
		mode: udfMode(le.Uint32(b[44:]), le.Uint16(b[34:])), size: int64(le.Uint64(b[56:]))}
	var ea, ad int64
	head := int64(176)
	switch id {
	case udfFile:
		e.atime, e.mtime, e.ctime = udfTime(b[72:]), udfTime(b[84:]), udfTime(b[96:])
		ea, ad = int64(le.Uint32(b[168:])), int64(le.Uint32(b[172:]))
	case udfFileExt:
		head = 216
		e.atime, e.mtime, e.btime, e.ctime = udfTime(b[80:]), udfTime(b[92:]), udfTime(b[104:]), udfTime(b[116:])
		e.streams = udfLong(b[152:])
		e.hasStreams = e.streams.size > 0
		ea, ad = int64(le.Uint32(b[208:])), int64(le.Uint32(b[212:]))
	default:
		return nil, failf(fileformat.Corrupt, "udf: no file entry at %d", at)
	}
	if e.size < 0 || ea+ad > u.bs-head {
		return nil, failf(fileformat.Corrupt, "udf: bad file entry at %d", at)
	}
	if e.flags&7 == 3 { // the content sits in the entry
		e.spans = []span{{at + head + ea, min(e.size, ad)}}
		e.short = e.size > ad
		return e, nil
	}
	err := u.extents(e, b[head+ea:head+ea+ad], a.part)
	return e, err
}

// extents reads the allocation descriptors of e, those kept elsewhere
// included, up to its size.
func (u *udfReader) extents(e *udfEntry, d []byte, part uint16) error {
	le := binary.LittleEndian
	step := map[uint16]int{0: 8, 1: 16, 2: 20}[e.flags&7]
	if step == 0 {
		return failf(fileformat.Corrupt, "udf: bad file entry at %d", e.at)
	}
	left := e.size
	for n := 0; len(d) >= step && left > 0; n++ {
		if n > udfMaxExtents || len(e.spans) > udfMaxExtents {
			return failf(fileformat.Limit, "udf: a file in more than %d pieces", udfMaxExtents)
		}
		x := d[:step]
		d = d[step:]
		kind, a := le.Uint32(x)>>30, udfAddr{size: int64(le.Uint32(x) & 0x3fffffff), part: part}
		switch step {
		case 8:
			a.block = le.Uint32(x[4:])
		case 16:
			a = udfLong(x)
		default:
			a.block, a.part = le.Uint32(x[12:]), le.Uint16(x[16:])
		}
		if a.size == 0 {
			break
		}
		if kind == 3 {
			s, err := u.spans(a.part, a.block, u.bs)
			if err != nil {
				return err
			}
			id, b, err := u.tagged(s[0].off, u.bs)
			if err != nil {
				return err
			}
			if id != udfMoreExtent || int64(le.Uint32(b[20:])) > u.bs-24 {
				return failf(fileformat.Corrupt, "udf: bad extent list")
			}
			d = b[24 : 24+le.Uint32(b[20:])]
			continue
		}
		size := min(a.size, left)
		left -= size
		if kind != 0 { // set aside, never written
			e.spans = append(e.spans, span{-1, size})
			continue
		}
		s, err := u.spans(a.part, a.block, size)
		if err != nil {
			return err
		}
		e.spans = append(e.spans, s...)
	}
	e.short = left > 0
	return nil
}

func (u *udfReader) content(e *udfEntry) io.Reader {
	var parts []io.Reader
	for _, s := range e.spans {
		if s.off < 0 {
			parts = append(parts, io.LimitReader(zeros{}, s.size))
			continue
		}
		have := min(max(u.src.size-s.off, 0), s.size)
		parts = append(parts, io.NewSectionReader(u.src.ra, s.off, have))
		if have < s.size {
			parts = append(parts, errReader{io.ErrUnexpectedEOF})
		}
	}
	if e.short {
		parts = append(parts, errReader{failf(fileformat.Corrupt, "udf: the file has fewer blocks than its size")})
	}
	return io.MultiReader(parts...)
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// udfMode turns the permissions into the POSIX bits.
func udfMode(p uint32, flags uint16) uint32 {
	var m uint32
	for i := range 3 { // others, group, owner: execute, write, read
		set := p >> (5 * i)
		m |= (set>>2&1<<2 | set&2 | set&1) << (3 * i)
	}
	return m | uint32(flags>>6&1)<<11 | uint32(flags>>7&1)<<10 | uint32(flags>>8&1)<<9
}

func udfTime(b []byte) time.Time {
	le := binary.LittleEndian
	zone, year := int(le.Uint16(b)&0xfff), int(int16(le.Uint16(b[2:])))
	if b[4] == 0 || b[5] == 0 {
		return time.Time{}
	}
	if zone >= 0x800 {
		zone -= 0x1000
	}
	if zone < -1440 || zone > 1440 { // -2047: not said
		zone = 0
	}
	nano := int(b[9])*10_000_000 + int(b[10])*100_000 + int(b[11])*1000
	return time.Date(year, time.Month(b[4]), int(b[5]), int(b[6]), int(b[7]), int(b[8]), nano, time.FixedZone("", zone*60)).UTC()
}

// udfName reads a name: one byte for how wide its characters are, and those.
func udfName(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	wide, b := b[0], b[1:]
	if wide != 16 && wide != 255 {
		return latin1(string(b))
	}
	w := make([]uint16, len(b)/2)
	for i := range w {
		w[i] = binary.BigEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(w))
}

// ---- the tree ---------------------------------------------------------------

// udfDir walks a directory. prefix goes in front of its names: the path and a
// slash or, for the streams of a file, a colon.
func (u *udfReader) udfDir(d *udfEntry, prefix string, depth int) error {
	where := "/" + strings.TrimRight(prefix, "/:")
	if depth > isoMaxDepth || d.size > isoMaxDir || u.inside[d.at] {
		return failf(fileformat.Corrupt, "udf: %s: directories nest in a loop, too deep or too large", where)
	}
	u.inside[d.at] = true
	defer delete(u.inside, d.at)
	if err := u.b.charge(d.size); err != nil {
		return err
	}
	b, err := io.ReadAll(u.content(d))
	if err != nil {
		return err
	}
	le := binary.LittleEndian
	for len(b) >= 38 {
		nameLen, use := int(b[19]), int(le.Uint16(b[36:]))
		n := (38 + use + nameLen + 3) &^ 3
		if le.Uint16(b) != udfFileID || 38+use+nameLen > len(b) || !udfTag(b[:min(n, len(b))]) {
			return failf(fileformat.Corrupt, "udf: %s: bad directory record", where)
		}
		id := b[:38+use+nameLen]
		b = b[min(n, len(b)):]
		if id[18]&0x0c != 0 { // deleted, or the parent
			continue
		}
		if err := u.udfMember(prefix+udfName(id[38+use:]), udfLong(id[20:]), id[18]&2 != 0, depth); err != nil {
			return err
		}
	}
	return nil
}

func (u *udfReader) udfMember(name string, at udfAddr, isDir bool, depth int) error {
	e := &entry{name: name, exact: true, Member: Member{Type: File, Size: -1}}
	f, err := u.entry(at)
	if err != nil {
		if e.err = err; isDir {
			e.Type, e.Size = Dir, 0
			if yerr := u.yield(e); yerr != nil {
				return yerr
			}
			return err
		}
		return u.yield(e)
	}
	e.Size, e.Mode, e.UID, e.GID = f.size, f.mode, f.uid, f.gid
	e.Atime, e.Mtime, e.Ctime, e.Btime = f.atime, f.mtime, f.ctime, f.btime
	if f.uid == 0xffffffff { // not said
		e.UID = 0
	}
	if f.gid == 0xffffffff {
		e.GID = 0
	}
	skip := false
	switch {
	case isDir || f.kind == 4:
		e.Type, e.Size = Dir, 0
		skip = u.rest
	case f.kind == 12:
		e.Type, e.LinkTarget = Symlink, u.udfLink(f)
		skip = u.rest
	case f.kind == 6 || f.kind == 7 || f.kind == 9 || f.kind == 10:
		e.Type, e.Size = Special, 0
		skip = u.rest
	default:
		if f.size == 0 {
			skip = u.rest
		} else if len(f.spans) > 0 && f.spans[0].off >= 0 {
			key := uint32(f.spans[0].off / isoSector)
			skip = u.rest && u.seen[key]
			if f.flags&7 != 3 {
				u.seen[key] = true
			}
		}
		if len(f.spans) == 1 && !f.short && f.spans[0].off >= 0 && f.spans[0].off+f.size <= u.src.size {
			e.at = io.NewSectionReader(u.src.ra, f.spans[0].off, f.size)
		}
		e.open = func() (io.Reader, error) { return u.b.meter(u.content(f)), nil }
	}
	if !skip {
		if err := u.yield(e); err != nil {
			return err
		}
	}
	if e.Type == Dir {
		if err := u.udfDir(f, name+"/", depth+1); err != nil {
			return err
		}
	}
	if f.hasStreams {
		s, err := u.entry(f.streams)
		if err != nil {
			return err
		}
		return u.udfDir(s, name+":", depth+1)
	}
	return nil
}

// udfLink puts a symlink's target together from its components.
func (u *udfReader) udfLink(f *udfEntry) string {
	b, _ := io.ReadAll(io.LimitReader(u.content(f), 64<<10))
	var parts []string
	for len(b) >= 4 && len(b) >= 4+int(b[1]) {
		switch b[0] {
		case 1, 2:
			parts = []string{""}
		case 3:
			parts = append(parts, "..")
		case 4:
			parts = append(parts, ".")
		case 5:
			parts = append(parts, udfName(b[4:4+int(b[1])]))
		}
		b = b[4+int(b[1]):]
	}
	if len(parts) == 1 && parts[0] == "" {
		return "/"
	}
	return strings.Join(parts, "/")
}
