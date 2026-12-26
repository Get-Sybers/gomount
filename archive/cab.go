package archive

// The CAB reader is clean-room, from Microsoft's cabinet format description:
// the header, the folders (one compressed stream each), the files (a range of
// a folder's stream) and the data blocks. MSZIP is deflate with the previous
// block as its dictionary; LZX is in lzx.go, Quantum in quantum.go. The cabinets of a set are read as one: a folder, and a block in
// it, may go on from one cabinet to the next.

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Get-Sybers/gomount/lzx"
	"github.com/Get-Sybers/gopinfo/fileformat"
)

const (
	cabHasPrev     = 0x1
	cabHasNext     = 0x2
	cabHasReserve  = 0x4
	cabBlock       = 32 << 10 // a data block's unpacked size, but the last
	cabUTF8        = 0x80
	cabFromPrev    = 0xfffd // folder numbers from here: the file spans cabinets
	cabToNext      = 0xfffe
	cabBoth        = 0xffff
	cabMaxNameSize = 256
	cabMaxSet      = 4096
)

// cabFolder is one compressed stream, a piece in each cabinet it lies in.
type cabFolder struct {
	pieces []cabPiece
	method uint16
	ends   error // set when the last piece goes on in a cabinet that is not there
	starts error // set when the first piece does not begin the stream
}

type cabPiece struct {
	src     io.ReaderAt
	data    int64 // offset of the first block
	blocks  int
	reserve int // bytes set aside in each block's header
}

type cabFile struct {
	name   string
	size   int64
	off    int64 // in the folder's stream
	folder int
	mtime  time.Time
}

// cabinet is one file of a set, or all there is.
type cabinet struct {
	name       string
	set        uint16
	prev, next string // the neighbours' names, where the header has them
	hasPrev    bool
	hasNext    bool
	folders    []cabFolder
	files      []cabFile
	err        error // the directory or the file ends early
}

func readCAB(src source, b *budget, yield func(*entry) error) error {
	own, err := readCabinet(src)
	if err != nil {
		return err
	}
	set := []*cabinet{own}
	alone := failf(fileformat.Unsupported, "cab: the file goes on in another cabinet of the set")
	before, after := alone, alone
	if src.dir != nil && (own.hasPrev || own.hasNext) {
		var open []*part
		defer func() {
			for _, p := range open {
				_ = p.Close()
			}
		}()
		set, before, after = cabSet(src, own, &open)
	}
	folders, files := joinCabinets(set, before, after)

	// a folder unpacks front to back
	sort.SliceStable(files, func(i, j int) bool {
		if files[i].folder != files[j].folder {
			return files[i].folder < files[j].folder
		}
		return files[i].off < files[j].off
	})

	var stream *cabStream
	current := -1
	for _, f := range files {
		e := &entry{name: f.name, exact: true, Member: Member{Type: File, Size: f.size, Mtime: f.mtime}}
		switch {
		case f.folder >= len(folders):
			e.err = failf(fileformat.Corrupt, "cab: the file names folder %d of %d", f.folder, len(folders))
		case folders[f.folder].starts != nil:
			e.err = folders[f.folder].starts
		default:
			e.open = func() (io.Reader, error) {
				if f.folder != current || stream.pos > f.off {
					stream = &cabStream{folder: folders[f.folder]}
					stream.r = b.meter(stream.start())
					current = f.folder
				}
				if _, err := io.CopyN(io.Discard, stream, f.off-stream.pos); err != nil {
					return nil, unexpected(err)
				}
				return &cabFileReader{s: stream, left: f.size}, nil
			}
		}
		if err := yield(e); err != nil {
			return err
		}
	}
	for _, c := range set {
		if c.err != nil {
			return c.err
		}
	}
	if src.dir != nil && set[0].hasPrev {
		return before
	}
	if src.dir != nil && set[len(set)-1].hasNext {
		return after
	}
	return nil
}

// cabSet finds the cabinets of the set own is in, from the first there is on.
// before and after say what is missing at either end.
func cabSet(src source, own *cabinet, open *[]*part) (set []*cabinet, before, after error) {
	load := func(name string) (*cabinet, error) {
		name = name[strings.LastIndexAny(name, `/\`)+1:]
		p, err := src.dir.open(name)
		if err != nil {
			return nil, err
		}
		c, err := readCabinet(p.source())
		if err != nil || c.set != own.set || len(*open) > cabMaxSet {
			_ = p.Close()
			if err == nil {
				err = &missingPart{name}
			}
			return nil, err
		}
		*open = append(*open, p)
		return c, nil
	}
	// a cabinet names the one its first file starts in, which may be further
	// back than the one before
	first := own
	seen := map[string]bool{own.name: true}
	for first.hasPrev {
		c, err := load(first.prev)
		if err != nil {
			before = err
			break
		}
		if seen[c.name] {
			before = failf(fileformat.Corrupt, "cab: the cabinets of the set name each other in a circle")
			break
		}
		seen[c.name] = true
		first = c
	}
	onwards := func(c *cabinet) bool {
		set, after = []*cabinet{c}, nil
		seen = map[string]bool{c.name: true}
		found := c == own || c.name == own.name
		for c.hasNext {
			n, err := load(c.next)
			if err == nil && seen[n.name] {
				err = failf(fileformat.Corrupt, "cab: the cabinets of the set name each other in a circle")
			}
			if err != nil {
				after = err
				break
			}
			seen[n.name] = true
			set, c = append(set, n), n
			found = found || n.name == own.name
		}
		return found
	}
	if !onwards(first) {
		before = after // the gap is between the first cabinet and this one
		onwards(own)
	}
	src.dir.used = src.dir.used[:0]
	for _, c := range set {
		src.dir.used = append(src.dir.used, c.name)
	}
	return set, before, after
}

// joinCabinets puts the folders and files of the set together. A file that
// spans cabinets is listed in each of them, and counts where it starts.
func joinCabinets(set []*cabinet, before, after error) (folders []cabFolder, files []cabFile) {
	for i, c := range set {
		fromPrev, toNext := false, false
		for _, f := range c.files {
			fromPrev = fromPrev || f.folder == cabFromPrev || f.folder == cabBoth
			toNext = toNext || f.folder == cabToNext || f.folder == cabBoth
		}
		shift := len(folders)
		own := c.folders
		if fromPrev && len(own) > 0 {
			if i > 0 && shift > 0 {
				shift--
				last := &folders[shift]
				last.pieces = append(last.pieces, own[0].pieces...)
				last.ends = nil
				own = own[1:]
			} else {
				own[0].starts = before
			}
		}
		folders = append(folders, own...)
		if toNext && len(folders) > 0 && i == len(set)-1 {
			folders[len(folders)-1].ends = after
		}
		for _, f := range c.files {
			switch f.folder {
			case cabFromPrev, cabBoth:
				if i > 0 {
					continue
				}
				f.folder = shift
			case cabToNext:
				f.folder = len(folders) - 1
			default:
				f.folder += shift
			}
			files = append(files, f)
		}
	}
	return folders, files
}

// readCabinet reads the directory of one cabinet.
func readCabinet(src source) (*cabinet, error) {
	sr := src.reader()
	var h struct {
		Signature, _    uint32
		Size, _         uint32
		Files, _        uint32
		Minor, Major    uint8
		Folders, NFiles uint16
		Flags           uint16
		Set, Index      uint16
	}
	if err := binary.Read(sr, binary.LittleEndian, &h); err != nil {
		return nil, unexpected(err)
	}
	if h.Signature != 0x4643534d {
		return nil, failf(fileformat.Corrupt, "cab: %s is not a cabinet", src.name)
	}
	var reserve struct {
		Header       uint16
		Folder, Data uint8
	}
	if h.Flags&cabHasReserve != 0 {
		if err := binary.Read(sr, binary.LittleEndian, &reserve); err != nil {
			return nil, unexpected(err)
		}
	}
	c := &cabinet{name: src.name, set: h.Set, hasPrev: h.Flags&cabHasPrev != 0, hasNext: h.Flags&cabHasNext != 0}
	pos, _ := sr.Seek(int64(reserve.Header), io.SeekCurrent)
	for _, n := range []struct {
		has  bool
		name *string
	}{{c.hasPrev, &c.prev}, {c.hasNext, &c.next}} {
		for i := 0; n.has && i < 2; i++ { // the cabinet's name, then the disk's
			s, err := cString(sr, pos)
			if err != nil {
				return nil, err
			}
			if i == 0 {
				*n.name = s
			}
			pos += int64(len(s)) + 1
		}
	}
	c.folders = make([]cabFolder, h.Folders)
	for i := range c.folders {
		var f struct {
			Data           uint32
			Blocks, Method uint16
		}
		if err := binary.Read(io.NewSectionReader(sr, pos, 8), binary.LittleEndian, &f); err != nil {
			return nil, unexpected(err)
		}
		c.folders[i] = cabFolder{method: f.Method,
			pieces: []cabPiece{{src: sr, data: int64(f.Data), blocks: int(f.Blocks), reserve: int(reserve.Data)}}}
		pos += 8 + int64(reserve.Folder)
	}

	c.files = make([]cabFile, 0, h.NFiles)
	pos = int64(h.Files)
	for range h.NFiles {
		var f struct {
			Size, Off                 uint32
			Folder, Date, Time, Attrs uint16
		}
		if err := binary.Read(io.NewSectionReader(sr, pos, 16), binary.LittleEndian, &f); err != nil {
			c.err = unexpected(err)
			return c, nil
		}
		name, err := cString(sr, pos+16)
		if err != nil {
			c.err = err
			return c, nil
		}
		pos += 16 + int64(len(name)) + 1
		if f.Attrs&cabUTF8 == 0 {
			name = latin1(name)
		}
		c.files = append(c.files, cabFile{name: name, size: int64(f.Size), off: int64(f.Off), folder: int(f.Folder), mtime: dosTime(f.Date, f.Time)})
	}
	if int64(h.Size) > src.size {
		c.err = failf(fileformat.Truncated, "cab: the cabinet ends at %d of %d bytes", src.size, h.Size)
	}
	return c, nil
}

func cString(ra io.ReaderAt, off int64) (string, error) {
	var b [cabMaxNameSize + 1]byte
	n, _ := ra.ReadAt(b[:], off)
	i := bytes.IndexByte(b[:n], 0)
	switch {
	case i >= 0:
		return string(b[:i]), nil
	case n < len(b):
		return "", io.ErrUnexpectedEOF
	}
	return "", failf(fileformat.Corrupt, "cab: a name longer than %d bytes", cabMaxNameSize)
}

// latin1 reads a name in the writer's code page, which the cabinet does not
// name: ASCII holds in all of them.
func latin1(s string) string {
	r := make([]rune, len(s))
	for i := range len(s) {
		r[i] = rune(s[i])
	}
	return string(r)
}

// dosTime reads an MS-DOS date and time, which carry no zone, as UTC.
func dosTime(d, t uint16) time.Time {
	if d == 0 {
		return time.Time{}
	}
	return time.Date(1980+int(d>>9), time.Month(d>>5&0xf), int(d&0x1f), int(t>>11), int(t>>5&0x3f), int(t&0x1f)*2, 0, time.UTC)
}

// cabFileReader is one file's range of the folder stream.
type cabFileReader struct {
	s    *cabStream
	left int64
}

func (c *cabFileReader) Read(p []byte) (int, error) {
	if c.left == 0 {
		return 0, io.EOF
	}
	n, err := c.s.Read(p[:min(int64(len(p)), c.left)])
	c.left -= int64(n)
	if err != nil && isEOF(err) && c.left > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// cabStream is a folder's unpacked stream.
type cabStream struct {
	folder cabFolder
	r      io.Reader
	pos    int64 // unpacked bytes delivered
	piece  int   // of the folder, being read
	next   int   // blocks taken of it
	off    int64 // offset of the next one
}

func (s *cabStream) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.pos += int64(n)
	return n, err
}

func (s *cabStream) start() io.Reader {
	switch s.folder.method & 0xf {
	case 0:
		return &blockReader{next: func() ([]byte, error) { b, _, err := s.block(); return b, err }}
	case 1:
		var dict []byte
		return &blockReader{next: func() ([]byte, error) {
			b, size, err := s.block()
			if err != nil {
				return nil, err
			}
			if len(b) < 2 || b[0] != 'C' || b[1] != 'K' {
				return nil, failf(fileformat.Corrupt, "cab: bad MSZIP block")
			}
			out := make([]byte, size)
			if _, err := io.ReadFull(flate.NewReaderDict(bytes.NewReader(b[2:]), dict), out); err != nil {
				return nil, failf(fileformat.Corrupt, "cab: MSZIP: %v", err)
			}
			dict = out
			return out, nil
		}}
	case 3:
		window := s.folder.method >> 8 & 0x1f
		if window < 15 || window > 21 {
			return errReader{failf(fileformat.Corrupt, "cab: a 2^%d LZX window", window)}
		}
		z := lzx.New(uint(window))
		return &blockReader{next: func() ([]byte, error) {
			b, size, err := s.block()
			if err != nil {
				return nil, err
			}
			out, err := z.Next(b, size)
			if err != nil {
				err = failf(fileformat.Corrupt, "cab: %v", err)
			}
			return out, err
		}}
	case 2:
		window := s.folder.method >> 8 & 0x1f
		if window < 10 || window > 21 {
			return errReader{failf(fileformat.Corrupt, "cab: a 2^%d Quantum window", window)}
		}
		q := newQuantum(uint(window))
		return &blockReader{next: func() ([]byte, error) {
			b, size, err := s.block()
			if err != nil {
				return nil, err
			}
			return q.block(b, size)
		}}
	}
	return errReader{failf(fileformat.Corrupt, "cab: unknown compression %d", s.folder.method&0xf)}
}

// block reads the next data block and its unpacked size. One split between
// two cabinets has no size in the first.
func (s *cabStream) block() ([]byte, int, error) {
	b, size, err := s.part()
	for err == nil && size == 0 {
		if s.piece != len(s.folder.pieces)-1 && s.next != s.folder.pieces[s.piece].blocks {
			return nil, 0, failf(fileformat.Corrupt, "cab: a block without a size")
		}
		var more []byte
		more, size, err = s.part()
		if isEOF(err) {
			err = failf(fileformat.Corrupt, "cab: a block without a size")
		}
		if b = append(b, more...); len(b) > 1<<20 {
			return nil, 0, failf(fileformat.Corrupt, "cab: a block in too many parts")
		}
	}
	return b, size, err
}

// part reads what the cabinet has of the next block, checked.
func (s *cabStream) part() ([]byte, int, error) {
	for s.next == s.folder.pieces[s.piece].blocks {
		if s.piece == len(s.folder.pieces)-1 {
			if s.folder.ends != nil {
				return nil, 0, s.folder.ends
			}
			return nil, 0, io.EOF
		}
		s.piece++
		s.next = 0
	}
	p := s.folder.pieces[s.piece]
	if s.next == 0 {
		s.off = p.data
	}
	s.next++
	h := make([]byte, 8+p.reserve)
	if _, err := p.src.ReadAt(h, s.off); err != nil {
		return nil, 0, unexpected(err)
	}
	packed, size := int(binary.LittleEndian.Uint16(h[4:])), int(binary.LittleEndian.Uint16(h[6:]))
	if size > cabBlock {
		return nil, 0, failf(fileformat.Corrupt, "cab: a %d byte block", size)
	}
	b := make([]byte, packed)
	if _, err := p.src.ReadAt(b, s.off+int64(len(h))); err != nil && packed > 0 {
		return nil, 0, unexpected(err)
	}
	s.off += int64(len(h) + packed)
	if want := binary.LittleEndian.Uint32(h); want != 0 && cabChecksum(h[4:], cabChecksum(b, 0)) != want {
		return nil, 0, failf(fileformat.Corrupt, "cab: checksum error")
	}
	return b, size, nil
}

// cabChecksum folds b into sum: little-endian words, and the odd bytes at the
// end the other way round.
func cabChecksum(b []byte, sum uint32) uint32 {
	for ; len(b) >= 4; b = b[4:] {
		sum ^= binary.LittleEndian.Uint32(b)
	}
	var last uint32
	for _, c := range b {
		last = last<<8 | uint32(c)
	}
	return sum ^ last
}

// blockReader strings blocks into a stream.
type blockReader struct {
	next func() ([]byte, error)
	b    []byte
	err  error
}

func (r *blockReader) Read(p []byte) (int, error) {
	for len(r.b) == 0 {
		if r.err == nil {
			r.b, r.err = r.next()
		}
		if r.err != nil {
			if errors.Is(r.err, io.EOF) {
				return 0, io.EOF
			}
			return 0, r.err
		}
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}
