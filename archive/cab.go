package archive

// The CAB reader is clean-room, from Microsoft's cabinet format description:
// the header, the folders (one compressed stream each), the files (a range of
// a folder's stream) and the data blocks. MSZIP is deflate with the previous
// block as its dictionary; LZX comes from NextronSystems/lzx. Quantum is not
// read, nor is a file that goes on in another cabinet of a set.

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"io"
	"sort"
	"time"

	"github.com/NextronSystems/lzx"
)

const (
	cabHasPrev     = 0x1
	cabHasNext     = 0x2
	cabHasReserve  = 0x4
	cabBlock       = 32 << 10 // a data block's unpacked size, but the last
	cabUTF8        = 0x80
	cabContinued   = 0xfffd // folder numbers from here: the file spans cabinets
	cabMaxNameSize = 256
)

type cabFolder struct {
	data   int64 // offset of the first block
	blocks int
	method uint16
}

type cabFile struct {
	name   string
	size   int64
	off    int64 // in the folder's stream
	folder int
	mtime  time.Time
}

func readCAB(src source, b *budget, yield func(*entry) error) error {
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
		return unexpected(err)
	}
	var reserve struct {
		Header       uint16
		Folder, Data uint8
	}
	if h.Flags&cabHasReserve != 0 {
		if err := binary.Read(sr, binary.LittleEndian, &reserve); err != nil {
			return unexpected(err)
		}
	}
	pos, _ := sr.Seek(int64(reserve.Header), io.SeekCurrent)
	for _, flag := range []uint16{cabHasPrev, cabHasNext} {
		for i := 0; h.Flags&flag != 0 && i < 2; i++ { // the cabinet's name, then the disk's
			s, err := cString(sr, pos)
			if err != nil {
				return err
			}
			pos += int64(len(s)) + 1
		}
	}
	folders := make([]cabFolder, h.Folders)
	for i := range folders {
		var f struct {
			Data           uint32
			Blocks, Method uint16
		}
		if err := binary.Read(io.NewSectionReader(sr, pos, 8), binary.LittleEndian, &f); err != nil {
			return unexpected(err)
		}
		folders[i] = cabFolder{data: int64(f.Data), blocks: int(f.Blocks), method: f.Method}
		pos += 8 + int64(reserve.Folder)
	}

	files := make([]cabFile, 0, h.NFiles)
	var dirErr error
	pos = int64(h.Files)
	for range h.NFiles {
		var f struct {
			Size, Off                 uint32
			Folder, Date, Time, Attrs uint16
		}
		if err := binary.Read(io.NewSectionReader(sr, pos, 16), binary.LittleEndian, &f); err != nil {
			dirErr = unexpected(err)
			break
		}
		name, err := cString(sr, pos+16)
		if err != nil {
			dirErr = err
			break
		}
		pos += 16 + int64(len(name)) + 1
		if f.Attrs&cabUTF8 == 0 {
			name = latin1(name)
		}
		files = append(files, cabFile{name: name, size: int64(f.Size), off: int64(f.Off), folder: int(f.Folder), mtime: dosTime(f.Date, f.Time)})
	}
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
		case f.folder >= cabContinued:
			e.err = failf(Unsupported, "cab: the file goes on in another cabinet of the set")
		case f.folder >= len(folders):
			e.err = failf(Corrupt, "cab: the file names folder %d of %d", f.folder, len(folders))
		default:
			e.open = func() (io.Reader, error) {
				if f.folder != current || stream.pos > f.off {
					stream = &cabStream{src: sr, folder: folders[f.folder], reserve: int(reserve.Data)}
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
	if dirErr != nil {
		return dirErr
	}
	if int64(h.Size) > src.size {
		return failf(Truncated, "cab: the cabinet ends at %d of %d bytes", src.size, h.Size)
	}
	return nil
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
	return "", failf(Corrupt, "cab: a name longer than %d bytes", cabMaxNameSize)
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
	src     *io.SectionReader
	folder  cabFolder
	reserve int
	r       io.Reader
	pos     int64 // unpacked bytes delivered
	next    int   // blocks taken
	off     int64 // offset of the next block
}

func (s *cabStream) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.pos += int64(n)
	return n, err
}

func (s *cabStream) start() io.Reader {
	s.off = s.folder.data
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
				return nil, failf(Corrupt, "cab: bad MSZIP block")
			}
			out := make([]byte, size)
			if _, err := io.ReadFull(flate.NewReaderDict(bytes.NewReader(b[2:]), dict), out); err != nil {
				return nil, failf(Corrupt, "cab: MSZIP: %v", err)
			}
			dict = out
			return out, nil
		}}
	case 3:
		window := s.folder.method >> 8 & 0x1f
		if window < 15 || window > 21 {
			return errReader{failf(Corrupt, "cab: a 2^%d LZX window", window)}
		}
		r, err := lzx.New(&blockReader{next: func() ([]byte, error) { b, _, err := s.block(); return b, err }}, 1<<window, 0)
		if err != nil {
			return errReader{unexpected(err)}
		}
		return r
	case 2:
		return errReader{failf(Unsupported, "cab: Quantum compression is not read")}
	}
	return errReader{failf(Corrupt, "cab: unknown compression %d", s.folder.method&0xf)}
}

// block reads the next data block, checked, and its unpacked size.
func (s *cabStream) block() ([]byte, int, error) {
	if s.next == s.folder.blocks {
		return nil, 0, io.EOF
	}
	s.next++
	h := make([]byte, 8+s.reserve)
	if _, err := s.src.ReadAt(h, s.off); err != nil {
		return nil, 0, unexpected(err)
	}
	packed, size := int(binary.LittleEndian.Uint16(h[4:])), int(binary.LittleEndian.Uint16(h[6:]))
	if size == 0 {
		return nil, 0, failf(Unsupported, "cab: the data goes on in another cabinet of the set")
	}
	if size > cabBlock {
		return nil, 0, failf(Corrupt, "cab: a %d byte block", size)
	}
	b := make([]byte, packed)
	if _, err := s.src.ReadAt(b, s.off+int64(len(h))); err != nil && packed > 0 {
		return nil, 0, unexpected(err)
	}
	s.off += int64(len(h) + packed)
	if want := binary.LittleEndian.Uint32(h); want != 0 && cabChecksum(h[4:], cabChecksum(b, 0)) != want {
		return nil, 0, failf(Corrupt, "cab: checksum error")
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
