package archive

import (
	"archive/tar"
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"path"
	"strings"
	"time"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// streamInfo is what a compressed stream says about the file in it: gzip
// alone does.
type streamInfo struct {
	name  string
	mtime time.Time
}

// decompress opens the stream of a compressed file.
func decompress(f fileformat.Format, r io.Reader) (io.Reader, streamInfo, error) {
	var d io.Reader
	var err error
	switch f {
	case fileformat.Gzip, fileformat.TarGzip:
		return openGzip(r)
	case fileformat.Bzip2, fileformat.TarBzip2:
		d = bzip2.NewReader(r)
	case fileformat.XZ, fileformat.TarXZ:
		d, err = openXZ(r)
	case fileformat.Zstd, fileformat.TarZstd:
		d, err = openZstd(r)
	case fileformat.Lzip, fileformat.TarLzip:
		d = &lzipReader{r: bufio.NewReader(r)}
	case fileformat.LZMA, fileformat.TarLZMA:
		d, err = openLZMAFile(r)
	case fileformat.LZ4, fileformat.TarLZ4:
		d, err = openLZ4(r)
	case fileformat.Compress, fileformat.TarZ:
		d, err = openCompress(r)
	default:
		err = failf(fileformat.Unsupported, "%s: not a compressed stream", f)
	}
	return d, streamInfo{}, err
}

// holdsTar reports whether the compressed file is a tar.
func holdsTar(f fileformat.Format, ra io.ReaderAt, size int64) (is bool) {
	defer func() {
		if recover() != nil {
			is = false // the walk meets the same decoder, and reports it
		}
	}()
	d, _, err := decompress(f, io.NewSectionReader(ra, 0, size))
	if err != nil {
		return false
	}
	var head [512]byte
	n, _ := io.ReadFull(d, head[:])
	return fileformat.Sniff(head[:n]) == fileformat.Tar
}

// readCompressed reads a compressed tar, or the one file of any other
// compressed stream.
func readCompressed(f fileformat.Format, src source, b *budget, yield func(*entry) error) error {
	d, info, err := decompress(f, src.reader())
	if err != nil {
		return err
	}
	z, _ := d.(*lzwReader)
	d = b.meter(d)
	if c := f.Compression(); c != "" && c != f {
		var check func(*tar.Header, *entry) error
		wrap := func(tr io.Reader) io.Reader { return tr }
		if z != nil && z.nine != nil {
			z.nine.tar, z.nine.limits = true, nineTar
			m := &nineMembers{z: z}
			check, wrap = m.entry, m.content
		}
		if err := tarMembers(tar.NewReader(d), yield, check, func(e *entry, tr io.Reader, _ bool) {
			e.open = func() (io.Reader, error) { return wrap(tr), nil }
		}); err != nil {
			return err
		}
		// what follows the tar's end marker carries the stream's checksum
		_, err := io.Copy(io.Discard, d)
		return err
	}
	if z != nil && z.nine != nil {
		d = &nineSingle{z: z, r: d}
	}
	name := info.name
	if name == "" {
		name = contentName(src.name)
	}
	return yield(&entry{name: name, Member: Member{Type: File, Size: -1, Mtime: info.mtime},
		open: func() (io.Reader, error) { return d, nil }})
}

// contentName names the file inside a compressed one the way the tools do: by
// dropping the suffix.
func contentName(name string) string {
	base := path.Base(strings.ReplaceAll(name, "\\", "/"))
	switch ext := path.Ext(base); strings.ToLower(ext) {
	case ".gz", ".bz2", ".xz", ".zst", ".lz", ".lzma", ".lz4", ".z":
		if s := strings.TrimSuffix(base, ext); s != "" {
			return s
		}
	}
	return "content"
}

// ---- gzip -------------------------------------------------------------------

// gzipReader reads the members of a gzip file one after another. Zero padding
// after the last is how tapes and block copies leave it; anything else there
// is data no gzip tool would show.
type gzipReader struct {
	br *bufio.Reader
	zr *gzip.Reader
}

func openGzip(r io.Reader) (io.Reader, streamInfo, error) {
	br := bufio.NewReader(r)
	zr, err := gzip.NewReader(br)
	if err != nil {
		return nil, streamInfo{}, unexpected(err)
	}
	zr.Multistream(false)
	return &gzipReader{br: br, zr: zr}, streamInfo{name: zr.Name, mtime: zr.ModTime}, nil
}

func (g *gzipReader) Read(p []byte) (int, error) {
	for {
		n, err := g.zr.Read(p)
		if n > 0 && errors.Is(err, io.EOF) {
			err = nil // the next call finds the end again
		}
		if n > 0 || !errors.Is(err, io.EOF) {
			return n, err
		}
		if err := skipZeros(g.br); err != nil {
			return 0, err
		}
		if err := g.zr.Reset(g.br); err != nil {
			return 0, failf(fileformat.Corrupt, "gzip: data after the end of the stream")
		}
		g.zr.Multistream(false)
	}
}

// skipZeros passes over padding; io.EOF when nothing else is left.
func skipZeros(br *bufio.Reader) error {
	for {
		c, err := br.ReadByte()
		if err != nil {
			return err
		}
		if c != 0 {
			return br.UnreadByte()
		}
	}
}

// unexpected turns the end of input where there had to be more into what it
// is.
func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// ---- lzip -------------------------------------------------------------------

// lzipReader reads an lzip file (RFC draft-diaz-lzip): members one after
// another, each a six-byte header, a raw LZMA stream with an end marker, and
// a trailer of CRC32, data size and member size.
type lzipReader struct {
	r     *bufio.Reader
	d     io.Reader // nil between members
	crc   uint32
	size  uint64
	count int
}

func (z *lzipReader) Read(p []byte) (int, error) {
	for {
		if z.d == nil {
			if err := z.next(); err != nil {
				return 0, err
			}
		}
		n, err := z.d.Read(p)
		z.crc = crc32.Update(z.crc, crc32.IEEETable, p[:n])
		z.size += uint64(n)
		if err != nil && isEOF(err) {
			if err = z.trailer(); err == nil && n == 0 {
				continue
			}
		}
		return n, err
	}
}

func (z *lzipReader) next() error {
	if z.count > 0 {
		if err := skipZeros(z.r); err != nil {
			return err
		}
	}
	var h [6]byte
	if _, err := io.ReadFull(z.r, h[:]); err != nil {
		return unexpected(err)
	}
	if string(h[:4]) != "LZIP" || h[4] != 1 {
		return failf(fileformat.Corrupt, "lzip: data after the end of the stream")
	}
	dict := uint32(1) << (h[5] & 0x1f)
	dict -= dict / 16 * uint32(h[5]>>5)
	if dict < 4<<10 || dict > 512<<20 {
		return failf(fileformat.Corrupt, "lzip: bad dictionary size")
	}
	props := binary.LittleEndian.AppendUint32([]byte{0x5d}, dict) // lc=3 lp=0 pb=2, always
	d, err := openLZMA(props, ^uint64(0), z.r)
	if err != nil {
		return err
	}
	z.d, z.crc, z.size = d, 0, 0
	z.count++
	return nil
}

func (z *lzipReader) trailer() error {
	z.d = nil
	var t [20]byte
	if _, err := io.ReadFull(z.r, t[:]); err != nil {
		return unexpected(err)
	}
	if binary.LittleEndian.Uint32(t[:]) != z.crc || binary.LittleEndian.Uint64(t[4:]) != z.size {
		return failf(fileformat.Corrupt, "lzip: checksum error")
	}
	return nil
}
