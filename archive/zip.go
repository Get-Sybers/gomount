package archive

import (
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz/lzma"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// maxDictionary bounds the window a decoder may ask for. 7-Zip's largest
// preset takes 256 MiB; a format allows gigabytes.
const maxDictionary = 256 << 20

const (
	zipFlagEncrypted = 0x1
	zipFlagMasked    = 0x2000 // the directory itself is encrypted, names masked
)

func readZip(src source, b *budget, yield func(*entry) error) error {
	if isSplitZip(src) {
		whole, missing, done, err := joinZip(src)
		defer done()
		if err != nil {
			return err
		}
		if err := readZipMembers(whole, b, yield); err != nil {
			return err
		}
		return missing
	}
	return readZipMembers(src, b, yield)
}

func readZipMembers(src source, b *budget, yield func(*entry) error) error {
	zr, err := zip.NewReader(src.ra, src.size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		if errors.Is(err, zip.ErrFormat) && !hasZipDirectory(src) {
			return failf(fileformat.Truncated, "zip: no central directory: the archive ends early")
		}
		return err
	}
	registerZipMethods(zr)
	for _, f := range zr.File {
		mode := f.Mode()
		e := &entry{name: f.Name, Member: Member{
			Type: File, Size: int64(f.UncompressedSize64), Mode: permBits(mode), Mtime: f.Modified,
		}}
		switch {
		case mode.IsDir():
			e.Type, e.Size = Dir, 0
		case mode&fs.ModeSymlink != 0:
			e.Type = Symlink
		case mode&fs.ModeType != 0:
			e.Type = Special
		}
		if e.Size < 0 {
			e.Size = -1
		}
		switch {
		case f.Flags&(zipFlagEncrypted|zipFlagMasked) != 0:
			e.err = errEncrypted
		case e.Type == Symlink:
			if rc, err := f.Open(); err == nil {
				t, _ := io.ReadAll(io.LimitReader(b.meter(rc), 64<<10))
				e.LinkTarget = string(t)
			}
		default:
			e.open = func() (io.Reader, error) {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				return b.meter(rc), nil
			}
		}
		if err := yield(e); err != nil {
			return err
		}
	}
	return nil
}

// hasZipDirectory looks for the end-of-central-directory record, which a zip
// cut short has lost.
func hasZipDirectory(src source) bool {
	n := min(src.size, 22+0xffff)
	tail := make([]byte, n)
	got, _ := src.ra.ReadAt(tail, src.size-n)
	return bytes.Contains(tail[:got], []byte("PK\x05\x06"))
}

// registerZipMethods adds the methods past store and deflate.
func registerZipMethods(zr *zip.Reader) {
	reg := func(method uint16, open func(io.Reader) (io.Reader, error)) {
		zr.RegisterDecompressor(method, func(r io.Reader) io.ReadCloser {
			d, err := open(r)
			if err != nil {
				return io.NopCloser(errReader{err})
			}
			return io.NopCloser(d)
		})
	}
	var model []byte // PPMd's memory, for one member after another
	reg(9, func(r io.Reader) (io.Reader, error) { return openDeflate64(r), nil })
	reg(98, func(r io.Reader) (io.Reader, error) { return openPPMd(r, &model) })
	reg(12, func(r io.Reader) (io.Reader, error) { return bzip2.NewReader(r), nil })
	reg(14, openZipLZMA)
	reg(93, openZstd)
	reg(95, openXZ)
}

// openZipLZMA reads zip's LZMA framing: a version, the length of the
// properties, and the properties, in front of a raw stream.
func openZipLZMA(r io.Reader) (io.Reader, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint16(h[2:]) != 5 {
		return nil, failf(fileformat.Corrupt, "zip: bad LZMA properties")
	}
	var props [5]byte
	if _, err := io.ReadFull(r, props[:]); err != nil {
		return nil, err
	}
	return openLZMA(props[:], ^uint64(0), r)
}

// openLZMA reads a raw LZMA stream given its properties and its unpacked
// size, all ones when an end marker closes it.
func openLZMA(props []byte, size uint64, r io.Reader) (io.Reader, error) {
	h := binary.LittleEndian.AppendUint64(bytes.Clone(props), size)
	return lzma.ReaderConfig{DictCap: maxDictionary}.NewReader(prefixed(h, r))
}

func openZstd(r io.Reader) (io.Reader, error) {
	return zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxDictionary))
}

// prefixed puts head in front of r, and stays an io.ByteReader when r is one:
// the LZMA decoder then takes no byte past the end of its stream.
func prefixed(head []byte, r io.Reader) io.Reader {
	br, ok := r.(io.ByteReader)
	if !ok {
		return io.MultiReader(bytes.NewReader(head), r)
	}
	return &prefixedReader{head: head, r: r, br: br}
}

type prefixedReader struct {
	head []byte
	r    io.Reader
	br   io.ByteReader
}

func (p *prefixedReader) Read(b []byte) (int, error) {
	if len(p.head) > 0 {
		n := copy(b, p.head)
		p.head = p.head[n:]
		return n, nil
	}
	return p.r.Read(b)
}

func (p *prefixedReader) ReadByte() (byte, error) {
	if len(p.head) > 0 {
		c := p.head[0]
		p.head = p.head[1:]
		return c, nil
	}
	return p.br.ReadByte()
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// permBits folds an fs.FileMode back to the POSIX permission bits.
func permBits(mode fs.FileMode) uint32 {
	perm := uint32(mode.Perm())
	if mode&fs.ModeSetuid != 0 {
		perm |= 0o4000
	}
	if mode&fs.ModeSetgid != 0 {
		perm |= 0o2000
	}
	if mode&fs.ModeSticky != 0 {
		perm |= 0o1000
	}
	return perm
}
