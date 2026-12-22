package archive

import (
	"encoding/binary"
	"hash"
	"hash/crc32"
	"io"
	"io/fs"

	"github.com/bodgit/sevenzip"
	"github.com/stangelandcl/ppmd"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// The 7z reader takes its decoders from a registry of its package. Deflate64
// and two filters are added there, and four replaced: AES, because gomount has no password and the
// refusal has to be told from damage, and the three whose memory the archive
// chooses, to bound it.
func init() {
	reg := func(id []byte, open func(props []byte, size uint64, r io.Reader) (io.Reader, error)) {
		sevenzip.RegisterDecompressor(id, func(props []byte, size uint64, in []io.ReadCloser) (io.ReadCloser, error) {
			if len(in) != 1 {
				return nil, failf(fileformat.Corrupt, "7z: a decoder with %d inputs", len(in))
			}
			d, err := open(props, size, in[0])
			if err != nil {
				return nil, err
			}
			return &closing{Reader: d, c: in[0]}, nil
		})
	}
	reg([]byte{0x06, 0xf1, 0x07, 0x01}, func([]byte, uint64, io.Reader) (io.Reader, error) { return nil, errEncrypted })
	reg([]byte{0x03, 0x01, 0x01}, func(props []byte, size uint64, r io.Reader) (io.Reader, error) {
		if len(props) != 5 {
			return nil, failf(fileformat.Corrupt, "7z: bad LZMA properties")
		}
		return openLZMA(props, size, r)
	})
	reg([]byte{0x21}, func(props []byte, _ uint64, r io.Reader) (io.Reader, error) { return openLZMA2(props, r) })
	branch := func(f branchFilter) func([]byte, uint64, io.Reader) (io.Reader, error) {
		return func(_ []byte, _ uint64, r io.Reader) (io.Reader, error) { return &branchReader{r: r, filter: f}, nil }
	}
	reg([]byte{0x03, 0x03, 0x04, 0x01}, branch(branchIA64))
	reg([]byte{0x03, 0x03, 0x07, 0x01}, branch(branchARMT))
	reg([]byte{0x04, 0x01, 0x09}, func(_ []byte, _ uint64, r io.Reader) (io.Reader, error) { return openDeflate64(r), nil })
	reg([]byte{0x03, 0x04, 0x01}, func(props []byte, size uint64, r io.Reader) (io.Reader, error) {
		if len(props) != 5 {
			return nil, failf(fileformat.Corrupt, "7z: bad PPMd properties")
		}
		mem := binary.LittleEndian.Uint32(props[1:])
		if err := checkDictionary(int64(mem)); err != nil {
			return nil, err
		}
		d, err := ppmd.NewH7zReader(io.NopCloser(r), int(props[0]), int(mem), int(size))
		if err != nil {
			return nil, err
		}
		return &d, nil
	})
}

func checkDictionary(n int64) error {
	if n > maxDictionary {
		return failf(fileformat.Limit, "a %d byte dictionary: more than the %d gomount gives a decoder", n, maxDictionary)
	}
	return nil
}

type closing struct {
	io.Reader
	c io.Closer
}

func (c *closing) Close() error { return c.c.Close() }

func read7z(src source, b *budget, yield func(*entry) error) error {
	if err := check7zHeader(src); err != nil {
		return err
	}
	zr, err := sevenzip.NewReader(src.ra, src.size)
	if err != nil {
		return err
	}
	inStream := map[int]int{}
	for _, f := range zr.File {
		if f.UncompressedSize > 0 {
			inStream[f.Stream]++
		}
	}
	for _, f := range zr.File {
		mode := f.Mode()
		e := &entry{name: f.Name, exact: true, chained: inStream[f.Stream] > 1 && f.UncompressedSize > 0, Member: Member{
			Type: File, Size: int64(f.UncompressedSize), Mode: permBits(mode),
			Mtime: f.Modified, Btime: f.Created, Atime: f.Accessed,
		}}
		var rc io.ReadCloser
		open := func() (io.Reader, error) {
			var err error
			if rc, err = f.Open(); err != nil {
				return nil, err
			}
			return b.meter(&crcReader{r: rc, h: crc32.NewIEEE(), left: e.Size, want: f.CRC32}), nil
		}
		switch {
		case mode.IsDir():
			e.Type, e.Size = Dir, 0
		case mode&fs.ModeSymlink != 0:
			e.Type = Symlink
			if r, err := open(); err == nil {
				t, _ := io.ReadAll(io.LimitReader(r, 64<<10))
				e.LinkTarget = string(t)
			}
		case mode&fs.ModeType != 0:
			e.Type = Special
		default:
			e.open = open
		}
		err := yield(e)
		if rc != nil {
			_ = rc.Close() // puts the decoder back where the next member of the stream finds it
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// crcReader holds a member to its size and checksum, where the decoder leaves
// them to its caller. A zero checksum is one the archive does not carry.
type crcReader struct {
	r    io.Reader
	h    hash.Hash32
	left int64
	want uint32
}

func (c *crcReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.h.Write(p[:n])
	c.left -= int64(n)
	if err != nil && isEOF(err) {
		switch {
		case c.left > 0:
			err = io.ErrUnexpectedEOF
		case c.want != 0 && c.h.Sum32() != c.want:
			err = failf(fileformat.Corrupt, "checksum error")
		}
	}
	return n, err
}
