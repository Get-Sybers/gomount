// Package archive reads ordinary archives — ZIP (and everything built on it:
// EPUB, CBZ, OOXML, ODF, JAR), RAR, 7z, tar bare or compressed, single-file
// compressed streams, ISO 9660, UDF and CAB — as gomount volumes, and opens an
// archive that is a member of another in turn. A set of volumes reads whole
// from any one of its files, given the directory they are in.
//
// Every operation is one bounded walk (Archive.Walk): members come in archive
// order, their bytes straight from the decoder, so nothing is unpacked to
// disk. A nested archive is held, still packed, while its own members are
// walked: in memory up to memoryCap, beyond it in an unlinked spool file under
// the temp dir (TMPDIR) — never where its container lets it be read in place.
//
// What cannot be read is never silent. A Problem names the member or archive
// and one of five outcomes: encrypted, truncated, corrupt, unsupported, or a
// limit reached. Limits bounds the work an archive can cause: members,
// unpacked bytes and nesting depth.
//
// Detection is by content, never by name. A UAC collection is an archive too;
// the uac package reads that layout, and its callers ask it first.
package archive

import (
	"bytes"
	"encoding/binary"
	"io"
	"io/fs"
	"strconv"
	"strings"
)

// Format names an archive format.
type Format string

// The formats Open reads. A compressed tar and a compressed single file share
// a container magic and part ways on what the stream holds.
const (
	Zip      Format = "zip"
	RAR      Format = "rar" // the 1.5–4.x format
	RAR5     Format = "rar5"
	SevenZip Format = "7z"
	Tar      Format = "tar"
	Gzip     Format = "gzip"
	Bzip2    Format = "bzip2"
	XZ       Format = "xz"
	Zstd     Format = "zstd"
	Lzip     Format = "lzip"
	LZMA     Format = "lzma"
	LZ4      Format = "lz4"
	Compress Format = "compress" // .Z
	ISO9660  Format = "iso9660"  // UDF beside it included
	UDF      Format = "udf"      // UDF alone
	CAB      Format = "cab"

	TarGzip  Format = "tar.gz"
	TarBzip2 Format = "tar.bz2"
	TarXZ    Format = "tar.xz"
	TarZstd  Format = "tar.zst"
	TarLzip  Format = "tar.lz"
	TarLZMA  Format = "tar.lzma"
	TarLZ4   Format = "tar.lz4"
	TarZ     Format = "tar.Z"
)

// tarOf is what a compressed stream is called when it holds a tar.
var tarOf = map[Format]Format{Gzip: TarGzip, Bzip2: TarBzip2, XZ: TarXZ, Zstd: TarZstd, Lzip: TarLzip, LZMA: TarLZMA,
	LZ4: TarLZ4, Compress: TarZ}

// sniffLen is the head Sniff needs: the ISO 9660 volume descriptor sits at
// 32 KiB, every other magic in the first tar block.
const sniffLen = isoDescriptors + 6

// Sniff names the container format of a file by the first bytes of it, "" when
// it is none of them. A compressed tar reports its compression.
func Sniff(head []byte) Format {
	has := func(off int, magic string) bool {
		return len(head) >= off+len(magic) && string(head[off:off+len(magic)]) == magic
	}
	switch {
	case has(0, "PK\x03\x04"), has(0, "PK\x05\x06"), has(0, "PK\x07\x08PK\x03\x04"):
		return Zip
	case has(0, "Rar!\x1a\x07\x01\x00"):
		return RAR5
	case has(0, "Rar!\x1a\x07\x00"):
		return RAR
	case has(0, "7z\xbc\xaf\x27\x1c"):
		return SevenZip
	case has(0, "\x1f\x8b\x08") && len(head) > 3 && head[3]&0xe0 == 0: // deflate, no reserved flag
		return Gzip
	case has(0, "BZh") && len(head) > 3 && head[3] >= '1' && head[3] <= '9' &&
		(has(4, "\x31\x41\x59\x26\x53\x59") || has(4, "\x17\x72\x45\x38\x50\x90")): // a block, or an empty stream
		return Bzip2
	case has(0, "\xfd7zXZ\x00"):
		return XZ
	case has(0, "\x28\xb5\x2f\xfd"):
		return Zstd
	case has(0, "LZIP\x01"):
		return Lzip
	case len(head) > 6 && isLZ4(binary.LittleEndian.Uint32(head)):
		return LZ4
	case has(0, "\x1f\x9d") && len(head) > 2 && head[2]&0x60 == 0 && head[2]&0x1f >= 9 && head[2]&0x1f <= 16:
		return Compress
	case has(0, "MSCF\x00\x00\x00\x00") && len(head) > 25 && head[25] == 1: // reserved field, major version
		return CAB
	case isTarHeader(head):
		return Tar
	case has(isoDescriptors+1, "CD001"):
		return ISO9660
	case has(isoDescriptors+1, "BEA01"): // what UDF opens with
		return UDF
	case isLZMA(head):
		return LZMA
	}
	return ""
}

// isTarHeader reports a tar header block: the ustar magic, or — a pre-POSIX
// tar has none — a name and a header checksum that adds up.
func isTarHeader(b []byte) bool {
	if len(b) < 512 {
		return false
	}
	if string(b[257:262]) == "ustar" {
		return true
	}
	if b[0] == 0 {
		return false
	}
	want, err := strconv.ParseInt(strings.Trim(string(b[148:156]), " \x00"), 8, 32)
	if err != nil {
		return false
	}
	var sum int64
	for i, c := range b[:512] {
		if i >= 148 && i < 156 {
			c = ' '
		}
		sum += int64(c)
	}
	return sum == want
}

// Detect names the archive format of a file by its content, "" when it is
// not an archive.
func Detect(ra io.ReaderAt, size int64) Format {
	return Sniff(readHead(ra, size))
}

func readHead(ra io.ReaderAt, size int64) []byte {
	head := make([]byte, min(size, sniffLen))
	n, _ := ra.ReadAt(head, 0)
	return head[:n]
}

// ISOSize is the length an ISO 9660 image declares in its volume descriptor.
// A file much longer than it is a device the image was once written to, not
// the image.
func ISOSize(ra io.ReaderAt) int64 {
	var b [2048]byte
	if _, err := ra.ReadAt(b[:], isoDescriptors); err != nil || !bytes.Equal(b[1:6], []byte("CD001")) {
		return 0
	}
	return int64(binary.LittleEndian.Uint32(b[80:])) * isoSector
}

// Limits bounds what one archive can make a walk do.
type Limits struct {
	Members int   // members visited, nested ones included
	Bytes   int64 // bytes unpacked, skipped ones included
	Depth   int   // archives inside archives; 0 opens none of them
}

// DefaultLimits fit a large software distribution and stop a bomb.
var DefaultLimits = Limits{Members: 500_000, Bytes: 32 << 30, Depth: 5}

// Options tune Open.
type Options struct {
	Name   string  // the archive's own file name; it names the content of a compressed single file
	Limits *Limits // nil is DefaultLimits
	// Dir is the directory the archive lies in, where the other parts of a set
	// are looked up. Nil: a part is read on its own.
	Dir fs.FS
}

// Archive is one recognised archive. It holds no resource of its own: the
// reader it was opened over is the caller's to close.
type Archive struct {
	ra     io.ReaderAt
	size   int64
	format Format
	name   string
	dir    fs.FS
	limits Limits
	index  *index // built by the first call that needs the tree
}

// Open recognises the archive in ra; ok is false when it holds none. It reads
// the head alone. An archive that cannot be read past it still opens, and
// every walk of it reports why.
func Open(ra io.ReaderAt, size int64, opts Options) (a *Archive, ok bool) {
	head := readHead(ra, size)
	f := Sniff(head)
	if (f == "" || f == Zip) && isSplitZip(source{ra: ra, size: size, name: opts.Name, dir: newNeighbours(opts.Dir)}) {
		f = Zip
	}
	if f == "" {
		return nil, false
	}
	a = &Archive{ra: ra, size: size, format: f, name: opts.Name, dir: opts.Dir, limits: DefaultLimits}
	if opts.Limits != nil {
		a.limits = *opts.Limits
	}
	if t, compressed := tarOf[f]; compressed && holdsTar(f, ra, size) {
		a.format = t
	}
	return a, true
}

// Format is the archive's own format.
func (a *Archive) Format() Format { return a.format }
