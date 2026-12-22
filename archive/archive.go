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
	"io"
	"io/fs"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// Format names an archive format. gopinfo's fileformat tells them apart, by
// content.
type Format = fileformat.Format

// The formats Open reads. A compressed tar and a compressed single file share
// a container magic and part ways on what the stream holds.
const (
	Zip      = fileformat.ZIP
	RAR      = fileformat.RAR
	RAR5     = fileformat.RAR5
	SevenZip = fileformat.SevenZip
	Tar      = fileformat.Tar
	Gzip     = fileformat.Gzip
	Bzip2    = fileformat.Bzip2
	XZ       = fileformat.XZ
	Zstd     = fileformat.Zstd
	Lzip     = fileformat.Lzip
	LZMA     = fileformat.LZMA
	LZ4      = fileformat.LZ4
	Compress = fileformat.Compress
	ISO9660  = fileformat.ISO9660
	UDF      = fileformat.UDF
	CAB      = fileformat.CAB

	TarGzip  = fileformat.TarGzip
	TarBzip2 = fileformat.TarBzip2
	TarXZ    = fileformat.TarXZ
	TarZstd  = fileformat.TarZstd
	TarLzip  = fileformat.TarLzip
	TarLZMA  = fileformat.TarLZMA
	TarLZ4   = fileformat.TarLZ4
	TarZ     = fileformat.TarZ
)

// sniff names the archive a head opens, "" when it opens none. A compressed
// tar reports its compression.
func sniff(head []byte) Format { return fileformat.Sniff(head).Container() }

// Detect names the archive format of a file by its content, "" when it is
// not an archive.
func Detect(ra io.ReaderAt, size int64) Format { return fileformat.Detect(ra, size).Container() }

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
	f := Detect(ra, size)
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
	if t := f.Tarred(); t != "" && holdsTar(f, ra, size) {
		a.format = t
	}
	return a, true
}

// Format is the archive's own format.
func (a *Archive) Format() Format { return a.format }
