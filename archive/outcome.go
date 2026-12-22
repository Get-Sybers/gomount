package archive

import (
	"archive/tar"
	"archive/zip"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
	"github.com/nwaples/rardecode/v2"
	"github.com/ulikunitz/xz/lzma"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// Outcome says why something in an archive could not be read, in the words of
// gopinfo's signals. The empty Outcome is a clean read.
type Outcome = fileformat.Kind

// The outcomes a consumer tells apart.
const (
	Encrypted   = fileformat.Encrypted   // a password is needed
	Truncated   = fileformat.Truncated   // the archive ends early, or lacks a part of its set
	Corrupt     = fileformat.Corrupt     // its structure or a checksum does not hold
	Unsupported = fileformat.Unsupported // a method gomount does not read, or a part of a set inside another archive
	Limit       = fileformat.Limit       // Limits, or the decoder memory bound, stopped the read
)

// Problem is one thing a walk could not read.
type Problem struct {
	Path    string  // the member, or the nested archive; "/" is the archive itself
	Format  Format  // the archive's format when Archive is set, else that of the archive holding the member
	Archive bool    // the archive as a whole, not one member's bytes
	Outcome Outcome // why
	Detail  string  // the decoder's words
}

func (p Problem) String() string { return fmt.Sprintf("%s: %s: %s", p.Path, p.Outcome, p.Detail) }

// outcomeError is an error that knows its outcome.
type outcomeError struct {
	outcome Outcome
	msg     string
}

func (e *outcomeError) Error() string { return e.msg }

func failf(o Outcome, format string, args ...any) error {
	return &outcomeError{outcome: o, msg: fmt.Sprintf(format, args...)}
}

var errEncrypted = failf(Encrypted, "encrypted: a password is needed")

// OutcomeOf classifies a read error from a walk.
func OutcomeOf(err error) Outcome {
	var own *outcomeError
	var dict *lzma.ErrDictSize
	var part *missingPart
	is := func(targets ...error) bool {
		for _, t := range targets {
			if errors.Is(err, t) {
				return true
			}
		}
		return false
	}
	switch {
	case err == nil:
		return ""
	case errors.As(err, &own):
		return own.outcome
	case errors.As(err, &part):
		return Truncated
	case is(rardecode.ErrArchiveEncrypted, rardecode.ErrArchivedFileEncrypted, rardecode.ErrBadPassword):
		return Encrypted
	case is(rardecode.ErrDictionaryTooLarge, zstd.ErrWindowSizeExceeded, zstd.ErrDecoderSizeExceeded), errors.As(err, &dict):
		return Limit
	case is(zip.ErrAlgorithm, rardecode.ErrUnsupportedDecoder, rardecode.ErrUnknownDecoder, rardecode.ErrMultipleDecoders,
		rardecode.ErrMultiVolume, rardecode.ErrBadVolumeNumber, rardecode.ErrUnknownVersion, rardecode.ErrUnknownEncryptMethod), isUnsupported7z(err):
		return Unsupported
	case is(io.ErrUnexpectedEOF, io.EOF, rardecode.ErrUnexpectedArcEnd, rardecode.ErrDecoderOutOfData):
		return Truncated
	case is(tar.ErrHeader):
		return Corrupt
	}
	return Corrupt
}
