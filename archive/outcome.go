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

// Problem is one thing a walk could not read.
type Problem struct {
	Path    string            // the member, or the nested archive; "/" is the archive itself
	Format  fileformat.Format // the archive's format when Archive is set, else that of the archive holding the member
	Archive bool              // the archive as a whole, not one member's bytes
	Outcome fileformat.Kind   // why
	Detail  string            // the decoder's words
}

func (p Problem) String() string { return fmt.Sprintf("%s: %s: %s", p.Path, p.Outcome, p.Detail) }

// outcomeError is an error that knows its outcome.
type outcomeError struct {
	outcome fileformat.Kind
	msg     string
}

func (e *outcomeError) Error() string { return e.msg }

func failf(o fileformat.Kind, format string, args ...any) error {
	return &outcomeError{outcome: o, msg: fmt.Sprintf(format, args...)}
}

var errEncrypted = failf(fileformat.Encrypted, "encrypted: a password is needed")

// OutcomeOf classifies a read error from a walk.
func OutcomeOf(err error) fileformat.Kind {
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
		return fileformat.Truncated
	case is(rardecode.ErrArchiveEncrypted, rardecode.ErrArchivedFileEncrypted, rardecode.ErrBadPassword):
		return fileformat.Encrypted
	case is(rardecode.ErrDictionaryTooLarge, zstd.ErrWindowSizeExceeded, zstd.ErrDecoderSizeExceeded), errors.As(err, &dict):
		return fileformat.Limit
	case is(zip.ErrAlgorithm, rardecode.ErrUnsupportedDecoder, rardecode.ErrUnknownDecoder, rardecode.ErrMultipleDecoders,
		rardecode.ErrMultiVolume, rardecode.ErrBadVolumeNumber, rardecode.ErrUnknownVersion, rardecode.ErrUnknownEncryptMethod), isUnsupported7z(err):
		return fileformat.Unsupported
	case is(io.ErrUnexpectedEOF, io.EOF, rardecode.ErrUnexpectedArcEnd, rardecode.ErrDecoderOutOfData):
		return fileformat.Truncated
	case is(tar.ErrHeader):
		return fileformat.Corrupt
	}
	return fileformat.Corrupt
}
