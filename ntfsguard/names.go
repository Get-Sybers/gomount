package ntfsguard

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf16"

	ntfs "www.velocidex.com/golang/go-ntfs/parser"
)

const (
	index    = "$I30"  // the index of the names in a folder
	part     = 4 << 10 // bytes; what has no room in the record comes in parts of these
	inUse    = 0xB0    // the type of $BITMAP, which has a bit for each part
	rootHead = 16      // bytes in front of the names in the record,
	partHead = 24      // and in a part
	nameHead = 16      // bytes in front of what the index has of a file name
	minName  = 66      // bytes of a file name without its characters
	dosName  = 2       // the kind of an 8.3 name of a file that has a longer one
)

// Name is a name in the index of a folder.
type Name struct {
	Text     string // as it is on the volume, where it may hold anything
	File     int64  // the number of the file's record
	Sequence uint16 // tells the files apart that had this record one after the other
	Short    bool   // an 8.3 name beside a longer one
	Folder   bool   // it is the name of a folder
	Gone     bool   // it is in a part that is not in use any more
}

// Names calls each for every name in the index of a folder, those included that are in
// parts which are not in use any more. The record of such a file can belong to another
// one by now, which its sequence number tells. The error is the first one on the way;
// what of the index could be read has been called for all the same.
func Names(ctx *ntfs.NTFSContext, folder *ntfs.MFT_ENTRY, each func(Name)) error {
	root, first := content(ctx, folder, ntfs.ATTR_TYPE_INDEX_ROOT, maxRecord)
	if first != nil {
		first = fmt.Errorf("the index in its record: %w", first)
	}
	if len(root) > rootHead {
		names(root[rootHead:], false, each)
	}
	parts, err := OpenStream(ctx, folder, ntfs.ATTR_TYPE_INDEX_ALLOCATION, index)
	switch {
	case errors.Is(err, os.ErrNotExist): // a small folder has all in its record
		return first
	case err != nil:
		return cmp.Or(first, err)
	case parts.repeats():
		return cmp.Or(first, errors.New("its index has a cluster twice"))
	}
	used, err := content(ctx, folder, inUse, maxIndex/part/8)
	all := err != nil // on a damaged volume nothing tells which parts are in use
	b := make([]byte, part)
	for n := int64(0); n*part < min(parts.Size(), maxIndex); n++ {
		live := all || n/8 < int64(len(used)) && used[n/8]>>(n%8)&1 == 1
		_, err := parts.ReadAt(b, n*part)
		if err == nil {
			err = fixUp(b)
		}
		if err == nil {
			names(b[partHead:], !live, each)
		} else if live && first == nil {
			first = fmt.Errorf("part %d of its index: %w", n, err)
		}
	}
	return first
}

// content reads an attribute of the index, up to a size.
func content(ctx *ntfs.NTFSContext, folder *ntfs.MFT_ENTRY, kind uint64, limit int64) ([]byte, error) {
	s, err := OpenStream(ctx, folder, kind, index)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.NewSectionReader(s, 0, min(s.Size(), limit)))
}

var errPart = errors.New("it is damaged")

// fixUp puts back the end of each sector of a part, where NTFS writes a mark that tells
// whether all sectors were written together.
func fixUp(b []byte) error {
	list, n := int(le.Uint16(b[4:])), int(le.Uint16(b[6:]))
	if string(b[:4]) != "INDX" || n > len(b)/512+1 || list+2*n > len(b) {
		return errPart
	}
	for i := 1; i < n; i++ {
		end := b[512*i-2 : 512*i]
		if le.Uint16(end) != le.Uint16(b[list:]) {
			return errPart
		}
		copy(end, b[list+2*i:])
	}
	return nil
}

// names calls each for the names in one part of an index, or in the record.
func names(b []byte, gone bool, each func(Name)) {
	if len(b) < nameHead {
		return
	}
	end := min(int64(le.Uint32(b[4:])), int64(len(b)))
	for at := int64(le.Uint32(b)); at+nameHead <= end; {
		e := b[at:end]
		size := int64(le.Uint16(e[8:]))
		if last := e[12]&2 != 0; last || size < nameHead || size > int64(len(e)) {
			return
		}
		if n := e[nameHead:size]; len(n) >= minName && len(n) >= minName+2*int(n[64]) {
			ref := le.Uint64(e)
			each(Name{
				Text: text(n[minName : minName+2*int(n[64])]), File: int64(ref & (1<<48 - 1)), Sequence: uint16(ref >> 48),
				Short: n[65] == dosName, Folder: le.Uint32(n[56:])&0x10000000 != 0, Gone: gone,
			})
		}
		at += size
	}
}

func text(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}
