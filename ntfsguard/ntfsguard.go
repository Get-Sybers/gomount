// Package ntfsguard stands between an NTFS volume and go-ntfs, for every program that
// reads one with it.
//
// go-ntfs takes the numbers in a file record as they are. A compressed attribute whose
// unit is 2^63 clusters makes it collect runs until the memory is gone, and a run that
// is longer than any volume ends the program with a buffer of negative size. A single
// record of 1 KB does either. And of what NTFS had to describe in many pieces it reads
// the first ones only: the rest of a file, or of the names in a folder, is missing, and
// nothing says so.
//
// Table takes out of the records what is not sound, Stream reads all of a file, and
// Names lists all of a folder.
package ntfsguard

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	ntfs "www.velocidex.com/golang/go-ntfs/parser"
)

// What NTFS itself keeps to; go-ntfs takes anything.
const (
	maxRecord    = 4 << 10   // bytes of a file record
	maxUnit      = 4         // a compression unit is 2^4 clusters
	maxClusters  = 1 << 32   // of a volume, and so of a file
	maxList      = 256 << 10 // bytes of an attribute list
	minAttribute = 24        // bytes of the header of an attribute
	minListEntry = 26        // bytes of an entry of an attribute list
	maxPieces    = 100       // of $MFT itself
)

// maxIndex bounds the index of a folder, in bytes. It has room for five million files.
const maxIndex = 1 << 30

// damaged marks the type of an attribute that is not sound: go-ntfs passes over the
// types that it does not know.
const damaged = 0xF0000000

var le = binary.LittleEndian

// Open reads what go-ntfs needs to know of a volume, which begins at the first byte of
// disk. The context reads its records through a Table. It is for one goroutine.
func Open(disk io.ReaderAt) (*ntfs.NTFSContext, error) {
	boot := ntfs.NewNTFSProfile().NTFS_BOOT_SECTOR(disk, 0)
	if err := boot.IsValid(); err != nil {
		return nil, err
	}
	cluster, record := boot.ClusterSize(), boot.RecordSize()
	if record < 512 || record > maxRecord {
		return nil, fmt.Errorf("invalid size of a file record: %d", record)
	}
	first := make([]byte, 8)
	if _, err := disk.ReadAt(first, 48); err != nil {
		return nil, err
	}
	table := int64(le.Uint64(first))
	if table <= 0 || table > maxClusters {
		return nil, fmt.Errorf("invalid cluster of $MFT: %d", table)
	}
	// $MFT says in its own first record where it is. The pieces that have no room there
	// are in other records, which can be read as soon as the piece that they are in is
	// known, so the table is opened again with those until it has all.
	ctx := ntfs.GetNTFSContextFromRawMFT(
		NewTable(io.NewSectionReader(disk, table*cluster, record), record), cluster, record)
	ctx.DiskReader, ctx.Boot = disk, boot
	known := 0
	for range maxPieces {
		entry, err := ctx.GetMFT(0)
		if err != nil {
			return nil, fmt.Errorf("$MFT: %w", err)
		}
		s, err := OpenStream(ctx, entry, ntfs.ATTR_TYPE_DATA, "")
		if err != nil {
			return nil, fmt.Errorf("$MFT: %w", err)
		}
		if len(s.runs) <= known {
			break
		}
		known = len(s.runs)
		ctx.MFTReader = NewTable(s, record)
	}
	return ctx, nil
}

// Table is a table of file records, the content of $MFT, for go-ntfs to read. The
// records come with their fix-ups applied, and an attribute that is not sound has
// another type, so that go-ntfs passes over it.
type Table struct {
	r       io.ReaderAt
	size    int64 // from one record to the next
	profile *ntfs.NTFSProfile
	at      int64 // where the record in rec begins
	rec     []byte
	damaged map[int64]bool // records with an attribute that is not sound
}

// NewTable wraps a table with one record every size bytes.
func NewTable(r io.ReaderAt, size int64) *Table {
	return &Table{r: r, size: size, at: -1, profile: ntfs.NewNTFSProfile(), damaged: map[int64]bool{}}
}

// Damaged counts the records read so far in which something was not sound.
func (t *Table) Damaged() int { return len(t.damaged) }

// ReadAt reads within the record that off lies in.
func (t *Table) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 {
		return 0, io.EOF
	}
	if at := off - off%t.size; at != t.at {
		t.at, t.rec = at, t.load(at)
	}
	if off-t.at >= int64(len(t.rec)) {
		return 0, io.EOF
	}
	n := copy(b, t.rec[off-t.at:])
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

// load reads the record at an offset; nil is none: go-ntfs would refuse it, or it
// claims more bytes than NTFS gives a record.
func (t *Table) load(at int64) []byte {
	b := make([]byte, maxRecord)
	n, err := t.r.ReadAt(b, at)
	if n == 0 || err != nil && !errors.Is(err, io.EOF) && int64(n) < t.size {
		return nil
	}
	raw := t.profile.MFT_ENTRY(bytes.NewReader(b[:n]), 0)
	size := int(raw.Mft_entry_allocated())
	if size > n {
		return nil
	}
	fixed, err := ntfs.FixUpDiskMFTEntry(raw)
	if err != nil {
		return nil
	}
	b = b[:size]
	if n, _ := fixed.ReadAt(b, 0); n < size {
		return nil
	}
	le.PutUint16(b[6:], 0) // no fix-ups are left

	record := bytes.NewReader(b)
	end := min(int(le.Uint16(b[24:])), size)
	for off := int(le.Uint16(b[20:])); off+minAttribute <= end; {
		a := t.profile.NTFS_ATTRIBUTE(record, int64(off))
		length := int(a.Length())
		if length == 0 || length > end-off {
			break // go-ntfs ends here, too
		}
		if length < minAttribute {
			clear(b[off+4 : off+8]) // the attributes end
			t.damaged[at] = true
			break
		}
		if !sound(a, b[off:off+length]) {
			le.PutUint32(b[off:], damaged|uint32(a.Type().Value))
			t.damaged[at] = true
		}
		off += length
	}
	return b
}

// sound tells whether go-ntfs can follow an attribute; b is the whole of it.
func sound(a *ntfs.NTFS_ATTRIBUTE, b []byte) bool {
	kind, size := a.Type().Value, a.DataSize()
	if a.IsResident() {
		content := int64(a.Content_offset())
		return kind != ntfs.ATTR_TYPE_ATTRIBUTE_LIST ||
			content+size <= int64(len(b)) && soundList(b[content:content+size])
	}
	switch kind {
	case ntfs.ATTR_TYPE_STANDARD_INFORMATION, ntfs.ATTR_TYPE_FILE_NAME, ntfs.ATTR_TYPE_INDEX_ROOT:
		return false // always in the record itself
	case ntfs.ATTR_TYPE_ATTRIBUTE_LIST:
		if size > maxList {
			return false
		}
	case ntfs.ATTR_TYPE_INDEX_ALLOCATION:
		if size > maxIndex {
			return false
		}
	}
	if size < 0 || a.Runlist_vcn_start() > maxClusters || a.Compression_unit_size() > maxUnit ||
		ntfs.IsCompressed(a.Flags()) && kind != ntfs.ATTR_TYPE_DATA {
		return false
	}
	for _, run := range a.RunList() {
		if run.Length < 0 || run.Length > maxClusters {
			return false
		}
	}
	return true
}

// soundList tells whether the entries of an attribute list have room for what an
// entry holds.
func soundList(b []byte) bool {
	for len(b) >= minListEntry {
		n := int(le.Uint16(b[4:]))
		if n == 0 {
			return true // the list ends early
		}
		if n < minListEntry {
			return false
		}
		b = b[min(n, len(b)):]
	}
	return true
}
