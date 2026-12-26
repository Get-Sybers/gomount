// Package ntfstest builds the file records of an NTFS volume, for the tests of what
// reads them.
package ntfstest

import (
	"bytes"
	"encoding/binary"
	"unicode/utf16"
)

const (
	RecordSize = 1024
	Filetime   = 133537680000000000 // 2024-03-01T12:00:00Z
)

// The kinds of attributes that a file has.
const (
	StandardInformation = 0x10
	AttributeList       = 0x20
	FileName            = 0x30
	Data                = 0x80
	IndexRoot           = 0x90
	IndexAllocation     = 0xA0
	Bitmap              = 0xB0
	ReparsePoint        = 0xC0
)

// The namespaces of a file name.
const (
	Win32       = 1
	DOS         = 2
	Win32AndDOS = 3
)

// text appends s as UTF-16 and fills up to a multiple of 8.
func text(b []byte, s string) []byte {
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return pad(b)
}

func pad(b []byte) []byte { return append(b, make([]byte, (8-len(b)%8)%8)...) }

func length(s string) byte { return byte(len(utf16.Encode([]rune(s)))) }

// Resident builds an attribute with its content in the record.
func Resident(kind uint32, name string, content []byte) []byte {
	b := make([]byte, 24)
	b[9], b[10] = length(name), 24
	b = text(b, name)
	binary.LittleEndian.PutUint32(b[16:], uint32(len(content)))
	binary.LittleEndian.PutUint16(b[20:], uint16(len(b)))
	b = pad(append(b, content...))
	binary.LittleEndian.PutUint32(b, kind)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(b)))
	return b
}

// NonResident builds an attribute of size bytes in clusters, or the part of one that
// begins at cluster from. unit is that of its compression, as a power of two, and
// runs are coded as Runs does.
func NonResident(kind uint32, name string, from, size uint64, unit byte, runs []byte) []byte {
	b := make([]byte, 64)
	b[8], b[9], b[10] = 1, length(name), 64
	if unit > 0 {
		b[12], b[34] = 1, unit
	}
	binary.LittleEndian.PutUint64(b[16:], from)
	binary.LittleEndian.PutUint64(b[24:], from+clusters(runs)-1) // the last one
	for _, off := range []int{40, 48, 56} {                      // allocated, actual and initialised size
		binary.LittleEndian.PutUint64(b[off:], size)
	}
	b = text(b, name)
	b[32] = byte(len(b))
	b = pad(append(b, runs...))
	binary.LittleEndian.PutUint32(b, kind)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(b)))
	return b
}

// Runs codes pairs of a number of clusters and the first of them, -1 for a hole.
func Runs(pairs ...int) []byte {
	var b []byte
	at := 0
	for i := 0; i < len(pairs); i += 2 {
		n, first := pairs[i], pairs[i+1]
		if first < 0 {
			b = append(b, 0x02, byte(n), byte(n>>8))
			continue
		}
		d := first - at
		at = first
		b = append(b, 0x32, byte(n), byte(n>>8), byte(d), byte(d>>8), byte(d>>16))
	}
	return append(b, 0)
}

// clusters counts those of coded runs.
func clusters(runs []byte) (n uint64) {
	for len(runs) > 0 && runs[0] != 0 {
		var length [8]byte
		size, offset := int(runs[0]&15), int(runs[0]>>4)
		copy(length[:], runs[1:1+size])
		n += binary.LittleEndian.Uint64(length[:])
		runs = runs[1+size+offset:]
	}
	return n
}

// Standard builds $STANDARD_INFORMATION, with one time for all four.
func Standard(filetime uint64) []byte {
	b := make([]byte, 72)
	for i := range 4 {
		binary.LittleEndian.PutUint64(b[8*i:], filetime)
	}
	return Resident(StandardInformation, "", b)
}

// Name builds the content of $FILE_NAME, which the index of a folder has as well.
func Name(parent uint64, name string, space byte) []byte {
	b := make([]byte, 66)
	binary.LittleEndian.PutUint64(b, parent|1<<48)
	for i := range 4 {
		binary.LittleEndian.PutUint64(b[8+8*i:], Filetime)
	}
	b[64], b[65] = length(name), space
	for _, u := range utf16.Encode([]rune(name)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// ListEntry builds the entry of an attribute list for an attribute, or for the part
// of one that begins at cluster from, which is number id in another record.
func ListEntry(kind uint32, from, record uint64, id uint16) []byte {
	b := make([]byte, 32)
	binary.LittleEndian.PutUint32(b, kind)
	b[4], b[7] = 32, 26
	binary.LittleEndian.PutUint64(b[8:], from)
	binary.LittleEndian.PutUint64(b[16:], record|1<<48)
	binary.LittleEndian.PutUint16(b[24:], id)
	return b
}

// Record builds file record number n with its fix-ups. The attributes are numbered
// from 0. flags are 1 for one in use and 2 for a folder.
func Record(n int, flags uint16, attributes ...[]byte) []byte {
	b := make([]byte, 56, RecordSize)
	copy(b, "FILE")
	put := func(off, v int) { binary.LittleEndian.PutUint16(b[off:], uint16(v)) }
	put(4, 48) // the fix-ups: where, and how many with their mark
	put(6, 3)
	put(16, 1) // sequence and links
	put(18, 1)
	put(20, 56)
	put(22, int(flags))
	put(28, RecordSize)
	put(44, n)
	for i, a := range attributes {
		a = bytes.Clone(a)
		binary.LittleEndian.PutUint16(a[14:], uint16(i))
		b = append(b, a...)
	}
	b = append(b, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0)
	put(24, len(b))
	b = b[:RecordSize]
	fixUp(b, 48)
	return b
}

// fixUp takes the end of each sector to the list at an offset, and leaves the mark.
func fixUp(b []byte, list int) {
	const mark = 0x0101
	binary.LittleEndian.PutUint16(b[list:], mark)
	for end := 510; end < len(b); end += 512 {
		list += 2
		copy(b[list:], b[end:end+2])
		binary.LittleEndian.PutUint16(b[end:], mark)
	}
}

// Entry builds the entry of a file in the index of its folder.
func Entry(file uint64, name []byte) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint64(b, file|1<<48)
	binary.LittleEndian.PutUint16(b[10:], uint16(len(name)))
	b = pad(append(b, name...))
	binary.LittleEndian.PutUint16(b[8:], uint16(len(b)))
	return b
}

// node builds the header in front of the entries of an index, and the one behind them.
func node(entries [][]byte) []byte {
	b := make([]byte, 16)
	b = append(b, bytes.Join(entries, nil)...)
	last := make([]byte, 16)
	last[8], last[12] = 16, 2
	b = append(b, last...)
	binary.LittleEndian.PutUint32(b, 16)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(b)))
	binary.LittleEndian.PutUint32(b[8:], uint32(len(b)))
	return b
}

// Folder builds the index of a folder that is small enough for its record.
func Folder(entries ...[]byte) []byte {
	b := make([]byte, 16)
	b[0], b[4] = FileName, 1
	binary.LittleEndian.PutUint32(b[8:], 4096)
	b[12] = 4
	return Resident(IndexRoot, "$I30", append(b, node(entries)...))
}

// FolderNode builds the 4 KB of an index that has no room there.
func FolderNode(entries ...[]byte) []byte {
	b := make([]byte, 24, 4096)
	copy(b, "INDX")
	b[4], b[6] = 40, 9 // the fix-ups
	n := node(nil)
	binary.LittleEndian.PutUint32(n, 40) // the entries begin behind them
	b = append(b, n[:16]...)
	b = append(b, make([]byte, 24)...)
	b = append(b, bytes.Join(entries, nil)...)
	b = append(b, n[16:]...)
	binary.LittleEndian.PutUint32(b[28:], uint32(len(b)-24))
	binary.LittleEndian.PutUint32(b[32:], 4096-24)
	b = b[:4096]
	fixUp(b, 40)
	return b
}
