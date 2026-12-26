// Package wof reads the files that Windows 10 and later has packed one by one: its own
// programs where that saves room (CompactOS), those of some installers, and whatever a
// user gives to `compact.exe /c /exe:lzx`. Such a file has nothing but zeros in its
// content. The packed one is in the stream WofCompressedData, and the reparse point of the
// file says how it is packed. Windows puts it in the place of the zeros; whoever reads the
// volume has to do the same.
package wof

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/Get-Sybers/gomount/lzx"
	"github.com/Get-Sybers/gomount/xpress"
)

// Stream is the name of the stream with the packed file.
const Stream = "WofCompressedData"

// An Algorithm is how a file is packed.
type Algorithm uint32

// The algorithms that Windows has, with how much of a file they pack at a time.
const (
	Xpress4K  Algorithm = 0
	LZX32K    Algorithm = 1
	Xpress8K  Algorithm = 2
	Xpress16K Algorithm = 3
)

var chunks = map[Algorithm]int64{Xpress4K: 4 << 10, LZX32K: lzx.Frame, Xpress8K: 8 << 10, Xpress16K: 16 << 10}

// ErrElsewhere tells of a file whose content is not on its volume but in a WIM image.
var ErrElsewhere = errors.New("its content is in a WIM image")

const (
	tag     = 0x80000017 // of the reparse point
	header  = 8          // bytes: the tag, and the length of the data behind it
	inImage = 1          // who has the content: a WIM image,
	inFile  = 2          // or the file itself
)

// Parse reads a reparse point. The answer is false for one that is not of a packed file.
func Parse(reparse []byte) (Algorithm, bool, error) {
	if len(reparse) < 4 || binary.LittleEndian.Uint32(reparse) != tag {
		return 0, false, nil
	}
	var info [4]uint32 // version and provider, then version and algorithm of the provider
	if _, err := binary.Decode(reparse[min(header, len(reparse)):], binary.LittleEndian, &info); err != nil {
		return 0, true, errors.New("the reparse point of a packed file breaks off")
	}
	switch _, known := chunks[Algorithm(info[3])]; {
	case info[1] == inImage:
		return 0, true, ErrElsewhere
	case info[1] != inFile || !known:
		return 0, true, fmt.Errorf("packed in an unknown way (%d, %d)", info[1], info[3])
	}
	return Algorithm(info[3]), true, nil
}

// Reader unpacks a file as it is read, for one goroutine at a time.
type Reader struct {
	packed  io.ReaderAt
	size    int64 // of the file,
	end     int64 // and of what is packed
	how     Algorithm
	chunk   int64
	width   int64 // bytes of an entry in the table
	table   int64 // bytes: where each chunk but the first begins, behind the table
	at      int64 // the chunk in data, -1 for none
	data    []byte
	damaged map[int64]bool
}

// New reads a file of size bytes from the packed bytes that packed has of it.
func New(packed io.ReaderAt, length, size int64, how Algorithm) (*Reader, error) {
	chunk, ok := chunks[how]
	if !ok || size < 0 {
		return nil, fmt.Errorf("packed in an unknown way (%d)", how)
	}
	r := &Reader{packed: packed, size: size, end: length, how: how, chunk: chunk, width: 4, at: -1, damaged: map[int64]bool{}}
	if size > 1<<32-1 {
		r.width = 8
	}
	if r.table = (size - 1) / chunk * r.width; size > 0 && r.table > length {
		return nil, errors.New("the table of a packed file breaks off")
	}
	return r, nil
}

// Size is the length of the file in bytes.
func (r *Reader) Size() int64 { return r.size }

// Damaged counts the chunks that were read and could not be unpacked. They have zeros from
// where on that is so.
func (r *Reader) Damaged() int { return len(r.damaged) }

// ReadAt reads as io.ReaderAt has it.
func (r *Reader) ReadAt(b []byte, off int64) (int, error) {
	n := 0
	for n < len(b) {
		at := off + int64(n)
		if at < 0 || at >= r.size {
			return n, io.EOF
		}
		if i := at / r.chunk; i != r.at {
			data, err := r.load(i)
			if err != nil {
				return n, err
			}
			r.at, r.data = i, data
		}
		n += copy(b[n:], r.data[at%r.chunk:])
	}
	return n, nil
}

// load unpacks a chunk. The error is that of the volume; what is damaged is counted.
func (r *Reader) load(i int64) ([]byte, error) {
	size := int(min(r.chunk, r.size-i*r.chunk))
	from, err := r.start(i)
	if err != nil {
		return nil, err
	}
	to := r.end
	if (i+1)*r.chunk < r.size {
		if to, err = r.start(i + 1); err != nil {
			return nil, err
		}
	}
	var out []byte
	if from >= r.table && from < to && to <= r.end && to-from <= int64(size) {
		in := make([]byte, to-from)
		if _, err := r.packed.ReadAt(in, from); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		switch {
		case len(in) == size: // packing did not help
			out = in
		case r.how == LZX32K:
			out, _ = lzx.Unpack(in, size)
		default:
			out, _ = xpress.Unpack(in, size)
		}
	}
	if len(out) < size {
		r.damaged[i] = true
		out = append(out, make([]byte, size-len(out))...)
	}
	return out, nil
}

// start is where a chunk begins in what is packed.
func (r *Reader) start(i int64) (int64, error) {
	if i == 0 {
		return r.table, nil
	}
	var b [8]byte
	if _, err := r.packed.ReadAt(b[:r.width], (i-1)*r.width); err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	return r.table + int64(min(binary.LittleEndian.Uint64(b[:]), uint64(r.end))), nil
}
