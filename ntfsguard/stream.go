package ntfsguard

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	ntfs "www.velocidex.com/golang/go-ntfs/parser"

	"github.com/Get-Sybers/gomount/lznt1"
)

// Stream is the content of an attribute. go-ntfs has OpenStream for this, but that
// takes no more than 21 pieces. Of a compressed file it leaves out a hole that reaches
// over the border of two units, so what comes behind that is in the wrong place, or the
// file is empty. And its decompression reads past the end of data that break off, which on
// a running system is any file being written.
type Stream struct {
	size    int64 // in bytes
	valid   int64 // how many of them were ever written; zeros follow
	content []byte
	// of one that has clusters instead, and so a disk:
	disk     io.ReaderAt
	cluster  int64 // bytes
	runs     []run
	unit     int64 // clusters that are compressed together, or 0
	at       int64 // where in the stream the data in expanded begin
	expanded []byte
	damaged  map[int64]bool // the units that could not be unpacked to their end
}

// run is a row of clusters.
type run struct {
	from   int64 // the first of them in the stream
	to     int64 // where that is on the volume; hole for zeros that take no room
	length int64
}

const hole = -1

// ErrDamaged tells of an attribute that a file has and that cannot be followed.
var ErrDamaged = errors.New("its record is damaged")

// OpenStream opens the attribute of a kind and name that a file has. As on Windows,
// large and small letters of the name are one where no attribute has it exactly. The
// error is os.ErrNotExist for a file without that attribute.
func OpenStream(ctx *ntfs.NTFSContext, file *ntfs.MFT_ENTRY, kind uint64, name string) (*Stream, error) {
	var all []*ntfs.NTFS_ATTRIBUTE
	exact, lost := false, false
	for _, a := range file.EnumerateAttributes(ctx) {
		switch a.Type().Value {
		case kind:
			if strings.EqualFold(a.Name(), name) {
				all = append(all, a)
				exact = exact || a.Name() == name
			}
		case damaged | kind, damaged | ntfs.ATTR_TYPE_ATTRIBUTE_LIST:
			lost = true
		}
	}
	if len(all) == 0 {
		if lost {
			return nil, ErrDamaged
		}
		return nil, os.ErrNotExist
	}
	if !exact {
		name = all[0].Name()
	}
	pieces := slices.DeleteFunc(all, func(a *ntfs.NTFS_ATTRIBUTE) bool { return a.Name() != name })
	for _, a := range pieces {
		if a.IsResident() {
			size := a.DataSize()
			b := make([]byte, max(0, min(size, int64(a.Length())-int64(a.Content_offset()))))
			n, _ := a.Data(ctx).ReadAt(b, 0)
			return &Stream{size: size, valid: size, content: b[:n]}, nil
		}
	}
	slices.SortStableFunc(pieces, func(a, b *ntfs.NTFS_ATTRIBUTE) int {
		return cmp.Compare(a.Runlist_vcn_start(), b.Runlist_vcn_start())
	})
	first := pieces[0] // which has the numbers for the whole
	if first.Runlist_vcn_start() != 0 {
		return nil, errors.New("its first piece is missing")
	}
	s := &Stream{size: first.DataSize(), valid: int64(first.Initialized_size()), disk: ctx.DiskReader, cluster: ctx.ClusterSize}
	compressed := ntfs.IsCompressed(first.Flags())
	if compressed {
		s.unit = 1 << first.Compression_unit_size()
	}
	for _, p := range pieces {
		from := int64(p.Runlist_vcn_start())
		for _, r := range p.RunList() {
			to := r.Offset
			if r.RelativeUrnOffset == 0 && (compressed || ntfs.IsSparse(first.Flags())) {
				to = hole
			} else if to < 0 || to > maxClusters {
				return nil, fmt.Errorf("cluster %d is not on the volume", to)
			}
			if r.Length > 0 {
				s.runs = append(s.runs, run{from, to, r.Length})
			}
			from += r.Length
		}
	}
	return s, nil
}

// repeats tells whether a cluster of the volume is in the stream more than once. NTFS
// gives each to one place only, so whoever made that wants to be read for ever.
func (s *Stream) repeats() bool {
	runs := slices.SortedFunc(slices.Values(s.runs), func(a, b run) int { return cmp.Compare(a.to, b.to) })
	for i := 1; i < len(runs); i++ {
		if before := runs[i-1]; before.to != hole && runs[i].to < before.to+before.length {
			return true
		}
	}
	return false
}

// Damaged counts the parts of a compressed file, of up to 64 KB each, that were read and
// could not be unpacked to their end. They have zeros from there on.
func (s *Stream) Damaged() int { return len(s.damaged) }

// Size is the length of the stream in bytes.
func (s *Stream) Size() int64 { return s.size }

// ReadAt reads as io.ReaderAt has it, for one goroutine at a time.
func (s *Stream) ReadAt(b []byte, off int64) (int, error) {
	n := 0
	for n < len(b) {
		c, err := s.read(b[n:], off+int64(n))
		if n += c; err != nil {
			return n, err
		}
	}
	return n, nil
}

// read reads from off on as much as lies in one run.
func (s *Stream) read(b []byte, off int64) (int, error) {
	if off < 0 || off >= s.size {
		return 0, io.EOF
	}
	b = b[:min(int64(len(b)), s.size-off)]
	if off >= s.valid {
		clear(b)
		return len(b), nil
	}
	b = b[:min(int64(len(b)), s.valid-off)]
	if s.disk == nil {
		if off >= int64(len(s.content)) {
			return 0, ErrDamaged // it says that it has more than there is room for
		}
		return copy(b, s.content[off:]), nil
	}
	if s.unit == 0 {
		return s.raw(b, off)
	}
	size := s.unit * s.cluster
	if at := off - off%size; s.expanded == nil || at != s.at {
		data, err := s.expand(at)
		if err != nil {
			return 0, err
		}
		s.at, s.expanded = at, data
	}
	return copy(b, s.expanded[off-s.at:]), nil
}

// raw reads from off on what the clusters there hold.
func (s *Stream) raw(b []byte, off int64) (int, error) {
	r, ok := s.find(off / s.cluster)
	if !ok {
		return 0, fmt.Errorf("the piece with its cluster %d is missing", off/s.cluster)
	}
	b = b[:min(int64(len(b)), (r.from+r.length)*s.cluster-off)]
	if r.to == hole {
		clear(b)
		return len(b), nil
	}
	n, err := s.disk.ReadAt(b, r.to*s.cluster+off-r.from*s.cluster)
	if n < len(b) {
		if err == nil || errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF // the image ends before the volume does
		}
		return n, err
	}
	return n, nil
}

// find returns the run with a cluster of the stream.
func (s *Stream) find(cluster int64) (run, bool) {
	i := sort.Search(len(s.runs), func(i int) bool { return s.runs[i].from > cluster }) - 1
	if i < 0 || cluster-s.runs[i].from >= s.runs[i].length {
		return run{}, false
	}
	return s.runs[i], true
}

// expand reads a whole compression unit. Its data are compressed when they take
// fewer clusters than it has; the rest of it is a hole.
func (s *Stream) expand(at int64) ([]byte, error) {
	size := s.unit * s.cluster
	data := make([]byte, 0, size)
	for int64(len(data)) < size {
		r, ok := s.find((at + int64(len(data))) / s.cluster)
		if r.to == hole || !ok && len(data) > 0 {
			break
		}
		n, err := s.raw(data[len(data):size], at+int64(len(data)))
		if err != nil {
			return nil, err
		}
		data = data[:len(data)+n]
	}
	if len(data) == 0 || int64(len(data)) == size {
		return data[:size], nil
	}
	out, err := lznt1.Unpack(data, int(size))
	if err != nil {
		if s.damaged == nil {
			s.damaged = map[int64]bool{}
		}
		s.damaged[at] = true
	}
	return out, nil
}
