package archive

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

// A split zip is one zip cut into x.z01, x.z02 … and x.zip, whose directory
// says on which part each member starts and where in it. The parts are laid
// end to end and the directory rewritten to offsets in the whole, for
// archive/zip to read.

const (
	zipEndLen   = 22
	zip64EndLen = 56
	zipMark     = "PK\x07\x08PK\x03\x04" // the first part starts so
	// missingLen is the room a missing part is given: more than any has.
	missingLen = 1 << 40
)

var splitPart = regexp.MustCompile(`(?i)^\.z([0-9]{2,3})$`)

// zipEnd is what the end of a zip says of its directory.
type zipEnd struct {
	disk, dirDisk  uint32 // counted from 0
	entries        uint64
	dirSize, dirAt uint64
	comment        []byte
}

// readZipEnd finds the end record of the last part. ok is false unless the
// file ends with one.
func readZipEnd(src source) (e zipEnd, ok bool) {
	n := min(src.size, zipEndLen+0xffff)
	tail := make([]byte, n)
	if got, _ := src.ra.ReadAt(tail, src.size-n); int64(got) != n {
		return e, false
	}
	le := binary.LittleEndian
	for i := len(tail) - zipEndLen; i >= 0; i-- {
		b := tail[i:]
		if string(b[:4]) != "PK\x05\x06" || int(le.Uint16(b[20:])) != len(b)-zipEndLen {
			continue
		}
		e = zipEnd{disk: uint32(le.Uint16(b[4:])), dirDisk: uint32(le.Uint16(b[6:])), entries: uint64(le.Uint16(b[10:])),
			dirSize: uint64(le.Uint32(b[12:])), dirAt: uint64(le.Uint32(b[16:])), comment: b[zipEndLen:]}
		return e, e.dirDisk <= e.disk
	}
	return e, false
}

// isSplitZip reports whether the file is a part of a split zip: the first by
// its mark, the last by its end record, and one in between, which has nothing
// to tell, by the name and the last beside it.
func isSplitZip(src source) bool {
	head := make([]byte, len(zipMark))
	if n, _ := src.ra.ReadAt(head, 0); string(head[:n]) == zipMark {
		return true
	}
	if e, ok := readZipEnd(src); ok {
		return e.disk > 0
	}
	if src.dir == nil || !splitPart.MatchString(path.Ext(src.name)) {
		return false
	}
	last, err := src.dir.open(zipPartName(src.name, 0))
	if err != nil {
		return false
	}
	defer last.Close()
	n, _ := strconv.Atoi(path.Ext(src.name)[2:])
	e, ok := readZipEnd(last.source())
	return ok && n > 0 && uint32(n) <= e.disk
}

// zipPartName names the nth part of the set, 0 for the last one.
func zipPartName(name string, n int) string {
	stem := strings.TrimSuffix(name, path.Ext(name))
	if n == 0 {
		return stem + ".zip"
	}
	digits := strconv.Itoa(n)
	if n < 10 {
		digits = "0" + digits
	}
	return stem + ".z" + digits
}

// joined is a run of pieces read as one file.
type joined struct {
	pieces []piece
	size   int64
}

type piece struct {
	at, size int64
	ra       io.ReaderAt
	err      error // a missing part
}

func (j *joined) add(ra io.ReaderAt, size int64, err error) {
	j.pieces = append(j.pieces, piece{at: j.size, size: size, ra: ra, err: err})
	j.size += size
}

func (j *joined) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for _, x := range j.pieces {
		if len(p) == n {
			return n, nil
		}
		if in := off + int64(n) - x.at; in >= 0 && in < x.size {
			if x.err != nil {
				return n, x.err
			}
			want := int(min(int64(len(p)-n), x.size-in))
			got, err := x.ra.ReadAt(p[n:n+want], in)
			n += got
			if got < want {
				return n, unexpected(err)
			}
		}
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// joinZip puts a split zip together. The parts stay open until done.
func joinZip(src source) (whole source, missing error, done func(), err error) {
	var open []*part
	done = func() {
		for _, p := range open {
			_ = p.Close()
		}
	}
	if src.dir == nil {
		return src, nil, done, failf(fileformat.Unsupported, "zip: one part of a split archive, inside another archive")
	}
	last, err := src.dir.open(zipPartName(src.name, 0))
	if err != nil {
		return src, nil, done, err
	}
	end, ok := readZipEnd(last.source())
	if !ok || end.disk == 0 || end.disk > 999 {
		_ = last.Close()
		if ok && end.disk > 0 {
			return src, nil, done, failf(fileformat.Limit, "zip: %d parts", end.disk+1)
		}
		return src, nil, done, failf(fileformat.Corrupt, "zip: %s does not end the set", last.name)
	}
	src.dir.used = nil // listed in the set's order
	j := &joined{}
	base := make([]int64, end.disk+1)
	for i := range end.disk {
		base[i] = j.size
		p, err := src.dir.open(zipPartName(src.name, int(i)+1))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if missing == nil {
				missing = err
			}
			j.add(nil, missingLen, err)
		case err != nil:
			_ = last.Close()
			return src, nil, done, err
		default:
			open = append(open, p)
			j.add(p, p.size, nil)
		}
	}
	_ = last.Close()
	if last, err = src.dir.open(last.name); err != nil {
		return src, nil, done, err
	}
	open = append(open, last)
	base[end.disk] = j.size
	lastAt := j.size
	j.add(last, last.size, nil)

	if err := end.widen(j, base, lastAt+last.size-zipEndLen-int64(len(end.comment))); err != nil {
		return src, missing, done, err
	}
	if int64(end.dirDisk) >= int64(len(base)) || end.dirAt > uint64(j.size) || end.dirSize > uint64(j.size) {
		return src, missing, done, failf(fileformat.Corrupt, "zip: bad end record")
	}
	if end.dirSize > 1<<30 {
		return src, missing, done, failf(fileformat.Limit, "zip: a %d byte directory", end.dirSize)
	}
	dir := make([]byte, end.dirSize)
	if _, err := j.ReadAt(dir, base[end.dirDisk]+int64(end.dirAt)); err != nil && len(dir) > 0 {
		return src, missing, done, unexpected(err)
	}
	tail, err := joinedDirectory(dir, base, j.size)
	if err != nil {
		return src, missing, done, err
	}
	j.add(bytes.NewReader(tail), int64(len(tail)), nil)
	return source{ra: j, size: j.size, name: src.name}, missing, done, nil
}

// widen takes the fields that do not fit the end record from the zip64 one.
func (e *zipEnd) widen(j *joined, base []int64, at int64) error {
	le := binary.LittleEndian
	var loc [20]byte
	if _, err := j.ReadAt(loc[:], at-20); err != nil || string(loc[:4]) != "PK\x06\x07" {
		return nil
	}
	disk, off := le.Uint32(loc[4:]), le.Uint64(loc[8:])
	if int64(disk) >= int64(len(base)) || off > uint64(j.size) {
		return failf(fileformat.Corrupt, "zip: bad zip64 locator")
	}
	var b [zip64EndLen]byte
	if _, err := j.ReadAt(b[:], base[disk]+int64(off)); err != nil {
		return unexpected(err)
	}
	if string(b[:4]) != "PK\x06\x06" {
		return failf(fileformat.Corrupt, "zip: bad zip64 end record")
	}
	e.dirDisk, e.entries, e.dirSize, e.dirAt = le.Uint32(b[20:]), le.Uint64(b[32:]), le.Uint64(b[40:]), le.Uint64(b[48:])
	return nil
}

// joinedDirectory rewrites the directory's entries to one part, offsets
// counted from its start, and closes it with end records for a directory that
// lies at at. Every offset goes to the zip64 field.
func joinedDirectory(dir []byte, base []int64, at int64) ([]byte, error) {
	le := binary.LittleEndian
	bad := failf(fileformat.Corrupt, "zip: bad directory entry")
	out := make([]byte, 0, len(dir)+len(dir)/4+128)
	count := uint64(0)
	for len(dir) >= 46 && string(dir[:4]) == "PK\x01\x02" {
		name, extra, comment := int(le.Uint16(dir[28:])), int(le.Uint16(dir[30:])), int(le.Uint16(dir[32:]))
		if len(dir) < 46+name+extra+comment {
			return nil, bad
		}
		h, x := dir[:46], dir[46+name:46+name+extra]
		packed, size := uint64(le.Uint32(h[20:])), uint64(le.Uint32(h[24:]))
		disk, off := uint32(le.Uint16(h[34:])), uint64(le.Uint32(h[42:]))
		var rest []byte
		for len(x) >= 4 {
			n := 4 + int(le.Uint16(x[2:]))
			if n > len(x) {
				break
			}
			if le.Uint16(x) != 1 {
				rest = append(rest, x[:n]...)
				x = x[n:]
				continue
			}
			f := x[4:n]
			wide := func(v *uint64, narrow bool) {
				if narrow && len(f) >= 8 {
					*v, f = le.Uint64(f), f[8:]
				}
			}
			wide(&size, size == 0xffffffff)
			wide(&packed, packed == 0xffffffff)
			wide(&off, off == 0xffffffff)
			if disk == 0xffff && len(f) >= 4 {
				disk = le.Uint32(f)
			}
			x = x[n:]
		}
		if int64(disk) >= int64(len(base)) || off > 1<<50 || len(rest)+28 > 0xffff {
			return nil, bad
		}
		start := len(out)
		out = append(out, h...)
		e := out[start:]
		le.PutUint32(e[20:], 0xffffffff)
		le.PutUint32(e[24:], 0xffffffff)
		le.PutUint16(e[30:], uint16(28+len(rest)))
		le.PutUint16(e[34:], 0)
		le.PutUint32(e[42:], 0xffffffff)
		out = append(out, dir[46:46+name]...)
		out = le.AppendUint16(out, 1)
		out = le.AppendUint16(out, 24)
		out = le.AppendUint64(out, size)
		out = le.AppendUint64(out, packed)
		out = le.AppendUint64(out, uint64(base[disk])+off)
		out = append(out, rest...)
		out = append(out, dir[46+name+extra:46+name+extra+comment]...)
		dir = dir[46+name+extra+comment:]
		count++
	}
	size := uint64(len(out))
	out = append(out, "PK\x06\x06"...)
	out = le.AppendUint64(out, zip64EndLen-12)
	out = append(out, 45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	for _, v := range []uint64{count, count, size, uint64(at)} {
		out = le.AppendUint64(out, v)
	}
	out = append(out, "PK\x06\x07\x00\x00\x00\x00"...)
	out = le.AppendUint64(out, uint64(at)+size)
	out = le.AppendUint32(out, 1)
	out = append(out, "PK\x05\x06\x00\x00\x00\x00"...)
	for range 6 {
		out = le.AppendUint16(out, 0xffff)
	}
	return append(out, 0, 0), nil
}
